#include "machine_shared_view_attach.h"

#include "runtime/resources/shared_content_store/shared_content_store.h"

#include <utility>

namespace fastfs::service {
namespace {

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? "" : message;
}

bool same_id(const fastfs_runtime_id &left, const fastfs_runtime_id &right)
{
    return fastfs_runtime_id_equal(&left, &right) != FALSE;
}

bool grant_matches_intent(
    const MachineSharedGrantV1 &grant,
    const fastfs::shared_content_store::OwnerPinIntent &intent,
    std::string *error)
{
    if (!validate_machine_shared_grant_v1(grant, error) ||
        (grant.state != MachineSharedGrantState::Prepared &&
         grant.state != MachineSharedGrantState::Active) ||
        !intent.valid() || !intent.worker_identity.valid() ||
        !same_id(grant.mount_id, intent.holder_id) ||
        !same_id(grant.view_id, intent.view_id) ||
        !same_id(grant.generation_id, intent.generation_id) ||
        !same_id(grant.cache_domain_id, intent.descriptor.cache_domain_id)) {
        set_error(error, "shared view attachment grant or intent is invalid");
        return false;
    }

    fastfs::shared_content_store::ObjectDescriptor descriptor;
    std::vector<uint8_t> canonical;
    if (!fastfs::shared_content_store::decode_object_descriptor(
            grant.canonical_object_descriptor.data(),
            grant.canonical_object_descriptor.size(), &descriptor, error) ||
        !fastfs::shared_content_store::encode_object_descriptor(
            descriptor, &canonical, error) ||
        canonical != grant.canonical_object_descriptor ||
        descriptor != intent.descriptor) {
        set_error(error, "shared view attachment descriptor is not exact");
        return false;
    }
    return true;
}

bool pin_matches_intent(
    const fastfs::shared_content_store::PinLease &pin,
    const fastfs::shared_content_store::OwnerPinIntent &intent)
{
    return pin.valid() &&
        pin.state == fastfs::shared_content_store::PinState::Active &&
        same_id(pin.request_key.client_id, intent.client_id) &&
        same_id(pin.request_key.request_id, intent.pin_request_id) &&
        same_id(pin.holder_id, intent.holder_id) &&
        same_id(pin.generation_id, intent.generation_id) &&
        pin.descriptor == intent.descriptor;
}

} // namespace

MachineSharedViewAttachment::MachineSharedViewAttachment(
    fastfs::shared_content_store::ServiceStoreClient &client,
    fastfs::shared_content_store::OwnerPinIntent intent,
    fastfs::shared_content_store::PinLease pin)
    : client_(&client), intent_(std::move(intent)), pin_(std::move(pin))
{
}

MachineSharedViewAttachment::~MachineSharedViewAttachment() = default;

bool MachineSharedViewAttachment::open(
    fastfs::shared_content_store::ServiceStoreClient &client,
    const MachineSharedGrantV1 &grant,
    const fastfs::shared_content_store::OwnerPinIntent &intent,
    std::unique_ptr<MachineSharedViewAttachment> *output,
    std::string *error)
{
    if (output != nullptr) *output = nullptr;
    if (output == nullptr || !client.is_open() ||
        !grant_matches_intent(grant, intent, error) ||
        !same_id(client.identity().client_id, intent.client_id) ||
        !same_id(client.identity().cache_domain_id, grant.cache_domain_id)) {
        set_error(error, "shared view attachment requires the validated Worker client and exact claim");
        return false;
    }

    fastfs::shared_content_store::ServiceStorePinResult pinned;
    if (!client.pin_view(
            intent.view_id, intent.generation_id, intent.pin_request_id,
            intent.unpin_request_id, intent.holder_id, intent.descriptor,
            &pinned, error)) {
        return false;
    }
    if (pinned.status != FASTFS_STATUS_OK) {
        if (error != nullptr) {
            *error = "Service refused the shared view pin (status=" +
                std::to_string(static_cast<unsigned>(pinned.status)) + ")";
        }
        return false;
    }
    if (!pin_matches_intent(pinned.lease, intent)) {
        set_error(error, "Service returned a non-matching shared view pin proof");
        return false;
    }

    std::unique_ptr<MachineSharedViewAttachment> candidate;
    try {
        candidate.reset(new MachineSharedViewAttachment(
            client, intent, std::move(pinned.lease)));
    } catch (...) {
        set_error(error, "cannot allocate shared view attachment state");
        return false;
    }

    if (!client.open_section(intent.view_id, intent.generation_id,
                            &candidate->section_, error)) {
        candidate->section_state_uncertain_ = true;
        *output = std::move(candidate);
        set_error(error, "shared view section handoff is uncertain; retain pin for recovery");
        return false;
    }
    if (candidate->section_.status != FASTFS_STATUS_OK ||
        candidate->section_.section == INVALID_HANDLE_VALUE ||
        candidate->section_.section == nullptr) {
        fastfs_status_t release_status = FASTFS_STATUS_INTERNAL;
        const bool released = client.unpin_view(
            intent.view_id, candidate->pin_, &release_status, error) &&
            release_status == FASTFS_STATUS_OK;
        if (!released) {
            *output = std::move(candidate);
            set_error(error, "section handoff refused and pin release is uncertain");
        } else {
            set_error(error, "section handoff refused; new pin was released");
        }
        return false;
    }
    candidate->remote_section_open_ = true;
    if (candidate->section_.descriptor != intent.descriptor) {
        /* 这是确定性的本地响应不一致；走同一个显式 close 顺序。 */
        if (!candidate->close(error)) *output = std::move(candidate);
        else set_error(error, "section descriptor did not match the shared claim");
        return false;
    }
    *output = std::move(candidate);
    if (error != nullptr) error->clear();
    return true;
}

bool MachineSharedViewAttachment::close(std::string *error)
{
    if (closed_) {
        if (error != nullptr) error->clear();
        return true;
    }
    if (client_ == nullptr || section_state_uncertain_) {
        set_error(error, "shared view attachment state is uncertain; reconcile before close");
        return false;
    }

    if (remote_section_open_) {
        if (section_.section != INVALID_HANDLE_VALUE &&
            section_.section != nullptr) {
            CloseHandle(section_.section);
            section_.section = INVALID_HANDLE_VALUE;
        }
        fastfs_status_t section_status = FASTFS_STATUS_INTERNAL;
        if (!client_->close_section(
                intent_.view_id, intent_.generation_id,
                &section_status, error) ||
            section_status != FASTFS_STATUS_OK) {
            return false;
        }
        remote_section_open_ = false;
    }

    fastfs_status_t release_status = FASTFS_STATUS_INTERNAL;
    if (!client_->unpin_view(
            intent_.view_id, pin_, &release_status, error) ||
        release_status != FASTFS_STATUS_OK) {
        return false;
    }
    pin_.state = fastfs::shared_content_store::PinState::Released;
    closed_ = true;
    if (error != nullptr) error->clear();
    return true;
}

} // namespace fastfs::service
