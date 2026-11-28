#include "runtime/resources/shared_content_store/service_pinned_object_view.h"

#include <utility>

namespace fastfs::shared_content_store {
namespace {
bool same_id(const fastfs_runtime_id &a, const fastfs_runtime_id &b) {
    return fastfs_runtime_id_equal(&a, &b) != 0;
}

bool valid_id(const fastfs_runtime_id &id) {
    return fastfs_runtime_id_is_zero(&id) == 0;
}

void set_error(std::string *error, const char *message) {
    if (error) *error = message;
}
} // namespace

ServicePinnedObjectView::ServicePinnedObjectView(
    std::shared_ptr<ServiceStoreClient> client, PinLease lease,
    fastfs_runtime_id unpin_request_id)
    : client_(std::move(client)), lease_(std::move(lease)),
      unpin_request_id_(unpin_request_id) {}

ServicePinnedObjectView::~ServicePinnedObjectView() = default;

bool ServicePinnedObjectView::open_journaled(
    Store &store, std::shared_ptr<ServiceStoreClient> client,
    const OwnerPinIntent &intent, OwnerPinJournal &journal,
    std::unique_ptr<ServicePinnedObjectView> *output, std::string *error) {
    if (!output) {
        set_error(error, "journaled view output is null");
        return false;
    }
    *output = nullptr;
    if (!client || !client->is_open() || !intent.valid() ||
        !same_id(client->identity().client_id, intent.client_id) ||
        !same_id(client->identity().cache_domain_id,
                 intent.descriptor.cache_domain_id) ||
        !same_id(store.cache_domain_id(), intent.descriptor.cache_domain_id) ||
        !journal.persist_intent(intent, error)) {
        set_error(error, "cannot persist exact owner intent before pin");
        return false;
    }
    OwnerPinRecord persisted;
    if (!journal.load(&persisted, error) ||
        persisted.phase != OwnerPinPhase::Intent) {
        set_error(error, "owner intent is already proven, released or uncertain");
        return false;
    }
    std::unique_ptr<ServicePinnedObjectView> candidate;
    const bool mapped = open(store, std::move(client), intent.descriptor,
                             intent.pin_request_id, intent.holder_id,
                             intent.generation_id, intent.unpin_request_id,
                             &candidate, error);
    if (!candidate) return false; // 可能是丢应答，journal 仍停留在 intent。
    if (!journal.persist_proof(intent, candidate->lease_, error)) {
        // 不把未落盘的 proof/view 交给调用方；远端 pin 必须靠 intent 恢复。
        candidate.reset();
        set_error(error, "cannot persist exact pin proof; retain intent and Service pin");
        return false;
    }
    *output = std::move(candidate);
    return mapped;
}

bool ServicePinnedObjectView::open(
    Store &store, std::shared_ptr<ServiceStoreClient> client,
    const ObjectDescriptor &descriptor, const fastfs_runtime_id &pin_request_id,
    const fastfs_runtime_id &holder_id, const fastfs_runtime_id &generation_id,
    const fastfs_runtime_id &unpin_request_id,
    std::unique_ptr<ServicePinnedObjectView> *output, std::string *error) {
    if (!output) {
        set_error(error, "pinned object output is null");
        return false;
    }
    *output = nullptr;
    if (!client || !client->is_open() || !descriptor.valid(error) ||
        !same_id(client->identity().cache_domain_id, store.cache_domain_id()) ||
        !same_id(descriptor.cache_domain_id, store.cache_domain_id()) ||
        !valid_id(pin_request_id) || !valid_id(holder_id) ||
        !valid_id(generation_id) || !valid_id(unpin_request_id)) {
        set_error(error, "pinned object requires an authenticated same-domain client and valid request IDs");
        return false;
    }
    ServiceStorePinResult pinned;
    if (!client->pin(pin_request_id, descriptor, holder_id, generation_id,
                     &pinned, error)) {
        // 传输失败可能已在 Service 产生 pin；调用方保留原始 request ID 重放。
        return false;
    }
    if (pinned.status != FASTFS_STATUS_OK || !pinned.lease.valid() ||
        pinned.lease.state != PinState::Active ||
        pinned.lease.descriptor != descriptor) {
        set_error(error, "Service did not grant the exact active pin");
        return false;
    }
    auto result = std::unique_ptr<ServicePinnedObjectView>(
        new ServicePinnedObjectView(std::move(client), pinned.lease,
                                    unpin_request_id));
    const fastfs_status_t map_status = store.map_verified_object(
        descriptor, &result->view_, error);
    *output = std::move(result);
    if (map_status != FASTFS_STATUS_OK || !(*output)->mapped()) return false;
    if (error) error->clear();
    return true;
}

bool ServicePinnedObjectView::close(std::string *error) {
    view_.reset();
    if (lease_.state == PinState::Released) {
        if (error) error->clear();
        return true;
    }
    if (!client_ || !lease_.valid() || lease_.state != PinState::Active ||
        client_->identity().service_epoch != lease_.service_epoch) {
        set_error(error, "pinned view requires explicit Service pin reconcile before unpin");
        return false;
    }
    ServiceStorePinResult released;
    if (!client_->unpin(lease_, unpin_request_id_, &released, error)) return false;
    if (released.status != FASTFS_STATUS_OK ||
        released.lease.state != PinState::Released || !released.lease.valid()) {
        set_error(error, "Service did not confirm exact pin release");
        return false;
    }
    lease_ = std::move(released.lease);
    if (error) error->clear();
    return true;
}

bool ServicePinnedObjectView::close_journaled(
    const OwnerPinIntent &intent, OwnerPinJournal &journal, std::string *error) {
    OwnerPinRecord persisted;
    if (!journal.load(&persisted, error) ||
        (persisted.phase != OwnerPinPhase::Proof &&
         persisted.phase != OwnerPinPhase::Released) ||
        !same_id(persisted.proof.pin_id, lease_.pin_id) ||
        !same_id(persisted.intent.client_id, intent.client_id) ||
        !same_id(persisted.intent.view_id, intent.view_id) ||
        !same_id(persisted.intent.pin_request_id, intent.pin_request_id) ||
        !same_id(persisted.intent.unpin_request_id, intent.unpin_request_id) ||
        !same_id(persisted.intent.holder_id, intent.holder_id) ||
        !same_id(persisted.intent.generation_id, intent.generation_id) ||
        persisted.intent.descriptor != intent.descriptor ||
        persisted.proof.service_epoch != lease_.service_epoch ||
        persisted.proof.fencing_revision != lease_.fencing_revision) {
        set_error(error, "cannot verify durable pin proof before release");
        return false;
    }
    if (!same_id(intent.client_id, lease_.request_key.client_id) ||
        !same_id(intent.pin_request_id, lease_.request_key.request_id) ||
        !same_id(intent.unpin_request_id, unpin_request_id_) ||
        intent.descriptor != lease_.descriptor ||
        !same_id(intent.holder_id, lease_.holder_id) ||
        !same_id(intent.generation_id, lease_.generation_id)) {
        set_error(error, "journaled release intent does not match active pin");
        return false;
    }
    return close(error) && journal.persist_released(intent, lease_, error);
}

bool ServicePinnedObjectView::reconcile_after_restart(
    std::shared_ptr<ServiceStoreClient> client, std::string *error) {
    if (!has_pending_pin() || !client || !client->is_open() ||
        !same_id(client->identity().client_id, lease_.request_key.client_id) ||
        !same_id(client->identity().cache_domain_id, lease_.descriptor.cache_domain_id) ||
        client->identity().service_epoch == lease_.service_epoch) {
        set_error(error, "pinned view reconcile requires a new epoch in the same security domain");
        return false;
    }
    ServiceStorePinResult reconciled;
    if (!client->reconcile_pin(lease_, &reconciled, error)) return false;
    if (reconciled.status != FASTFS_STATUS_OK ||
        reconciled.lease.state != PinState::Active ||
        !reconciled.lease.valid() ||
        reconciled.lease.descriptor != lease_.descriptor ||
        !same_id(reconciled.lease.pin_id, lease_.pin_id)) {
        set_error(error, "Service did not reconcile the exact pending pin");
        return false;
    }
    lease_ = std::move(reconciled.lease);
    client_ = std::move(client);
    if (error) error->clear();
    return true;
}

bool ServicePinnedObjectView::reconcile_journaled_after_restart(
    std::shared_ptr<ServiceStoreClient> client,
    const OwnerPinIntent &intent, OwnerPinJournal &journal, std::string *error) {
    OwnerPinRecord persisted;
    if (!client || !client->is_open() || !has_pending_pin() ||
        !journal.load(&persisted, error) ||
        persisted.phase != OwnerPinPhase::Proof ||
        !same_id(persisted.proof.pin_id, lease_.pin_id) ||
        !same_id(persisted.intent.client_id, intent.client_id) ||
        !same_id(persisted.intent.pin_request_id, intent.pin_request_id) ||
        !same_id(persisted.intent.unpin_request_id, intent.unpin_request_id) ||
        !same_id(persisted.intent.holder_id, intent.holder_id) ||
        !same_id(persisted.intent.generation_id, intent.generation_id) ||
        persisted.intent.descriptor != intent.descriptor ||
        !same_id(intent.client_id, lease_.request_key.client_id) ||
        !same_id(intent.pin_request_id, lease_.request_key.request_id) ||
        !same_id(intent.view_id, persisted.intent.view_id) ||
        !same_id(intent.unpin_request_id, unpin_request_id_) ||
        !same_id(intent.holder_id, lease_.holder_id) ||
        !same_id(intent.generation_id, lease_.generation_id) ||
        intent.descriptor != lease_.descriptor ||
        !same_id(client->identity().client_id, intent.client_id) ||
        !same_id(client->identity().cache_domain_id,
                 intent.descriptor.cache_domain_id)) {
        set_error(error, "durable owner proof does not match pin recovery identity");
        return false;
    }
    const PinLease old_proof = persisted.proof;
    if (old_proof.service_epoch == lease_.service_epoch &&
        old_proof.fencing_revision == lease_.fencing_revision) {
        if (!reconcile_after_restart(client, error)) return false;
    } else if (client->identity().service_epoch != lease_.service_epoch ||
               !same_id(old_proof.pin_id, lease_.pin_id)) {
        set_error(error, "pending pin proof cannot be durably replayed");
        return false;
    }
    if (!journal.persist_reconciled_proof(intent, old_proof, lease_, error)) {
        set_error(error, "cannot durably append reconciled pin proof; retain pin");
        return false;
    }
    return true;
}

} // namespace fastfs::shared_content_store
