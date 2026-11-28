#include "persistent_mount_worker_plan.h"
#include "../worker/service_owned_frontend_policy.h"
#include "../resources/shared_content_store/shared_content_store.h"

#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <cstring>
#include <utility>
#include <vector>

namespace fastfs::service {
namespace {

void set_result(fastfs_status_t value,
                const char *message,
                fastfs_status_t *status,
                std::string *error)
{
    if (status != nullptr) *status = value;
    if (error != nullptr) *error = message == nullptr ? std::string() : message;
}

bool id_bytes_are_zero(const fastfs_runtime_id &value) noexcept
{
    return std::all_of(std::begin(value.bytes), std::end(value.bytes),
                       [](uint8_t byte) { return byte == 0; });
}

bool derive_shared_owner_id(const PersistentMountOperationRecord &operation,
                            const char *label,
                            fastfs_runtime_id *out) noexcept
{
    if (label == nullptr || out == nullptr ||
        !fastfs_request_key_is_valid(&operation.request_key) ||
        !fastfs_runtime_id_is_valid(&operation.target_definition.mount_id) ||
        fastfs_runtime_id_is_zero(&operation.target_definition.mount_id)) {
        return false;
    }
    static constexpr char domain[] =
        "FastFS.PersistentSharedOwnerPinId.v1";
    std::vector<uint8_t> input;
    try {
        input.insert(input.end(), domain, domain + sizeof(domain));
        input.insert(input.end(), label, label + std::strlen(label) + 1);
        input.insert(input.end(), operation.request_key.client_id.bytes,
                     operation.request_key.client_id.bytes +
                         sizeof(operation.request_key.client_id.bytes));
        input.insert(input.end(), operation.request_key.request_id.bytes,
                     operation.request_key.request_id.bytes +
                         sizeof(operation.request_key.request_id.bytes));
        input.insert(input.end(), operation.target_definition.mount_id.bytes,
                     operation.target_definition.mount_id.bytes +
                         sizeof(operation.target_definition.mount_id.bytes));
    } catch (...) {
        return false;
    }

    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD hash_length = 0;
    DWORD returned = 0;
    std::array<uint8_t, 32> digest{};
    bool ok = BCryptOpenAlgorithmProvider(
                  &algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH,
                          reinterpret_cast<PUCHAR>(&hash_length),
                          sizeof(hash_length), &returned, 0) == 0 &&
        hash_length == digest.size() &&
        BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) == 0;
    if (ok) {
        ok = BCryptHashData(hash, input.data(),
                            static_cast<ULONG>(input.size()), 0) == 0 &&
            BCryptFinishHash(hash, digest.data(), hash_length, 0) == 0;
    }
    if (hash != nullptr) BCryptDestroyHash(hash);
    if (algorithm != nullptr) BCryptCloseAlgorithmProvider(algorithm, 0);
    if (!ok) return false;

    fastfs_runtime_id_init(out);
    std::memcpy(out->bytes, digest.data(), sizeof(out->bytes));
    return fastfs_runtime_id_is_valid(out) != FALSE &&
           fastfs_runtime_id_is_zero(out) == FALSE &&
           !fastfs_runtime_id_equal(out, &operation.target_definition.mount_id);
}

void set_error_if(std::string *error, const char *message) noexcept
{
    if (error != nullptr) *error = message == nullptr ? std::string() : message;
}

} // namespace

bool derive_persistent_shared_owner_pin_ids(
    const PersistentMountOperationRecord &operation,
    fastfs_runtime_id *pin_request_id,
    fastfs_runtime_id *unpin_request_id)
{
    if (pin_request_id == nullptr || unpin_request_id == nullptr) return false;
    fastfs_runtime_id_init(pin_request_id);
    fastfs_runtime_id_init(unpin_request_id);
    if (!derive_shared_owner_id(operation, "pin", pin_request_id) ||
        !derive_shared_owner_id(operation, "unpin", unpin_request_id) ||
        fastfs_runtime_id_equal(pin_request_id, unpin_request_id)) {
        fastfs_runtime_id_init(pin_request_id);
        fastfs_runtime_id_init(unpin_request_id);
        return false;
    }
    return true;
}

bool build_persistent_mount_worker_plan(
    const PersistentMountOperationRecord &operation,
    fastfs::worker::MountWorkerPlan *out,
    fastfs_status_t *status,
    std::string *error)
{
    if (out == nullptr) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "mount worker plan output is null", status, error);
        return false;
    }
    *out = fastfs::worker::MountWorkerPlan{};

    const PersistentMountDefinition &definition = operation.target_definition;
    const bool shared = definition.shared_base_section;

    if (!fastfs_request_key_is_valid(&operation.request_key) ||
        !fastfs_runtime_id_is_valid(&operation.worker_id)) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "persistent operation request or worker identity is invalid",
                   status, error);
        return false;
    }
    if (!validate_persistent_mount_definition(definition, error)) {
        if (status != nullptr) *status = FASTFS_STATUS_INVALID_DATA;
        return false;
    }

    /* 非 shared 持久定义没有可独立验证的 capability 声明；shared 则必须
     * 明确声明 Shared Base 能力，不能从 descriptor 命中推导授权。 */
    if ((!shared && definition.required_capabilities != 0) ||
        (shared && definition.required_capabilities !=
             FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION)) {
        set_result(FASTFS_STATUS_UNSUPPORTED,
                   shared
                       ? "persistent shared worker plan requires the shared-base capability"
                       : "persistent worker plan does not support capability-bearing targets",
                   status, error);
        return false;
    }
    /* supported_capabilities is currently zero, so Worker cannot accept a
     * requested budget through its legacy capability path. Reject it before
     * durable admission instead of producing a plan that can never reach READY. */
    if (definition.requested_budget_bytes != 0) {
        set_result(FASTFS_STATUS_UNSUPPORTED,
                   "persistent worker plan does not support nonzero resource budgets",
                   status, error);
        return false;
    }
    if (definition.exposure_mode != FASTFS_EXPOSURE_NORMAL_MOUNT ||
        !fastfs::worker::service_owned_frontend_request_allowed(
            definition.frontend) ||
        (definition.flags & FASTFS_MOUNT_FLAG_READ_ONLY) == 0 ||
        (definition.flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) != 0 ||
        (shared && definition.frontend != FASTFS_FRONTEND_PROJFS)) {
        set_result(FASTFS_STATUS_UNSUPPORTED,
                   "persistent worker plan supports readonly Normal Mount only",
                   status, error);
        return false;
    }

    fastfs_worker_id stable_worker_id{};
    if (!persistent_mount_worker_id(definition.mount_id, &stable_worker_id)) {
        set_result(FASTFS_STATUS_INVALID_DATA,
                   "persistent mount ID cannot produce a stable worker ID",
                   status, error);
        return false;
    }
    if (!id_bytes_are_zero(operation.worker_id) &&
        !fastfs_runtime_id_equal(&operation.worker_id, &stable_worker_id)) {
        set_result(FASTFS_STATUS_INVALID_DATA,
                   "persistent operation worker ID does not match its mount ID",
                   status, error);
        return false;
    }

    try {
        fastfs::worker::MountWorkerPlan plan;
        plan.mount_id = definition.mount_id;
        plan.worker_id = stable_worker_id;
        plan.request_key = operation.request_key;
        plan.frontend = definition.frontend;
        plan.flags = definition.flags;
        plan.requested_budget_bytes = definition.requested_budget_bytes;
        plan.exposure_mode = definition.exposure_mode;
        plan.required_capabilities = definition.required_capabilities;
        plan.supported_capabilities = 0;
        plan.source = definition.source;
        plan.mount_point = definition.mount_point;
        plan.upper_path = definition.upper_path;
        /*
         * FA06.11 6.1: the durable operation carries the mount point
         * identity that admission observed. A legacy record without an
         * identity keeps the explicit absent shape; the Worker then
         * refuses to mount an existing directory it cannot verify.
         */
        plan.directory_identity = definition.directory_identity;
        plan.stop_on_control_disconnect = definition.lifetime == MountLifetime::Temporary;
        plan.shared_base_section = shared;
        plan.shared_cache_domain_id = definition.shared_cache_domain_id;
        plan.shared_view_id = definition.shared_view_id;
        plan.shared_generation_id = definition.shared_generation_id;
        plan.shared_object_descriptor = definition.shared_object_descriptor;
        if (shared) {
            const bool grant_id_zero =
                fastfs_runtime_id_is_zero(&operation.shared_grant_id) != FALSE;
            if (grant_id_zero != (operation.shared_grant_revision == 0) ||
                (!grant_id_zero &&
                 (!fastfs_runtime_id_is_valid(&operation.shared_grant_id) ||
                  operation.shared_grant_revision == 0))) {
                set_result(FASTFS_STATUS_INVALID_DATA,
                           "persistent shared grant binding is partial or invalid",
                           status, error);
                return false;
            }
            plan.shared_grant_id = operation.shared_grant_id;
            plan.shared_grant_revision = operation.shared_grant_revision;
            fastfs::shared_content_store::ObjectDescriptor descriptor;
            std::vector<uint8_t> canonical;
            if (definition.source.size() != 0 ||
                !fastfs::shared_content_store::decode_object_descriptor(
                    definition.shared_object_descriptor.data(),
                    definition.shared_object_descriptor.size(), &descriptor,
                    nullptr) || !descriptor.valid() ||
                descriptor.object_domain !=
                    fastfs::shared_content_store::ObjectDomain::RawFile ||
                !fastfs_runtime_id_equal(&descriptor.cache_domain_id,
                                         &definition.shared_cache_domain_id) ||
                !fastfs::shared_content_store::encode_object_descriptor(
                    descriptor, &canonical, nullptr) ||
                canonical != definition.shared_object_descriptor ||
                !derive_persistent_shared_owner_pin_ids(
                    operation, &plan.shared_pin_request_id,
                    &plan.shared_unpin_request_id)) {
                set_result(FASTFS_STATUS_INVALID_DATA,
                           "persistent shared worker descriptor or owner-pin identity is invalid",
                           status, error);
                return false;
            }
            plan.supported_capabilities =
                FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION;
            plan.source.clear();
        }

        fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
        std::string plan_error;
        if (!fastfs::worker::validate_mount_worker_plan(
                plan, &plan_status, &plan_error)) {
            *out = fastfs::worker::MountWorkerPlan{};
            if (status != nullptr) *status = plan_status;
            if (error != nullptr) *error = std::move(plan_error);
            return false;
        }

        *out = std::move(plan);
    } catch (...) {
        *out = fastfs::worker::MountWorkerPlan{};
        set_result(FASTFS_STATUS_INTERNAL,
                   "persistent worker plan construction failed",
                   status, error);
        return false;
    }

    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

bool validate_persistent_shared_owner_pin_intent(
    const PersistentMountOperationRecord &operation,
    const fastfs::worker::MountWorkerPlan &plan,
    const fastfs::shared_content_store::OwnerPinIntent &intent,
    const fastfs::shared_content_store::OwnerPinPeerIdentity &expected_worker,
    std::string *error,
    bool allow_removing_for_release)
{
    if (!operation.target_definition.shared_base_section ||
        operation.owner_disposition !=
            PersistentMountOwnerDisposition::OwnerPinRequired ||
        (operation.phase != PersistentMountOperationPhase::WorkerIdentified &&
         operation.phase != PersistentMountOperationPhase::CatalogCommitted &&
         operation.phase != PersistentMountOperationPhase::Ready &&
         (!allow_removing_for_release ||
          operation.phase != PersistentMountOperationPhase::Removing)) ||
        !plan.shared_base_section || !intent.valid() ||
        !expected_worker.valid() ||
        !fastfs_runtime_id_equal(&operation.worker_id, &intent.client_id) ||
        !fastfs_runtime_id_equal(&plan.worker_id, &intent.client_id) ||
        !fastfs_runtime_id_equal(&plan.shared_view_id, &intent.view_id) ||
        !fastfs_runtime_id_equal(&plan.shared_pin_request_id,
                                 &intent.pin_request_id) ||
        !fastfs_runtime_id_equal(&plan.shared_unpin_request_id,
                                 &intent.unpin_request_id) ||
        !fastfs_runtime_id_equal(&plan.mount_id, &intent.holder_id) ||
         !fastfs_runtime_id_equal(&plan.shared_generation_id,
                                  &intent.generation_id) ||
         operation.worker_pid != expected_worker.process_id ||
         operation.worker_creation_time != expected_worker.process_creation_time ||
         !intent.worker_identity.matches(expected_worker)) {
        set_error_if(error, "persistent shared OwnerPin intent does not cross-bind to operation/plan");
        return false;
    }
    fastfs::shared_content_store::ObjectDescriptor descriptor;
    std::vector<uint8_t> canonical;
    if (!fastfs::shared_content_store::decode_object_descriptor(
            plan.shared_object_descriptor.data(),
            plan.shared_object_descriptor.size(), &descriptor, nullptr) ||
        !descriptor.valid() ||
        !fastfs::shared_content_store::encode_object_descriptor(
            descriptor, &canonical, nullptr) ||
        canonical != plan.shared_object_descriptor ||
        descriptor != intent.descriptor ||
        !fastfs_runtime_id_equal(&descriptor.cache_domain_id,
                                 &plan.shared_cache_domain_id)) {
        set_error_if(error, "persistent shared OwnerPin descriptor is not canonical or does not match plan");
        return false;
    }
    set_error_if(error, "");
    return true;
}

} // namespace fastfs::service
