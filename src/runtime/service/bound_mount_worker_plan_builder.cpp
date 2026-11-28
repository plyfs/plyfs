#include "bound_mount_worker_plan_builder.h"

#include "../worker/service_owned_frontend_policy.h"

#include <windows.h>
#include <bcrypt.h>

#include <cstring>

namespace fastfs::service {
namespace {

bool set_error(
    BoundMountWorkerPlanBuildResult *out,
    fastfs_status_t code,
    const char *message,
    fastfs_status_t *status,
    std::string *error) noexcept
{
    if (out != nullptr) *out = BoundMountWorkerPlanBuildResult{};
    if (status != nullptr) *status = code;
    if (error != nullptr) {
        try {
            *error = message != nullptr ? message : "";
        } catch (...) {
            error->clear();
        }
    }
    return false;
}

bool sha256_bytes(const uint8_t *bytes, size_t size, std::array<uint8_t, 32> *out) noexcept
{
    if ((bytes == nullptr && size != 0) || out == nullptr || size > MAXDWORD) {
        return false;
    }
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD digest_size = 0;
    DWORD returned = 0;
    const bool ok =
        BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH,
                          reinterpret_cast<PUCHAR>(&digest_size), sizeof(digest_size),
                          &returned, 0) == 0 &&
        digest_size == out->size() &&
        BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) == 0 &&
        (size == 0 || BCryptHashData(hash, const_cast<PUCHAR>(bytes),
                                     static_cast<ULONG>(size), 0) == 0) &&
        BCryptFinishHash(hash, out->data(), digest_size, 0) == 0;
    if (hash != nullptr) BCryptDestroyHash(hash);
    if (algorithm != nullptr) BCryptCloseAlgorithmProvider(algorithm, 0);
    if (!ok) out->fill(0);
    return ok;
}

bool is_terminal_phase(PersistentMountOperationPhase phase) noexcept
{
    return phase == PersistentMountOperationPhase::Cancelled ||
           phase == PersistentMountOperationPhase::Removing ||
           phase == PersistentMountOperationPhase::Removed;
}

} // namespace

bool build_bound_mount_worker_plan(
    const BoundMountOperation &operation,
    BoundMountWorkerPlanBuildResult *out,
    fastfs_status_t *status,
    std::string *error,
    const BoundMountWorkerPlanBuilderOptions &options)
try {
    if (out == nullptr) {
        return set_error(nullptr, FASTFS_STATUS_INVALID_ARGUMENT,
                         "bound worker plan output is null", status, error);
    }
    *out = BoundMountWorkerPlanBuildResult{};
    if (error != nullptr) error->clear();
    if (!options.enabled) {
        return set_error(out, FASTFS_STATUS_UNSUPPORTED,
                         "bound mount worker plan builder is disabled", status, error);
    }

    if (!validate_bound_mount_operation(operation)) {
        return set_error(out, FASTFS_STATUS_INVALID_DATA,
                         "bound mount operation v10 validation failed", status, error);
    }

    const auto &op = operation.operation;
    if (is_terminal_phase(op.phase)) {
        return set_error(out, FASTFS_STATUS_CANCELLED,
                         "cannot build bound worker plan from terminal operation", status, error);
    }

    const PersistentMountDefinition &def = op.target_definition;
    if (def.shared_base_section ||
        def.required_capabilities != 0 ||
        def.requested_budget_bytes != 0 ||
        !def.upper_path.empty() ||
        def.exposure_mode != FASTFS_EXPOSURE_NORMAL_MOUNT ||
        !worker::service_owned_frontend_request_allowed(def.frontend) ||
        (def.flags & FASTFS_MOUNT_FLAG_READ_ONLY) == 0 ||
        (def.flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) != 0) {
        return set_error(out, FASTFS_STATUS_UNSUPPORTED,
                         "bound worker plan supports readonly non-shared Normal Mount only",
                         status, error);
    }

    fastfs_worker_id derived_worker_id{};
    if (!persistent_mount_worker_id(def.mount_id, &derived_worker_id) ||
        !fastfs_runtime_id_equal(&op.worker_id, &derived_worker_id)) {
        return set_error(out, FASTFS_STATUS_INVALID_DATA,
                         "bound operation worker_id does not match derived mount worker_id",
                         status, error);
    }

    BoundMountDefinition bound_def{def, operation.binding};
    std::vector<uint8_t> def_bytes;
    std::array<uint8_t, 32> def_digest{};
    if (!encode_bound_mount_definition(bound_def, &def_bytes, {true}) ||
        !sha256_bytes(def_bytes.data(), def_bytes.size(), &def_digest)) {
        return set_error(out, FASTFS_STATUS_INVALID_DATA,
                         "failed to encode bound definition v4 digest", status, error);
    }

    worker::BoundMountWorkerPlan plan;
    plan.schema_version = (def.lifetime == MountLifetime::Temporary)
                              ? worker::kBoundMountPlanSchemaTemporary
                              : worker::kBoundMountPlanSchemaPersistent;
    plan.accepted_record_revision = op.record_revision;
    plan.intent_digest = op.intent_digest;
    plan.target_definition_digest = def_digest;
    plan.binding = operation.binding;

    auto &in = plan.inner_plan;
    in.mount_id = def.mount_id;
    in.worker_id = derived_worker_id;
    in.request_key = op.request_key;
    in.frontend = def.frontend;
    in.flags = def.flags;
    in.requested_budget_bytes = def.requested_budget_bytes;
    in.exposure_mode = def.exposure_mode;
    in.required_capabilities = 0;
    in.supported_capabilities = 0;
    in.stop_on_control_disconnect = (def.lifetime == MountLifetime::Temporary);
    in.source = def.source;
    in.mount_point = def.mount_point;
    in.directory_identity = def.directory_identity;
    fastfs_runtime_id_init(&in.view_id);
    fastfs_runtime_id_init(&in.generation_id);
    fastfs_runtime_id_init(&in.shared_cache_domain_id);
    fastfs_runtime_id_init(&in.shared_view_id);
    fastfs_runtime_id_init(&in.shared_generation_id);
    fastfs_runtime_id_init(&in.shared_pin_request_id);
    fastfs_runtime_id_init(&in.shared_unpin_request_id);
    fastfs_runtime_id_init(&in.shared_grant_id);

    std::vector<uint8_t> plan_bytes;
    std::array<uint8_t, 32> plan_digest{};
    fastfs_status_t codec_status = FASTFS_STATUS_INVALID_DATA;
    std::string codec_error;
    if (!worker::encode_bound_mount_worker_plan(plan, &plan_bytes, &plan_digest, {true})) {
        (void)worker::validate_bound_mount_worker_plan(plan, &codec_status, &codec_error);
        return set_error(out,
                         codec_status == FASTFS_STATUS_OK ? FASTFS_STATUS_INVALID_DATA : codec_status,
                         codec_error.empty() ? "bound worker plan encode failed or exceeded 64 KiB budget"
                                             : codec_error.c_str(),
                         status, error);
    }

    worker::BoundMountWorkerPlan verified_roundtrip;
    std::array<uint8_t, 32> verified_digest{};
    if (!worker::decode_bound_mount_worker_plan(plan_bytes, &verified_roundtrip, &verified_digest, {true}) ||
        verified_digest != plan_digest ||
        verified_roundtrip.schema_version != plan.schema_version) {
        return set_error(out, FASTFS_STATUS_INTERNAL,
                         "bound worker plan canonical roundtrip verification failed", status, error);
    }

    BoundMountWorkerPlanBuildResult built;
    built.plan = std::move(plan);
    built.canonical_plan_bytes = std::move(plan_bytes);
    built.target_definition_digest = def_digest;
    built.plan_digest = plan_digest;
    *out = std::move(built);
    if (status != nullptr) *status = FASTFS_STATUS_OK;
    return true;
} catch (const std::bad_alloc &) {
    return set_error(out, FASTFS_STATUS_OUT_OF_MEMORY, "out of memory building bound worker plan", status, error);
} catch (...) {
    return set_error(out, FASTFS_STATUS_INTERNAL, "exception building bound worker plan", status, error);
}

} // namespace fastfs::service
