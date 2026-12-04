#include "bound_mount_plan_codec.h"
#include "service_owned_frontend_policy.h"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <utility>

namespace fastfs::worker {
namespace {

void set_result(fastfs_status_t status, const char *message,
                fastfs_status_t *out_status, std::string *error) noexcept
{
    if (out_status != nullptr) *out_status = status;
    if (error != nullptr) {
        try {
            *error = (message == nullptr) ? std::string() : std::string(message);
        } catch (...) {
            error->clear();
        }
    }
}

void put_u32(std::vector<uint8_t> &out, size_t offset, uint32_t value) noexcept
{
    for (unsigned i = 0; i < 4; ++i) {
        out[offset + i] = static_cast<uint8_t>(value >> (8 * i));
    }
}

void put_u64(std::vector<uint8_t> &out, size_t offset, uint64_t value) noexcept
{
    for (unsigned i = 0; i < 8; ++i) {
        out[offset + i] = static_cast<uint8_t>(value >> (8 * i));
    }
}

bool read_u32(const uint8_t *bytes, size_t size, size_t offset, uint32_t *out) noexcept
{
    if (bytes == nullptr || out == nullptr || offset > size || size - offset < 4) return false;
    uint32_t v = 0;
    for (unsigned i = 0; i < 4; ++i) v |= static_cast<uint32_t>(bytes[offset + i]) << (8 * i);
    *out = v;
    return true;
}

bool read_u64(const uint8_t *bytes, size_t size, size_t offset, uint64_t *out) noexcept
{
    if (bytes == nullptr || out == nullptr || offset > size || size - offset < 8) return false;
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; ++i) v |= static_cast<uint64_t>(bytes[offset + i]) << (8 * i);
    *out = v;
    return true;
}

bool digest_nonzero(const std::array<uint8_t, 32> &d) noexcept
{
    return std::any_of(d.begin(), d.end(), [](uint8_t b) { return b != 0; });
}

bool sha256_bytes(const uint8_t *bytes, size_t size, std::array<uint8_t, 32> *out) noexcept
{
    if ((bytes == nullptr && size != 0) || out == nullptr || size > MAXDWORD) return false;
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

bool span_text(const uint8_t *payload, uint64_t payload_size,
               const fastfs_wire_span &span, std::string *out)
{
    if (out == nullptr || span.size == 0 ||
        span.size > FASTFS_MOUNT_PLAN_MAX_PATH_BYTES ||
        span.offset < sizeof(fastfs_mount_plan_payload)) {
        return false;
    }
    const uint8_t *data = fastfs_wire_span_data(payload, payload_size, &span);
    if (data == nullptr) return false;
    for (uint64_t i = 0; i < span.size; ++i) {
        if (data[i] == 0) return false;
    }
    out->assign(reinterpret_cast<const char *>(data), static_cast<size_t>(span.size));
    std::wstring ignored;
    return path_is_safe(*out, &ignored);
}

bool decode_inner_plan_bytes(const uint8_t *bytes, size_t size,
                             uint32_t expected_outer_schema,
                             MountWorkerPlan *out)
{
    if (bytes == nullptr || out == nullptr ||
        size < sizeof(fastfs_mount_plan_file_header) ||
        size > sizeof(fastfs_mount_plan_file_header) + FASTFS_MOUNT_PLAN_MAX_BYTES) {
        return false;
    }
    fastfs_mount_plan_file_header hdr{};
    std::memcpy(&hdr, bytes, sizeof(hdr));
    if (hdr.struct_size != sizeof(hdr) ||
        hdr.abi_version != FASTFS_CONTRACT_ABI_VERSION ||
        hdr.magic != FASTFS_MOUNT_PLAN_MAGIC ||
        hdr.reserved != 0 ||
        hdr.payload_size != size - sizeof(hdr) ||
        hdr.payload_size < sizeof(fastfs_mount_plan_payload) ||
        hdr.payload_size > FASTFS_MOUNT_PLAN_MAX_BYTES) {
        return false;
    }
    const uint32_t expected_inner_schema =
        (expected_outer_schema == kBoundMountPlanSchemaTemporary)
            ? FASTFS_MOUNT_PLAN_SCHEMA_VERSION_TEMPORARY
            : FASTFS_MOUNT_PLAN_SCHEMA_VERSION;
    if (hdr.schema_version != expected_inner_schema) {
        return false;
    }

    const uint8_t *payload_bytes = bytes + sizeof(hdr);
    fastfs_mount_plan_payload payload{};
    std::memcpy(&payload, payload_bytes, sizeof(payload));
    const uint32_t expected_reserved =
        (expected_inner_schema == FASTFS_MOUNT_PLAN_SCHEMA_VERSION_TEMPORARY)
            ? FASTFS_MOUNT_PLAN_STOP_ON_CONTROL_DISCONNECT
            : 0u;
    if (payload.struct_size != sizeof(payload) ||
        payload.abi_version != FASTFS_CONTRACT_ABI_VERSION ||
        payload.reserved != expected_reserved ||
        !fastfs_runtime_id_is_valid(&payload.mount_id) ||
        fastfs_runtime_id_is_zero(&payload.mount_id) ||
        !fastfs_mount_request_is_valid(&payload.mount_request, hdr.payload_size)) {
        return false;
    }

    MountWorkerPlan parsed;
    parsed.worker_id = payload.worker_id;
    parsed.mount_id = payload.mount_id;
    parsed.request_key = payload.mount_request.request_key;
    parsed.frontend = payload.mount_request.frontend;
    parsed.flags = payload.mount_request.flags;
    parsed.requested_budget_bytes = payload.mount_request.requested_budget_bytes;
    parsed.exposure_mode = payload.exposure_mode;
    parsed.stop_on_control_disconnect =
        (expected_inner_schema == FASTFS_MOUNT_PLAN_SCHEMA_VERSION_TEMPORARY);
    parsed.required_capabilities = payload.required_capabilities;
    parsed.supported_capabilities = payload.supported_capabilities;
    parsed.view_id = payload.view_id;
    parsed.generation_id = payload.generation_id;
    if (payload.shared_reserved != 0 || payload.shared_flags != 0) {
        return false;
    }
    parsed.shared_base_section = false;
    parsed.shared_cache_domain_id = payload.shared_cache_domain_id;
    parsed.shared_view_id = payload.shared_view_id;
    parsed.shared_generation_id = payload.shared_generation_id;
    parsed.shared_pin_request_id = payload.shared_pin_request_id;
    parsed.shared_unpin_request_id = payload.shared_unpin_request_id;
    parsed.shared_grant_id = payload.shared_grant_id;
    parsed.shared_grant_revision = payload.shared_grant_revision;
    parsed.directory_identity = payload.directory_identity;

    if (!span_text(payload_bytes, hdr.payload_size, payload.mount_request.source, &parsed.source) ||
        !span_text(payload_bytes, hdr.payload_size, payload.mount_request.mount_point, &parsed.mount_point) ||
        payload.mount_request.upper_path.size != 0 ||
        payload.mount_request.upper_path.offset != 0 ||
        !fastfs_wire_span_is_valid(&payload.shared_object_descriptor, hdr.payload_size) ||
        payload.shared_object_descriptor.size != 0 ||
        payload.shared_object_descriptor.offset != 0) {
        return false;
    }

    std::vector<uint8_t> canonical_inner;
    fastfs_status_t unused_status = FASTFS_STATUS_OK;
    if (!encode_mount_worker_plan(parsed, &canonical_inner, &unused_status, nullptr) ||
        canonical_inner.size() != size ||
        !std::equal(canonical_inner.begin(), canonical_inner.end(), bytes)) {
        return false;
    }
    *out = std::move(parsed);
    return true;
}

bool serialize_bound_plan(
    const BoundMountWorkerPlan &plan,
    std::vector<uint8_t> *out,
    std::array<uint8_t, 32> *plan_digest_out)
{
    if (!validate_bound_mount_worker_plan(plan, nullptr, nullptr)) {
        return false;
    }
    std::vector<uint8_t> inner_bytes;
    fastfs_status_t inner_status = FASTFS_STATUS_OK;
    if (!encode_mount_worker_plan(plan.inner_plan, &inner_bytes, &inner_status, nullptr) ||
        inner_bytes.empty()) {
        return false;
    }
    std::vector<uint8_t> binding_bytes;
    if (!manager::encode_carrier_binding(plan.binding, &binding_bytes) ||
        binding_bytes.empty() ||
        binding_bytes.size() > manager::kCarrierBindingMaxBytes) {
        return false;
    }

    if (inner_bytes.size() > kBoundMountPlanMaxPayloadBytes - kBoundMountPlanHeaderBytes ||
        binding_bytes.size() > kBoundMountPlanMaxPayloadBytes - kBoundMountPlanHeaderBytes - inner_bytes.size()) {
        return false;
    }
    const size_t outer_payload_size = kBoundMountPlanHeaderBytes + inner_bytes.size() + binding_bytes.size();
    const size_t total_file_size = sizeof(fastfs_mount_plan_file_header) + outer_payload_size;

    fastfs_mount_plan_file_header outer_header{};
    outer_header.struct_size = static_cast<uint32_t>(sizeof(outer_header));
    outer_header.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    outer_header.magic = FASTFS_MOUNT_PLAN_MAGIC;
    outer_header.schema_version = plan.schema_version;
    outer_header.payload_size = outer_payload_size;

    std::vector<uint8_t> file_bytes(total_file_size, 0);
    std::memcpy(file_bytes.data(), &outer_header, sizeof(outer_header));
    const size_t p = sizeof(outer_header);
    put_u32(file_bytes, p + 0, kBoundMountPlanHeaderBytes);
    put_u32(file_bytes, p + 4, 0);
    put_u32(file_bytes, p + 8, static_cast<uint32_t>(inner_bytes.size()));
    put_u32(file_bytes, p + 12, static_cast<uint32_t>(binding_bytes.size()));
    put_u64(file_bytes, p + 16, plan.accepted_record_revision);
    std::memcpy(file_bytes.data() + p + 24, plan.intent_digest.data(), 32);
    std::memcpy(file_bytes.data() + p + 56, plan.target_definition_digest.data(), 32);
    std::memcpy(file_bytes.data() + p + kBoundMountPlanHeaderBytes, inner_bytes.data(), inner_bytes.size());
    std::memcpy(file_bytes.data() + p + kBoundMountPlanHeaderBytes + inner_bytes.size(),
                binding_bytes.data(), binding_bytes.size());

    std::array<uint8_t, 32> digest{};
    if (!sha256_bytes(file_bytes.data(), file_bytes.size(), &digest)) {
        return false;
    }
    out->swap(file_bytes);
    if (plan_digest_out != nullptr) *plan_digest_out = digest;
    return true;
}

} // namespace

bool validate_bound_mount_worker_plan(
    const BoundMountWorkerPlan &plan,
    fastfs_status_t *status,
    std::string *error)
{
    if (plan.schema_version != kBoundMountPlanSchemaPersistent &&
        plan.schema_version != kBoundMountPlanSchemaTemporary) {
        set_result(FASTFS_STATUS_PROTOCOL, "bound plan schema must be v11 or v12", status, error);
        return false;
    }
    const auto &inner = plan.inner_plan;
    const uint32_t expected_schema = inner.stop_on_control_disconnect
        ? kBoundMountPlanSchemaTemporary
        : kBoundMountPlanSchemaPersistent;
    if (plan.schema_version != expected_schema) {
        set_result(FASTFS_STATUS_PROTOCOL, "bound plan schema disagrees with inner lifetime", status, error);
        return false;
    }
    if (!validate_mount_worker_plan(inner, status, error)) {
        return false;
    }
    if (inner.shared_base_section ||
        !service_owned_frontend_request_allowed(inner.frontend) ||
        inner.exposure_mode != FASTFS_EXPOSURE_NORMAL_MOUNT ||
        (inner.flags & FASTFS_MOUNT_FLAG_READ_ONLY) == 0 ||
        (inner.flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) != 0 ||
        !inner.upper_path.empty() ||
        !inner.shared_object_descriptor.empty() ||
        !fastfs_runtime_id_is_zero(&inner.shared_grant_id) ||
        inner.shared_grant_revision != 0) {
        set_result(FASTFS_STATUS_UNSUPPORTED, "bound plan only supports readonly non-shared service-owned Normal Mount", status, error);
        return false;
    }
    if (!fastfs_mount_directory_identity_v1_is_valid(&inner.directory_identity) ||
        !manager::validate_carrier_binding(plan.binding)) {
        set_result(FASTFS_STATUS_INVALID_DATA, "bound plan requires valid leaf identity and CarrierBinding", status, error);
        return false;
    }
    std::wstring wide_mount;
    if (!utf8_to_wide(inner.mount_point, &wide_mount) ||
        wide_mount != plan.binding.leaf_path ||
        !fastfs_runtime_id_equal(&inner.mount_id, &plan.binding.mount_id) ||
        inner.directory_identity.volume_serial != plan.binding.leaf_identity.volume_serial ||
        std::memcmp(inner.directory_identity.file_id,
                    plan.binding.leaf_identity.file_id.data(), 16) != 0) {
        set_result(FASTFS_STATUS_INVALID_DATA, "bound plan inner target mismatches CarrierBinding leaf", status, error);
        return false;
    }
    if (plan.accepted_record_revision == 0 ||
        !digest_nonzero(plan.intent_digest) ||
        !digest_nonzero(plan.target_definition_digest)) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT, "bound plan baseline revision and digests must be non-zero", status, error);
        return false;
    }
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

bool compute_bound_mount_worker_plan_digest(
    const std::vector<uint8_t> &canonical_plan_bytes,
    std::array<uint8_t, 32> *out,
    const BoundMountPlanCodecOptions &options)
{
    if (out != nullptr) out->fill(0);
    if (!options.enabled || out == nullptr || canonical_plan_bytes.empty()) {
        return false;
    }
    return sha256_bytes(canonical_plan_bytes.data(), canonical_plan_bytes.size(), out);
}

bool encode_bound_mount_worker_plan(
    const BoundMountWorkerPlan &plan,
    std::vector<uint8_t> *out,
    std::array<uint8_t, 32> *plan_digest_out,
    const BoundMountPlanCodecOptions &options)
try {
    if (out != nullptr) out->clear();
    if (plan_digest_out != nullptr) plan_digest_out->fill(0);
    if (!options.enabled || out == nullptr) return false;
    return serialize_bound_plan(plan, out, plan_digest_out);
} catch (...) {
    if (out != nullptr) out->clear();
    if (plan_digest_out != nullptr) plan_digest_out->fill(0);
    return false;
}

bool decode_bound_mount_worker_plan(
    const std::vector<uint8_t> &bytes,
    BoundMountWorkerPlan *out,
    std::array<uint8_t, 32> *plan_digest_out,
    const BoundMountPlanCodecOptions &options)
try {
    if (out != nullptr) *out = BoundMountWorkerPlan{};
    if (plan_digest_out != nullptr) plan_digest_out->fill(0);
    if (!options.enabled || out == nullptr ||
        bytes.size() < sizeof(fastfs_mount_plan_file_header) + kBoundMountPlanHeaderBytes ||
        bytes.size() > sizeof(fastfs_mount_plan_file_header) + kBoundMountPlanMaxPayloadBytes) {
        return false;
    }

    fastfs_mount_plan_file_header outer{};
    std::memcpy(&outer, bytes.data(), sizeof(outer));
    if (outer.struct_size != sizeof(outer) ||
        outer.abi_version != FASTFS_CONTRACT_ABI_VERSION ||
        outer.magic != FASTFS_MOUNT_PLAN_MAGIC ||
        outer.reserved != 0 ||
        (outer.schema_version != kBoundMountPlanSchemaPersistent &&
         outer.schema_version != kBoundMountPlanSchemaTemporary) ||
        outer.payload_size != bytes.size() - sizeof(outer) ||
        outer.payload_size < kBoundMountPlanHeaderBytes ||
        outer.payload_size > kBoundMountPlanMaxPayloadBytes) {
        return false;
    }

    const size_t p = sizeof(outer);
    const uint8_t *payload = bytes.data() + p;
    const size_t plen = static_cast<size_t>(outer.payload_size);
    uint32_t hdr_size = 0, reserved = 0, inner_size = 0, binding_size = 0;
    uint64_t accepted_rev = 0;
    if (!read_u32(payload, plen, 0, &hdr_size) ||
        !read_u32(payload, plen, 4, &reserved) ||
        !read_u32(payload, plen, 8, &inner_size) ||
        !read_u32(payload, plen, 12, &binding_size) ||
        !read_u64(payload, plen, 16, &accepted_rev) ||
        hdr_size != kBoundMountPlanHeaderBytes ||
        reserved != 0 ||
        inner_size == 0 ||
        binding_size == 0 ||
        binding_size > manager::kCarrierBindingMaxBytes ||
        inner_size > plen - kBoundMountPlanHeaderBytes ||
        binding_size != plen - kBoundMountPlanHeaderBytes - inner_size) {
        return false;
    }

    BoundMountWorkerPlan parsed;
    parsed.schema_version = outer.schema_version;
    parsed.accepted_record_revision = accepted_rev;
    std::memcpy(parsed.intent_digest.data(), payload + 24, 32);
    std::memcpy(parsed.target_definition_digest.data(), payload + 56, 32);

    const uint8_t *inner_ptr = payload + kBoundMountPlanHeaderBytes;
    const uint8_t *binding_ptr = inner_ptr + inner_size;
    if (!decode_inner_plan_bytes(inner_ptr, inner_size, parsed.schema_version, &parsed.inner_plan)) {
        return false;
    }
    std::vector<uint8_t> binding_slice(binding_ptr, binding_ptr + binding_size);
    if (!manager::decode_carrier_binding(binding_slice, &parsed.binding)) {
        return false;
    }
    if (!validate_bound_mount_worker_plan(parsed, nullptr, nullptr)) {
        return false;
    }

    std::vector<uint8_t> canonical;
    std::array<uint8_t, 32> digest{};
    if (!serialize_bound_plan(parsed, &canonical, &digest) || canonical != bytes) {
        return false;
    }
    *out = std::move(parsed);
    if (plan_digest_out != nullptr) *plan_digest_out = digest;
    return true;
} catch (...) {
    if (out != nullptr) *out = BoundMountWorkerPlan{};
    if (plan_digest_out != nullptr) plan_digest_out->fill(0);
    return false;
}

} // namespace fastfs::worker
