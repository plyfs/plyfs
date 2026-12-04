#include "runtime/worker/bound_mount_plan_codec.h"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <functional>
#include <type_traits>

using namespace fastfs::worker;
using namespace fastfs::manager;

static_assert(!std::is_convertible_v<BoundMountWorkerPlan, MountWorkerPlan>);

namespace {
unsigned passes = 0, failures = 0;

void check(bool value, const char *name)
{
    std::printf("%s %s\n", value ? "PASS" : "FAIL", name);
    std::fflush(stdout);
    value ? ++passes : ++failures;
}

fastfs_runtime_id rt_id(uint8_t tag, uint8_t b = 0)
{
    fastfs_runtime_id id{};
    fastfs_runtime_id_init(&id);
    id.bytes[0] = tag;
    id.bytes[1] = b;
    return id;
}

std::array<uint8_t, 32> digest_pattern(uint8_t fill)
{
    std::array<uint8_t, 32> d{};
    d.fill(fill);
    return d;
}

bool sha256_bytes(const std::vector<uint8_t> &bytes, std::array<uint8_t, 32> *out)
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD sz = 0, ret = 0;
    const bool ok =
        BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&sz), sizeof(sz), &ret, 0) == 0 &&
        sz == 32 &&
        BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) == 0 &&
        BCryptHashData(hash, const_cast<PUCHAR>(bytes.data()), static_cast<ULONG>(bytes.size()), 0) == 0 &&
        BCryptFinishHash(hash, out->data(), sz, 0) == 0;
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

void put_u32(std::vector<uint8_t> &b, size_t off, uint32_t v)
{
    for (unsigned i = 0; i < 4; ++i) b[off + i] = static_cast<uint8_t>(v >> (8 * i));
}

void put_u64(std::vector<uint8_t> &b, size_t off, uint64_t v)
{
    for (unsigned i = 0; i < 8; ++i) b[off + i] = static_cast<uint8_t>(v >> (8 * i));
}

BoundMountWorkerPlan sample_plan(bool temporary)
{
    BoundMountWorkerPlan p;
    p.schema_version = temporary ? kBoundMountPlanSchemaTemporary : kBoundMountPlanSchemaPersistent;
    p.accepted_record_revision = 3;
    p.intent_digest = digest_pattern(0x21);
    p.target_definition_digest = digest_pattern(0x34);

    auto &in = p.inner_plan;
    in.mount_id = rt_id(1, 1);
    in.worker_id = rt_id(2, 1);
    in.request_key.struct_size = sizeof(in.request_key);
    in.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    in.request_key.client_id = rt_id(3, 1);
    in.request_key.request_id = rt_id(4, 1);
    in.frontend = FASTFS_FRONTEND_PROJFS;
    in.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    in.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    in.stop_on_control_disconnect = temporary;
    fastfs_runtime_id_init(&in.view_id);
    fastfs_runtime_id_init(&in.generation_id);
    fastfs_runtime_id_init(&in.shared_cache_domain_id);
    fastfs_runtime_id_init(&in.shared_view_id);
    fastfs_runtime_id_init(&in.shared_generation_id);
    fastfs_runtime_id_init(&in.shared_pin_request_id);
    fastfs_runtime_id_init(&in.shared_unpin_request_id);
    fastfs_runtime_id_init(&in.shared_grant_id);
    in.source = "D:\\carrier\\source.bin";

    auto &b = p.binding;
    b.installation_config_id = rt_id(5, 1);
    b.bootstrap_id = rt_id(6, 1);
    b.mount_id = in.mount_id;
    b.installation_parent = L"D:\\ProgramData\\PlyFS-MountCarriers";
    b.anchor = b.installation_parent + L"\\v2";
    b.user_sid = L"S-1-5-21-1-2-3-1001";
    b.provider_sid = L"S-1-5-80-1-2-3-4-5";
    b.leaf_path = b.anchor + L"\\" + b.user_sid + L"\\mounts\\01010000000000000000000000000000";
    uint8_t idx = 1;
    for (auto *id : {&b.parent_identity, &b.anchor_identity, &b.user_identity,
                     &b.mounts_identity, &b.leaf_identity}) {
        id->volume_serial = 7;
        id->file_id[0] = idx++;
    }
    in.mount_point.assign(b.leaf_path.begin(), b.leaf_path.end());
    fastfs_mount_directory_identity_v1_init(&in.directory_identity);
    in.directory_identity.volume_serial = b.leaf_identity.volume_serial;
    std::memcpy(in.directory_identity.file_id, b.leaf_identity.file_id.data(), 16);
    return p;
}

bool cleared(const BoundMountWorkerPlan &p, const std::array<uint8_t, 32> &d)
{
    static constexpr std::array<uint8_t, 32> kZero{};
    return p.schema_version == 0 &&
           p.accepted_record_revision == 0 &&
           p.intent_digest == kZero &&
           p.target_definition_digest == kZero &&
           p.binding.leaf_path.empty() &&
           p.inner_plan.source.empty() &&
           d == kZero;
}
} // namespace

int main()
{
    const auto v11 = sample_plan(false);
    const auto v12 = sample_plan(true);

    std::vector<uint8_t> bytes{1, 2, 3};
    std::array<uint8_t, 32> digest = digest_pattern(0xFF);
    check(!encode_bound_mount_worker_plan(v11, &bytes, &digest) && bytes.empty() && digest == std::array<uint8_t, 32>{},
          "bound plan encode defaults off and clears outputs");

    std::vector<uint8_t> v11_bytes, v12_bytes;
    std::array<uint8_t, 32> v11_digest{}, v12_digest{}, expected_digest{};
    check(encode_bound_mount_worker_plan(v11, &v11_bytes, &v11_digest, {true}) &&
          sha256_bytes(v11_bytes, &expected_digest) && v11_digest == expected_digest &&
          encode_bound_mount_worker_plan(v12, &v12_bytes, &v12_digest, {true}) &&
          sha256_bytes(v12_bytes, &expected_digest) && v12_digest == expected_digest &&
          v11_bytes != v12_bytes,
          "bound plan v11 and v12 encode canonically with exact outer SHA-256 digests");

    BoundMountWorkerPlan parsed;
    std::array<uint8_t, 32> parsed_digest = digest_pattern(0xAA);
    check(!decode_bound_mount_worker_plan(v11_bytes, &parsed, &parsed_digest) && cleared(parsed, parsed_digest),
          "bound plan decode defaults off and clears outputs");

    std::array<uint8_t, 32> computed{};
    check(!compute_bound_mount_worker_plan_digest(v11_bytes, &computed) && computed == std::array<uint8_t, 32>{} &&
          compute_bound_mount_worker_plan_digest(v11_bytes, &computed, {true}) && computed == v11_digest,
          "compute_bound_mount_worker_plan_digest defaults off and matches full outer SHA-256");

    check(decode_bound_mount_worker_plan(v11_bytes, &parsed, &parsed_digest, {true}) &&
          parsed.schema_version == kBoundMountPlanSchemaPersistent &&
          !parsed.inner_plan.stop_on_control_disconnect &&
          parsed.binding == v11.binding &&
          parsed.accepted_record_revision == 3 &&
          parsed.intent_digest == v11.intent_digest &&
          parsed.target_definition_digest == v11.target_definition_digest &&
          parsed_digest == v11_digest &&
          decode_bound_mount_worker_plan(v12_bytes, &parsed, &parsed_digest, {true}) &&
          parsed.schema_version == kBoundMountPlanSchemaTemporary &&
          parsed.inner_plan.stop_on_control_disconnect &&
          parsed_digest == v12_digest,
          "bound plan v11 and v12 decode with full binding, digests, and baseline revision");

    // Legacy v9/v10 raw plans must be refused cleanly by bound decoder.
    std::vector<uint8_t> legacy_v9;
    fastfs_status_t st = FASTFS_STATUS_OK;
    check(encode_mount_worker_plan(v11.inner_plan, &legacy_v9, &st, nullptr) &&
          !decode_bound_mount_worker_plan(legacy_v9, &parsed, &parsed_digest, {true}) &&
          cleared(parsed, parsed_digest),
          "bound plan decoder refuses legacy v9 bytes cleanly");

    // Large bounded v11 payload with 32 KiB source + near-12 KiB binding still fits <= 64 KiB.
    {
        auto max_plan = sample_plan(false);
        max_plan.inner_plan.source = "D:\\" + std::string(32765, 's');
        std::vector<uint8_t> max_bytes;
        std::array<uint8_t, 32> max_digest{};
        BoundMountWorkerPlan max_out;
        check(encode_bound_mount_worker_plan(max_plan, &max_bytes, &max_digest, {true}) &&
              max_bytes.size() - sizeof(fastfs_mount_plan_file_header) <= kBoundMountPlanMaxPayloadBytes &&
              decode_bound_mount_worker_plan(max_bytes, &max_out, nullptr, {true}),
              "max 32 KiB source bound plan stays within 64 KiB payload and round-trips");
    }

    // Mutate plans and raw bytes across all validation boundaries.
    const std::pair<const char *, std::function<void(BoundMountWorkerPlan &)>> bad_plans[]{
        {"schema 10 rejected", [](auto &p) { p.schema_version = 10; }},
        {"schema 13 rejected", [](auto &p) { p.schema_version = 13; }},
        {"schema 11 with temporary inner rejected", [](auto &p) { p.inner_plan.stop_on_control_disconnect = true; }},
        {"COW rejected", [](auto &p) { p.inner_plan.flags = FASTFS_MOUNT_FLAG_COPY_ON_WRITE; p.inner_plan.upper_path = "D:\\upper"; }},
        {"non-empty upper rejected", [](auto &p) { p.inner_plan.upper_path = "D:\\upper"; }},
        {"shared base rejected", [](auto &p) { p.inner_plan.shared_base_section = true; p.inner_plan.flags |= FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION; p.inner_plan.shared_object_descriptor = {1, 2}; }},
        {"non-service-owned WinFsp frontend rejected", [](auto &p) { p.inner_plan.frontend = FASTFS_FRONTEND_WINFSP; }},
        {"absent directory identity rejected", [](auto &p) { fastfs_mount_directory_identity_v1_clear(&p.inner_plan.directory_identity); }},
        {"binding leaf identity mismatch rejected", [](auto &p) { p.binding.leaf_identity.file_id[0] ^= 0x80; }},
        {"binding mount_id mismatch rejected", [](auto &p) { p.binding.mount_id.bytes[5] ^= 1; }},
        {"inner mount_point vs binding leaf mismatch rejected", [](auto &p) { p.inner_plan.mount_point += "x"; }},
        {"zero accepted_record_revision rejected", [](auto &p) { p.accepted_record_revision = 0; }},
        {"zero intent_digest rejected", [](auto &p) { p.intent_digest.fill(0); }},
        {"zero target_definition_digest rejected", [](auto &p) { p.target_definition_digest.fill(0); }},
    };
    unsigned plan_refused = 0;
    for (const auto &c : bad_plans) {
        auto p = sample_plan(false);
        c.second(p);
        bytes = {9};
        digest = digest_pattern(0x55);
        if (!encode_bound_mount_worker_plan(p, &bytes, &digest, {true}) &&
            bytes.empty() && digest == std::array<uint8_t, 32>{}) {
            ++plan_refused;
        } else {
            std::printf("  FAILED_CASE=%s\n", c.first);
        }
    }
    check(plan_refused == std::size(bad_plans),
          "all 14 semantic/lifetime/identity/digest mutations refused by bound plan encoder");

    // Raw outer wire boundary mutations.
    {
        auto b = v11_bytes;
        b.push_back(0);
        put_u64(b, 16, b.size() - sizeof(fastfs_mount_plan_file_header));
        check(!decode_bound_mount_worker_plan(b, &parsed, &parsed_digest, {true}) && cleared(parsed, parsed_digest),
              "trailing byte after binding rejects and clears outputs");

        b = v11_bytes;
        put_u32(b, sizeof(fastfs_mount_plan_file_header) + 4, 1);
        check(!decode_bound_mount_worker_plan(b, &parsed, &parsed_digest, {true}),
              "non-zero outer payload header reserved rejected");

        b = v11_bytes;
        put_u32(b, sizeof(fastfs_mount_plan_file_header) + 0, 92);
        check(!decode_bound_mount_worker_plan(b, &parsed, &parsed_digest, {true}),
              "non-canonical header_size rejected");

        // Mismatched inner v10 schema inside outer v11 envelope.
        b = v11_bytes;
        const size_t inner_hdr_off = sizeof(fastfs_mount_plan_file_header) + kBoundMountPlanHeaderBytes;
        put_u32(b, inner_hdr_off + 12, FASTFS_MOUNT_PLAN_SCHEMA_VERSION_TEMPORARY);
        check(!decode_bound_mount_worker_plan(b, &parsed, &parsed_digest, {true}),
              "outer v11 wrapping inner v10 rejected");

        // Over 64 KiB outer payload limit (65537).
        std::vector<uint8_t> oversized(sizeof(fastfs_mount_plan_file_header) + kBoundMountPlanMaxPayloadBytes + 1, 0);
        std::memcpy(oversized.data(), v11_bytes.data(), sizeof(fastfs_mount_plan_file_header) + kBoundMountPlanHeaderBytes);
        put_u64(oversized, 16, kBoundMountPlanMaxPayloadBytes + 1);
        check(!decode_bound_mount_worker_plan(oversized, &parsed, &parsed_digest, {true}),
              "65537-byte outer payload exceeds 64 KiB limit and is rejected");
    }

    std::printf("%u PASS / %u FAIL / 0 SKIP\n", passes, failures);
    return failures ? 1 : 0;
}
