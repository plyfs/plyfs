#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
#error "production closed coordinator test must not define FASTFS_CARRIER_BOOTSTRAP_FIXTURE"
#endif

#include "runtime/service/bound_mount_operation_coordinator.h"
#include "runtime/contracts/mount_directory_identity.h"
#include "fixtures/fastfs_peer_capture_fixture.h"

#include <bcrypt.h>
#include <sddl.h>

#include <array>
#include <cstdio>
#include <cstring>
#include <type_traits>

using namespace fastfs::service;
using namespace fastfs::manager;
using namespace fastfs::test::peer_capture_fixture;

static_assert(!std::is_copy_constructible_v<BoundMountOperationCoordinator>);
static_assert(!std::is_copy_assignable_v<BoundMountOperationCoordinator>);

namespace {
unsigned passes = 0, failures = 0;

void check(bool value, const char *name)
{
    std::printf("%s %s\n", value ? "PASS" : "FAIL", name);
    value ? ++passes : ++failures;
}

bool no_token()
{
    Handle token;
    return !OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token.value) &&
           GetLastError() == ERROR_NO_TOKEN;
}

bool stage_is(const BoundMountOperationSubmitOutcome &outcome, const char *expected)
{
    return outcome.stage != nullptr && std::strcmp(outcome.stage, expected) == 0;
}

SecurityId sec_id(uint8_t b)
{
    SecurityId id{};
    id[0] = b;
    return id;
}

fastfs_runtime_id rt_id(uint8_t b)
{
    fastfs_runtime_id id{};
    fastfs_runtime_id_init(&id);
    id.bytes[0] = b;
    return id;
}

fastfs_request_key make_key(unsigned n)
{
    fastfs_request_key k{};
    k.struct_size = sizeof(k);
    k.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&k.client_id);
    k.client_id.bytes[0] = 8;
    k.request_id = k.client_id;
    k.request_id.bytes[0] = static_cast<uint8_t>(n);
    return k;
}

std::string utf8(const std::wstring &value)
{
    const int size = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()),
        nullptr, 0, nullptr, nullptr);
    must(size > 0, "utf8");
    std::string out(static_cast<size_t>(size), '\0');
    must(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                             static_cast<int>(value.size()), out.data(), size,
                             nullptr, nullptr) == size,
         "utf8 write");
    return out;
}

std::wstring sid_text(const std::vector<uint8_t> &sid_bytes)
{
    LPWSTR text = nullptr;
    must(ConvertSidToStringSidW(const_cast<uint8_t *>(sid_bytes.data()), &text) && text != nullptr,
         "sid text");
    std::wstring result(text);
    LocalFree(text);
    return result;
}

fastfs_service_bound_mount_operation_submit_request make_wire_header(
    const SecurityId &manager_id, uint64_t epoch, const SecurityId &reg_token,
    const fastfs_request_key &key, uint64_t expected_catalog_rev)
{
    fastfs_service_bound_mount_operation_submit_request h;
    fastfs_service_bound_mount_operation_submit_request_init(&h);
    std::memcpy(h.manager_id.bytes, manager_id.data(), 16);
    h.service_epoch = epoch;
    std::memcpy(h.registration_token.bytes, reg_token.data(), 16);
    h.request_key = key;
    h.expected_catalog_revision = expected_catalog_rev;
    h.requested_roles = kBoundAdmissionRequiredRoles;
    return h;
}

bool sha256_vec(const std::vector<uint8_t> &bytes, std::array<uint8_t, 32> *out)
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

void test_wire_codec(const BoundMountDefinition &def, const RegistrationLease &lease)
{
    const auto hdr = make_wire_header(lease.stable_id, lease.service_epoch,
                                      lease.registration_token, make_key(1),
                                      def.definition.revision - 1);
    std::vector<uint8_t> payload{1, 2, 3};
    check(!encode_bound_mount_operation_submit_request(hdr, def, &payload) && payload.empty(),
          "wire submit request encode defaults off and clears output");
    check(encode_bound_mount_operation_submit_request(hdr, def, &payload, {true}),
          "wire submit request encodes canonically when enabled");

    BoundMountOperationSubmitRequest decoded;
    check(!decode_bound_mount_operation_submit_request(payload, &decoded) &&
          decoded.canonical_definition_bytes.empty(),
          "wire submit request decode defaults off and clears output");

    std::vector<uint8_t> canonical_v4;
    std::array<uint8_t, 32> expected_def_digest{};
    must(encode_bound_mount_definition(def, &canonical_v4, {true}) &&
         sha256_vec(canonical_v4, &expected_def_digest), "expected v4 digest");
    check(decode_bound_mount_operation_submit_request(payload, &decoded, {true}) &&
          decoded.canonical_definition_bytes == canonical_v4 &&
          decoded.target_definition_digest == expected_def_digest &&
          decoded.header.requested_roles == kBoundAdmissionRequiredRoles,
          "wire submit request decodes canonically with exact target digest");

    {
        auto bad = payload;
        bad.push_back(0);
        check(!decode_bound_mount_operation_submit_request(bad, &decoded, {true}),
              "trailing wire byte rejected");
        auto gap_hdr = hdr;
        gap_hdr.definition.struct_size = sizeof(gap_hdr.definition);
        gap_hdr.definition.offset = sizeof(gap_hdr) + 4;
        gap_hdr.definition.size = static_cast<uint32_t>(canonical_v4.size());
        std::vector<uint8_t> gap_payload(sizeof(gap_hdr) + 4 + canonical_v4.size(), 0);
        std::memcpy(gap_payload.data(), &gap_hdr, sizeof(gap_hdr));
        std::memcpy(gap_payload.data() + sizeof(gap_hdr) + 4, canonical_v4.data(), canonical_v4.size());
        check(!decode_bound_mount_operation_submit_request(gap_payload, &decoded, {true}),
              "wire gap between header and definition rejected");
    }
    {
        auto bad_hdr = hdr;
        bad_hdr.reserved = 1;
        check(!encode_bound_mount_operation_submit_request(bad_hdr, def, &payload, {true}),
              "non-zero reserved rejected");
        bad_hdr = hdr;
        bad_hdr.reserved_flags = 1;
        check(!encode_bound_mount_operation_submit_request(bad_hdr, def, &payload, {true}),
              "non-zero reserved_flags rejected");
        bad_hdr = hdr;
        bad_hdr.requested_roles = static_cast<uint32_t>(CoveredPathRole::SourceReadExistingFile);
        check(!encode_bound_mount_operation_submit_request(bad_hdr, def, &payload, {true}),
              "partial requested_roles rejected on wire");
        bad_hdr = hdr;
        bad_hdr.expected_catalog_revision += 2;
        check(!encode_bound_mount_operation_submit_request(bad_hdr, def, &payload, {true}),
              "revision mismatch between wire header and v4 definition rejected");
    }

    fastfs_service_bound_mount_operation_reply ok_reply;
    fastfs_service_bound_mount_operation_reply_init(&ok_reply);
    ok_reply.status = FASTFS_STATUS_OK;
    ok_reply.operation_state = FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED;
    ok_reply.disposition = FASTFS_BOUND_MOUNT_OPERATION_DISPOSITION_CREATED;
    ok_reply.service_epoch = lease.service_epoch;
    ok_reply.journal_revision = 1;
    ok_reply.target_revision = def.definition.revision;
    ok_reply.request_key = make_key(1);
    ok_reply.mount_id = def.definition.mount_id;
    ok_reply.intent_digest[0] = 0x11;
    std::memcpy(ok_reply.target_definition_digest, expected_def_digest.data(), 32);

    std::vector<uint8_t> reply_bytes;
    fastfs_service_bound_mount_operation_reply parsed_reply;
    check(!encode_bound_mount_operation_reply(ok_reply, &reply_bytes),
          "wire reply encode defaults off");
    check(encode_bound_mount_operation_reply(ok_reply, &reply_bytes, {true}) &&
          reply_bytes.size() == sizeof(ok_reply) &&
          !decode_bound_mount_operation_reply(reply_bytes, &parsed_reply) &&
          decode_bound_mount_operation_reply(reply_bytes, &parsed_reply, {true}) &&
          parsed_reply.disposition == FASTFS_BOUND_MOUNT_OPERATION_DISPOSITION_CREATED,
          "wire reply round-trips cleanly");

    auto zero_digest_reply = ok_reply;
    std::memset(zero_digest_reply.intent_digest, 0, sizeof(zero_digest_reply.intent_digest));
    check(!encode_bound_mount_operation_reply(zero_digest_reply, &reply_bytes, {true}),
          "OK wire reply with zero intent_digest rejected");
    auto bad_disp_reply = ok_reply;
    bad_disp_reply.disposition = FASTFS_BOUND_MOUNT_OPERATION_DISPOSITION_NONE;
    check(!encode_bound_mount_operation_reply(bad_disp_reply, &reply_bytes, {true}),
          "OK wire reply with DISPOSITION_NONE rejected");

    ok_reply.status = FASTFS_STATUS_BUSY;
    check(!encode_bound_mount_operation_reply(ok_reply, &reply_bytes, {true}),
          "non-OK wire reply with non-zero operation fields rejected");
    check((FASTFS_SERVICE_CAPABILITIES & FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1) == 0 &&
          (FASTFS_SERVICE_SUPPORTED_CAPABILITIES & FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1) == 0,
          "bound operation wire capability remains disabled in default capability sets");
}

void run()
{
    wchar_t cwd[32768]{};
    const DWORD cwd_len = GetCurrentDirectoryW(32768, cwd);
    must(cwd_len != 0 && cwd_len < 32768, "cwd");
    const std::wstring work(cwd, cwd_len);
    must(work.find(L"\\test-work\\test_fastfs_bound_mount_operation_coordinator_closed") !=
             std::wstring::npos,
         "isolated working directory");

    auto root = create_source_read_fixture_root(work, {true});
    must(root != nullptr, "create unique source root");
    const std::wstring source_path = root->path() + L"\\source.bin";
    {
        Handle f{CreateFileW(source_path.c_str(), FILE_WRITE_DATA,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
        must(f.value != INVALID_HANDLE_VALUE, "create source file");
        DWORD w = 0;
        const char data[] = "FA07.36 closed coordinator test";
        must(WriteFile(f.value, data, sizeof(data), &w, nullptr) && w == sizeof(data), "write source");
    }

    Fixture fixture(L"fa0736");
    fixture.start(L"hold");
    PeerIdentity actual;
    must(capture_process_identity_from_handle(fixture.child.value, &actual), "capture child");
    const std::wstring user_sid_str = sid_text(actual.user_sid);

    const std::wstring pid_tag = L"\\m" + std::to_wstring(GetCurrentProcessId() % 100);
    const std::wstring carrier_base = work + pid_tag;
    const std::wstring inst_parent = carrier_base + L"\\FastFS-MountCarriers";
    const std::wstring anchor_dir = inst_parent + L"\\v2";
    const std::wstring user_dir = anchor_dir + L"\\" + user_sid_str;
    const std::wstring mounts_dir = user_dir + L"\\mounts";
    const std::wstring leaf_dir = mounts_dir + L"\\09000000000000000000000000000000";
    for (const auto &d : {carrier_base, inst_parent, anchor_dir, user_dir, mounts_dir, leaf_dir}) {
        must(CreateDirectoryW(d.c_str(), nullptr), "create local isolated mount hierarchy");
    }
    fastfs_mount_directory_identity_v1 leaf_id{};
    must(fastfs::contracts::capture_mount_directory_identity(leaf_dir, &leaf_id, nullptr),
         "capture leaf identity");

    auto registry = std::make_shared<ServiceSecurityRegistry>();
    RegistrationChallenge challenge;
    RegistrationLease lease;
    must(registry->begin_registration(sec_id(1), RegistrationRole::Manager, actual, &challenge) &&
         registry->complete_registration(challenge, actual, &lease),
         "register in-memory peer");

    BoundMountDefinition def;
    def.definition.mount_id = rt_id(9);
    def.definition.revision = 7;
    def.definition.frontend = FASTFS_FRONTEND_PROJFS;
    def.definition.source = utf8(source_path);
    def.definition.directory_identity = leaf_id;
    def.binding.installation_config_id = rt_id(10);
    def.binding.bootstrap_id = rt_id(11);
    def.binding.mount_id = def.definition.mount_id;
    def.binding.installation_parent = inst_parent;
    def.binding.anchor = anchor_dir;
    def.binding.user_sid = user_sid_str;
    def.binding.provider_sid = L"S-1-5-80-1-2-3-4-5";
    def.binding.leaf_path = leaf_dir;
    def.definition.mount_point = utf8(def.binding.leaf_path);
    uint8_t idx = 1;
    for (auto *o : {&def.binding.parent_identity, &def.binding.anchor_identity,
                    &def.binding.user_identity, &def.binding.mounts_identity}) {
        o->volume_serial = 7;
        o->file_id[0] = idx++;
    }
    def.binding.leaf_identity.volume_serial = leaf_id.volume_serial;
    std::memcpy(def.binding.leaf_identity.file_id.data(), leaf_id.file_id, 16);

    test_wire_codec(def, lease);

    std::vector<uint8_t> wire_payload;
    const auto hdr = make_wire_header(lease.stable_id, lease.service_epoch,
                                      lease.registration_token, make_key(1), 6);
    must(encode_bound_mount_operation_submit_request(hdr, def, &wire_payload, {true}),
         "encode wire request");

    BoundMountOperationSubmitInput in;
    in.pipe = fixture.server.value;
    in.source_root = root.get();
    in.source_leaf = L"source.bin";
    in.wire_payload = wire_payload;
    in.lease = lease;

    BoundMountOperationCoordinator disabled(registry);
    const auto disabled_out = disabled.submit_wire(in);
    fastfs_service_bound_mount_operation_reply parsed;
    check(disabled_out.status == FASTFS_STATUS_UNSUPPORTED &&
          stage_is(disabled_out, "disabled") &&
          decode_bound_mount_operation_reply(disabled_out.reply_bytes, &parsed, {true}) &&
          parsed.status == FASTFS_STATUS_UNSUPPORTED &&
          disabled.table_snapshot().empty(),
          "production coordinator defaults off with valid zeroed error reply");

    BoundMountOperationCoordinator prod(registry, {true});
    const auto prod_out = prod.submit_wire(in);
    check(prod_out.status == FASTFS_STATUS_ACCESS_DENIED &&
          stage_is(prod_out, "carrier-binding-audit") &&
          !prod_out.accepted_operation.has_value() &&
          prod_out.encoded_operation_v10.empty() &&
          decode_bound_mount_operation_reply(prod_out.reply_bytes, &parsed, {true}) &&
          parsed.status == FASTFS_STATUS_ACCESS_DENIED &&
          prod.table_snapshot().empty() &&
          no_token(),
          "non-Service process enters stage 3 production CarrierBindingAudit and leaves empty table");

    BoundAdmissionContextFailure ctx_fail;
    check(!prod.is_admission_context_live(make_key(1), &ctx_fail) && no_token(),
          "rejected production submit leaves no live admission context");
    must(fixture.finish(), "child exits cleanly");
    check(no_token(), "original thread identity preserved");
}
} // namespace

int main(int argc, char **argv)
{
    if (argc == 4 && std::strcmp(argv[1], "--fixture-peer") == 0) return child_main(argv[2], argv[3]);
    if (argc != 1) return 2;
    try { run(); }
    catch (const std::exception &error) {
        std::printf("FATAL %s\n", error.what());
        ++failures;
    }
    std::printf("%u PASS / %u FAIL / 0 SKIP\n", passes, failures);
    return failures ? 1 : 0;
}
