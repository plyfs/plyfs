#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
#error "production closed carrier_user_facts test must not define FASTFS_CARRIER_BOOTSTRAP_FIXTURE"
#endif

#include "runtime/service/carrier_user_facts_exchange.h"
#include "fixtures/fastfs_peer_capture_fixture.h"

#include <sddl.h>

#include <array>
#include <cstdio>
#include <cstring>
#include <type_traits>

using namespace fastfs::service;
using namespace fastfs::worker;
using namespace fastfs::manager;
using namespace fastfs::test::peer_capture_fixture;

static_assert(!std::is_default_constructible_v<VerifiedCarrierUserFacts>);
static_assert(!std::is_copy_constructible_v<VerifiedCarrierUserFacts>);
static_assert(!std::is_copy_assignable_v<VerifiedCarrierUserFacts>);
static_assert(!std::is_move_constructible_v<VerifiedCarrierUserFacts>);
static_assert(!std::is_move_assignable_v<VerifiedCarrierUserFacts>);
static_assert(!std::is_constructible_v<VerifiedCarrierUserFacts, UserAdmissionFacts>);

namespace {
unsigned passes = 0, failures = 0;

void check(bool value, const char *name)
{
    std::printf("%s %s\n", value ? "PASS" : "FAIL", name);
    std::fflush(stdout);
    value ? ++passes : ++failures;
}

bool no_token()
{
    Handle token;
    return !OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token.value) &&
           GetLastError() == ERROR_NO_TOKEN;
}

bool stage_is(const CarrierUserFactsFailure &f, const char *expected)
{
    return f.stage != nullptr && std::strcmp(f.stage, expected) == 0;
}

fastfs_runtime_id rt_id(uint8_t b, uint8_t b1 = 1)
{
    fastfs_runtime_id id{};
    fastfs_runtime_id_init(&id);
    id.bytes[0] = b;
    id.bytes[1] = b1;
    return id;
}

std::vector<uint8_t> sid_from_str(const wchar_t *text)
{
    PSID sid = nullptr;
    must(ConvertStringSidToSidW(text, &sid) && sid != nullptr, "sid");
    const auto *b = static_cast<const uint8_t *>(sid);
    std::vector<uint8_t> out(b, b + GetLengthSid(sid));
    LocalFree(sid);
    return out;
}

void test_wire_codec()
{
    fastfs_service_carrier_user_facts_request req;
    fastfs_service_carrier_user_facts_request_init(&req);
    req.worker_id = rt_id(1);
    req.service_epoch = 10;
    req.registration_token = rt_id(2);
    req.request_nonce = rt_id(3);
    req.request_key.client_id = rt_id(4);
    req.request_key.request_id = rt_id(5);
    req.mount_id = rt_id(6);

    std::vector<uint8_t> req_bytes{1, 2};
    check(!encode_carrier_user_facts_request(req, &req_bytes) && req_bytes.empty(),
          "wire facts request encode defaults off and clears output");
    fastfs_service_carrier_user_facts_request decoded_req;
    check(encode_carrier_user_facts_request(req, &req_bytes, {true}) &&
          !decode_carrier_user_facts_request(req_bytes, &decoded_req) &&
          decode_carrier_user_facts_request(req_bytes, &decoded_req, {true}) &&
          decoded_req.service_epoch == 10,
          "wire facts request round-trips cleanly when enabled");

    auto trailing = req_bytes;
    trailing.push_back(0);
    check(!decode_carrier_user_facts_request(trailing, &decoded_req, {true}),
          "wire facts request rejects trailing byte");

    CarrierBinding binding;
    binding.installation_config_id = rt_id(10);
    binding.bootstrap_id = rt_id(11);
    binding.mount_id = req.mount_id;
    binding.installation_parent = L"D:\\ProgramData\\FastFS-MountCarriers";
    binding.anchor = binding.installation_parent + L"\\v2";
    binding.user_sid = L"S-1-5-21-1-2-3-1001";
    binding.provider_sid = L"S-1-5-80-1-2-3-4-5";
    binding.leaf_path = binding.anchor + L"\\" + binding.user_sid + L"\\mounts\\06010000000000000000000000000000";
    uint8_t idx = 1;
    for (auto *o : {&binding.parent_identity, &binding.anchor_identity,
                    &binding.user_identity, &binding.mounts_identity, &binding.leaf_identity}) {
        o->volume_serial = 7;
        o->file_id[0] = idx++;
    }

    UserAdmissionFacts facts;
    facts.schema_version = 1;
    facts.accepted_service_epoch = 10;
    facts.manager_id[0] = 9;
    facts.manager_pid = 777;
    facts.manager_creation_time = 888;
    facts.integrity_rid = 0x2000;
    facts.user_sid = sid_from_str(L"S-1-5-21-1-2-3-1001");
    facts.logon_sid = sid_from_str(L"S-1-5-5-1-2");

    fastfs_service_carrier_user_facts_reply hdr;
    fastfs_service_carrier_user_facts_reply_init(&hdr);
    hdr.status = FASTFS_STATUS_OK;
    hdr.worker_pid = 999;
    hdr.worker_creation_time = 12345;
    hdr.service_epoch = 10;
    hdr.record_revision = 1;
    hdr.worker_id = req.worker_id;
    hdr.registration_token = req.registration_token;
    hdr.request_nonce = req.request_nonce;
    hdr.request_key = req.request_key;
    hdr.mount_id = req.mount_id;
    hdr.intent_digest[0] = 0x11;
    hdr.target_definition_digest[0] = 0x22;
    hdr.plan_digest[0] = 0x33;

    std::vector<uint8_t> reply_bytes{1};
    CarrierUserFactsDecodedReply decoded_reply;
    check(!encode_carrier_user_facts_reply(hdr, binding, facts, &reply_bytes) && reply_bytes.empty(),
          "wire facts reply encode defaults off and clears output");
    check(encode_carrier_user_facts_reply(hdr, binding, facts, &reply_bytes, {true}) &&
          !decode_carrier_user_facts_reply(reply_bytes, &decoded_reply) &&
          decode_carrier_user_facts_reply(reply_bytes, &decoded_reply, {true}) &&
          decoded_reply.binding == binding &&
          decoded_reply.user_facts.user_sid == facts.user_sid,
          "wire facts reply round-trips cleanly with canonical binding and UserAdmissionFacts");

    auto gap_reply = reply_bytes;
    fastfs_service_carrier_user_facts_reply gap_hdr{};
    std::memcpy(&gap_hdr, gap_reply.data(), sizeof(gap_hdr));
    gap_hdr.user_facts.offset += 4;
    std::memcpy(gap_reply.data(), &gap_hdr, sizeof(gap_hdr));
    gap_reply.resize(gap_reply.size() + 4, 0);
    check(!decode_carrier_user_facts_reply(gap_reply, &decoded_reply, {true}) &&
          decoded_reply.binding.leaf_path.empty(),
          "wire facts reply rejects inter-span gap");

    hdr.intent_digest[0] = 0;
    check(!encode_carrier_user_facts_reply(hdr, binding, facts, &reply_bytes, {true}),
          "OK wire facts reply rejects zero intent_digest");

    auto bad_facts = facts;
    bad_facts.accepted_service_epoch = 99;
    check(!encode_carrier_user_facts_reply(hdr, binding, bad_facts, &reply_bytes, {true}),
          "OK wire facts reply rejects mismatched accepted_service_epoch");

    fastfs_service_carrier_user_facts_reply err_hdr;
    fastfs_service_carrier_user_facts_reply_init(&err_hdr);
    err_hdr.status = FASTFS_STATUS_ACCESS_DENIED;
    err_hdr.worker_pid = 1;
    check(!encode_carrier_user_facts_reply(err_hdr, binding, facts, &reply_bytes, {true}),
          "non-OK wire facts reply rejects non-zero fields");

    fastfs_service_carrier_user_facts_reply bad_id_hdr;
    fastfs_service_carrier_user_facts_reply_init(&bad_id_hdr);
    bad_id_hdr.status = FASTFS_STATUS_ACCESS_DENIED;
    bad_id_hdr.worker_id.struct_size = 0;
    check(fastfs_service_carrier_user_facts_reply_is_valid(&bad_id_hdr, sizeof(bad_id_hdr)) == 0,
          "non-OK wire facts reply rejects invalid nested runtime_id header");

    check((FASTFS_SERVICE_CAPABILITIES & FASTFS_SERVICE_CAP_CARRIER_USER_FACTS_V1) == 0 &&
          (FASTFS_SERVICE_SUPPORTED_CAPABILITIES & FASTFS_SERVICE_CAP_CARRIER_USER_FACTS_V1) == 0,
          "carrier_user_facts capability bit 38 remains disabled in default capability sets");
}

void run()
{
    test_wire_codec();

    Fixture server_child(L"fa0737");
    server_child.start(L"hold");
    PeerIdentity worker_peer;
    must(capture_current_process_identity(&worker_peer), "capture current peer");

    BoundMountWorkerPlan plan;
    plan.schema_version = kBoundMountPlanSchemaPersistent;
    plan.accepted_record_revision = 1;
    plan.intent_digest.fill(0x11);
    plan.target_definition_digest.fill(0x22);
    plan.inner_plan.mount_id = rt_id(6);
    plan.inner_plan.worker_id = rt_id(1);
    plan.inner_plan.request_key.struct_size = sizeof(plan.inner_plan.request_key);
    plan.inner_plan.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    plan.inner_plan.request_key.client_id = rt_id(4);
    plan.inner_plan.request_key.request_id = rt_id(5);
    plan.inner_plan.frontend = FASTFS_FRONTEND_PROJFS;
    plan.inner_plan.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    plan.inner_plan.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    plan.inner_plan.required_capabilities = FASTFS_RUNTIME_CAP_MOUNT_PLAN;
    plan.inner_plan.supported_capabilities = FASTFS_RUNTIME_CAP_MOUNT_PLAN;
    plan.inner_plan.source = "D:\\carrier\\source.bin";
    fastfs_runtime_id_init(&plan.inner_plan.view_id);
    fastfs_runtime_id_init(&plan.inner_plan.generation_id);
    fastfs_runtime_id_init(&plan.inner_plan.shared_cache_domain_id);
    fastfs_runtime_id_init(&plan.inner_plan.shared_view_id);
    fastfs_runtime_id_init(&plan.inner_plan.shared_generation_id);
    fastfs_runtime_id_init(&plan.inner_plan.shared_pin_request_id);
    fastfs_runtime_id_init(&plan.inner_plan.shared_unpin_request_id);
    fastfs_runtime_id_init(&plan.inner_plan.shared_grant_id);
    plan.binding.installation_config_id = rt_id(10);
    plan.binding.bootstrap_id = rt_id(11);
    plan.binding.mount_id = plan.inner_plan.mount_id;
    plan.binding.installation_parent = L"D:\\ProgramData\\FastFS-MountCarriers";
    plan.binding.anchor = plan.binding.installation_parent + L"\\v2";
    plan.binding.user_sid = L"S-1-5-21-1-2-3-1001";
    plan.binding.provider_sid = L"S-1-5-80-1-2-3-4-5";
    plan.binding.leaf_path = plan.binding.anchor + L"\\" + plan.binding.user_sid +
                             L"\\mounts\\06010000000000000000000000000000";
    uint8_t idx = 1;
    for (auto *o : {&plan.binding.parent_identity, &plan.binding.anchor_identity,
                    &plan.binding.user_identity, &plan.binding.mounts_identity, &plan.binding.leaf_identity}) {
        o->volume_serial = 7;
        o->file_id[0] = idx++;
    }
    plan.inner_plan.mount_point.assign(plan.binding.leaf_path.begin(), plan.binding.leaf_path.end());
    fastfs_mount_directory_identity_v1_init(&plan.inner_plan.directory_identity);
    plan.inner_plan.directory_identity.volume_serial = 7;
    plan.inner_plan.directory_identity.file_id[0] = 5;

    std::vector<uint8_t> plan_bytes;
    std::array<uint8_t, 32> plan_digest{};
    must(encode_bound_mount_worker_plan(plan, &plan_bytes, &plan_digest, {true}), "encode plan");

    fastfs_service_carrier_user_facts_request req;
    fastfs_service_carrier_user_facts_request_init(&req);
    req.worker_id = plan.inner_plan.worker_id;
    req.service_epoch = 10;
    req.registration_token = rt_id(2);
    req.request_nonce = rt_id(3);
    req.request_key = plan.inner_plan.request_key;
    req.mount_id = plan.inner_plan.mount_id;

    CarrierUserFactsWorkerVerifier disabled_verifier;
    CarrierUserFactsWorkerVerifier prod_verifier({true});
    CarrierUserFactsFailure fail;
    check(!disabled_verifier.verify_and_accept(
              server_child.child.value, req, {}, plan, plan_bytes, worker_peer, &fail) &&
          stage_is(fail, "disabled"),
          "production worker verifier defaults off");

    check(!prod_verifier.verify_and_accept(
              GetCurrentProcess(), req, {}, plan, plan_bytes, worker_peer, &fail) &&
          stage_is(fail, "server-endpoint-self"),
          "production verifier rejects GetCurrentProcess as self server endpoint");

    check(!prod_verifier.verify_and_accept(
              server_child.child.value, req, {}, plan, plan_bytes, worker_peer, &fail) &&
          stage_is(fail, "server-endpoint-proof") && no_token(),
          "non-Service child process HANDLE rejected at production server-endpoint-proof");

    CarrierUserFactsServiceIssuer disabled_issuer({}, nullptr, CarrierUserFactsLaunchBinding{});
    const auto issuer_out = disabled_issuer.issue_reply(server_child.server.value, {});
    check(issuer_out.status == FASTFS_STATUS_UNSUPPORTED &&
          std::strcmp(issuer_out.stage, "disabled") == 0,
          "service issuer defaults off cleanly");

    must(server_child.finish(), "server child exits");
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
