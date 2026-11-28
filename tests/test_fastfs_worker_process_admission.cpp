/** FA05-I02B-6D：Normal Mount RUN request-key/断线 admission ledger 专项。 */

#include "runtime/worker/normal_process_admission.h"

#include <cstdio>
#include <cstring>
#include <vector>

namespace {
int g_tests = 0;
int g_failures = 0;

#define CHECK(label, condition) do { \
    ++g_tests; \
    if (!(condition)) { \
        ++g_failures; \
        std::printf("FAIL: %s\n", label); \
    } \
} while (0)

void make_id(fastfs_runtime_id *value, uint8_t seed)
{
    fastfs_runtime_id_init(value);
    for (size_t i = 0; i != sizeof(value->bytes); ++i)
        value->bytes[i] = static_cast<uint8_t>(seed + i);
}

struct BuiltRequest final {
    fastfs_worker_run_request request{};
    std::vector<uint8_t> payload;
};

BuiltRequest build_request(uint8_t seed, uint64_t required_capabilities = 0)
{
    BuiltRequest built;
    fastfs_worker_run_request_init(&built.request);
    make_id(&built.request.request_key.client_id, seed);
    make_id(&built.request.request_key.request_id, seed + 1);
    make_id(&built.request.mount_id, seed + 2);
    make_id(&built.request.worker_id, seed + 3);
    make_id(&built.request.view_id, seed + 4);
    make_id(&built.request.generation_id, seed + 5);
    built.request.service_epoch = 9;
    built.request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    built.request.flags = FASTFS_PROCESS_FLAG_READ_ONLY |
                          FASTFS_PROCESS_FLAG_NO_FALLBACK;
    built.request.required_capabilities = required_capabilities;
    const size_t text_offset = sizeof(built.request);
    built.payload.assign(text_offset + 1, 0);
    built.request.executable_path.offset = text_offset;
    built.request.executable_path.size = 1;
    built.request.working_directory.offset = text_offset;
    built.request.argument_blob.offset = text_offset;
    std::memcpy(built.payload.data(), &built.request, sizeof(built.request));
    built.payload[text_offset] = 'x';
    return built;
}

fastfs::worker::NormalProcessAdmissionConfig config_for(
    const fastfs_worker_run_request &request,
    bool enabled,
    uint64_t supported)
{
    fastfs::worker::NormalProcessAdmissionConfig config;
    config.mount_id = request.mount_id;
    config.worker_id = request.worker_id;
    config.view_id = request.view_id;
    config.generation_id = request.generation_id;
    config.service_epoch = request.service_epoch;
    config.process_plane_enabled = enabled;
    config.supported_capabilities = supported;
    return config;
}
}

int main()
{
    using fastfs::worker::NormalProcessAdmissionLedger;
    using fastfs::worker::NormalProcessAdmissionState;

    BuiltRequest base = build_request(10);
    std::string error;
    auto disabled_config = config_for(base.request, false, 0);
    NormalProcessAdmissionLedger disabled(disabled_config);
    auto disabled_decision = disabled.admit(base.request, base.payload, &error);
    CHECK("process plane disabled returns UNSUPPORTED without record",
          disabled_decision.status == FASTFS_STATUS_UNSUPPORTED &&
          !disabled_decision.start && !disabled.has_record());

    auto enabled_config = config_for(
        base.request, true, FASTFS_RUNTIME_CAP_PROCESS_PLAN);
    NormalProcessAdmissionLedger ledger(enabled_config);
    base.request.required_capabilities = FASTFS_RUNTIME_CAP_PROCESS_PLAN;
    std::memcpy(base.payload.data(), &base.request, sizeof(base.request));
    auto first = ledger.admit(base.request, base.payload, &error);
    CHECK("首个合法 request-key 被接受且只要求 start 一次",
          first.status == FASTFS_STATUS_OK && first.start && !first.replay &&
          ledger.state() == NormalProcessAdmissionState::Accepted);

    auto duplicate = ledger.admit(base.request, base.payload, &error);
    CHECK("同 key 同 payload 只返回 replay",
          duplicate.status == FASTFS_STATUS_OK && !duplicate.start &&
          duplicate.replay);

    BuiltRequest conflict = base;
    conflict.payload.back() = 'y';
    auto conflict_decision = ledger.admit(conflict.request, conflict.payload, &error);
    CHECK("同 key 不同 payload 返回 ALREADY_EXISTS",
          conflict_decision.status == FASTFS_STATUS_ALREADY_EXISTS &&
          !conflict_decision.start);

    BuiltRequest other = build_request(40, FASTFS_RUNTIME_CAP_PROCESS_PLAN);
    other.request.mount_id = base.request.mount_id;
    other.request.worker_id = base.request.worker_id;
    other.request.view_id = base.request.view_id;
    other.request.generation_id = base.request.generation_id;
    other.request.service_epoch = base.request.service_epoch;
    std::memcpy(other.payload.data(), &other.request, sizeof(other.request));
    auto busy = ledger.admit(other.request, other.payload, &error);
    CHECK("活动 owner 拒绝不同 request-key",
          busy.status == FASTFS_STATUS_BUSY && !busy.start);

    CHECK("控制面断线只转为 Disconnected",
          ledger.mark_control_disconnected(&error) &&
          ledger.state() == NormalProcessAdmissionState::Disconnected);
    auto disconnected_replay = ledger.admit(base.request, base.payload, &error);
    CHECK("断线后同 key replay 保留 session 观察事实",
          disconnected_replay.status == FASTFS_STATUS_OK &&
          disconnected_replay.replay &&
          disconnected_replay.preserve_on_disconnect);
    CHECK("断线后不同 key 仍不启动第二棵树",
          ledger.admit(other.request, other.payload, &error).status ==
              FASTFS_STATUS_BUSY);

    CHECK("STOPPED 终态可记录且不可隐式重启",
          ledger.mark_terminal(FASTFS_WORKER_RUN_STATE_STOPPED, &error) &&
          ledger.state() == NormalProcessAdmissionState::Stopped &&
          !ledger.admit(other.request, other.payload, &error).start);
    CHECK("终态不可被后续 FAILED 覆盖",
          !ledger.mark_terminal(FASTFS_WORKER_RUN_STATE_FAILED, &error) &&
          ledger.state() == NormalProcessAdmissionState::Stopped);

    BuiltRequest wrong_epoch = base;
    wrong_epoch.request.service_epoch++;
    std::memcpy(wrong_epoch.payload.data(), &wrong_epoch.request,
                sizeof(wrong_epoch.request));
    NormalProcessAdmissionLedger identity_ledger(enabled_config);
    auto denied = identity_ledger.admit(wrong_epoch.request,
                                        wrong_epoch.payload, &error);
    CHECK("旧 epoch 在创建前 ACCESS_DENIED",
          denied.status == FASTFS_STATUS_ACCESS_DENIED &&
          !identity_ledger.has_record());

    BuiltRequest malformed = base;
    malformed.payload.resize(sizeof(malformed.request) - 1);
    CHECK("malformed payload 在 ledger 前 INVALID_ARGUMENT",
          identity_ledger.admit(malformed.request, malformed.payload, &error).status ==
              FASTFS_STATUS_INVALID_ARGUMENT);

    BuiltRequest mismatched = base;
    mismatched.payload[0] ^= 1;
    CHECK("request 与 payload 头不一致时 fail-closed",
          identity_ledger.admit(mismatched.request, mismatched.payload, &error).status ==
              FASTFS_STATUS_INVALID_ARGUMENT);

    std::printf("==== Worker Process Admission: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
