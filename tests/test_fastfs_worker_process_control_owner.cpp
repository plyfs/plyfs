/** FA05-I02B-6D：Worker STOP/UNMOUNT owner 与 reconnect 观察策略专项。 */

#include "runtime/worker/normal_process_control_owner.h"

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

BuiltRequest build_request(uint8_t seed)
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
    built.request.required_capabilities = FASTFS_RUNTIME_CAP_PROCESS_PLAN;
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
    const fastfs_worker_run_request &request)
{
    fastfs::worker::NormalProcessAdmissionConfig config;
    config.mount_id = request.mount_id;
    config.worker_id = request.worker_id;
    config.view_id = request.view_id;
    config.generation_id = request.generation_id;
    config.service_epoch = request.service_epoch;
    config.supported_capabilities = FASTFS_RUNTIME_CAP_PROCESS_PLAN;
    config.process_plane_enabled = true;
    return config;
}
}

int main()
{
    using fastfs::worker::NormalProcessControlOwner;
    using fastfs::worker::NormalProcessControlState;
    using fastfs::worker::NormalProcessStopReason;

    BuiltRequest base = build_request(10);
    NormalProcessControlOwner owner(config_for(base.request));
    std::string error;
    auto first = owner.admit(base.request, base.payload, &error);
    CHECK("首个 RUN 进入 Starting 且只允许 start 一次",
          first.status == FASTFS_STATUS_OK && first.start &&
          owner.state() == NormalProcessControlState::Starting);
    CHECK("Resume 后记录非零 process identity",
          owner.mark_process_started(101, 9001, &error) &&
          owner.state() == NormalProcessControlState::Running &&
          owner.process_id() == 101 && owner.process_creation_time() == 9001);
    CHECK("重复上报相同 process identity 幂等",
          owner.mark_process_started(101, 9001, &error) &&
          owner.state() == NormalProcessControlState::Running);
    auto replay = owner.admit(base.request, base.payload, &error);
    CHECK("重复 RUN 只 replay，不重复启动",
          replay.status == FASTFS_STATUS_OK && replay.replay && !replay.start);
    CHECK("STOP 第一次请求进入 Stopping",
          owner.request_stop(NormalProcessStopReason::Stop, &error) &&
          owner.stop_requested() &&
          owner.state() == NormalProcessControlState::Stopping);
    CHECK("重复 STOP 幂等",
          owner.request_stop(NormalProcessStopReason::Stop, &error));
    CHECK("STOP 与 UNMOUNT 冲突时 fail-closed",
          !owner.request_stop(NormalProcessStopReason::Unmount, &error));
    CHECK("停止期间断线保留停止意图",
          owner.mark_control_disconnected(&error) &&
          owner.state() == NormalProcessControlState::Disconnected &&
          owner.stop_requested());
    CHECK("错误 process identity 不得 reconnect",
          !owner.mark_reconnected(102, 9001, &error) &&
          owner.state() == NormalProcessControlState::Disconnected);
    CHECK("匹配 identity 可 reconnect 且恢复 Stopping",
          owner.mark_reconnected(101, 9001, &error) &&
          owner.state() == NormalProcessControlState::Stopping);
    CHECK("STOPPED 需要已记录 identity 且终态不可覆盖",
          owner.mark_terminal(FASTFS_WORKER_RUN_STATE_STOPPED, &error) &&
          owner.state() == NormalProcessControlState::Stopped &&
          !owner.mark_terminal(FASTFS_WORKER_RUN_STATE_FAILED, &error));
    CHECK("终态不再接受 process identity 上报",
          !owner.mark_process_started(101, 9001, &error));
    BuiltRequest other = build_request(40);
    CHECK("终态重复 STOP 幂等，不启动新树",
          owner.request_stop(NormalProcessStopReason::Stop, &error) &&
          !owner.admit(other.request, other.payload, &error).start);

    BuiltRequest disconnected_request = build_request(70);
    NormalProcessControlOwner disconnected_owner(
        config_for(disconnected_request.request));
    CHECK("Starting 阶段断线不取消 admission",
          disconnected_owner.admit(disconnected_request.request,
                                   disconnected_request.payload,
                                   &error).start &&
          disconnected_owner.mark_control_disconnected(&error) &&
          disconnected_owner.state() == NormalProcessControlState::Disconnected);
    CHECK("断线后 Resume 仍保留 Disconnected 观察状态",
          disconnected_owner.mark_process_started(303, 7007, &error) &&
          disconnected_owner.state() == NormalProcessControlState::Disconnected);
    CHECK("断线后 reconnect 恢复 Running",
          disconnected_owner.mark_reconnected(303, 7007, &error) &&
          disconnected_owner.state() == NormalProcessControlState::Running);
    CHECK("自然失败可记录且不允许伪造 STOPPED 覆盖",
          disconnected_owner.mark_terminal(FASTFS_WORKER_RUN_STATE_FAILED, &error) &&
          disconnected_owner.state() == NormalProcessControlState::Failed &&
          !disconnected_owner.mark_terminal(FASTFS_WORKER_RUN_STATE_STOPPED, &error));

    std::printf("==== Worker Process Control Owner: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
