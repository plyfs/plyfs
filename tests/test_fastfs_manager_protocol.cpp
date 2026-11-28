/*
 * FA05-I02B-6A/6D：Manager MOUNT/RUN schema、bounded span 和 request-key 专项。
 *
 * 本测试只验证 portable wire contract，不启动 Manager、Worker、Service，不打开
 * source，也不触碰真实缓存或挂载点。Manager 进程侧 UTF-8 解码另由
 * test_fastfs_manager 的隔离 public-pipe 流程覆盖。
 */

#include "runtime/manager/manager_protocol.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

int g_tests = 0;
int g_failures = 0;

#define CHECK(name, expression) do {                                      \
    ++g_tests;                                                            \
    if (expression) {                                                     \
        std::printf("  PASS: %s\n", name);                              \
    } else {                                                              \
        std::printf("  FAIL: %s\n", name);                              \
        ++g_failures;                                                     \
    }                                                                     \
} while (0)

void fill_id(fastfs_runtime_id *value, uint8_t seed)
{
    fastfs_runtime_id_init(value);
    for (size_t index = 0; index != sizeof(value->bytes); ++index) {
        value->bytes[index] = static_cast<uint8_t>(
            seed + static_cast<uint8_t>(index * 17));
    }
}

struct BuiltRequest final {
    std::vector<uint8_t> payload;
    fastfs_manager_mount_request request{};
};

struct BuiltRunRequest final {
    std::vector<uint8_t> payload;
    fastfs_process_run_request request{};
};

BuiltRequest build_request(const std::string &source,
                           const std::string &mount_point,
                           const std::string &upper,
                           uint64_t flags,
                           uint32_t exposure_mode,
                           uint32_t frontend,
                           fastfs_runtime_capabilities_t required_capabilities,
                           size_t extension_size = 0)
{
    BuiltRequest result;
    fastfs_manager_mount_request_init(&result.request);
    fill_id(&result.request.request_key.client_id, 0x21);
    fill_id(&result.request.request_key.request_id, 0x61);
    result.request.frontend = frontend;
    result.request.exposure_mode = exposure_mode;
    result.request.flags = flags;
    result.request.requested_budget_bytes = UINT64_C(4096);
    result.request.required_capabilities = required_capabilities;
    result.request.struct_size = static_cast<uint32_t>(
        sizeof(result.request) + extension_size);

    const size_t source_offset = result.request.struct_size;
    const size_t mount_offset = source_offset + source.size();
    const size_t upper_offset = mount_offset + mount_point.size();
    result.payload.resize(upper_offset + upper.size());
    if (extension_size != 0) {
        std::memset(result.payload.data() + sizeof(result.request),
                    0xa5,
                    extension_size);
    }
    fastfs_wire_span_init(&result.request.source,
                          source_offset,
                          source.size());
    fastfs_wire_span_init(&result.request.mount_point,
                          mount_offset,
                          mount_point.size());
    fastfs_wire_span_init(&result.request.upper_path,
                          upper.empty() ? 0 : upper_offset,
                          upper.size());
    std::memcpy(result.payload.data(),
                &result.request,
                sizeof(result.request));
    if (!source.empty()) {
        std::memcpy(result.payload.data() + source_offset,
                    source.data(),
                    source.size());
    }
    if (!mount_point.empty()) {
        std::memcpy(result.payload.data() + mount_offset,
                    mount_point.data(),
                    mount_point.size());
    }
    if (!upper.empty()) {
        std::memcpy(result.payload.data() + upper_offset,
                    upper.data(),
                    upper.size());
    }
    return result;
}

bool replace_request(const BuiltRequest &built,
                     const fastfs_manager_mount_request &request,
                     std::vector<uint8_t> *payload)
{
    if (payload == nullptr) return false;
    *payload = built.payload;
    if (payload->size() < sizeof(request)) return false;
    std::memcpy(payload->data(), &request, sizeof(request));
    return true;
}

BuiltRunRequest build_run_request(const std::string &executable,
                                  const std::string &arguments,
                                  uint32_t exposure_mode,
                                  uint64_t flags)
{
    BuiltRunRequest result;
    std::memset(&result.request, 0, sizeof(result.request));
    result.request.struct_size = sizeof(result.request);
    result.request.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    result.request.request_key.struct_size = sizeof(result.request.request_key);
    result.request.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&result.request.request_key.client_id);
    fastfs_runtime_id_init(&result.request.request_key.request_id);
    fastfs_runtime_id_init(&result.request.mount_id);
    fastfs_runtime_id_init(&result.request.view_id);
    fastfs_runtime_id_init(&result.request.generation_id);
    fill_id(&result.request.request_key.client_id, 0x31);
    fill_id(&result.request.request_key.request_id, 0x71);
    fill_id(&result.request.mount_id, 0x51);
    fill_id(&result.request.view_id, 0x61);
    fill_id(&result.request.generation_id, 0x81);
    result.request.exposure_mode = exposure_mode;
    result.request.flags = flags;
    result.request.required_capabilities = 0;
    const size_t executable_offset = sizeof(result.request);
    const size_t argument_offset = executable_offset + executable.size();
    result.payload.resize(argument_offset + arguments.size());
    fastfs_wire_span_init(&result.request.executable_path,
                          executable_offset, executable.size());
    fastfs_wire_span_init(&result.request.working_directory, 0, 0);
    fastfs_wire_span_init(&result.request.argument_blob,
                          argument_offset, arguments.size());
    std::memcpy(result.payload.data(), &result.request, sizeof(result.request));
    std::memcpy(result.payload.data() + executable_offset,
                executable.data(), executable.size());
    std::memcpy(result.payload.data() + argument_offset,
                arguments.data(), arguments.size());
    return result;
}

} // namespace

int main()
{
    std::printf("==== FA05-I02B-6A/6D Manager MOUNT/RUN protocol ====\n");

    const uint64_t readonly = FASTFS_MOUNT_FLAG_READ_ONLY;
    BuiltRequest normal = build_request(
        "C:/fixtures/source.zip",
        "C:/fixtures/mount",
        "",
        readonly,
        FASTFS_EXPOSURE_NORMAL_MOUNT,
        FASTFS_FRONTEND_AUTO,
        0);
    CHECK("MOUNT 初始化默认选择临时生命周期",
          normal.request.lifetime_mode ==
              FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY);
    CHECK("合法 readonly normal mount request",
          fastfs_manager_mount_request_is_valid(
              &normal.request,
              normal.payload.size()));

    BuiltRequest persistent = normal;
    persistent.request.lifetime_mode =
        FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT;
    fill_id(&persistent.request.persistent_mount_id, 0x91);
    CHECK("显式持久生命周期可由 bounded MOUNT schema 表达",
          fastfs_manager_mount_request_is_valid(
              &persistent.request,
              persistent.payload.size()));
    BuiltRequest persistent_without_id = persistent;
    fastfs_runtime_id_init(&persistent_without_id.request.persistent_mount_id);
    CHECK("持久 MOUNT 缺少 caller outbox 持久 ID 时拒绝",
          !fastfs_manager_mount_request_is_valid(
              &persistent_without_id.request,
              persistent_without_id.payload.size()));
    BuiltRequest temporary_with_id = normal;
    fill_id(&temporary_with_id.request.persistent_mount_id, 0x92);
    CHECK("临时 MOUNT 携带持久 ID 时拒绝混用",
          !fastfs_manager_mount_request_is_valid(
              &temporary_with_id.request,
              temporary_with_id.payload.size()));

    fastfs_manager_operation_status_request operation_status_request;
    fastfs_manager_operation_status_request_init(&operation_status_request);
    fill_id(&operation_status_request.request_key.client_id, 0x31);
    fill_id(&operation_status_request.request_key.request_id, 0x51);
    CHECK("持久 operation STATUS 只接受有效稳定 request key",
          fastfs_manager_operation_status_request_is_valid(
              &operation_status_request));
    fastfs_manager_operation_status_request invalid_operation_status_request =
        operation_status_request;
    fastfs_runtime_id_init(
        &invalid_operation_status_request.request_key.request_id);
    CHECK("持久 operation STATUS 拒绝零 request ID",
          !fastfs_manager_operation_status_request_is_valid(
              &invalid_operation_status_request));

    fastfs_manager_operation_status_reply operation_status_reply;
    fastfs_manager_operation_status_reply_init(&operation_status_reply);
    operation_status_reply.request_key = operation_status_request.request_key;
    operation_status_reply.mount_id = operation_status_request.request_key.client_id;
    operation_status_reply.mount_id.bytes[0] ^= 0x80;
    operation_status_reply.operation_state = FASTFS_MANAGER_OPERATION_IN_PROGRESS;
    operation_status_reply.journal_revision = 1;
    operation_status_reply.target_revision = 1;
    CHECK("带稳定身份和 revision 的 operation STATUS reply 有效",
          fastfs_manager_operation_status_reply_is_valid(
              &operation_status_reply));
    fastfs_manager_operation_status_reply not_found_operation_reply;
    fastfs_manager_operation_status_reply_init(&not_found_operation_reply);
    not_found_operation_reply.status = FASTFS_STATUS_NOT_FOUND;
    CHECK("NOT_FOUND operation STATUS reply 不泄露 request/mount identity",
          fastfs_manager_operation_status_reply_is_valid(
              &not_found_operation_reply));
    not_found_operation_reply.request_key = operation_status_request.request_key;
    CHECK("NOT_FOUND operation STATUS 携带身份时被拒绝",
          !fastfs_manager_operation_status_reply_is_valid(
              &not_found_operation_reply));

    fastfs_manager_operation_cancel_request cancel_request{};
    cancel_request.request_key = operation_status_request.request_key;
    CHECK("operation CANCEL 请求只携带有效稳定 key",
          sizeof(cancel_request) == sizeof(fastfs_request_key) &&
              fastfs_manager_operation_cancel_request_is_valid(&cancel_request));
    fastfs_runtime_id_init(&cancel_request.request_key.request_id);
    CHECK("operation CANCEL 拒绝零 request ID",
          !fastfs_manager_operation_cancel_request_is_valid(&cancel_request));
    fastfs_manager_operation_status_reply cancelled_reply = operation_status_reply;
    cancelled_reply.operation_state = FASTFS_MANAGER_OPERATION_CANCELLED;
    CHECK("CANCELLED operation reply 沿用 STATUS shape 且有效",
          fastfs_manager_operation_status_reply_is_valid(&cancelled_reply));
    cancelled_reply.operation_state = FASTFS_MANAGER_OPERATION_REMOVING;
    CHECK("REMOVING operation STATUS state is representable",
          fastfs_manager_operation_status_reply_is_valid(&cancelled_reply));
    cancelled_reply.operation_state = FASTFS_MANAGER_OPERATION_REMOVED;
    CHECK("REMOVED operation STATUS state is representable",
          fastfs_manager_operation_status_reply_is_valid(&cancelled_reply));

    BuiltRequest cow = build_request(
        "C:/fixtures/source.dwarfs",
        "C:/fixtures/mount-cow",
        "C:/fixtures/upper",
        FASTFS_MOUNT_FLAG_COPY_ON_WRITE,
        FASTFS_EXPOSURE_NORMAL_MOUNT,
        FASTFS_FRONTEND_PROJFS,
        0);
    CHECK("合法 COW request 要求 upper 且通过",
          fastfs_manager_mount_request_is_valid(&cow.request,
                                                 cow.payload.size()));

    BuiltRequest bypass = build_request(
        "C:/fixtures/source.squashfs",
        "C:/fixtures/mount-bypass",
        "",
        readonly,
        FASTFS_EXPOSURE_MOUNTED_BYPASS,
        FASTFS_FRONTEND_PROJFS,
        FASTFS_RUNTIME_CAP_MOUNTED_BYPASS);
    CHECK("合法 Mounted Bypass request 必须声明 capability",
          fastfs_manager_mount_request_is_valid(&bypass.request,
                                                 bypass.payload.size()));

    BuiltRequest missing_upper = build_request(
        "C:/fixtures/source.zip",
        "C:/fixtures/mount",
        "",
        FASTFS_MOUNT_FLAG_COPY_ON_WRITE,
        FASTFS_EXPOSURE_NORMAL_MOUNT,
        FASTFS_FRONTEND_AUTO,
        0);
    CHECK("COW 缺 upper 被拒绝",
          !fastfs_manager_mount_request_is_valid(
              &missing_upper.request,
              missing_upper.payload.size()));

    BuiltRequest conflicting_flags = build_request(
        "C:/fixtures/source.zip",
        "C:/fixtures/mount",
        "C:/fixtures/upper",
        FASTFS_MOUNT_FLAG_READ_ONLY | FASTFS_MOUNT_FLAG_COPY_ON_WRITE,
        FASTFS_EXPOSURE_NORMAL_MOUNT,
        FASTFS_FRONTEND_AUTO,
        0);
    CHECK("readonly 与 COW 冲突被拒绝",
          !fastfs_manager_mount_request_is_valid(
              &conflicting_flags.request,
              conflicting_flags.payload.size()));

    BuiltRequest direct = build_request(
        "C:/fixtures/source.zip",
        "C:/fixtures/mount",
        "",
        readonly,
        FASTFS_EXPOSURE_DIRECT_PROCESS_VIEW,
        FASTFS_FRONTEND_AUTO,
        FASTFS_RUNTIME_CAP_DIRECT_PROCESS_VIEW);
    CHECK("Direct Process View 不能通过 MOUNT",
          !fastfs_manager_mount_request_is_valid(
              &direct.request,
              direct.payload.size()));

    BuiltRequest bypass_without_cap = build_request(
        "C:/fixtures/source.zip",
        "C:/fixtures/mount",
        "",
        readonly,
        FASTFS_EXPOSURE_MOUNTED_BYPASS,
        FASTFS_FRONTEND_AUTO,
        0);
    CHECK("Mounted Bypass 缺 capability 被拒绝",
          !fastfs_manager_mount_request_is_valid(
              &bypass_without_cap.request,
              bypass_without_cap.payload.size()));

    BuiltRequest bad_frontend = normal;
    bad_frontend.request.frontend = 99;
    CHECK("未知 frontend 被拒绝",
          !fastfs_manager_mount_request_is_valid(
              &bad_frontend.request,
              bad_frontend.payload.size()));

    BuiltRequest bad_lifetime = normal;
    bad_lifetime.request.lifetime_mode = 2;
    CHECK("未知 MOUNT 生命周期被拒绝",
          !fastfs_manager_mount_request_is_valid(
              &bad_lifetime.request,
              bad_lifetime.payload.size()));

    BuiltRequest bad_span = normal;
    bad_span.request.source.offset = UINT64_MAX - 3;
    bad_span.request.source.size = 8;
    CHECK("span offset/size 回绕被拒绝",
          !fastfs_manager_mount_request_is_valid(
              &bad_span.request,
              bad_span.payload.size()));

    BuiltRequest before_header = normal;
    before_header.request.source.offset = sizeof(before_header.request) - 1;
    before_header.request.source.size = 1;
    CHECK("span 指向结构体内部被拒绝",
          !fastfs_manager_mount_request_is_valid(
              &before_header.request,
              before_header.payload.size()));

    BuiltRequest short_payload = normal;
    CHECK("payload 短于固定 header 被拒绝",
          !fastfs_manager_mount_request_is_valid(
              &short_payload.request,
              sizeof(short_payload.request) - 1));

    BuiltRequest long_text = normal;
    long_text.request.source.size = UINT64_C(32769);
    CHECK("单个文本超过 32 KiB 被拒绝",
          !fastfs_manager_mount_request_is_valid(
              &long_text.request,
              long_text.payload.size()));

    BuiltRequest unknown_tail = build_request(
        "C:/fixtures/source.zip",
        "C:/fixtures/mount",
        "",
        readonly,
        FASTFS_EXPOSURE_NORMAL_MOUNT,
        FASTFS_FRONTEND_AUTO,
        0,
        8);
    CHECK("未知尾部在 struct_size 后且 span 有界时保持兼容",
          fastfs_manager_mount_request_is_valid(
              &unknown_tail.request,
              unknown_tail.payload.size()));

    BuiltRequest unknown_tail_short = unknown_tail;
    CHECK("声明的未知尾部超出 payload 被拒绝",
          !fastfs_manager_mount_request_is_valid(
              &unknown_tail_short.request,
              sizeof(unknown_tail_short.request)));

    BuiltRunRequest run = build_run_request(
        "C:/Windows/System32/notepad.exe",
        "--fastfs-test",
        FASTFS_EXPOSURE_NORMAL_MOUNT,
        FASTFS_PROCESS_FLAG_READ_ONLY | FASTFS_PROCESS_FLAG_NO_FALLBACK);
    CHECK("合法 Normal Mount RUN request 通过 bounded schema",
          fastfs_manager_run_request_is_valid(&run.request, run.payload.size()));

    BuiltRunRequest direct_run = build_run_request(
        "C:/Windows/System32/notepad.exe",
        "",
        FASTFS_EXPOSURE_DIRECT_PROCESS_VIEW,
        FASTFS_PROCESS_FLAG_READ_ONLY | FASTFS_PROCESS_FLAG_NO_FALLBACK);
    fastfs_runtime_id_init(&direct_run.request.mount_id);
    CHECK("Direct Process View RUN 只允许 readonly + no-fallback 组合",
          fastfs_manager_run_request_is_valid(
              &direct_run.request, direct_run.payload.size()));

    BuiltRunRequest run_reserved = run;
    run_reserved.request.reserved = 1;
    CHECK("RUN reserved 非零被拒绝",
          !fastfs_manager_run_request_is_valid(
              &run_reserved.request, run_reserved.payload.size()));

    BuiltRunRequest run_long = run;
    run_long.request.argument_blob.size = FASTFS_MANAGER_RUN_MAX_ARGUMENT_BYTES + 1;
    CHECK("RUN argument blob 超过 bounded 上限被拒绝",
          !fastfs_manager_run_request_is_valid(
              &run_long.request, run_long.payload.size()));

    fastfs_manager_run_reply unsupported_reply;
    fastfs_manager_run_reply_init(&unsupported_reply);
    unsupported_reply.status = FASTFS_STATUS_UNSUPPORTED;
    unsupported_reply.process_state = FASTFS_MANAGER_RUN_STATE_FAILED;
    unsupported_reply.request_key = run.request.request_key;
    CHECK("合法但未启用 Process Plane 的 typed UNSUPPORTED reply 可验证",
          fastfs_manager_run_reply_is_valid(&unsupported_reply));

    fastfs_manager_mount_request nul_request = normal.request;
    nul_request.source.size = 3;
    nul_request.source.offset = normal.request.mount_point.offset;
    std::vector<uint8_t> nul_payload;
    CHECK("测试 NUL payload 可构造",
          replace_request(normal, nul_request, &nul_payload));
    if (!nul_payload.empty() &&
        nul_request.source.offset + nul_request.source.size <= nul_payload.size()) {
        nul_payload[nul_request.source.offset] = 'a';
        nul_payload[nul_request.source.offset + 1] = 0;
        nul_payload[nul_request.source.offset + 2] = 'b';
    }
    CHECK("NUL 不影响 span 结构校验但交由 Manager UTF-8 层拒绝",
          fastfs_manager_mount_request_is_valid(
              &nul_request,
              nul_payload.size()));

    fastfs_manager_mount_reply error_reply;
    fastfs_manager_mount_reply_init(&error_reply);
    error_reply.request_key = normal.request.request_key;
    error_reply.status = FASTFS_STATUS_UNSUPPORTED;
    error_reply.mount_state = FASTFS_MOUNT_STATE_FAILED;
    CHECK("错误 mount reply 允许零 mount_id 且可验证",
          fastfs_manager_mount_reply_is_valid(&error_reply));
    error_reply.status = FASTFS_STATUS_OK;
    CHECK("成功 mount reply 不允许零 mount_id",
          !fastfs_manager_mount_reply_is_valid(&error_reply));

    /*
     * FA05-I02B-6B 定案：OK 响应允许 view/generation 显式缺失
     * （valid=0 且 ID 为零）；标志与 ID 不一致时必须拒绝。
     */
    fastfs_manager_mount_reply missing_ids = error_reply;
    missing_ids.mount_id = normal.request.request_key.client_id;
    ++missing_ids.mount_id.bytes[0];
    missing_ids.mount_state = FASTFS_MOUNT_STATE_READY;
    CHECK("OK 且 view/generation 显式缺失的 mount reply 可验证",
          fastfs_manager_mount_reply_is_valid(&missing_ids) &&
          missing_ids.view_id_valid == 0 &&
          missing_ids.generation_id_valid == 0);
    fastfs_manager_mount_reply dangling_view = missing_ids;
    fastfs_runtime_id_init(&dangling_view.view_id);
    dangling_view.view_id.bytes[0] = 0xAB;
    CHECK("valid=0 但携带非零 view_id 被拒绝",
          !fastfs_manager_mount_reply_is_valid(&dangling_view));
    fastfs_manager_mount_reply invalid_flag = missing_ids;
    invalid_flag.generation_id_valid = 2;
    CHECK("generation_id_valid 超出布尔域被拒绝",
          !fastfs_manager_mount_reply_is_valid(&invalid_flag));

    fastfs_request_key other_client = normal.request.request_key;
    other_client.client_id.bytes[0] ^= 0x80;
    CHECK("相同 request_id 在不同 client_id 作用域不相等",
          !fastfs_request_key_equal(&normal.request.request_key,
                                    &other_client));

    std::printf("==== FA05-I02B-6A protocol: %d/%d passed ====\n",
                g_tests - g_failures,
                g_tests);
    return g_failures == 0 ? 0 : 1;
}
