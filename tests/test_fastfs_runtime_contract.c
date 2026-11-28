/**
 * FA02B Runtime / Resource / Process Plane contract 专项。
 *
 * 该测试只依赖 portable C header，不启动 Service，不打开 pipe，不创建缓存对象。
 */

#include "contracts/fastfs_runtime_contract.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

_Static_assert(sizeof(fastfs_runtime_id) == 24,
               "runtime ID must contain an 8-byte header and 16 bytes");
_Static_assert(sizeof(fastfs_service_id) == sizeof(fastfs_runtime_id) &&
                   sizeof(fastfs_manager_id) == sizeof(fastfs_runtime_id) &&
                   sizeof(fastfs_worker_id) == sizeof(fastfs_runtime_id) &&
                   sizeof(fastfs_process_id) == sizeof(fastfs_runtime_id) &&
                   sizeof(fastfs_budget_id) == sizeof(fastfs_runtime_id),
               "service/manager/worker/process/budget IDs must remain fixed width");
_Static_assert(sizeof(fastfs_request_key) == 56,
               "request key layout must remain fixed");
_Static_assert(sizeof(fastfs_object_digest) == 80,
               "object digest storage must remain fixed");
_Static_assert(offsetof(fastfs_ipc_frame_header, payload_size) == 24,
               "IPC payload size offset must remain fixed");
_Static_assert(offsetof(fastfs_mount_request, source) == 64,
               "mount request wire spans follow the request key");

static int g_tests = 0;
static int g_failures = 0;

#define CHECK(name, expression) do {                                      \
    ++g_tests;                                                            \
    if (expression) {                                                     \
        printf("  PASS: %s\n", name);                                    \
    } else {                                                              \
        printf("  FAIL: %s\n", name);                                    \
        ++g_failures;                                                     \
    }                                                                     \
} while (0)

static void init_id(fastfs_runtime_id *value, uint8_t marker)
{
    fastfs_runtime_id_init(value);
    value->bytes[0] = marker;
}

static void init_digest(fastfs_object_digest *value, uint8_t marker)
{
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->algorithm = FASTFS_DIGEST_SHA256;
    value->length = 32;
    value->bytes[0] = marker;
}

static void init_key(fastfs_request_key *value,
                     uint8_t client_marker,
                     uint8_t request_marker)
{
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    init_id(&value->client_id, client_marker);
    init_id(&value->request_id, request_marker);
}

static void init_wire(fastfs_wire_span *value,
                      uint64_t offset,
                      uint64_t size)
{
    fastfs_wire_span_init(value, offset, size);
}

static void init_build_key(fastfs_build_key *value)
{
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    init_digest(&value->source_digest, 0x44);
    value->source_kind = 1;
    value->decoder_schema = 1;
    value->logical_size = 4096;
}

static int make_valid_mount_request(fastfs_mount_request *value)
{
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    init_key(&value->request_key, 1, 2);
    init_wire(&value->source, 0, 6);
    init_wire(&value->mount_point, 6, 7);
    init_wire(&value->upper_path, 13, 8);
    value->frontend = FASTFS_FRONTEND_PROJFS;
    value->flags = FASTFS_MOUNT_FLAG_COPY_ON_WRITE;
    value->requested_budget_bytes = 64 * 1024;
    return fastfs_mount_request_is_valid(value, 21);
}

int main(void)
{
    fastfs_runtime_id client_a;
    fastfs_runtime_id client_b;
    fastfs_request_key key_a;
    fastfs_request_key key_b;
    fastfs_object_digest digest;
    fastfs_build_key build_key;
    uint8_t payload[21] = "sourceMOUNTupper";
    uint64_t missing = 0;

    printf("==== FA02B runtime/resource/process contract ====\n");

    init_id(&client_a, 0x10);
    init_id(&client_b, 0x11);
    CHECK("固定宽度 runtime ID 可验证且不是零值",
          fastfs_runtime_id_is_valid(&client_a) &&
          !fastfs_runtime_id_is_zero(&client_a));

    init_key(&key_a, 0x10, 0x20);
    init_key(&key_b, 0x11, 0x20);
    CHECK("request_id 在同一 client 作用域内可比较",
          fastfs_request_key_is_valid(&key_a) &&
          fastfs_request_key_equal(&key_a, &key_a));
    CHECK("不同 client 的相同 request_id 不冲突",
          !fastfs_request_key_equal(&key_a, &key_b));

    init_digest(&digest, 0x33);
    init_build_key(&build_key);
    CHECK("ObjectDigest 与 BuildKey 有固定算法/长度",
          fastfs_object_digest_is_valid(&digest) &&
          fastfs_build_key_is_valid(&build_key));
    build_key.source_digest.length = 31;
    CHECK("损坏摘要长度被拒绝",
          !fastfs_build_key_is_valid(&build_key));
    build_key.source_digest.length = 32;

    CHECK("checked extent 防止 offset + size 回绕",
          fastfs_checked_extent(UINT64_MAX, UINT64_MAX - 3, 3) &&
          !fastfs_checked_extent(UINT64_MAX, UINT64_MAX - 3, 4));
    CHECK("wire span 只能落在 bounded payload 内",
          fastfs_wire_span_is_valid(&(fastfs_wire_span){
              (uint32_t)sizeof(fastfs_wire_span),
              FASTFS_CONTRACT_ABI_VERSION, 12, 9},
              sizeof(payload)) &&
          !fastfs_wire_span_is_valid(&(fastfs_wire_span){
              (uint32_t)sizeof(fastfs_wire_span),
              FASTFS_CONTRACT_ABI_VERSION, 13, 9},
              sizeof(payload)) &&
          fastfs_wire_span_data(payload, sizeof(payload),
                               &(fastfs_wire_span){
                                   (uint32_t)sizeof(fastfs_wire_span),
                                   FASTFS_CONTRACT_ABI_VERSION, 0, 6}) ==
              payload);

    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type = FASTFS_IPC_MESSAGE_MOUNT_REQUEST;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = sizeof(payload);
    frame.request_id.bytes[0] = 0x20;
    CHECK("bounded IPC frame 正常校验",
          fastfs_ipc_frame_is_valid(&frame,
                                    sizeof(frame) + sizeof(payload),
                                    FASTFS_IPC_MAX_PAYLOAD_DEFAULT));
    frame.payload_size = UINT64_MAX;
    CHECK("IPC payload 溢出/超限被拒绝",
          !fastfs_ipc_frame_is_valid(&frame,
                                     sizeof(frame) + sizeof(payload),
                                     FASTFS_IPC_MAX_PAYLOAD_DEFAULT));
    frame.payload_size = sizeof(payload);
    frame.header_size = (uint32_t)offsetof(fastfs_ipc_frame_header,
                                           payload_size);
    CHECK("IPC 截断 header 被拒绝",
          !fastfs_ipc_frame_is_valid(&frame,
                                     sizeof(frame) + sizeof(payload),
                                     FASTFS_IPC_MAX_PAYLOAD_DEFAULT));
    CHECK("IPC 实际 buffer 小于固定头时拒绝且不读取后续字段",
          !fastfs_ipc_frame_is_valid(&frame,
                                     sizeof(fastfs_struct_header) - 1,
                                     FASTFS_IPC_MAX_PAYLOAD_DEFAULT));

    fastfs_capability_offer local = {
        (uint32_t)sizeof(local), FASTFS_CONTRACT_ABI_VERSION,
        FASTFS_RUNTIME_CAP_MOUNT_PLAN |
            FASTFS_RUNTIME_CAP_OBJECT_DESCRIPTOR,
        FASTFS_RUNTIME_CAP_MOUNTED_BYPASS};
    fastfs_capability_offer peer = {
        (uint32_t)sizeof(peer), FASTFS_CONTRACT_ABI_VERSION,
        0,
        FASTFS_RUNTIME_CAP_OBJECT_DESCRIPTOR | (UINT64_C(1) << 63)};
    CHECK("unknown required capability 被拒绝并返回 missing bits",
          !fastfs_capability_offer_is_compatible(&local, &peer, &missing) &&
          (missing & (UINT64_C(1) << 63)) != 0 &&
          (missing & FASTFS_RUNTIME_CAP_MOUNTED_BYPASS) != 0);

    fastfs_mount_request mount_request;
    CHECK("MountRequest 的 source/mount/upper extent 合法",
          make_valid_mount_request(&mount_request));
    CHECK("MountRequest 外层版本头与枚举合法",
          fastfs_struct_is_compatible(
              (const fastfs_struct_header *)&mount_request,
              (uint32_t)sizeof(mount_request)) &&
          fastfs_frontend_is_valid_for_request(mount_request.frontend) &&
          mount_request.flags == FASTFS_MOUNT_FLAG_COPY_ON_WRITE &&
          mount_request.upper_path.size != 0);
    CHECK("MountRequest 的幂等键和各 span 单独合法",
          fastfs_request_key_is_valid(&mount_request.request_key) &&
          fastfs_wire_span_is_valid(&mount_request.source, sizeof(payload)) &&
          fastfs_wire_span_is_valid(&mount_request.mount_point, sizeof(payload)) &&
          fastfs_wire_span_is_valid(&mount_request.upper_path, sizeof(payload)));
    mount_request.flags |= FASTFS_MOUNT_FLAG_READ_ONLY;
    CHECK("只读与 COW 的非法组合被拒绝",
          !fastfs_mount_request_is_valid(&mount_request, sizeof(payload)));
    mount_request.flags = FASTFS_MOUNT_FLAG_COPY_ON_WRITE;
    mount_request.upper_path.size = 0;
    CHECK("COW 缺少 upper path 被拒绝",
          !fastfs_mount_request_is_valid(&mount_request, sizeof(payload)));

    fastfs_exposure_plan exposure;
    memset(&exposure, 0, sizeof(exposure));
    exposure.struct_size = (uint32_t)sizeof(exposure);
    exposure.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&exposure.mount_id);
    init_id(&exposure.view_id, 0x31);
    init_id(&exposure.generation_id, 0x32);
    exposure.mode = FASTFS_EXPOSURE_DIRECT_PROCESS_VIEW;
    exposure.frontend = FASTFS_FRONTEND_AUTO;
    exposure.flags = FASTFS_EXPOSURE_FLAG_READ_ONLY |
                     FASTFS_EXPOSURE_FLAG_FAIL_CLOSED;
    CHECK("Direct View 的嵌套 ID 和字段单独合法",
          fastfs_runtime_id_is_valid(&exposure.mount_id) &&
          fastfs_runtime_id_is_zero(&exposure.mount_id) &&
          fastfs_runtime_id_is_valid(&exposure.view_id) &&
          !fastfs_runtime_id_is_zero(&exposure.view_id) &&
          fastfs_runtime_id_is_valid(&exposure.generation_id) &&
          !fastfs_runtime_id_is_zero(&exposure.generation_id) &&
          exposure.mode == FASTFS_EXPOSURE_DIRECT_PROCESS_VIEW &&
          exposure.frontend == FASTFS_FRONTEND_AUTO &&
          (exposure.flags & ~(FASTFS_EXPOSURE_FLAG_READ_ONLY |
                              FASTFS_EXPOSURE_FLAG_COPY_ON_WRITE |
                              FASTFS_EXPOSURE_FLAG_FAIL_CLOSED)) == 0 &&
          (exposure.flags & FASTFS_EXPOSURE_FLAG_READ_ONLY) != 0 &&
          (exposure.flags & FASTFS_EXPOSURE_FLAG_COPY_ON_WRITE) == 0 &&
          (exposure.flags & FASTFS_EXPOSURE_FLAG_FAIL_CLOSED) != 0);
    CHECK("Direct Process View 必须 readonly、无 mount 且 fail-closed",
          fastfs_exposure_plan_is_valid(&exposure));
    init_id(&exposure.mount_id, 0x30);
    CHECK("Direct Process View 带 mount id 被拒绝",
          !fastfs_exposure_plan_is_valid(&exposure));
    memset(&exposure.mount_id, 0, sizeof(exposure.mount_id));
    exposure.mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    exposure.frontend = FASTFS_FRONTEND_PROJFS;
    exposure.flags = FASTFS_EXPOSURE_FLAG_READ_ONLY;
    init_id(&exposure.mount_id, 0x30);
    CHECK("Normal Mount 使用已解析 frontend 和 generation",
          fastfs_exposure_plan_is_valid(&exposure));

    fastfs_process_run_request process_request;
    memset(&process_request, 0, sizeof(process_request));
    process_request.struct_size = (uint32_t)sizeof(process_request);
    process_request.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    init_key(&process_request.request_key, 1, 4);
    fastfs_runtime_id_init(&process_request.mount_id);
    init_wire(&process_request.executable_path, 0, 8);
    init_wire(&process_request.working_directory, 8, 4);
    init_wire(&process_request.argument_blob, 12, 0);
    init_id(&process_request.view_id, 0x41);
    init_id(&process_request.generation_id, 0x42);
    process_request.exposure_mode = FASTFS_EXPOSURE_DIRECT_PROCESS_VIEW;
    process_request.flags = FASTFS_PROCESS_FLAG_READ_ONLY |
                            FASTFS_PROCESS_FLAG_NO_FALLBACK;
    CHECK("ProcessRunRequest 与 Direct View 能力闭合",
          fastfs_process_run_request_is_valid(&process_request, 16));
    CHECK("ProcessRunRequest 外层和 span 单独合法",
          fastfs_struct_is_compatible(
              (const fastfs_struct_header *)&process_request,
              (uint32_t)sizeof(process_request)) &&
          fastfs_request_key_is_valid(&process_request.request_key) &&
          fastfs_runtime_id_is_valid(&process_request.mount_id) &&
          fastfs_runtime_id_is_valid(&process_request.view_id) &&
          fastfs_runtime_id_is_valid(&process_request.generation_id) &&
          fastfs_wire_span_is_valid(&process_request.executable_path, 16) &&
          fastfs_wire_span_is_valid(&process_request.working_directory, 16) &&
          fastfs_wire_span_is_valid(&process_request.argument_blob, 16) &&
          process_request.executable_path.size != 0);
    process_request.flags = FASTFS_PROCESS_FLAG_READ_ONLY;
    CHECK("Direct Process View 缺少 no-fallback 被拒绝",
          !fastfs_process_run_request_is_valid(&process_request, 16));

    fastfs_object_descriptor object;
    memset(&object, 0, sizeof(object));
    object.struct_size = (uint32_t)sizeof(object);
    object.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    object.object_digest = digest;
    init_id(&object.content_id, 0x51);
    init_id(&object.generation_id, 0x52);
    object.domain = FASTFS_OBJECT_DOMAIN_DECODED_FILE;
    object.logical_size = 4096;
    object.stored_size = 2048;
    object.flags = FASTFS_OBJECT_FLAG_IMMUTABLE |
                   FASTFS_OBJECT_FLAG_VERIFIED;
    CHECK("ObjectDescriptor 区分 ObjectDigest 和 ContentId",
          fastfs_object_descriptor_is_valid(&object));

    fastfs_section_descriptor section;
    memset(&section, 0, sizeof(section));
    section.struct_size = (uint32_t)sizeof(section);
    section.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    init_id(&section.object_id, 0x61);
    section.file_offset = 4096;
    section.logical_size = 1024;
    section.mapped_size = 4096;
    section.protection = FASTFS_SECTION_PROTECTION_READ;
    section.flags = FASTFS_SECTION_FLAG_FILE_BACKED |
                   FASTFS_SECTION_FLAG_READ_ONLY;
    CHECK("section descriptor 的 logical/mapped extent 合法",
          fastfs_section_descriptor_is_valid(&section));
    section.protection |= FASTFS_SECTION_PROTECTION_WRITE;
    CHECK("只读 section 不得声明可写 protection",
          !fastfs_section_descriptor_is_valid(&section));
    section.protection = FASTFS_SECTION_PROTECTION_READ;
    section.file_offset = UINT64_MAX - 10;
    section.logical_size = 11;
    CHECK("section descriptor 的 offset 回绕被拒绝",
          !fastfs_section_descriptor_is_valid(&section));

    fastfs_budget_reservation reservation;
    memset(&reservation, 0, sizeof(reservation));
    reservation.struct_size = (uint32_t)sizeof(reservation);
    reservation.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    reservation.request_key = key_a;
    init_id(&reservation.reservation_id, 0x71);
    init_id(&reservation.participant_id, 0x72);
    reservation.build_key = build_key;
    reservation.category = FASTFS_BUDGET_CATEGORY_OBJECT;
    reservation.state = FASTFS_RESERVATION_GRANTED;
    reservation.requested_bytes = 1024;
    reservation.granted_bytes = 768;
    reservation.committed_bytes = 0;
    CHECK("reservation 的嵌套 BuildKey 和 ID 单独合法",
          fastfs_build_key_is_valid(&reservation.build_key) &&
          fastfs_runtime_id_is_valid(&reservation.reservation_id) &&
          fastfs_runtime_id_is_valid(&reservation.participant_id));
    CHECK("reservation 外层状态和计数单独合法",
          fastfs_struct_is_compatible(
              (const fastfs_struct_header *)&reservation,
              (uint32_t)sizeof(reservation)) &&
          reservation.category == FASTFS_BUDGET_CATEGORY_OBJECT &&
          reservation.state == FASTFS_RESERVATION_GRANTED &&
          reservation.granted_bytes <= reservation.requested_bytes &&
          reservation.committed_bytes <= reservation.granted_bytes);
    CHECK("reservation request key 与状态枚举合法",
          fastfs_request_key_is_valid(&reservation.request_key) &&
          reservation.state >= FASTFS_RESERVATION_PENDING &&
          reservation.state <= FASTFS_RESERVATION_EXPIRED &&
          reservation.category >= FASTFS_BUDGET_CATEGORY_DECODER &&
          reservation.category <= FASTFS_BUDGET_CATEGORY_TRANSIENT);
    CHECK("reservation granted/commit 计数关系合法",
          fastfs_budget_reservation_is_valid(&reservation));
    CHECK("reservation 完整不变量表达式成立",
          fastfs_struct_is_compatible(
              (const fastfs_struct_header *)&reservation,
              (uint32_t)sizeof(reservation)) &&
          fastfs_request_key_is_valid(&reservation.request_key) &&
          fastfs_runtime_id_is_valid(&reservation.reservation_id) &&
          fastfs_runtime_id_is_valid(&reservation.participant_id) &&
          fastfs_build_key_is_valid(&reservation.build_key) &&
          !fastfs_runtime_id_is_zero(&reservation.reservation_id) &&
          !fastfs_runtime_id_is_zero(&reservation.participant_id) &&
          reservation.category >= FASTFS_BUDGET_CATEGORY_DECODER &&
          reservation.category <= FASTFS_BUDGET_CATEGORY_TRANSIENT &&
          reservation.state >= FASTFS_RESERVATION_PENDING &&
          reservation.state <= FASTFS_RESERVATION_EXPIRED &&
          reservation.granted_bytes <= reservation.requested_bytes &&
          reservation.committed_bytes <= reservation.granted_bytes);
    reservation.committed_bytes = 769;
    CHECK("commit 超过 granted 被拒绝",
          !fastfs_budget_reservation_is_valid(&reservation));

    fastfs_participant_usage usage;
    memset(&usage, 0, sizeof(usage));
    usage.struct_size = (uint32_t)sizeof(usage);
    usage.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    init_id(&usage.participant_id, 0x73);
    usage.category = FASTFS_BUDGET_CATEGORY_OBJECT;
    usage.reserved_bytes = 1024;
    usage.committed_bytes = 768;
    usage.pinned_bytes = 128;
    CHECK("participant usage 保持 reserved/committed/pinned 单调关系",
          fastfs_participant_usage_is_valid(&usage));

    fastfs_pressure_notice pressure = {
        (uint32_t)sizeof(pressure), FASTFS_CONTRACT_ABI_VERSION,
        FASTFS_PRESSURE_ELEVATED, 0, 4096, 100, 7};
    CHECK("pressure notice level 可验证",
          fastfs_pressure_notice_is_valid(&pressure));

    fastfs_pin_request pin;
    memset(&pin, 0, sizeof(pin));
    pin.struct_size = (uint32_t)sizeof(pin);
    pin.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    pin.request_key = key_a;
    pin.object_digest = digest;
    init_id(&pin.holder_id, 0x81);
    init_id(&pin.generation_id, 0x82);
    pin.operation = FASTFS_PIN_OPERATION_PIN;
    CHECK("pin 的嵌套摘要和 ID 单独合法",
          fastfs_object_digest_is_valid(&pin.object_digest) &&
          fastfs_runtime_id_is_valid(&pin.holder_id) &&
          fastfs_runtime_id_is_valid(&pin.generation_id));
    CHECK("pin 外层版本头和操作枚举单独合法",
          fastfs_struct_is_compatible(
              (const fastfs_struct_header *)&pin,
          (uint32_t)sizeof(pin)) &&
          pin.operation == FASTFS_PIN_OPERATION_PIN);
    CHECK("pin request key 与 operation 单独合法",
          fastfs_request_key_is_valid(&pin.request_key) &&
          (pin.operation == FASTFS_PIN_OPERATION_PIN ||
           pin.operation == FASTFS_PIN_OPERATION_UNPIN));
    CHECK("pin 请求具有对象、holder、generation 和幂等键",
          fastfs_pin_request_is_valid(&pin));
    CHECK("pin 完整不变量表达式成立",
          fastfs_struct_is_compatible((const fastfs_struct_header *)&pin,
                                      (uint32_t)sizeof(pin)) &&
          fastfs_request_key_is_valid(&pin.request_key) &&
          fastfs_object_digest_is_valid(&pin.object_digest) &&
          fastfs_runtime_id_is_valid(&pin.holder_id) &&
          fastfs_runtime_id_is_valid(&pin.generation_id) &&
          !fastfs_runtime_id_is_zero(&pin.holder_id) &&
          !fastfs_runtime_id_is_zero(&pin.generation_id) &&
          (pin.operation == FASTFS_PIN_OPERATION_PIN ||
           pin.operation == FASTFS_PIN_OPERATION_UNPIN));
    pin.operation = FASTFS_PIN_OPERATION_UNPIN;
    CHECK("unpin 与 pin 使用同一结构并可幂等重放",
          fastfs_pin_request_is_valid(&pin));

    printf("==== FA02B runtime contract: %d/%d passed ====\n",
           g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
