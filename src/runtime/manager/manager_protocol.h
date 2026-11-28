/**
 * @file manager_protocol.h
 *
 * FA05-I00 FastFS per-user Manager public pipe 的 bounded 控制协议。
 *
 * Manager public pipe 只承载控制面请求，不承载 stat/open/read/readdir、插件内容、
 * 密码或 Windows HANDLE。FA05-I00 先冻结 hello/capability 和操作 message type；I02B
 * 允许对已经存在的 Worker session 做只读 LIST/STATUS 投影，6B/6C 已分别接入受控创建与
 * 停止生命周期；仍未实现的操作必须返回 UNSUPPORTED。
 */

#ifndef FASTFS_MANAGER_PROTOCOL_H
#define FASTFS_MANAGER_PROTOCOL_H

#include "../../contracts/fastfs_runtime_contract.h"

#ifdef __cplusplus
extern "C" {
#endif

#define FASTFS_MANAGER_PROTOCOL_VERSION UINT32_C(1)
#define FASTFS_MANAGER_MAX_PAYLOAD (UINT64_C(1) * UINT64_C(1024) * UINT64_C(1024))
#define FASTFS_MANAGER_MAX_FRAME \
    ((uint64_t)sizeof(fastfs_ipc_frame_header) + FASTFS_MANAGER_MAX_PAYLOAD)
#define FASTFS_MANAGER_MAX_MOUNTS UINT32_C(1024)
/*
 * 产品 wire/list 上限保持 1024；受控容量专项可只缩小 Manager registry
 * 的实现容量，不改变协议可表达范围。正式目标不定义该宏时取产品上限。
 */
#ifndef FASTFS_MANAGER_REGISTRY_CAPACITY
#define FASTFS_MANAGER_REGISTRY_CAPACITY FASTFS_MANAGER_MAX_MOUNTS
#endif
#define FASTFS_MANAGER_RUN_MAX_PATH_BYTES (UINT64_C(32) * UINT64_C(1024))
#define FASTFS_MANAGER_RUN_MAX_ARGUMENT_BYTES (UINT64_C(256) * UINT64_C(1024))
#define FASTFS_MANAGER_OPEN_MOUNT_MAX_PATH_BYTES (UINT64_C(32) * UINT64_C(1024))
#define FASTFS_MANAGER_PIPE_PREFIX L"\\\\.\\pipe\\plyfs-manager-v1-"

enum {
    FASTFS_MANAGER_MESSAGE_HELLO = 1,
    FASTFS_MANAGER_MESSAGE_HELLO_REPLY = 2,
    FASTFS_MANAGER_MESSAGE_GET_CAPABILITIES = 3,
    FASTFS_MANAGER_MESSAGE_MOUNT = 10,
    FASTFS_MANAGER_MESSAGE_LIST = 11,
    FASTFS_MANAGER_MESSAGE_STATUS = 12,
    FASTFS_MANAGER_MESSAGE_UNMOUNT = 13,
    FASTFS_MANAGER_MESSAGE_RUN = 14,
    /* Caller-outbox keyed durable operation query; distinct from mount STATUS. */
    FASTFS_MANAGER_MESSAGE_OPERATION_STATUS = 15,
    FASTFS_MANAGER_MESSAGE_OPERATION_CANCEL = 16,
    /* FA06.05：独立自动入口 wire；Host 暂只校验并拒绝，不承诺 admission。 */
    FASTFS_MANAGER_MESSAGE_OPEN_MOUNT = 17,
    FASTFS_MANAGER_MESSAGE_ERROR = 255
};

enum {
    FASTFS_MANAGER_CLIENT_UNKNOWN = 0,
    FASTFS_MANAGER_CLIENT_DESKTOP = 1,
    FASTFS_MANAGER_CLIENT_CLI = 2,
    FASTFS_MANAGER_CLIENT_SHELL = 3,
    FASTFS_MANAGER_CLIENT_TEST = 4
};

/* MOUNT 生命周期；持久模式的真实执行要求由唯一 Service 拥有 Worker。 */
enum {
    FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY = 0,
    FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT = 1
};

enum {
    FASTFS_MANAGER_STATE_STARTING = 1,
    FASTFS_MANAGER_STATE_READY = 2,
    FASTFS_MANAGER_STATE_DRAINING = 3,
    FASTFS_MANAGER_STATE_STOPPED = 4,
    FASTFS_MANAGER_STATE_FAILED = 5
};

/* FA05-PROD-04-P04-B.3：仅在 root proof 与真实产品 E2E 闭合后开放
 * Normal Mount 的 PROCESS_PLAN；其他能力仍保持未声明。 */
#define FASTFS_MANAGER_CAPABILITIES FASTFS_RUNTIME_CAP_PROCESS_PLAN

typedef struct fastfs_manager_hello {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t protocol_version;
    uint32_t client_kind;
    fastfs_runtime_capabilities_t required_capabilities;
    fastfs_manager_id client_instance_id;
} fastfs_manager_hello;

static inline void fastfs_manager_hello_init(fastfs_manager_hello *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->protocol_version = FASTFS_MANAGER_PROTOCOL_VERSION;
    fastfs_runtime_id_init(&value->client_instance_id);
}

static inline int fastfs_manager_client_kind_is_valid(uint32_t value)
{
    return value >= FASTFS_MANAGER_CLIENT_DESKTOP &&
           value <= FASTFS_MANAGER_CLIENT_TEST;
}

static inline int fastfs_manager_hello_is_valid(
    const fastfs_manager_hello *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           value->protocol_version == FASTFS_MANAGER_PROTOCOL_VERSION &&
           fastfs_manager_client_kind_is_valid(value->client_kind) &&
           fastfs_runtime_id_is_valid(&value->client_instance_id) &&
           !fastfs_runtime_id_is_zero(&value->client_instance_id);
}

typedef struct fastfs_manager_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t manager_state;
    uint32_t protocol_version;
    uint32_t reserved;
    fastfs_runtime_capabilities_t capabilities;
    fastfs_manager_id manager_id;
    uint32_t registration_valid;
    uint32_t reserved2;
    uint64_t service_epoch;
} fastfs_manager_reply;

static inline void fastfs_manager_reply_init(fastfs_manager_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    value->manager_state = FASTFS_MANAGER_STATE_READY;
    value->protocol_version = FASTFS_MANAGER_PROTOCOL_VERSION;
    fastfs_runtime_id_init(&value->manager_id);
    value->registration_valid = 0;
    value->reserved2 = 0;
    value->service_epoch = 0;
}

static inline int fastfs_manager_state_is_valid(uint32_t value)
{
    return value >= FASTFS_MANAGER_STATE_STARTING &&
           value <= FASTFS_MANAGER_STATE_FAILED;
}

static inline int fastfs_manager_reply_is_valid(
    const fastfs_manager_reply *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           value->status <= FASTFS_STATUS_PROTOCOL &&
           fastfs_manager_state_is_valid(value->manager_state) &&
           value->protocol_version == FASTFS_MANAGER_PROTOCOL_VERSION &&
           value->reserved == 0 &&
           fastfs_runtime_id_is_valid(&value->manager_id) &&
           value->registration_valid <= 1 &&
           value->reserved2 == 0 &&
           (!value->registration_valid || value->service_epoch != 0);
}

/* OPEN_MOUNT v1 是精确 schema，不接受扩展头、span 间隙或未知尾部。
 * 此处校验结构；严格 UTF-8/路径校验由 manager_open_mount_codec 承担。 */
enum {
    FASTFS_MANAGER_OPEN_MOUNT_DISPOSITION_NONE = 0,
    FASTFS_MANAGER_OPEN_MOUNT_ACCEPTED_NEW = 1,
    FASTFS_MANAGER_OPEN_MOUNT_REPLAYED = 2
};

typedef struct fastfs_manager_open_mount_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_request_key request_key;
    fastfs_wire_span source;
    uint32_t options;
    uint32_t reserved;
} fastfs_manager_open_mount_request;

typedef struct fastfs_manager_open_mount_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t manager_state;
    uint32_t mount_state;
    uint32_t disposition;
    fastfs_request_key request_key;
    fastfs_mount_id mount_id;
    fastfs_wire_span mount_point;
    uint32_t reserved;
    uint32_t reserved2;
} fastfs_manager_open_mount_reply;

static inline int fastfs_manager_open_id_is_exact(const fastfs_runtime_id *value)
{
    return value != NULL && value->struct_size == sizeof(*value) &&
           value->abi_version == FASTFS_CONTRACT_ABI_VERSION;
}

static inline int fastfs_manager_open_key_is_exact(const fastfs_request_key *value)
{
    return value != NULL && value->struct_size == sizeof(*value) &&
           value->abi_version == FASTFS_CONTRACT_ABI_VERSION &&
           fastfs_manager_open_id_is_exact(&value->client_id) &&
           fastfs_manager_open_id_is_exact(&value->request_id);
}

static inline void fastfs_manager_open_key_init(fastfs_request_key *value)
{
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->client_id);
    fastfs_runtime_id_init(&value->request_id);
}

static inline void fastfs_manager_open_mount_request_init(
    fastfs_manager_open_mount_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_manager_open_key_init(&value->request_key);
    fastfs_wire_span_init(&value->source, 0, 0);
}

static inline int fastfs_manager_open_mount_request_is_valid(
    const fastfs_manager_open_mount_request *value, uint64_t payload_size)
{
    return value != NULL && payload_size >= sizeof(*value) &&
           value->struct_size == sizeof(*value) &&
           value->abi_version == FASTFS_CONTRACT_ABI_VERSION &&
           fastfs_manager_open_key_is_exact(&value->request_key) &&
           fastfs_request_key_is_valid(&value->request_key) &&
           value->source.struct_size == sizeof(value->source) &&
           value->source.abi_version == FASTFS_CONTRACT_ABI_VERSION &&
           value->source.offset == sizeof(*value) && value->source.size != 0 &&
           value->source.size <= FASTFS_MANAGER_OPEN_MOUNT_MAX_PATH_BYTES &&
           value->source.size == payload_size - sizeof(*value) &&
           value->options == 0 && value->reserved == 0;
}

/* 初值为拒绝且零 mount/key/path；失败不能泄露可被误用的成功事实。 */
static inline void fastfs_manager_open_mount_reply_init(
    fastfs_manager_open_mount_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_UNSUPPORTED;
    value->manager_state = FASTFS_MANAGER_STATE_READY;
    fastfs_manager_open_key_init(&value->request_key);
    fastfs_runtime_id_init(&value->mount_id);
    fastfs_wire_span_init(&value->mount_point, 0, 0);
}

static inline int fastfs_manager_open_mount_reply_is_valid(
    const fastfs_manager_open_mount_reply *value, uint64_t payload_size)
{
    if (value == NULL || payload_size < sizeof(*value) ||
        value->struct_size != sizeof(*value) ||
        value->abi_version != FASTFS_CONTRACT_ABI_VERSION ||
        value->status > FASTFS_STATUS_PROTOCOL ||
        !fastfs_manager_state_is_valid(value->manager_state) ||
        !fastfs_manager_open_key_is_exact(&value->request_key) ||
        !fastfs_manager_open_id_is_exact(&value->mount_id) ||
        value->mount_point.struct_size != sizeof(value->mount_point) ||
        value->mount_point.abi_version != FASTFS_CONTRACT_ABI_VERSION ||
        value->reserved != 0 || value->reserved2 != 0) return 0;
    if (value->status != FASTFS_STATUS_OK) {
        return payload_size == sizeof(*value) && value->mount_state == 0 &&
               value->disposition == FASTFS_MANAGER_OPEN_MOUNT_DISPOSITION_NONE &&
               fastfs_runtime_id_is_zero(&value->request_key.client_id) &&
               fastfs_runtime_id_is_zero(&value->request_key.request_id) &&
               fastfs_runtime_id_is_zero(&value->mount_id) &&
               value->mount_point.offset == 0 && value->mount_point.size == 0;
    }
    return (value->manager_state == FASTFS_MANAGER_STATE_STARTING ||
            value->manager_state == FASTFS_MANAGER_STATE_READY) &&
           (value->mount_state == FASTFS_MOUNT_STATE_STARTING ||
            value->mount_state == FASTFS_MOUNT_STATE_READY) &&
           (value->disposition == FASTFS_MANAGER_OPEN_MOUNT_ACCEPTED_NEW ||
            value->disposition == FASTFS_MANAGER_OPEN_MOUNT_REPLAYED) &&
           fastfs_request_key_is_valid(&value->request_key) &&
           !fastfs_runtime_id_is_zero(&value->mount_id) &&
           value->mount_point.offset == sizeof(*value) &&
           value->mount_point.size != 0 &&
           value->mount_point.size <= FASTFS_MANAGER_OPEN_MOUNT_MAX_PATH_BYTES &&
           value->mount_point.size == payload_size - sizeof(*value);
}

/* 后续 mount/status/unmount/run 请求共用 request key；不把 PID 当作幂等键。 */
typedef struct fastfs_manager_mount_control_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_request_key request_key;
    fastfs_mount_id mount_id;
} fastfs_manager_mount_control_request;

static inline void fastfs_manager_mount_control_request_init(
    fastfs_manager_mount_control_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    fastfs_runtime_id_init(&value->mount_id);
}

/*
 * I02B-6A：MOUNT 的 bounded payload。所有 wire_span 都相对本次 payload 起点，
 * source/mount_point/upper_path 是 UTF-8 字节串；调用方不能把指针、HANDLE 或
 * NUL 结尾假设写入协议。Manager 对合法请求进入受控 bootstrap；UNMOUNT
 * 复用 mount control request 的 key + mount_id 双绑定。
 */
typedef struct fastfs_manager_mount_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_request_key request_key;
    fastfs_wire_span source;
    fastfs_wire_span mount_point;
    fastfs_wire_span upper_path;
    uint32_t frontend;
    uint32_t exposure_mode;
    uint64_t flags;
    uint64_t requested_budget_bytes;
    fastfs_runtime_capabilities_t required_capabilities;
    uint32_t lifetime_mode;
    /* Caller outbox identity; zero for temporary requests, stable for persistent MOUNT. */
    fastfs_mount_id persistent_mount_id;
} fastfs_manager_mount_request;

static inline void fastfs_manager_mount_request_init(
    fastfs_manager_mount_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_wire_span_init(&value->source, 0, 0);
    fastfs_wire_span_init(&value->mount_point, 0, 0);
    fastfs_wire_span_init(&value->upper_path, 0, 0);
    value->lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY;
    fastfs_runtime_id_init(&value->persistent_mount_id);
}

static inline int fastfs_manager_mount_request_is_valid(
    const fastfs_manager_mount_request *value,
    uint64_t payload_size)
{
    const uint64_t known_flags = FASTFS_MOUNT_FLAG_READ_ONLY |
                                 FASTFS_MOUNT_FLAG_COPY_ON_WRITE |
                                 FASTFS_MOUNT_FLAG_ALLOW_REPARSE_LOWER |
                                 FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION |
                                 FASTFS_MOUNT_FLAG_REPARSE_POLICY_MASK;
    if (value == NULL || payload_size < sizeof(*value) ||
        !fastfs_struct_is_compatible(
            (const void *)value, (uint32_t)sizeof(*value)) ||
        value->struct_size > payload_size ||
        !fastfs_request_key_is_valid(&value->request_key) ||
        !fastfs_wire_span_is_valid(&value->source, payload_size) ||
        !fastfs_wire_span_is_valid(&value->mount_point, payload_size) ||
        !fastfs_wire_span_is_valid(&value->upper_path, payload_size) ||
        value->source.size == 0 || value->mount_point.size == 0 ||
        value->source.offset < value->struct_size ||
        value->mount_point.offset < value->struct_size ||
        (value->upper_path.size != 0 &&
         value->upper_path.offset < value->struct_size) ||
        !fastfs_frontend_is_valid_for_request(value->frontend) ||
        value->exposure_mode < FASTFS_EXPOSURE_NORMAL_MOUNT ||
        value->exposure_mode > FASTFS_EXPOSURE_MOUNTED_BYPASS ||
        (value->flags & ~known_flags) != 0 ||
        ((value->flags & FASTFS_MOUNT_FLAG_READ_ONLY) != 0 &&
         (value->flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) != 0) ||
        ((value->flags & FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION) != 0 &&
         ((value->flags & FASTFS_MOUNT_FLAG_READ_ONLY) == 0 ||
          (value->flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) != 0 ||
          value->upper_path.size != 0 ||
          value->frontend != FASTFS_FRONTEND_PROJFS ||
          value->exposure_mode != FASTFS_EXPOSURE_NORMAL_MOUNT ||
          (value->required_capabilities &
           FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION) == 0)) ||
        value->lifetime_mode > FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT ||
        !fastfs_runtime_id_is_valid(&value->persistent_mount_id) ||
        (value->lifetime_mode == FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY &&
         !fastfs_runtime_id_is_zero(&value->persistent_mount_id)) ||
        (value->lifetime_mode == FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT &&
         fastfs_runtime_id_is_zero(&value->persistent_mount_id))) {
        return 0;
    }
    if ((value->flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) != 0 &&
        value->upper_path.size == 0) return 0;
    if (value->exposure_mode == FASTFS_EXPOSURE_MOUNTED_BYPASS &&
        (value->required_capabilities & FASTFS_RUNTIME_CAP_MOUNTED_BYPASS) == 0) {
        return 0;
    }
    return value->source.size <= UINT64_C(32768) &&
           value->mount_point.size <= UINT64_C(32768) &&
           value->upper_path.size <= UINT64_C(32768);
}

static inline int fastfs_manager_mount_control_request_is_valid(
    const fastfs_manager_mount_control_request *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           fastfs_request_key_is_valid(&value->request_key) &&
           fastfs_runtime_id_is_valid(&value->mount_id) &&
           !fastfs_runtime_id_is_zero(&value->mount_id);
}

enum {
    FASTFS_MANAGER_OPERATION_ACCEPTED = 1,
    FASTFS_MANAGER_OPERATION_IN_PROGRESS = 2,
    FASTFS_MANAGER_OPERATION_READY = 3,
    FASTFS_MANAGER_OPERATION_RECOVERY_PENDING = 4,
    FASTFS_MANAGER_OPERATION_CANCELLED = 5,
    FASTFS_MANAGER_OPERATION_REMOVING = 6,
    FASTFS_MANAGER_OPERATION_REMOVED = 7,
    FASTFS_MANAGER_OPERATION_FAILED = 8
};

/* Persistent operation STATUS is authorized by the Manager pipe peer and
 * names an operation only through the caller-owned outbox request key. */
typedef struct fastfs_manager_operation_status_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_request_key request_key;
} fastfs_manager_operation_status_request;

static inline void fastfs_manager_operation_status_request_init(
    fastfs_manager_operation_status_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
}

static inline int fastfs_manager_operation_status_request_is_valid(
    const fastfs_manager_operation_status_request *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           value->abi_version == FASTFS_CONTRACT_ABI_VERSION &&
           value->struct_size == sizeof(*value) &&
           fastfs_request_key_is_valid(&value->request_key) &&
           !fastfs_runtime_id_is_zero(&value->request_key.client_id) &&
           !fastfs_runtime_id_is_zero(&value->request_key.request_id);
}

/* CANCEL carries only the stable key recovered from the caller's protected outbox. */
typedef struct fastfs_manager_operation_cancel_request {
    fastfs_request_key request_key;
} fastfs_manager_operation_cancel_request;

static inline int fastfs_manager_operation_cancel_request_is_valid(
    const fastfs_manager_operation_cancel_request *value)
{
    return value != NULL && fastfs_request_key_is_valid(&value->request_key) &&
           !fastfs_runtime_id_is_zero(&value->request_key.client_id) &&
           !fastfs_runtime_id_is_zero(&value->request_key.request_id);
}

/*
 * FA06.11 6.2: the STATUS reply also carries the per-operation terminal
 * projection. terminal_state == FASTFS_OPERATION_TERMINAL_UNKNOWN means
 * "no projection available" (for example a Service that does not
 * advertise the capability); it never means "the terminal state is
 * unknown but confirmed".
 */
typedef struct fastfs_manager_operation_status_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t manager_state;
    uint32_t operation_state;
    uint32_t reserved;
    uint64_t journal_revision;
    uint64_t target_revision;
    fastfs_request_key request_key;
    fastfs_mount_id mount_id;
    uint32_t terminal_state;
    uint32_t operation_phase;
    uint32_t worker_observation;
    uint32_t owner_disposition;
    uint32_t owner_released;
    uint32_t claim_released;
    uint32_t reserved2;
    uint64_t record_service_epoch;
    uint64_t current_service_epoch;
    uint64_t registration_epoch;
    uint64_t owner_fence_service_epoch;
} fastfs_manager_operation_status_reply;

static inline void fastfs_manager_operation_status_reply_init(
    fastfs_manager_operation_status_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    value->manager_state = FASTFS_MANAGER_STATE_READY;
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    fastfs_runtime_id_init(&value->mount_id);
}

static inline int fastfs_manager_operation_status_reply_is_valid(
    const fastfs_manager_operation_status_reply *value)
{
    if (!fastfs_struct_is_compatible(
            (const void *)value, (uint32_t)sizeof(*value)) ||
        value->abi_version != FASTFS_CONTRACT_ABI_VERSION ||
        value->struct_size != sizeof(*value) ||
        value->status > FASTFS_STATUS_PROTOCOL ||
        !fastfs_manager_state_is_valid(value->manager_state) ||
        value->operation_state > FASTFS_MANAGER_OPERATION_FAILED ||
        value->reserved != 0 || value->reserved2 != 0 ||
        value->terminal_state > FASTFS_OPERATION_TERMINAL_STALE_EPOCH ||
        value->worker_observation >
            FASTFS_OPERATION_WORKER_IDENTITY_MISMATCH ||
        value->owner_disposition > FASTFS_OPERATION_OWNER_PIN_REQUIRED ||
        value->owner_released > 1 || value->claim_released > 1 ||
        !fastfs_runtime_id_is_valid(&value->mount_id) ||
        !fastfs_struct_is_compatible(
            (const fastfs_struct_header *)&value->request_key,
            (uint32_t)sizeof(value->request_key)) ||
        !fastfs_runtime_id_is_valid(&value->request_key.client_id) ||
        !fastfs_runtime_id_is_valid(&value->request_key.request_id)) {
        return 0;
    }
    if (value->status != FASTFS_STATUS_OK) {
        return value->operation_state == 0 &&
               value->journal_revision == 0 &&
               value->target_revision == 0 &&
               fastfs_runtime_id_is_zero(&value->request_key.client_id) &&
               fastfs_runtime_id_is_zero(&value->request_key.request_id) &&
               fastfs_runtime_id_is_zero(&value->mount_id);
    }
    return value->operation_state >= FASTFS_MANAGER_OPERATION_ACCEPTED &&
           value->journal_revision != 0 && value->target_revision != 0 &&
           fastfs_request_key_is_valid(&value->request_key) &&
           !fastfs_runtime_id_is_zero(&value->mount_id);
}

typedef struct fastfs_manager_mount_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t manager_state;
    uint32_t mount_state;
    /*
     * FA05-I02B-6B 定案：当前运行时尚无不可变 view/generation 对象（FA10），
     * OK 响应允许显式声明两者缺失（valid=0 且 ID 为零）；禁止伪造非零 ID。
     */
    uint32_t view_id_valid;
    uint32_t generation_id_valid;
    fastfs_request_key request_key;
    fastfs_mount_id mount_id;
    fastfs_view_id view_id;
    fastfs_generation_id generation_id;
} fastfs_manager_mount_reply;

static inline void fastfs_manager_mount_reply_init(
    fastfs_manager_mount_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    value->manager_state = FASTFS_MANAGER_STATE_READY;
    value->mount_state = FASTFS_MOUNT_STATE_CREATED;
    value->view_id_valid = 0;
    value->generation_id_valid = 0;
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    fastfs_runtime_id_init(&value->mount_id);
    fastfs_runtime_id_init(&value->view_id);
    fastfs_runtime_id_init(&value->generation_id);
}

static inline int fastfs_manager_mount_reply_is_valid(
    const fastfs_manager_mount_reply *value)
{
    if (!fastfs_struct_is_compatible(
            (const void *)value, (uint32_t)sizeof(*value)) ||
        value->status > FASTFS_STATUS_PROTOCOL ||
        !fastfs_manager_state_is_valid(value->manager_state) ||
        value->view_id_valid > 1 || value->generation_id_valid > 1 ||
        !fastfs_request_key_is_valid(&value->request_key) ||
        !fastfs_runtime_id_is_valid(&value->mount_id)) {
        return 0;
    }
    /* 标志与 ID 必须一致：valid=0 时 ID 必须为零，不得携带悬空值。 */
    if (value->view_id_valid != 0) {
        if (!fastfs_runtime_id_is_valid(&value->view_id) ||
            fastfs_runtime_id_is_zero(&value->view_id)) return 0;
    } else if (!fastfs_runtime_id_is_zero(&value->view_id)) {
        return 0;
    }
    if (value->generation_id_valid != 0) {
        if (!fastfs_runtime_id_is_valid(&value->generation_id) ||
            fastfs_runtime_id_is_zero(&value->generation_id)) return 0;
    } else if (!fastfs_runtime_id_is_zero(&value->generation_id)) {
        return 0;
    }
    if (value->status != FASTFS_STATUS_OK) return 1;
    return value->mount_state >= FASTFS_MOUNT_STATE_CREATED &&
           value->mount_state <= FASTFS_MOUNT_STATE_FAILED &&
           !fastfs_runtime_id_is_zero(&value->mount_id);
}

/*
 * FA05-I02B-6D 首轮只冻结 RUN wire。请求复用 FA02B 的固定宽度
 * ProcessRunRequest，但 Manager 额外限制文本 extent，并把 reserved
 * 明确纳入 admission；合法请求在当前能力为 0 时仍必须 fail-closed。
 */
static inline int fastfs_manager_run_request_is_valid(
    const fastfs_process_run_request *value,
    uint64_t payload_size)
{
    return fastfs_process_run_request_is_valid(value, payload_size) &&
           value->reserved == 0 &&
           value->executable_path.size <= FASTFS_MANAGER_RUN_MAX_PATH_BYTES &&
           value->working_directory.size <= FASTFS_MANAGER_RUN_MAX_PATH_BYTES &&
           value->argument_blob.size <= FASTFS_MANAGER_RUN_MAX_ARGUMENT_BYTES;
}

enum {
    FASTFS_MANAGER_RUN_STATE_STARTING = 1,
    FASTFS_MANAGER_RUN_STATE_RUNNING = 2,
    FASTFS_MANAGER_RUN_STATE_STOPPED = 3,
    FASTFS_MANAGER_RUN_STATE_FAILED = 4
};

typedef struct fastfs_manager_run_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t manager_state;
    uint32_t process_state;
    uint32_t reserved;
    fastfs_request_key request_key;
    fastfs_process_id process_id;
    uint32_t exit_code;
    uint32_t exit_code_valid;
} fastfs_manager_run_reply;

static inline void fastfs_manager_run_reply_init(
    fastfs_manager_run_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    value->manager_state = FASTFS_MANAGER_STATE_READY;
    value->process_state = FASTFS_MANAGER_RUN_STATE_STARTING;
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    fastfs_runtime_id_init(&value->process_id);
}

static inline int fastfs_manager_run_reply_is_valid(
    const fastfs_manager_run_reply *value)
{
    if (!fastfs_struct_is_compatible(
            (const void *)value, (uint32_t)sizeof(*value)) ||
        value->status > FASTFS_STATUS_PROTOCOL ||
        !fastfs_manager_state_is_valid(value->manager_state) ||
        value->process_state < FASTFS_MANAGER_RUN_STATE_STARTING ||
        value->process_state > FASTFS_MANAGER_RUN_STATE_FAILED ||
        value->reserved != 0 || value->exit_code_valid > 1 ||
        !fastfs_request_key_is_valid(&value->request_key) ||
        !fastfs_runtime_id_is_valid(&value->process_id)) {
        return 0;
    }
    if (value->status != FASTFS_STATUS_OK) {
        return fastfs_runtime_id_is_zero(&value->process_id) &&
               value->process_state == FASTFS_MANAGER_RUN_STATE_FAILED &&
               value->exit_code_valid == 0;
    }
    return !fastfs_runtime_id_is_zero(&value->process_id) &&
           value->process_state != FASTFS_MANAGER_RUN_STATE_FAILED &&
           (value->exit_code_valid == 0 ||
            value->process_state == FASTFS_MANAGER_RUN_STATE_STOPPED);
}

enum {
    FASTFS_MANAGER_MOUNT_OBSERVATION_UNTRUSTED = 1,
    FASTFS_MANAGER_MOUNT_OBSERVATION_RUNNING = 2,
    FASTFS_MANAGER_MOUNT_OBSERVATION_DEAD = 3,
    FASTFS_MANAGER_MOUNT_OBSERVATION_TERMINAL = 4,
    FASTFS_MANAGER_MOUNT_OBSERVATION_ORPHANED = 5
};

typedef struct fastfs_manager_mount_record {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t mount_state;
    uint32_t observation;
    uint32_t mount_id_valid;
    uint32_t worker_id_valid;
    uint32_t worker_state;
    uint32_t worker_phase;
    fastfs_status_t worker_status;
    uint32_t registration_valid;
    uint32_t process_id;
    uint32_t view_id_valid;
    uint32_t generation_id_valid;
    uint32_t reserved;
    fastfs_mount_id mount_id;
    fastfs_worker_id worker_id;
    fastfs_view_id view_id;
    fastfs_generation_id generation_id;
    uint64_t process_creation_time;
} fastfs_manager_mount_record;

static inline void fastfs_manager_mount_record_init(
    fastfs_manager_mount_record *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->mount_state = FASTFS_MOUNT_STATE_FAILED;
    value->observation = FASTFS_MANAGER_MOUNT_OBSERVATION_UNTRUSTED;
    value->worker_state = 8; /* FASTFS_WORKER_STATE_FAILED，保持 Manager ABI 解耦。 */
    value->worker_phase = 0;
    value->worker_status = FASTFS_STATUS_INTERNAL;
    fastfs_runtime_id_init(&value->mount_id);
    fastfs_runtime_id_init(&value->worker_id);
    fastfs_runtime_id_init(&value->view_id);
    fastfs_runtime_id_init(&value->generation_id);
}

static inline int fastfs_manager_mount_record_is_valid(
    const fastfs_manager_mount_record *value)
{
    if (!fastfs_struct_is_compatible(
            (const void *)value, (uint32_t)sizeof(*value)) ||
        value->mount_state < FASTFS_MOUNT_STATE_CREATED ||
        value->mount_state > FASTFS_MOUNT_STATE_FAILED ||
        value->observation < FASTFS_MANAGER_MOUNT_OBSERVATION_UNTRUSTED ||
        value->observation > FASTFS_MANAGER_MOUNT_OBSERVATION_ORPHANED ||
        value->mount_id_valid > 1 || value->worker_id_valid > 1 ||
        value->view_id_valid > 1 || value->generation_id_valid > 1 ||
        value->worker_status > FASTFS_STATUS_PROTOCOL ||
        value->reserved != 0 || value->worker_state < 1 ||
        value->worker_state > 8 || value->worker_phase > 5) return 0;
    if (value->mount_id_valid != 0) {
        if (!fastfs_runtime_id_is_valid(&value->mount_id) ||
            fastfs_runtime_id_is_zero(&value->mount_id)) return 0;
    } else if (!fastfs_runtime_id_is_zero(&value->mount_id)) {
        return 0;
    }
    if (value->worker_id_valid != 0) {
        if (!fastfs_runtime_id_is_valid(&value->worker_id) ||
            fastfs_runtime_id_is_zero(&value->worker_id)) return 0;
    } else if (!fastfs_runtime_id_is_zero(&value->worker_id)) {
        return 0;
    }
    if (value->view_id_valid != 0) {
        if (!fastfs_runtime_id_is_valid(&value->view_id) ||
            fastfs_runtime_id_is_zero(&value->view_id)) return 0;
    } else if (!fastfs_runtime_id_is_zero(&value->view_id)) {
        return 0;
    }
    if (value->generation_id_valid != 0) {
        if (!fastfs_runtime_id_is_valid(&value->generation_id) ||
            fastfs_runtime_id_is_zero(&value->generation_id)) return 0;
    } else if (!fastfs_runtime_id_is_zero(&value->generation_id)) {
        return 0;
    }
    return 1;
}

typedef struct fastfs_manager_mount_status_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t manager_state;
    uint32_t reserved;
    uint32_t reserved2;
    fastfs_request_key request_key;
    fastfs_manager_mount_record record;
} fastfs_manager_mount_status_reply;

static inline void fastfs_manager_mount_status_reply_init(
    fastfs_manager_mount_status_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    value->manager_state = FASTFS_MANAGER_STATE_READY;
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    fastfs_manager_mount_record_init(&value->record);
}

static inline int fastfs_manager_mount_status_reply_is_valid(
    const fastfs_manager_mount_status_reply *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           value->status <= FASTFS_STATUS_PROTOCOL &&
           fastfs_manager_state_is_valid(value->manager_state) &&
           value->reserved == 0 && value->reserved2 == 0 &&
           fastfs_request_key_is_valid(&value->request_key) &&
           fastfs_manager_mount_record_is_valid(&value->record);
}

typedef struct fastfs_manager_mount_list_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t manager_state;
    uint32_t record_count;
    uint32_t reserved;
} fastfs_manager_mount_list_reply;

static inline void fastfs_manager_mount_list_reply_init(
    fastfs_manager_mount_list_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    value->manager_state = FASTFS_MANAGER_STATE_READY;
}

static inline int fastfs_manager_mount_list_reply_is_valid(
    const fastfs_manager_mount_list_reply *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           value->status <= FASTFS_STATUS_PROTOCOL &&
           fastfs_manager_state_is_valid(value->manager_state) &&
           value->record_count <= FASTFS_MANAGER_MAX_MOUNTS &&
           value->reserved == 0;
}

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* FASTFS_MANAGER_PROTOCOL_H */
