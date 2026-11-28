/**
 * @file fastfs_runtime_contract.h
 *
 * FastFS FA02B Runtime / Resource / Process Plane contract v1。
 *
 * 本文件只冻结数据模型和边界校验，不实现 Service、Manager、Worker、IPC server/client、
 * CAS、共享 decoder 或 Inject 快速路径。所有可写入 IPC payload 的结构都使用固定宽度字段；
 * 字符串通过相对 payload 起点的 offset/size 表示，不能把进程指针直接放进 wire frame。
 *
 * 语义约束：
 *   - request_id 只在 client_id 作用域内幂等；不同 client_id 的相同 request_id 不冲突；
 *   - ContentId 是逻辑内容身份，ObjectDigest 是实际对象字节摘要，二者不能互换；
 *   - ID 是随机/密码学生成的 opaque 值，不能由 path、PID 或时间戳直接拼接冒充；
 *   - reservation、pin、unpin 和 release 的重复请求必须由上层按 request key 幂等处理；
 *   - section descriptor 只描述可验证的 extent，Windows HANDLE 复制属于 platform adapter；
 *   - Direct Process View 可以被协议描述，但当前运行时未实现时必须返回 UNSUPPORTED。
 */

#ifndef FASTFS_RUNTIME_CONTRACT_H
#define FASTFS_RUNTIME_CONTRACT_H

#include "fastfs_contract.h"

#ifdef __cplusplus
extern "C" {
#endif

#define FASTFS_RUNTIME_SCHEMA_VERSION UINT32_C(1)
#define FASTFS_IPC_FRAME_MAGIC UINT32_C(0x46534652) /* "FSFR" */
#define FASTFS_IPC_MAX_PAYLOAD_DEFAULT UINT64_C(16) * UINT64_C(1024) * UINT64_C(1024)

/* ------------------------------------------------------------------ */
/*  固定宽度 ID、幂等键和摘要                                         */
/* ------------------------------------------------------------------ */

typedef struct fastfs_runtime_id {
    uint32_t struct_size;
    uint32_t abi_version;
    uint8_t bytes[16];
} fastfs_runtime_id;

/* 这些 typedef 保留语义名称；调用方不得把不同域的 ID 当作同一字段复用。 */
typedef fastfs_runtime_id fastfs_client_id;
typedef fastfs_runtime_id fastfs_service_id;
typedef fastfs_runtime_id fastfs_manager_id;
typedef fastfs_runtime_id fastfs_worker_id;
typedef fastfs_runtime_id fastfs_process_id;
typedef fastfs_runtime_id fastfs_request_id;
typedef fastfs_runtime_id fastfs_mount_id;
typedef fastfs_runtime_id fastfs_view_id;
typedef fastfs_runtime_id fastfs_object_id;
typedef fastfs_runtime_id fastfs_budget_id;
typedef fastfs_runtime_id fastfs_snapshot_id;
typedef fastfs_runtime_id fastfs_generation_id;
typedef fastfs_runtime_id fastfs_reservation_id;
typedef fastfs_runtime_id fastfs_participant_id;
typedef fastfs_runtime_id fastfs_content_id;

static inline void fastfs_runtime_id_init(fastfs_runtime_id *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
}

static inline int fastfs_runtime_id_is_valid(const fastfs_runtime_id *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value));
}

static inline int fastfs_runtime_id_is_zero(const fastfs_runtime_id *value)
{
    size_t i;
    if (!fastfs_runtime_id_is_valid(value)) return 1;
    for (i = 0; i < sizeof(value->bytes); ++i) {
        if (value->bytes[i] != 0) return 0;
    }
    return 1;
}

static inline int fastfs_runtime_id_equal(const fastfs_runtime_id *left,
                                          const fastfs_runtime_id *right)
{
    return fastfs_runtime_id_is_valid(left) &&
           fastfs_runtime_id_is_valid(right) &&
           memcmp(left->bytes, right->bytes, sizeof(left->bytes)) == 0;
}

typedef struct fastfs_request_key {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_client_id client_id;
    fastfs_request_id request_id;
} fastfs_request_key;

static inline int fastfs_request_key_is_valid(const fastfs_request_key *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_runtime_id_is_valid(&value->client_id) &&
           fastfs_runtime_id_is_valid(&value->request_id) &&
           !fastfs_runtime_id_is_zero(&value->client_id) &&
           !fastfs_runtime_id_is_zero(&value->request_id);
}

static inline int fastfs_request_key_equal(const fastfs_request_key *left,
                                           const fastfs_request_key *right)
{
    return fastfs_request_key_is_valid(left) &&
           fastfs_request_key_is_valid(right) &&
           fastfs_runtime_id_equal(&left->client_id, &right->client_id) &&
           fastfs_runtime_id_equal(&left->request_id, &right->request_id);
}

enum {
    FASTFS_DIGEST_NONE = 0,
    FASTFS_DIGEST_SHA256 = 1,
    FASTFS_DIGEST_BLAKE3_256 = 2
};

typedef struct fastfs_object_digest {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t algorithm;
    uint32_t length;
    uint8_t bytes[64];
} fastfs_object_digest;

static inline int fastfs_object_digest_is_valid(
    const fastfs_object_digest *value)
{
    if (!fastfs_struct_is_compatible(
            (const fastfs_struct_header *)value,
            (uint32_t)sizeof(*value))) {
        return 0;
    }
    if (value->algorithm == FASTFS_DIGEST_SHA256 ||
        value->algorithm == FASTFS_DIGEST_BLAKE3_256) {
        return value->length == 32;
    }
    return 0;
}

/* BuildKey 是构建请求的稳定键；它不是路径 hash，也不是 ObjectDigest 的别名。 */
typedef struct fastfs_build_key {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_object_digest source_digest;
    uint32_t source_kind;
    uint32_t decoder_schema;
    uint64_t logical_size;
} fastfs_build_key;

static inline int fastfs_build_key_is_valid(const fastfs_build_key *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_object_digest_is_valid(&value->source_digest) &&
           value->source_kind != 0 &&
           value->decoder_schema != 0;
}

/* ------------------------------------------------------------------ */
/*  bounded payload extent 和 wire string                              */
/* ------------------------------------------------------------------ */

typedef struct fastfs_wire_span {
    uint32_t struct_size;
    uint32_t abi_version;
    uint64_t offset;
    uint64_t size;
} fastfs_wire_span;

static inline void fastfs_wire_span_init(fastfs_wire_span *value,
                                         uint64_t offset,
                                         uint64_t size)
{
    if (value == NULL) return;
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->offset = offset;
    value->size = size;
}

static inline int fastfs_checked_extent(uint64_t extent_size,
                                        uint64_t offset,
                                        uint64_t size)
{
    return offset <= extent_size && size <= extent_size - offset;
}

static inline int fastfs_wire_span_is_valid(const fastfs_wire_span *value,
                                            uint64_t payload_size)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_checked_extent(payload_size, value->offset, value->size);
}

static inline const uint8_t *fastfs_wire_span_data(
    const uint8_t *payload,
    uint64_t payload_size,
    const fastfs_wire_span *value)
{
    if (payload == NULL || value == NULL || value->offset > SIZE_MAX ||
        !fastfs_wire_span_is_valid(value, payload_size)) {
        return NULL;
    }
    return payload + (size_t)value->offset;
}

/* ------------------------------------------------------------------ */
/*  能力协商和 bounded IPC frame                                      */
/* ------------------------------------------------------------------ */

typedef uint64_t fastfs_runtime_capabilities_t;

enum {
    FASTFS_RUNTIME_CAP_MOUNT_PLAN = UINT64_C(1) << 0,
    FASTFS_RUNTIME_CAP_PROCESS_PLAN = UINT64_C(1) << 1,
    FASTFS_RUNTIME_CAP_OBJECT_DESCRIPTOR = UINT64_C(1) << 2,
    FASTFS_RUNTIME_CAP_BUDGET_RESERVATION = UINT64_C(1) << 3,
    FASTFS_RUNTIME_CAP_SECTION_DESCRIPTOR = UINT64_C(1) << 4,
    FASTFS_RUNTIME_CAP_PRESSURE_TRIM = UINT64_C(1) << 5,
    FASTFS_RUNTIME_CAP_MOUNTED_BYPASS = UINT64_C(1) << 6,
    FASTFS_RUNTIME_CAP_DIRECT_PROCESS_VIEW = UINT64_C(1) << 7,
    /* Explicit Service-brokered immutable shared lower; no path fallback. */
    FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION = UINT64_C(1) << 8
};

typedef struct fastfs_capability_offer {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_runtime_capabilities_t supported;
    fastfs_runtime_capabilities_t required;
} fastfs_capability_offer;

static inline int fastfs_capabilities_satisfy(
    fastfs_runtime_capabilities_t supported,
    fastfs_runtime_capabilities_t required,
    fastfs_runtime_capabilities_t *missing)
{
    const fastfs_runtime_capabilities_t unsupported = required & ~supported;
    if (missing != NULL) *missing = unsupported;
    return unsupported == 0;
}

static inline int fastfs_capability_offer_is_compatible(
    const fastfs_capability_offer *local,
    const fastfs_capability_offer *peer,
    fastfs_runtime_capabilities_t *missing)
{
    fastfs_runtime_capabilities_t missing_local = 0;
    fastfs_runtime_capabilities_t missing_peer = 0;
    if (!fastfs_struct_is_compatible(
            (const fastfs_struct_header *)local,
            (uint32_t)sizeof(*local)) ||
        !fastfs_struct_is_compatible(
            (const fastfs_struct_header *)peer,
            (uint32_t)sizeof(*peer))) {
        if (missing != NULL) *missing = UINT64_MAX;
        return 0;
    }
    missing_local = local->required & ~peer->supported;
    missing_peer = peer->required & ~local->supported;
    if (missing != NULL) *missing = missing_local | missing_peer;
    return (missing_local | missing_peer) == 0;
}

enum {
    FASTFS_IPC_MESSAGE_HELLO = 1,
    FASTFS_IPC_MESSAGE_HELLO_REPLY = 2,
    FASTFS_IPC_MESSAGE_MOUNT_REQUEST = 10,
    FASTFS_IPC_MESSAGE_MOUNT_REPLY = 11,
    FASTFS_IPC_MESSAGE_PROCESS_RUN_REQUEST = 12,
    FASTFS_IPC_MESSAGE_PROCESS_RUN_REPLY = 13,
    FASTFS_IPC_MESSAGE_BUDGET_RESERVE = 20,
    FASTFS_IPC_MESSAGE_BUDGET_REPLY = 21,
    FASTFS_IPC_MESSAGE_PRESSURE = 22,
    FASTFS_IPC_MESSAGE_ERROR = 255
};

enum {
    FASTFS_IPC_FRAME_FLAG_REQUEST = UINT32_C(1) << 0,
    FASTFS_IPC_FRAME_FLAG_RESPONSE = UINT32_C(1) << 1,
    FASTFS_IPC_FRAME_FLAG_ERROR = UINT32_C(1) << 2,
    FASTFS_IPC_FRAME_FLAG_MORE = UINT32_C(1) << 3
};

typedef struct fastfs_ipc_frame_header {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t magic;
    uint32_t message_type;
    uint32_t flags;
    uint32_t header_size;
    uint64_t payload_size;
    fastfs_request_id request_id;
} fastfs_ipc_frame_header;

static inline void fastfs_ipc_frame_header_init(
    fastfs_ipc_frame_header *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->magic = FASTFS_IPC_FRAME_MAGIC;
    value->header_size = (uint32_t)sizeof(*value);
    value->request_id.struct_size = (uint32_t)sizeof(value->request_id);
    value->request_id.abi_version = FASTFS_CONTRACT_ABI_VERSION;
}

static inline int fastfs_ipc_frame_is_valid(
    const fastfs_ipc_frame_header *value,
    uint64_t available_bytes,
    uint64_t max_payload)
{
    uint64_t total_size = 0;
    /* 在读取 struct_size/abi_version 前，先确认当前固定头实际可读。 */
    if (value == NULL || available_bytes < sizeof(*value)) return 0;
    if (!fastfs_struct_is_compatible(
            (const fastfs_struct_header *)value,
            (uint32_t)sizeof(*value))) {
        return 0;
    }
    if (value->magic != FASTFS_IPC_FRAME_MAGIC ||
        value->header_size < sizeof(*value) ||
        value->header_size > available_bytes ||
        value->payload_size > max_payload ||
        !fastfs_runtime_id_is_valid(&value->request_id)) {
        return 0;
    }
    if (value->header_size > UINT64_MAX - value->payload_size) return 0;
    total_size = (uint64_t)value->header_size + value->payload_size;
    return total_size <= available_bytes;
}

static inline int fastfs_ipc_frame_total_size(
    const fastfs_ipc_frame_header *value,
    uint64_t *out_total_size)
{
    if (out_total_size != NULL) *out_total_size = 0;
    if (!fastfs_struct_is_compatible(
            (const fastfs_struct_header *)value,
            (uint32_t)sizeof(*value)) ||
        value->header_size < sizeof(*value) ||
        value->header_size > UINT64_MAX - value->payload_size) {
        return 0;
    }
    if (out_total_size != NULL) {
        *out_total_size = (uint64_t)value->header_size + value->payload_size;
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/*  Runtime 状态、挂载和进程暴露计划                                  */
/* ------------------------------------------------------------------ */

enum {
    FASTFS_RUNTIME_STATE_STARTING = 1,
    FASTFS_RUNTIME_STATE_READY = 2,
    FASTFS_RUNTIME_STATE_DRAINING = 3,
    FASTFS_RUNTIME_STATE_STOPPED = 4,
    FASTFS_RUNTIME_STATE_FAILED = 5
};

enum {
    FASTFS_MOUNT_STATE_CREATED = 1,
    FASTFS_MOUNT_STATE_STARTING = 2,
    FASTFS_MOUNT_STATE_READY = 3,
    FASTFS_MOUNT_STATE_DRAINING = 4,
    FASTFS_MOUNT_STATE_STOPPED = 5,
    FASTFS_MOUNT_STATE_FAILED = 6
};

enum {
    FASTFS_FRONTEND_AUTO = 0,
    FASTFS_FRONTEND_PROJFS = 1,
    FASTFS_FRONTEND_WINFSP = 2,
    FASTFS_FRONTEND_DOKAN = 3,
    FASTFS_FRONTEND_FUSE3 = 4,
    FASTFS_FRONTEND_MACOS = 5
};

enum {
    FASTFS_MOUNT_FLAG_READ_ONLY = UINT64_C(1) << 0,
    FASTFS_MOUNT_FLAG_COPY_ON_WRITE = UINT64_C(1) << 1,
    FASTFS_MOUNT_FLAG_ALLOW_REPARSE_LOWER = UINT64_C(1) << 2,
    /* Explicit immutable Base import + Service-pinned readonly section. */
    FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION = UINT64_C(1) << 3,
    /*
     * FA10 第 2 票：per-mount reparse 策略覆盖。用 2 bit 编码 4 个取值：
     *   0 = 未指定（用机器级 ProgramData 默认）
     *   1 = fail  2 = warn  3 = ignore
     * 旧记录（.fmo/.fplan）里这两位恒为 0，天然表示"用机器级默认"，
     * 因此不需要升 definition/plan schema 版本。
     * machine-shared / SHARED_BASE_SECTION 路径不接受该覆盖，仍按 fail 处理。
     */
    FASTFS_MOUNT_FLAG_REPARSE_POLICY_SHIFT = 4,
    FASTFS_MOUNT_FLAG_REPARSE_POLICY_MASK = UINT64_C(3) << 4,
    FASTFS_MOUNT_FLAG_REPARSE_POLICY_FAIL = UINT64_C(1) << 4,
    FASTFS_MOUNT_FLAG_REPARSE_POLICY_WARN = UINT64_C(2) << 4,
    FASTFS_MOUNT_FLAG_REPARSE_POLICY_IGNORE = UINT64_C(3) << 4
};

/* per-mount reparse 策略覆盖的取值（0 = 未指定）。 */
static inline uint32_t fastfs_mount_flags_reparse_policy(uint64_t flags)
{
    return (uint32_t)((flags & FASTFS_MOUNT_FLAG_REPARSE_POLICY_MASK) >>
                      FASTFS_MOUNT_FLAG_REPARSE_POLICY_SHIFT);
}

enum {
    FASTFS_EXPOSURE_NORMAL_MOUNT = 1,
    FASTFS_EXPOSURE_MOUNTED_BYPASS = 2,
    FASTFS_EXPOSURE_DIRECT_PROCESS_VIEW = 3
};

enum {
    FASTFS_EXPOSURE_FLAG_READ_ONLY = UINT64_C(1) << 0,
    FASTFS_EXPOSURE_FLAG_COPY_ON_WRITE = UINT64_C(1) << 1,
    FASTFS_EXPOSURE_FLAG_FAIL_CLOSED = UINT64_C(1) << 2
};

typedef struct fastfs_mount_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_request_key request_key;
    fastfs_wire_span source;
    fastfs_wire_span mount_point;
    fastfs_wire_span upper_path;
    uint32_t frontend;
    uint32_t reserved;
    uint64_t flags;
    uint64_t requested_budget_bytes;
} fastfs_mount_request;

static inline int fastfs_frontend_is_valid_for_request(uint32_t frontend)
{
    return frontend <= FASTFS_FRONTEND_MACOS;
}

static inline int fastfs_mount_request_is_valid(
    const fastfs_mount_request *value,
    uint64_t payload_size)
{
    const uint64_t known_flags = FASTFS_MOUNT_FLAG_READ_ONLY |
                                 FASTFS_MOUNT_FLAG_COPY_ON_WRITE |
                                 FASTFS_MOUNT_FLAG_ALLOW_REPARSE_LOWER |
                                 FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION |
                                 FASTFS_MOUNT_FLAG_REPARSE_POLICY_MASK;
    if (!fastfs_struct_is_compatible(
            (const fastfs_struct_header *)value,
            (uint32_t)sizeof(*value)) ||
        !fastfs_request_key_is_valid(&value->request_key) ||
        !fastfs_wire_span_is_valid(&value->source, payload_size) ||
        !fastfs_wire_span_is_valid(&value->mount_point, payload_size) ||
        !fastfs_wire_span_is_valid(&value->upper_path, payload_size) ||
        (value->source.size == 0 &&
         (value->flags & FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION) == 0) ||
        value->mount_point.size == 0 ||
        !fastfs_frontend_is_valid_for_request(value->frontend) ||
        (value->flags & ~known_flags) != 0 ||
        ((value->flags & FASTFS_MOUNT_FLAG_READ_ONLY) != 0 &&
         (value->flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) != 0)) {
        return 0;
    }
    if ((value->flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) != 0 &&
        value->upper_path.size == 0) {
        return 0;
    }
    if ((value->flags & FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION) != 0 &&
        ((value->flags & FASTFS_MOUNT_FLAG_READ_ONLY) == 0 ||
         (value->flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) != 0 ||
         value->upper_path.size != 0 ||
         value->frontend != FASTFS_FRONTEND_PROJFS)) {
        return 0;
    }
    return 1;
}

typedef struct fastfs_exposure_plan {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_mount_id mount_id;
    fastfs_view_id view_id;
    fastfs_generation_id generation_id;
    uint32_t mode;
    uint32_t frontend;
    uint64_t flags;
    fastfs_runtime_capabilities_t required_capabilities;
} fastfs_exposure_plan;

static inline int fastfs_exposure_plan_is_valid(
    const fastfs_exposure_plan *value)
{
    const uint64_t known_flags = FASTFS_EXPOSURE_FLAG_READ_ONLY |
                                 FASTFS_EXPOSURE_FLAG_COPY_ON_WRITE |
                                 FASTFS_EXPOSURE_FLAG_FAIL_CLOSED;
    const int direct = value != NULL &&
                       value->mode == FASTFS_EXPOSURE_DIRECT_PROCESS_VIEW;
    if (!fastfs_struct_is_compatible(
            (const fastfs_struct_header *)value,
            (uint32_t)sizeof(*value)) ||
        !fastfs_runtime_id_is_valid(&value->mount_id) ||
        !fastfs_runtime_id_is_valid(&value->view_id) ||
        !fastfs_runtime_id_is_valid(&value->generation_id) ||
        fastfs_runtime_id_is_zero(&value->view_id) ||
        fastfs_runtime_id_is_zero(&value->generation_id) ||
        (value->flags & ~known_flags) != 0 ||
        value->mode < FASTFS_EXPOSURE_NORMAL_MOUNT ||
        value->mode > FASTFS_EXPOSURE_DIRECT_PROCESS_VIEW) {
        return 0;
    }
    if (direct) {
        return value->frontend == FASTFS_FRONTEND_AUTO &&
               fastfs_runtime_id_is_zero(&value->mount_id) &&
               (value->flags & FASTFS_EXPOSURE_FLAG_READ_ONLY) != 0 &&
               (value->flags & FASTFS_EXPOSURE_FLAG_COPY_ON_WRITE) == 0 &&
               (value->flags & FASTFS_EXPOSURE_FLAG_FAIL_CLOSED) != 0;
    }
    return value->frontend >= FASTFS_FRONTEND_PROJFS &&
           value->frontend <= FASTFS_FRONTEND_MACOS &&
           !fastfs_runtime_id_is_zero(&value->mount_id) &&
           ((value->flags & FASTFS_EXPOSURE_FLAG_COPY_ON_WRITE) == 0 ||
            (value->flags & FASTFS_EXPOSURE_FLAG_READ_ONLY) == 0);
}

enum {
    FASTFS_PROCESS_FLAG_READ_ONLY = UINT64_C(1) << 0,
    FASTFS_PROCESS_FLAG_WAIT_FOR_EXIT = UINT64_C(1) << 1,
    FASTFS_PROCESS_FLAG_NO_FALLBACK = UINT64_C(1) << 2
};

typedef struct fastfs_process_run_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_request_key request_key;
    fastfs_mount_id mount_id;
    fastfs_view_id view_id;
    fastfs_generation_id generation_id;
    fastfs_wire_span executable_path;
    fastfs_wire_span working_directory;
    fastfs_wire_span argument_blob;
    uint32_t exposure_mode;
    uint32_t reserved;
    uint64_t flags;
    fastfs_runtime_capabilities_t required_capabilities;
} fastfs_process_run_request;

static inline int fastfs_process_run_request_is_valid(
    const fastfs_process_run_request *value,
    uint64_t payload_size)
{
    const uint64_t known_flags = FASTFS_PROCESS_FLAG_READ_ONLY |
                                 FASTFS_PROCESS_FLAG_WAIT_FOR_EXIT |
                                 FASTFS_PROCESS_FLAG_NO_FALLBACK;
    if (!fastfs_struct_is_compatible(
            (const fastfs_struct_header *)value,
            (uint32_t)sizeof(*value)) ||
        !fastfs_request_key_is_valid(&value->request_key) ||
        !fastfs_runtime_id_is_valid(&value->mount_id) ||
        !fastfs_runtime_id_is_valid(&value->view_id) ||
        !fastfs_runtime_id_is_valid(&value->generation_id) ||
        fastfs_runtime_id_is_zero(&value->view_id) ||
        fastfs_runtime_id_is_zero(&value->generation_id) ||
        !fastfs_wire_span_is_valid(&value->executable_path, payload_size) ||
        !fastfs_wire_span_is_valid(&value->working_directory, payload_size) ||
        !fastfs_wire_span_is_valid(&value->argument_blob, payload_size) ||
        value->executable_path.size == 0 ||
        (value->flags & ~known_flags) != 0 ||
        value->exposure_mode < FASTFS_EXPOSURE_NORMAL_MOUNT ||
        value->exposure_mode > FASTFS_EXPOSURE_DIRECT_PROCESS_VIEW) {
        return 0;
    }
    if (value->exposure_mode == FASTFS_EXPOSURE_DIRECT_PROCESS_VIEW) {
        return fastfs_runtime_id_is_zero(&value->mount_id) &&
               (value->flags & FASTFS_PROCESS_FLAG_READ_ONLY) != 0 &&
               (value->flags & FASTFS_PROCESS_FLAG_NO_FALLBACK) != 0;
    }
    return !fastfs_runtime_id_is_zero(&value->mount_id);
}

/* ------------------------------------------------------------------ */
/*  Object、Snapshot、section 和 generation 描述                       */
/* ------------------------------------------------------------------ */

enum {
    FASTFS_OBJECT_DOMAIN_RAW_FILE = 1,
    FASTFS_OBJECT_DOMAIN_DECODED_FILE = 2,
    FASTFS_OBJECT_DOMAIN_DECODED_BLOCK = 3,
    FASTFS_OBJECT_DOMAIN_SNAPSHOT = 4,
    FASTFS_OBJECT_DOMAIN_INDEX = 5
};

enum {
    FASTFS_OBJECT_FLAG_IMMUTABLE = UINT64_C(1) << 0,
    FASTFS_OBJECT_FLAG_VERIFIED = UINT64_C(1) << 1,
    FASTFS_OBJECT_FLAG_PINNED = UINT64_C(1) << 2
};

typedef struct fastfs_object_descriptor {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_object_digest object_digest;
    fastfs_content_id content_id;
    fastfs_generation_id generation_id;
    uint32_t domain;
    uint32_t section_count;
    uint64_t logical_size;
    uint64_t stored_size;
    uint64_t flags;
} fastfs_object_descriptor;

static inline int fastfs_object_descriptor_is_valid(
    const fastfs_object_descriptor *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_object_digest_is_valid(&value->object_digest) &&
           fastfs_runtime_id_is_valid(&value->content_id) &&
           fastfs_runtime_id_is_valid(&value->generation_id) &&
           !fastfs_runtime_id_is_zero(&value->content_id) &&
           !fastfs_runtime_id_is_zero(&value->generation_id) &&
           value->domain >= FASTFS_OBJECT_DOMAIN_RAW_FILE &&
           value->domain <= FASTFS_OBJECT_DOMAIN_INDEX &&
           (value->flags & ~((uint64_t)FASTFS_OBJECT_FLAG_IMMUTABLE |
                             (uint64_t)FASTFS_OBJECT_FLAG_VERIFIED |
                             (uint64_t)FASTFS_OBJECT_FLAG_PINNED)) == 0;
}

typedef struct fastfs_snapshot_descriptor {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_snapshot_id snapshot_id;
    fastfs_generation_id base_generation_id;
    fastfs_snapshot_id parent_snapshot_id;
    fastfs_object_digest manifest_digest;
    uint64_t flags;
} fastfs_snapshot_descriptor;

static inline int fastfs_snapshot_descriptor_is_valid(
    const fastfs_snapshot_descriptor *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_runtime_id_is_valid(&value->snapshot_id) &&
           fastfs_runtime_id_is_valid(&value->base_generation_id) &&
           fastfs_runtime_id_is_valid(&value->parent_snapshot_id) &&
           fastfs_object_digest_is_valid(&value->manifest_digest) &&
           !fastfs_runtime_id_is_zero(&value->snapshot_id) &&
           !fastfs_runtime_id_is_zero(&value->base_generation_id);
}

enum {
    FASTFS_SECTION_PROTECTION_READ = UINT32_C(1) << 0,
    FASTFS_SECTION_PROTECTION_WRITE = UINT32_C(1) << 1,
    FASTFS_SECTION_PROTECTION_EXECUTE = UINT32_C(1) << 2
};

enum {
    FASTFS_SECTION_FLAG_FILE_BACKED = UINT32_C(1) << 0,
    FASTFS_SECTION_FLAG_COPY_ON_WRITE = UINT32_C(1) << 1,
    FASTFS_SECTION_FLAG_READ_ONLY = UINT32_C(1) << 2
};

typedef struct fastfs_section_descriptor {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_object_id object_id;
    uint64_t file_offset;
    uint64_t logical_size;
    uint64_t mapped_size;
    uint32_t protection;
    uint32_t flags;
} fastfs_section_descriptor;

static inline int fastfs_section_descriptor_is_valid(
    const fastfs_section_descriptor *value)
{
    const uint32_t known_protection = FASTFS_SECTION_PROTECTION_READ |
                                      FASTFS_SECTION_PROTECTION_WRITE |
                                      FASTFS_SECTION_PROTECTION_EXECUTE;
    const uint32_t known_flags = FASTFS_SECTION_FLAG_FILE_BACKED |
                                 FASTFS_SECTION_FLAG_COPY_ON_WRITE |
                                 FASTFS_SECTION_FLAG_READ_ONLY;
    if (!fastfs_struct_is_compatible(
            (const fastfs_struct_header *)value,
            (uint32_t)sizeof(*value)) ||
        !fastfs_runtime_id_is_valid(&value->object_id) ||
        fastfs_runtime_id_is_zero(&value->object_id) ||
        !fastfs_checked_extent(value->mapped_size, 0, value->logical_size) ||
        (value->protection & ~known_protection) != 0 ||
        (value->flags & ~known_flags) != 0 ||
        ((value->flags & FASTFS_SECTION_FLAG_READ_ONLY) != 0 &&
         (value->protection & FASTFS_SECTION_PROTECTION_WRITE) != 0)) {
        return 0;
    }
    return fastfs_checked_extent(UINT64_MAX,
                                 value->file_offset,
                                 value->logical_size);
}

/* ------------------------------------------------------------------ */
/*  Reservation、usage、pressure、pin/unpin                            */
/* ------------------------------------------------------------------ */

enum {
    FASTFS_BUDGET_CATEGORY_DECODER = 1,
    FASTFS_BUDGET_CATEGORY_INDEX = 2,
    FASTFS_BUDGET_CATEGORY_OBJECT = 3,
    FASTFS_BUDGET_CATEGORY_SECTION = 4,
    FASTFS_BUDGET_CATEGORY_TRANSIENT = 5
};

enum {
    FASTFS_RESERVATION_PENDING = 1,
    FASTFS_RESERVATION_GRANTED = 2,
    FASTFS_RESERVATION_COMMITTED = 3,
    FASTFS_RESERVATION_ABORTED = 4,
    FASTFS_RESERVATION_RELEASED = 5,
    FASTFS_RESERVATION_EXPIRED = 6
};

typedef struct fastfs_budget_reservation {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_request_key request_key;
    fastfs_reservation_id reservation_id;
    fastfs_participant_id participant_id;
    fastfs_build_key build_key;
    uint32_t category;
    uint32_t state;
    uint64_t requested_bytes;
    uint64_t granted_bytes;
    uint64_t committed_bytes;
    uint64_t lease_deadline_unix_ms;
} fastfs_budget_reservation;

static inline int fastfs_budget_reservation_is_valid(
    const fastfs_budget_reservation *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_request_key_is_valid(&value->request_key) &&
           fastfs_runtime_id_is_valid(&value->reservation_id) &&
           fastfs_runtime_id_is_valid(&value->participant_id) &&
           fastfs_build_key_is_valid(&value->build_key) &&
           !fastfs_runtime_id_is_zero(&value->reservation_id) &&
           !fastfs_runtime_id_is_zero(&value->participant_id) &&
           value->category >= FASTFS_BUDGET_CATEGORY_DECODER &&
           value->category <= FASTFS_BUDGET_CATEGORY_TRANSIENT &&
           value->state >= FASTFS_RESERVATION_PENDING &&
           value->state <= FASTFS_RESERVATION_EXPIRED &&
           value->granted_bytes <= value->requested_bytes &&
           value->committed_bytes <= value->granted_bytes;
}

typedef struct fastfs_participant_usage {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_participant_id participant_id;
    uint32_t category;
    uint32_t reserved;
    uint64_t reserved_bytes;
    uint64_t committed_bytes;
    uint64_t pinned_bytes;
} fastfs_participant_usage;

static inline int fastfs_participant_usage_is_valid(
    const fastfs_participant_usage *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_runtime_id_is_valid(&value->participant_id) &&
           !fastfs_runtime_id_is_zero(&value->participant_id) &&
           value->category >= FASTFS_BUDGET_CATEGORY_DECODER &&
           value->category <= FASTFS_BUDGET_CATEGORY_TRANSIENT &&
           value->committed_bytes <= value->reserved_bytes &&
           value->pinned_bytes <= value->committed_bytes;
}

enum {
    FASTFS_PRESSURE_NORMAL = 1,
    FASTFS_PRESSURE_ELEVATED = 2,
    FASTFS_PRESSURE_CRITICAL = 3
};

typedef struct fastfs_pressure_notice {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t level;
    uint32_t reserved;
    uint64_t target_free_bytes;
    uint64_t deadline_unix_ms;
    uint64_t reason_code;
} fastfs_pressure_notice;

static inline int fastfs_pressure_notice_is_valid(
    const fastfs_pressure_notice *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->level >= FASTFS_PRESSURE_NORMAL &&
           value->level <= FASTFS_PRESSURE_CRITICAL;
}

enum {
    FASTFS_PIN_OPERATION_PIN = 1,
    FASTFS_PIN_OPERATION_UNPIN = 2
};

typedef struct fastfs_pin_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_request_key request_key;
    fastfs_object_digest object_digest;
    fastfs_participant_id holder_id;
    fastfs_generation_id generation_id;
    uint32_t operation;
    uint32_t reserved;
} fastfs_pin_request;

static inline int fastfs_pin_request_is_valid(const fastfs_pin_request *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_request_key_is_valid(&value->request_key) &&
           fastfs_object_digest_is_valid(&value->object_digest) &&
           fastfs_runtime_id_is_valid(&value->holder_id) &&
           fastfs_runtime_id_is_valid(&value->generation_id) &&
           !fastfs_runtime_id_is_zero(&value->holder_id) &&
           !fastfs_runtime_id_is_zero(&value->generation_id) &&
           (value->operation == FASTFS_PIN_OPERATION_PIN ||
            value->operation == FASTFS_PIN_OPERATION_UNPIN);
}

/* ------------------------------------------------------------------ */
/*  逐 operation 终态编码（FA06.11 §6.2 终态投影合同）               */
/* ------------------------------------------------------------------ */

/*
 * Service 与 Manager 共享同一份终态编码：Service 侧按 durable 事实投影，
 * Manager 侧按同一编码读回。UNKNOWN 表示投影不可得或不适用，不能当作
 * "终态已确认"。
 */
enum {
    FASTFS_OPERATION_TERMINAL_UNKNOWN = 0,
    FASTFS_OPERATION_TERMINAL_PENDING = 1,
    FASTFS_OPERATION_TERMINAL_READY = 2,
    FASTFS_OPERATION_TERMINAL_REMOVING = 3,
    FASTFS_OPERATION_TERMINAL_REMOVED = 4,
    FASTFS_OPERATION_TERMINAL_FAILED = 5,
    FASTFS_OPERATION_TERMINAL_CANCELLED = 6,
    /* 记录来自更早的 Service epoch：历史事实，不作为当前终态。 */
    FASTFS_OPERATION_TERMINAL_STALE_EPOCH = 7
};

enum {
    FASTFS_OPERATION_WORKER_UNKNOWN = 0,
    FASTFS_OPERATION_WORKER_NONE = 1,
    FASTFS_OPERATION_WORKER_EXACT_ALIVE = 2,
    FASTFS_OPERATION_WORKER_EXACT_DEAD = 3,
    FASTFS_OPERATION_WORKER_IDENTITY_MISMATCH = 4
};

enum {
    FASTFS_OPERATION_OWNER_UNKNOWN = 0,
    FASTFS_OPERATION_OWNER_NONE = 1,
    FASTFS_OPERATION_OWNER_PIN_REQUIRED = 2
};

/* ------------------------------------------------------------------ */
/*  挂载点目录 identity（FA06.11 §6.1 目录 identity 合同）             */
/* ------------------------------------------------------------------ */

/*
 * 目录 identity 固定为 Windows FileIdInfo 的 128-bit 形状：volume serial 为
 * u64，file id 为 128-bit。它与 Manager 租约模块的 MountDirectoryIdentity
 * （volume_serial + 16 字节 file_id）字段一一对应；**不要**改用 shared view
 * root 的 (u32 volume_serial, u64 file_id) 形状，否则同一目录要在两条链路上
 * 各做一次转换，两边的 identity 也不再可比。
 *
 * identity_version 只允许 1（128-bit FileIdInfo）。struct_size == 0 表示
 * "本记录没有携带 identity"（legacy 记录或未捕获）；调用方必须显式拒绝或
 * 显式标记为"无 identity"，不得把它当成"identity 校验通过"。
 */
#define FASTFS_MOUNT_DIRECTORY_IDENTITY_VERSION_V1 UINT32_C(1)

typedef struct fastfs_mount_directory_identity_v1 {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t identity_version;
    uint32_t reserved;
    uint64_t volume_serial;
    uint8_t file_id[16];
} fastfs_mount_directory_identity_v1;

static inline void fastfs_mount_directory_identity_v1_init(
    fastfs_mount_directory_identity_v1 *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->identity_version = FASTFS_MOUNT_DIRECTORY_IDENTITY_VERSION_V1;
}

/* 缺省形状：struct_size == 0 表示本记录没有 identity 事实。 */
static inline void fastfs_mount_directory_identity_v1_clear(
    fastfs_mount_directory_identity_v1 *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
}

static inline int fastfs_mount_directory_identity_v1_is_absent(
    const fastfs_mount_directory_identity_v1 *value)
{
    return value == NULL || value->struct_size == 0;
}

static inline int fastfs_mount_directory_identity_v1_is_valid(
    const fastfs_mount_directory_identity_v1 *value)
{
    size_t index;
    int nonzero = 0;
    if (value == NULL ||
        !fastfs_struct_is_compatible((const void *)value,
                                     (uint32_t)sizeof(*value)) ||
        value->identity_version != FASTFS_MOUNT_DIRECTORY_IDENTITY_VERSION_V1 ||
        value->reserved != 0 || value->volume_serial == 0) {
        return 0;
    }
    for (index = 0; index < sizeof(value->file_id); ++index) {
        if (value->file_id[index] != 0) nonzero = 1;
    }
    return nonzero;
}

static inline int fastfs_mount_directory_identity_v1_equal(
    const fastfs_mount_directory_identity_v1 *left,
    const fastfs_mount_directory_identity_v1 *right)
{
    if (left == NULL || right == NULL) return 0;
    if (!fastfs_mount_directory_identity_v1_is_valid(left) ||
        !fastfs_mount_directory_identity_v1_is_valid(right)) {
        return 0;
    }
    return left->volume_serial == right->volume_serial &&
           memcmp(left->file_id, right->file_id, sizeof(left->file_id)) == 0;
}

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* FASTFS_RUNTIME_CONTRACT_H */
