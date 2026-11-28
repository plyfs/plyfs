/**
 * @file mount_worker_protocol.h
 *
 * FA04-I00 Mount Worker 的版本化 plan 和私有 bounded IPC 契约。
 *
 * 本文件只描述 Worker bootstrap 所需的固定宽度数据。它不声明 Backend、Frontend、
 * decoder 或逐 read RPC；真实挂载 Ready 必须由后续阶段在 Worker 内部完成。
 */

#ifndef FASTFS_MOUNT_WORKER_PROTOCOL_H
#define FASTFS_MOUNT_WORKER_PROTOCOL_H

#include "../../contracts/fastfs_runtime_contract.h"

#include <windows.h>

#include <cstdint>

#ifdef __cplusplus
extern "C" {
#endif

#define FASTFS_MOUNT_PLAN_MAGIC UINT32_C(0x4E4C5046) /* "FPLN" */
#define FASTFS_MOUNT_PLAN_SCHEMA_VERSION_LEGACY UINT32_C(7)
#define FASTFS_MOUNT_PLAN_SCHEMA_VERSION_LEGACY_TEMPORARY UINT32_C(8)
/* v9/v10 追加 FA06.11 §6.1 的挂载点目录 identity（128-bit FileIdInfo 形状）。
 * v7/v8 不携带 identity：读取时按合同显式拒绝，不得静默降级为不校验。 */
#define FASTFS_MOUNT_PLAN_SCHEMA_VERSION UINT32_C(9)
#define FASTFS_MOUNT_PLAN_SCHEMA_VERSION_TEMPORARY UINT32_C(10)
#define FASTFS_MOUNT_PLAN_STOP_ON_CONTROL_DISCONNECT UINT32_C(1)
#define FASTFS_MOUNT_PLAN_MAX_BYTES (UINT64_C(64) * UINT64_C(1024))
#define FASTFS_MOUNT_PLAN_MAX_PATH_BYTES (UINT64_C(32) * UINT64_C(1024))
#define FASTFS_WORKER_RUN_MAX_PAYLOAD_BYTES (UINT64_C(512) * UINT64_C(1024))
#define FASTFS_WORKER_RUN_MAX_PATH_BYTES (UINT64_C(32) * UINT64_C(1024))
#define FASTFS_WORKER_RUN_MAX_ARGUMENT_BYTES (UINT64_C(256) * UINT64_C(1024))
#define FASTFS_WORKER_DESCRIPTOR_SCHEMA_VERSION UINT32_C(1)
#define FASTFS_WORKER_PROVENANCE_SCHEMA_VERSION UINT32_C(1)
#define FASTFS_WORKER_DESCRIPTOR_MIN_ENTRY_BYTES UINT64_C(112)
#define FASTFS_MOUNT_PLAN_SHARED_DESCRIPTOR_MAX_BYTES UINT64_C(8192)

enum {
    FASTFS_MOUNT_PLAN_SHARED_BASE_SECTION = UINT32_C(1) << 0
};

enum {
    FASTFS_WORKER_MESSAGE_STATUS = 100,
    FASTFS_WORKER_MESSAGE_STOP = 101,
    FASTFS_WORKER_MESSAGE_RECONNECT = 102,
    FASTFS_WORKER_MESSAGE_PING = 103,
    FASTFS_WORKER_MESSAGE_RECONNECT_HELLO = 104,
    FASTFS_WORKER_MESSAGE_RECONNECT_CHALLENGE = 105,
    FASTFS_WORKER_MESSAGE_RECONNECT_COMPLETE = 106,
    FASTFS_WORKER_MESSAGE_RUN = 107
};

enum {
    FASTFS_WORKER_STATE_STARTING = 1,
    FASTFS_WORKER_STATE_PLAN_ACCEPTED = 2,
    FASTFS_WORKER_STATE_REGISTERING = 3,
    FASTFS_WORKER_STATE_REGISTERED = 4,
    FASTFS_WORKER_STATE_READY = 5,
    FASTFS_WORKER_STATE_DRAINING = 6,
    FASTFS_WORKER_STATE_STOPPED = 7,
    FASTFS_WORKER_STATE_FAILED = 8
};

enum {
    FASTFS_WORKER_PHASE_NONE = 0,
    FASTFS_WORKER_PHASE_PLAN = 1,
    FASTFS_WORKER_PHASE_SERVICE = 2,
    FASTFS_WORKER_PHASE_CONTROL = 3,
    FASTFS_WORKER_PHASE_BACKEND = 4,
    FASTFS_WORKER_PHASE_FRONTEND = 5
};

typedef struct fastfs_mount_plan_file_header {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t magic;
    uint32_t schema_version;
    uint64_t payload_size;
    uint64_t reserved;
} fastfs_mount_plan_file_header;

/* payload 从文件 header 之后开始；其中的 wire span 仍相对 payload 起点。 */
typedef struct fastfs_mount_plan_payload {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t exposure_mode;
    uint32_t reserved; /* v5=0；v6=STOP_ON_CONTROL_DISCONNECT，保留 ABI 宽度。 */
    fastfs_runtime_capabilities_t required_capabilities;
    /* Worker 实际允许进入的能力集合；不能从 required_capabilities 推断。 */
    fastfs_runtime_capabilities_t supported_capabilities;
    fastfs_view_id view_id;
    fastfs_generation_id generation_id;
    fastfs_mount_request mount_request;
    /* mount_id、worker_id 与 request_key.client_id 属于不同 ID 域，不能混用。 */
    fastfs_worker_id worker_id;
    fastfs_mount_id mount_id;
    /* 可选的 Service-owned immutable lower；无效/缺失时不得回退到路径。 */
    uint32_t shared_flags;
    uint32_t shared_reserved;
    fastfs_runtime_id shared_cache_domain_id;
    fastfs_view_id shared_view_id;
    fastfs_generation_id shared_generation_id;
    fastfs_runtime_id shared_pin_request_id;
    fastfs_runtime_id shared_unpin_request_id;
    fastfs_wire_span shared_object_descriptor;
    /* 可选的隔离 admission 引用；不携带 source、Token、HANDLE 或 descriptor。 */
    fastfs_runtime_id shared_grant_id;
    uint64_t shared_grant_revision;
    /* FA06.11 §6.1：挂载点目录 identity（128-bit FileIdInfo 形状）。
     * Worker 在 frontend mount 前重开目录并比对；缺失即拒绝挂载。 */
    fastfs_mount_directory_identity_v1 directory_identity;
} fastfs_mount_plan_payload;

/*
 * Worker 对已 pin 的 immutable .vgs 发布的固定宽度 descriptor reference。
 * artifact_digest 覆盖完整 descriptor 和 entry payload；这里同时复制 descriptor
 * schema、provenance、三类 ID、来源代际、四个 provenance digest、manifest digest、
 * 计数和 payload 大小，供另一个进程重开 .vgs 后复核。该结构是 wire ABI，不依赖
 * C++ SnapshotDescriptor 的布局。
 * valid=0 时该结构必须逐字节为零，不能携带旧 generation 的悬空引用。
 */
typedef struct fastfs_worker_descriptor_ref {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t descriptor_schema_version;
    uint32_t provenance_schema_version;
    uint64_t source_generation;
    uint64_t entry_count;
    uint64_t payload_size;
    fastfs_view_id view_id;
    fastfs_generation_id generation_id;
    fastfs_snapshot_id snapshot_id;
    fastfs_object_digest source_digest;
    fastfs_object_digest backend_digest;
    fastfs_object_digest layer_digest;
    fastfs_object_digest policy_digest;
    fastfs_object_digest manifest_digest;
    fastfs_object_digest artifact_digest;
} fastfs_worker_descriptor_ref;

typedef struct fastfs_worker_status {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t state;
    uint32_t phase;
    fastfs_status_t status;
    uint32_t reserved;
    fastfs_worker_id worker_id;
    uint64_t service_epoch;
    fastfs_runtime_id registration_token;
    uint32_t registration_valid;
    uint32_t ready;
    uint32_t process_id;
    uint32_t reserved2;
    uint64_t process_creation_time;
    /* 只有 Worker 从 verified VfsViewSource pin 到 current 后才置 valid。 */
    uint32_t view_id_valid;
    uint32_t generation_id_valid;
    fastfs_view_id view_id;
    fastfs_generation_id generation_id;
    fastfs_worker_descriptor_ref descriptor;
} fastfs_worker_status;

enum {
    FASTFS_WORKER_RUN_STATE_STARTING = 1,
    FASTFS_WORKER_RUN_STATE_RUNNING = 2,
    FASTFS_WORKER_RUN_STATE_STOPPED = 3,
    FASTFS_WORKER_RUN_STATE_FAILED = 4
};

static inline int fastfs_worker_state_is_valid(uint32_t state);

/*
 * Worker 私有 RUN 请求。所有 span 都相对本次 RUN payload 起点；除了
 * ProcessRunRequest 的内容，还必须带上当前 mount/Worker/view/generation/Service epoch，
 * 防止 Manager 把其他 Worker、旧视图或旧 lease 的请求投递到本 pipe。
 */
typedef struct fastfs_worker_run_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_request_key request_key;
    fastfs_mount_id mount_id;
    fastfs_worker_id worker_id;
    fastfs_view_id view_id;
    fastfs_generation_id generation_id;
    uint64_t service_epoch;
    fastfs_wire_span executable_path;
    fastfs_wire_span working_directory;
    fastfs_wire_span argument_blob;
    uint32_t exposure_mode;
    uint32_t reserved;
    uint64_t flags;
    fastfs_runtime_capabilities_t required_capabilities;
} fastfs_worker_run_request;

static inline void fastfs_worker_run_request_init(
    fastfs_worker_run_request *value)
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
    fastfs_runtime_id_init(&value->worker_id);
    fastfs_runtime_id_init(&value->view_id);
    fastfs_runtime_id_init(&value->generation_id);
    fastfs_wire_span_init(&value->executable_path, 0, 0);
    fastfs_wire_span_init(&value->working_directory, 0, 0);
    fastfs_wire_span_init(&value->argument_blob, 0, 0);
}

static inline int fastfs_worker_run_request_is_valid(
    const fastfs_worker_run_request *value,
    uint64_t payload_size)
{
    const uint64_t known_flags = FASTFS_PROCESS_FLAG_READ_ONLY |
                                 FASTFS_PROCESS_FLAG_WAIT_FOR_EXIT |
                                 FASTFS_PROCESS_FLAG_NO_FALLBACK;
    if (value == NULL || payload_size < sizeof(*value) ||
        payload_size > FASTFS_WORKER_RUN_MAX_PAYLOAD_BYTES ||
        !fastfs_struct_is_compatible(
            (const void *)value, (uint32_t)sizeof(*value)) ||
        value->struct_size > payload_size ||
        !fastfs_request_key_is_valid(&value->request_key) ||
        !fastfs_runtime_id_is_valid(&value->mount_id) ||
        !fastfs_runtime_id_is_valid(&value->worker_id) ||
        !fastfs_runtime_id_is_valid(&value->view_id) ||
        !fastfs_runtime_id_is_valid(&value->generation_id) ||
        fastfs_runtime_id_is_zero(&value->worker_id) ||
        value->service_epoch == 0 ||
        !fastfs_wire_span_is_valid(&value->executable_path, payload_size) ||
        !fastfs_wire_span_is_valid(&value->working_directory, payload_size) ||
        !fastfs_wire_span_is_valid(&value->argument_blob, payload_size) ||
        value->executable_path.size == 0 ||
        value->executable_path.size > FASTFS_WORKER_RUN_MAX_PATH_BYTES ||
        value->working_directory.size > FASTFS_WORKER_RUN_MAX_PATH_BYTES ||
        value->argument_blob.size > FASTFS_WORKER_RUN_MAX_ARGUMENT_BYTES ||
        value->executable_path.offset < value->struct_size ||
        value->working_directory.offset < value->struct_size ||
        value->argument_blob.offset < value->struct_size ||
        (value->flags & ~known_flags) != 0 ||
        value->exposure_mode < FASTFS_EXPOSURE_NORMAL_MOUNT ||
        value->exposure_mode > FASTFS_EXPOSURE_DIRECT_PROCESS_VIEW ||
        value->reserved != 0) {
        return 0;
    }
    if (value->exposure_mode == FASTFS_EXPOSURE_DIRECT_PROCESS_VIEW) {
        return fastfs_runtime_id_is_zero(&value->mount_id) &&
               (value->flags & FASTFS_PROCESS_FLAG_READ_ONLY) != 0 &&
               (value->flags & FASTFS_PROCESS_FLAG_NO_FALLBACK) != 0;
    }
    return !fastfs_runtime_id_is_zero(&value->mount_id) &&
           !fastfs_runtime_id_is_zero(&value->view_id) &&
           !fastfs_runtime_id_is_zero(&value->generation_id) &&
           !fastfs_runtime_id_equal(&value->mount_id, &value->worker_id);
}

typedef struct fastfs_worker_run_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t worker_state;
    uint32_t process_state;
    uint32_t reserved;
    fastfs_request_key request_key;
    fastfs_mount_id mount_id;
    fastfs_worker_id worker_id;
    fastfs_view_id view_id;
    fastfs_generation_id generation_id;
    uint64_t service_epoch;
    fastfs_process_id process_id;
    uint32_t exit_code;
    uint32_t exit_code_valid;
} fastfs_worker_run_reply;

static inline void fastfs_worker_run_reply_init(fastfs_worker_run_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->worker_state = FASTFS_WORKER_STATE_READY;
    value->process_state = FASTFS_WORKER_RUN_STATE_STARTING;
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    fastfs_runtime_id_init(&value->mount_id);
    fastfs_runtime_id_init(&value->worker_id);
    fastfs_runtime_id_init(&value->view_id);
    fastfs_runtime_id_init(&value->generation_id);
    fastfs_runtime_id_init(&value->process_id);
}

static inline int fastfs_worker_run_reply_is_valid(
    const fastfs_worker_run_reply *value)
{
    if (!fastfs_struct_is_compatible(
            (const void *)value, (uint32_t)sizeof(*value)) ||
        value->status > FASTFS_STATUS_PROTOCOL ||
        !fastfs_worker_state_is_valid(value->worker_state) ||
        value->process_state < FASTFS_WORKER_RUN_STATE_STARTING ||
        value->process_state > FASTFS_WORKER_RUN_STATE_FAILED ||
        value->reserved != 0 || value->exit_code_valid > 1 ||
        !fastfs_request_key_is_valid(&value->request_key) ||
        !fastfs_runtime_id_is_valid(&value->mount_id) ||
        !fastfs_runtime_id_is_valid(&value->worker_id) ||
        !fastfs_runtime_id_is_valid(&value->view_id) ||
        !fastfs_runtime_id_is_valid(&value->generation_id) ||
        fastfs_runtime_id_is_zero(&value->worker_id) ||
        (!fastfs_runtime_id_is_zero(&value->mount_id) &&
         fastfs_runtime_id_equal(&value->mount_id, &value->worker_id)) ||
        value->service_epoch == 0 ||
        !fastfs_runtime_id_is_valid(&value->process_id)) {
        return 0;
    }
    if (value->status == FASTFS_STATUS_OK &&
        (fastfs_runtime_id_is_zero(&value->view_id) ||
         fastfs_runtime_id_is_zero(&value->generation_id))) {
        return 0;
    }
    if (value->status != FASTFS_STATUS_OK) {
        return fastfs_runtime_id_is_zero(&value->process_id) &&
               value->process_state == FASTFS_WORKER_RUN_STATE_FAILED &&
               value->exit_code_valid == 0;
    }
    return !fastfs_runtime_id_is_zero(&value->process_id) &&
           value->process_state != FASTFS_WORKER_RUN_STATE_FAILED &&
           (value->exit_code_valid == 0 ||
            value->process_state == FASTFS_WORKER_RUN_STATE_STOPPED);
}

/*
 * Worker private-pipe reconnect proof。它证明的是 mount/Worker/进程创建时间和一次性
 * challenge 的对应关系，不把 registration token 写盘，也不把 token 变成跨进程持久秘密。
 */
typedef struct fastfs_worker_reconnect_hello {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_mount_id mount_id;
    fastfs_worker_id worker_id;
    uint64_t process_creation_time;
    fastfs_runtime_id nonce;
} fastfs_worker_reconnect_hello;

static inline void fastfs_worker_reconnect_hello_init(
    fastfs_worker_reconnect_hello *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->mount_id);
    fastfs_runtime_id_init(&value->worker_id);
    fastfs_runtime_id_init(&value->nonce);
}

static inline int fastfs_worker_reconnect_hello_is_valid(
    const fastfs_worker_reconnect_hello *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           fastfs_runtime_id_is_valid(&value->mount_id) &&
           !fastfs_runtime_id_is_zero(&value->mount_id) &&
           fastfs_runtime_id_is_valid(&value->worker_id) &&
           !fastfs_runtime_id_is_zero(&value->worker_id) &&
           !fastfs_runtime_id_equal(&value->mount_id, &value->worker_id) &&
           value->process_creation_time != 0 &&
           fastfs_runtime_id_is_valid(&value->nonce) &&
           !fastfs_runtime_id_is_zero(&value->nonce);
}

typedef struct fastfs_worker_reconnect_challenge {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t reserved;
    fastfs_mount_id mount_id;
    fastfs_worker_id worker_id;
    fastfs_runtime_id nonce;
    fastfs_runtime_id challenge;
} fastfs_worker_reconnect_challenge;

static inline void fastfs_worker_reconnect_challenge_init(
    fastfs_worker_reconnect_challenge *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    fastfs_runtime_id_init(&value->mount_id);
    fastfs_runtime_id_init(&value->worker_id);
    fastfs_runtime_id_init(&value->nonce);
    fastfs_runtime_id_init(&value->challenge);
}

static inline int fastfs_worker_reconnect_challenge_is_valid(
    const fastfs_worker_reconnect_challenge *value)
{
    if (!fastfs_struct_is_compatible(
            (const void *)value, (uint32_t)sizeof(*value)) ||
        value->status > FASTFS_STATUS_PROTOCOL || value->reserved != 0 ||
        !fastfs_runtime_id_is_valid(&value->mount_id) ||
        !fastfs_runtime_id_is_valid(&value->worker_id) ||
        !fastfs_runtime_id_is_valid(&value->nonce) ||
        !fastfs_runtime_id_is_valid(&value->challenge)) return 0;
    if (value->status != FASTFS_STATUS_OK) return 1;
    return !fastfs_runtime_id_is_zero(&value->mount_id) &&
           !fastfs_runtime_id_is_zero(&value->worker_id) &&
           !fastfs_runtime_id_equal(&value->mount_id, &value->worker_id) &&
           !fastfs_runtime_id_is_zero(&value->nonce) &&
           !fastfs_runtime_id_is_zero(&value->challenge);
}

typedef fastfs_worker_reconnect_challenge fastfs_worker_reconnect_complete;

static inline void fastfs_worker_reconnect_complete_init(
    fastfs_worker_reconnect_complete *value)
{
    fastfs_worker_reconnect_challenge_init(value);
}

static inline int fastfs_worker_reconnect_complete_is_valid(
    const fastfs_worker_reconnect_complete *value)
{
    return fastfs_worker_reconnect_challenge_is_valid(value);
}

static inline void fastfs_worker_status_init(fastfs_worker_status *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->worker_id);
    fastfs_runtime_id_init(&value->registration_token);
}

static inline void fastfs_worker_descriptor_ref_init(
    fastfs_worker_descriptor_ref *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->descriptor_schema_version = FASTFS_WORKER_DESCRIPTOR_SCHEMA_VERSION;
    value->provenance_schema_version = FASTFS_WORKER_PROVENANCE_SCHEMA_VERSION;
    fastfs_runtime_id_init(&value->view_id);
    fastfs_runtime_id_init(&value->generation_id);
    fastfs_runtime_id_init(&value->snapshot_id);
    fastfs_object_digest *digests[] = {
        &value->source_digest, &value->backend_digest, &value->layer_digest,
        &value->policy_digest, &value->manifest_digest, &value->artifact_digest
    };
    for (size_t index = 0; index != sizeof(digests) / sizeof(digests[0]);
         ++index) {
        digests[index]->struct_size = (uint32_t)sizeof(*digests[index]);
        digests[index]->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    }
}

static inline int fastfs_worker_descriptor_ref_is_zero(
    const fastfs_worker_descriptor_ref *value)
{
    size_t index;
    const uint8_t *bytes = (const uint8_t *)value;
    if (value == NULL) return 1;
    for (index = 0; index < sizeof(*value); ++index) {
        if (bytes[index] != 0) return 0;
    }
    return 1;
}

static inline int fastfs_worker_sha256_digest_is_valid(
    const fastfs_object_digest *value)
{
    size_t index;
    int nonzero = 0;
    if (!fastfs_object_digest_is_valid(value) ||
        value->algorithm != FASTFS_DIGEST_SHA256 || value->length != 32) {
        return 0;
    }
    for (index = 0; index < 32; ++index) {
        if (value->bytes[index] != 0) nonzero = 1;
    }
    if (!nonzero) return 0;
    for (index = 32; index < sizeof(value->bytes); ++index) {
        if (value->bytes[index] != 0) return 0;
    }
    return 1;
}

static inline int fastfs_worker_descriptor_ref_is_valid(
    const fastfs_worker_descriptor_ref *value)
{
    if (!fastfs_struct_is_compatible(value, (uint32_t)sizeof(*value)) ||
        value->descriptor_schema_version != FASTFS_WORKER_DESCRIPTOR_SCHEMA_VERSION ||
        value->provenance_schema_version != FASTFS_WORKER_PROVENANCE_SCHEMA_VERSION ||
        !fastfs_runtime_id_is_valid(&value->view_id) ||
        fastfs_runtime_id_is_zero(&value->view_id) ||
        !fastfs_runtime_id_is_valid(&value->generation_id) ||
        fastfs_runtime_id_is_zero(&value->generation_id) ||
        !fastfs_runtime_id_is_valid(&value->snapshot_id) ||
        fastfs_runtime_id_is_zero(&value->snapshot_id)) {
        return 0;
    }
    if (!fastfs_worker_sha256_digest_is_valid(&value->source_digest) ||
        !fastfs_worker_sha256_digest_is_valid(&value->backend_digest) ||
        !fastfs_worker_sha256_digest_is_valid(&value->layer_digest) ||
        !fastfs_worker_sha256_digest_is_valid(&value->policy_digest) ||
        !fastfs_worker_sha256_digest_is_valid(&value->manifest_digest) ||
        !fastfs_worker_sha256_digest_is_valid(&value->artifact_digest)) {
        return 0;
    }
    return value->entry_count == 0 ||
           value->entry_count <= value->payload_size /
               FASTFS_WORKER_DESCRIPTOR_MIN_ENTRY_BYTES;
}

static inline int fastfs_worker_digest_equal(
    const fastfs_object_digest *left, const fastfs_object_digest *right)
{
    return fastfs_worker_sha256_digest_is_valid(left) &&
           fastfs_worker_sha256_digest_is_valid(right) &&
           left->algorithm == right->algorithm &&
           left->length == right->length &&
           memcmp(left->bytes, right->bytes, sizeof(left->bytes)) == 0;
}

static inline int fastfs_worker_descriptor_ref_equal(
    const fastfs_worker_descriptor_ref *left,
    const fastfs_worker_descriptor_ref *right)
{
    return fastfs_worker_descriptor_ref_is_valid(left) &&
           fastfs_worker_descriptor_ref_is_valid(right) &&
           left->struct_size == right->struct_size &&
           left->abi_version == right->abi_version &&
           left->descriptor_schema_version == right->descriptor_schema_version &&
           left->provenance_schema_version == right->provenance_schema_version &&
           left->source_generation == right->source_generation &&
           left->entry_count == right->entry_count &&
           left->payload_size == right->payload_size &&
           fastfs_runtime_id_equal(&left->view_id, &right->view_id) &&
           fastfs_runtime_id_equal(&left->generation_id, &right->generation_id) &&
           fastfs_runtime_id_equal(&left->snapshot_id, &right->snapshot_id) &&
           fastfs_worker_digest_equal(&left->source_digest, &right->source_digest) &&
           fastfs_worker_digest_equal(&left->backend_digest, &right->backend_digest) &&
           fastfs_worker_digest_equal(&left->layer_digest, &right->layer_digest) &&
           fastfs_worker_digest_equal(&left->policy_digest, &right->policy_digest) &&
           fastfs_worker_digest_equal(&left->manifest_digest, &right->manifest_digest) &&
           fastfs_worker_digest_equal(&left->artifact_digest, &right->artifact_digest);
}

static inline int fastfs_worker_state_is_valid(uint32_t state)
{
    return state >= FASTFS_WORKER_STATE_STARTING &&
           state <= FASTFS_WORKER_STATE_FAILED;
}

static inline int fastfs_worker_phase_is_valid(uint32_t phase)
{
    return phase <= FASTFS_WORKER_PHASE_FRONTEND;
}

static inline int fastfs_worker_status_is_valid(
    const fastfs_worker_status *value)
{
    if (!fastfs_struct_is_compatible(
            (const void *)value, (uint32_t)sizeof(*value)) ||
        !fastfs_worker_state_is_valid(value->state) ||
        !fastfs_worker_phase_is_valid(value->phase) ||
        value->status > FASTFS_STATUS_PROTOCOL ||
        value->reserved != 0 || value->reserved2 != 0 ||
        (value->registration_valid > 1) || (value->ready > 1) ||
        !fastfs_runtime_id_is_valid(&value->worker_id) ||
        !fastfs_runtime_id_is_valid(&value->registration_token) ||
        fastfs_runtime_id_is_zero(&value->worker_id)) {
        return 0;
    }
    if (value->registration_valid != 0) {
        if (value->service_epoch == 0 ||
            fastfs_runtime_id_is_zero(&value->registration_token)) {
            return 0;
        }
    } else if (value->service_epoch != 0 ||
               !fastfs_runtime_id_is_zero(&value->registration_token)) {
        return 0;
    }
    if (value->ready != 0 &&
        (value->state != FASTFS_WORKER_STATE_READY ||
         value->registration_valid == 0)) {
        return 0;
    }
    if (value->view_id_valid > 1 || value->generation_id_valid > 1) {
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
    if (value->view_id_valid != value->generation_id_valid) {
        return 0;
    }
    if (value->view_id_valid != 0) {
        if (!fastfs_worker_descriptor_ref_is_valid(&value->descriptor))
            return 0;
        if (!fastfs_runtime_id_equal(&value->descriptor.view_id,
                                     &value->view_id) ||
            !fastfs_runtime_id_equal(&value->descriptor.generation_id,
                                     &value->generation_id)) {
            return 0;
        }
    } else if (!fastfs_worker_descriptor_ref_is_zero(&value->descriptor)) {
        return 0;
    }
    return 1;
}

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* FASTFS_MOUNT_WORKER_PROTOCOL_H */
