/**
 * @file service_protocol.h
 *
 * FastFS Windows Service pipe 的版本化控制协议。
 *
 * 该协议提供 hello、health、get_capabilities，以及受限的 Manager/Worker 注册握手。
 * section handoff 仅传 section 名、descriptor 与生命周期控制，不承载文件读取；
 * 持久挂载声明写入需 active Manager registration；协议不加载插件，也不提供任意进程启动接口。
 */

#ifndef FASTFS_SERVICE_PROTOCOL_H
#define FASTFS_SERVICE_PROTOCOL_H

#include "../../contracts/fastfs_runtime_contract.h"
#include "machine_shared_view_contract.h"

#ifdef __cplusplus
extern "C" {
#endif

#if defined(FASTFS_TEST_SHARE37_SCM_SERVICE)
#define FASTFS_SERVICE_NAME L"FastFSShare37Test"
#else
#define FASTFS_SERVICE_NAME L"PlyFS"
#endif
#define FASTFS_SERVICE_PIPE_NAME L"\\\\.\\pipe\\plyfs-service-v1"
#define FASTFS_SERVICE_TEST_PIPE_PREFIX L"\\\\.\\pipe\\FastFS.Test."
/* v5 增加 active Manager 授权的 persistent mount CAS put/remove。 */
#define FASTFS_SERVICE_PROTOCOL_VERSION UINT32_C(5)
#define FASTFS_SERVICE_MAX_PAYLOAD (UINT64_C(1) * UINT64_C(1024) * UINT64_C(1024))
#define FASTFS_SERVICE_MAX_FRAME \
    ((uint64_t)sizeof(fastfs_ipc_frame_header) + FASTFS_SERVICE_MAX_PAYLOAD)

/*
 * Persistent MOUNT/STATUS 是 Service 控制面能力，与 runtime 数据面 capability
 * 分属不同位域。V1 当前仅承诺 ProjFS/Normal Mount/readonly/non-shared 的
 * SUBMIT/STATUS/CANCEL/REMOVE；不授予 shared-base、COW、Store 或 GC 权限。
 */
#define FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_V1 (UINT64_C(1) << 32)
#define FASTFS_SERVICE_CAP_TEMPORARY_MOUNT_OPERATION_V1 (UINT64_C(1) << 33)
/* SHARE-167：公开 machine-shared 只读 route 的预留 capability。默认不公告，
 * 只有显式 admission 配置的隔离 Service 才可打开；不包含 Store/GC/COW。 */
#define FASTFS_SERVICE_CAP_MACHINE_SHARED_READONLY_V1 (UINT64_C(1) << 34)
/*
 * FA06.11 6.2: per-operation terminal state projection. The Service already
 * owns phase / owner_disposition / service_epoch / recovery evidence; this
 * capability advertises that those facts are readable per operation. It is
 * a separate message type, so a Service that does not advertise it keeps
 * the existing STATUS reply byte-compatible.
 */
#define FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_TERMINAL_V1 \
    (UINT64_C(1) << 35)
/* FA07.17：仅准备 v2 carrier 控制空间；默认关闭，不授予 mount/恢复或 Store 能力。 */
#define FASTFS_SERVICE_CAP_CARRIER_PREPARE_V1 (UINT64_C(1) << 36)
#define FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_SCHEMA_VERSION UINT32_C(1)
#define FASTFS_SERVICE_PERSISTENT_MOUNT_DEFINITION_MAX_BYTES \
    (UINT64_C(128) * UINT64_C(1024))

enum {
    FASTFS_SERVICE_MESSAGE_HELLO = 1,
    FASTFS_SERVICE_MESSAGE_HEALTH = 2,
    FASTFS_SERVICE_MESSAGE_GET_CAPABILITIES = 3,
    FASTFS_SERVICE_MESSAGE_REGISTER_MANAGER = 4,
    FASTFS_SERVICE_MESSAGE_REGISTER_WORKER = 5,
    FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION = 6,
    FASTFS_SERVICE_MESSAGE_RECONNECT_WORKER = 7,
    FASTFS_SERVICE_MESSAGE_ACQUIRE_GENERATION = 8,
    FASTFS_SERVICE_MESSAGE_RELEASE_GENERATION = 9,
    FASTFS_SERVICE_MESSAGE_RESERVE_BUDGET = 10,
    FASTFS_SERVICE_MESSAGE_COMMIT_BUDGET = 11,
    FASTFS_SERVICE_MESSAGE_ABORT_BUDGET = 12,
    FASTFS_SERVICE_MESSAGE_RELEASE_BUDGET = 13,
    FASTFS_SERVICE_MESSAGE_REPORT_USAGE = 14,
    FASTFS_SERVICE_MESSAGE_GET_PRESSURE = 15,
    FASTFS_SERVICE_MESSAGE_RECONCILE_BUDGET = 16,
    FASTFS_SERVICE_MESSAGE_STORE_RESERVE = 17,
    FASTFS_SERVICE_MESSAGE_STORE_LOOKUP = 18,
    FASTFS_SERVICE_MESSAGE_STORE_ACQUIRE_BUILDER = 19,
    FASTFS_SERVICE_MESSAGE_STORE_RENEW_BUILDER = 20,
    FASTFS_SERVICE_MESSAGE_STORE_COMMIT = 21,
    FASTFS_SERVICE_MESSAGE_STORE_ABORT = 22,
    FASTFS_SERVICE_MESSAGE_STORE_PIN = 23,
    FASTFS_SERVICE_MESSAGE_STORE_UNPIN = 24,
    FASTFS_SERVICE_MESSAGE_STORE_RECONCILE = 25,
    FASTFS_SERVICE_MESSAGE_STORE_MAINTENANCE_PLAN = 26,
    FASTFS_SERVICE_MESSAGE_STORE_MAINTENANCE_REPORT = 27,
    FASTFS_SERVICE_MESSAGE_STORE_OPEN_SECTION = 28,
    FASTFS_SERVICE_MESSAGE_STORE_CLOSE_SECTION = 29,
    FASTFS_SERVICE_MESSAGE_STORE_PIN_VIEW = 30,
    FASTFS_SERVICE_MESSAGE_STORE_UNPIN_VIEW = 31,
    /* Per-user Manager asks the Service to import a caller-authorized raw file. */
    FASTFS_SERVICE_MESSAGE_STORE_IMPORT_RAW = 32,
    FASTFS_SERVICE_MESSAGE_STORE_RECONCILE_VIEW = 33,
    /* Service-owned persistent mount declarations; writes require an active Manager lease. */
    FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_PUT = 34,
    FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_REMOVE = 35,
    /* Operation-key 路由与独立的 Service 控制面能力位对应。 */
    FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_SUBMIT = 36,
    FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_STATUS = 37,
    FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_CANCEL = 38,
    FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_REMOVE = 39,
    /* FA06.11 6.2: per-operation terminal state projection (read only). */
    FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_TERMINAL = 40,
    /* 隔离 test pipe 的 SHARE-161 prepare/import seam；不属于公告 capability。 */
    FASTFS_SERVICE_MESSAGE_MACHINE_SHARED_PREPARE = 40,
    /* 隔离 test pipe 的 SHARE-162 Worker claim/Active CAS seam；不公告。 */
    FASTFS_SERVICE_MESSAGE_MACHINE_SHARED_ATTACH = 41,
    /* SHARE-167：独立 admission seam；默认 capability 关闭，生产配置仍拒绝。 */
    FASTFS_SERVICE_MESSAGE_MACHINE_SHARED_ADMISSION_PREPARE = 42,
    FASTFS_SERVICE_MESSAGE_MACHINE_SHARED_ADMISSION_ATTACH = 43,
    FASTFS_SERVICE_MESSAGE_CARRIER_PREPARE = 44
};

enum {
    FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER = 1,
    FASTFS_SERVICE_REGISTRATION_ROLE_WORKER = 2
};

enum {
    FASTFS_SERVICE_CLIENT_UNKNOWN = 0,
    FASTFS_SERVICE_CLIENT_MANAGER = 1,
    FASTFS_SERVICE_CLIENT_CLI = 2,
    FASTFS_SERVICE_CLIENT_TEST = 3
};

enum {
    FASTFS_SERVICE_STATE_STARTING = 1,
    FASTFS_SERVICE_STATE_RUNNING = 2,
    FASTFS_SERVICE_STATE_DRAINING = 3,
    FASTFS_SERVICE_STATE_STOPPED = 4,
    FASTFS_SERVICE_STATE_FAILED = 5
};

/* 受限只读控制面；临时定义 v2 明确禁止替代恢复，不公告 shared/GC。 */
/*
 * The default advertised set includes the FA06.11 6.2 terminal projection:
 * it is a read-only projection of facts the Service already owns and grants
 * no mutation, shared, COW or Store capability.
 */
#define FASTFS_SERVICE_CAPABILITIES \
    (FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_V1 | \
     FASTFS_SERVICE_CAP_TEMPORARY_MOUNT_OPERATION_V1 | \
     FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_TERMINAL_V1)
#define FASTFS_SERVICE_SUPPORTED_CAPABILITIES \
    (FASTFS_SERVICE_CAPABILITIES | FASTFS_SERVICE_CAP_MACHINE_SHARED_READONLY_V1 | \
     FASTFS_SERVICE_CAP_CARRIER_PREPARE_V1)

typedef struct fastfs_service_hello {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t protocol_version;
    uint32_t client_kind;
    fastfs_runtime_capabilities_t required_capabilities;
} fastfs_service_hello;

static inline void fastfs_service_hello_init(fastfs_service_hello *value)
{
    if (value == NULL) return;
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->protocol_version = FASTFS_SERVICE_PROTOCOL_VERSION;
    value->client_kind = FASTFS_SERVICE_CLIENT_UNKNOWN;
    value->required_capabilities = 0;
}

static inline int fastfs_service_hello_is_valid(
    const fastfs_service_hello *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value,
               (uint32_t)sizeof(*value)) &&
           value->protocol_version == FASTFS_SERVICE_PROTOCOL_VERSION &&
           value->client_kind <= FASTFS_SERVICE_CLIENT_TEST;
}

typedef struct fastfs_service_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t service_state;
    uint32_t protocol_version;
    uint32_t reserved;
    fastfs_runtime_capabilities_t capabilities;
} fastfs_service_reply;

static inline void fastfs_service_reply_init(fastfs_service_reply *value)
{
    if (value == NULL) return;
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    value->service_state = FASTFS_SERVICE_STATE_RUNNING;
    value->protocol_version = FASTFS_SERVICE_PROTOCOL_VERSION;
    value->reserved = 0;
    value->capabilities = FASTFS_SERVICE_CAPABILITIES;
}

static inline int fastfs_service_reply_is_valid(
    const fastfs_service_reply *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value,
               (uint32_t)sizeof(*value)) &&
           value->protocol_version == FASTFS_SERVICE_PROTOCOL_VERSION &&
           value->service_state >= FASTFS_SERVICE_STATE_STARTING &&
           value->service_state <= FASTFS_SERVICE_STATE_FAILED;
}

/*
 * Registration is deliberately a two-message challenge handshake:
 *
 *   REGISTER_MANAGER/WORKER: service_epoch=0, challenge=zero
 *       -> response.challenge is populated, registration_token is zero
 *   COMPLETE_REGISTRATION: service_epoch and challenge are populated
 *       -> response.registration_token is populated, response.challenge is zero
 *
 * client_id is an opaque, caller-stable identifier. It is not a PID and is
 * never used as an OS identity claim; the Service binds it to a freshly
 * captured named-pipe peer.
 */
typedef struct fastfs_service_registration_request {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t role;
    uint32_t reserved;
    fastfs_runtime_id client_id;
    uint64_t service_epoch;
    fastfs_runtime_id challenge;
} fastfs_service_registration_request;

/*
 * Worker 同一进程、同一 Service epoch 的控制 pipe 重连请求。旧 token 只
 * 作为撤销旧 lease 的 proof 使用，绝不作为新 lease 返回；Service 必须
 * 同时重新捕获 named-pipe peer 并发出新的 challenge/token。
 */
typedef struct fastfs_service_worker_reconnect_request {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t role;
    uint32_t reserved;
    fastfs_runtime_id client_id;
    uint64_t service_epoch;
    fastfs_runtime_id previous_registration_token;
} fastfs_service_worker_reconnect_request;

static inline void fastfs_service_worker_reconnect_request_init(
    fastfs_service_worker_reconnect_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    fastfs_runtime_id_init(&value->client_id);
    fastfs_runtime_id_init(&value->previous_registration_token);
}

static inline int fastfs_service_worker_reconnect_request_is_valid(
    const fastfs_service_worker_reconnect_request *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           value->role == FASTFS_SERVICE_REGISTRATION_ROLE_WORKER &&
           value->reserved == 0 && value->service_epoch != 0 &&
           fastfs_runtime_id_is_valid(&value->client_id) &&
           !fastfs_runtime_id_is_zero(&value->client_id) &&
           fastfs_runtime_id_is_valid(&value->previous_registration_token) &&
           !fastfs_runtime_id_is_zero(&value->previous_registration_token);
}

static inline void fastfs_service_registration_request_init(
    fastfs_service_registration_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->client_id);
    fastfs_runtime_id_init(&value->challenge);
}

static inline int fastfs_service_registration_role_is_valid(uint32_t role)
{
    return role == FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER ||
           role == FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
}

static inline int fastfs_service_registration_request_is_valid(
    const fastfs_service_registration_request *value,
    uint32_t expected_role,
    int completing)
{
    if (!fastfs_struct_is_compatible(
            (const void *)value, (uint32_t)sizeof(*value)) ||
        !fastfs_service_registration_role_is_valid(value->role) ||
        (expected_role != 0 && value->role != expected_role) ||
        value->reserved != 0 ||
        !fastfs_runtime_id_is_valid(&value->client_id) ||
        fastfs_runtime_id_is_zero(&value->client_id) ||
        !fastfs_runtime_id_is_valid(&value->challenge)) {
        return 0;
    }
    if (completing) {
        return value->service_epoch != 0 &&
               !fastfs_runtime_id_is_zero(&value->challenge);
    }
    return value->service_epoch == 0 &&
           fastfs_runtime_id_is_zero(&value->challenge);
}

typedef struct fastfs_service_registration_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t role;
    uint32_t reserved;
    uint64_t service_epoch;
    fastfs_runtime_id client_id;
    fastfs_runtime_id challenge;
    fastfs_runtime_id registration_token;
} fastfs_service_registration_reply;

static inline void fastfs_service_registration_reply_init(
    fastfs_service_registration_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    fastfs_runtime_id_init(&value->client_id);
    fastfs_runtime_id_init(&value->challenge);
    fastfs_runtime_id_init(&value->registration_token);
}

/*
 * Worker 在完成 immutable descriptor proof 后申请/释放 generation consumer
 * lease。该控制面不开放数据面能力；Service 仍以 persisted current record
 * 和自身 registry 为唯一 authority，客户端提交的 digest 只用于一致性校验。
 */
typedef struct fastfs_service_generation_acquire_request {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t role;
    uint32_t reserved;
    fastfs_runtime_id client_id;
    fastfs_mount_id mount_id;
    fastfs_view_id view_id;
    fastfs_generation_id generation_id;
    uint64_t service_epoch;
    fastfs_runtime_id registration_token;
    uint8_t artifact_digest[32];
} fastfs_service_generation_acquire_request;

static inline void fastfs_service_generation_acquire_request_init(
    fastfs_service_generation_acquire_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    fastfs_runtime_id_init(&value->client_id);
    fastfs_runtime_id_init(&value->mount_id);
    fastfs_runtime_id_init(&value->view_id);
    fastfs_runtime_id_init(&value->generation_id);
    fastfs_runtime_id_init(&value->registration_token);
}

static inline int fastfs_service_generation_acquire_request_is_valid(
    const fastfs_service_generation_acquire_request *value)
{
    size_t index;
    int digest_nonzero = 0;
    if (!fastfs_struct_is_compatible(
            (const void *)value, (uint32_t)sizeof(*value)) ||
        value->role != FASTFS_SERVICE_REGISTRATION_ROLE_WORKER ||
        value->reserved != 0 || value->service_epoch == 0 ||
        !fastfs_runtime_id_is_valid(&value->client_id) ||
        !fastfs_runtime_id_is_valid(&value->mount_id) ||
        !fastfs_runtime_id_is_valid(&value->view_id) ||
        !fastfs_runtime_id_is_valid(&value->generation_id) ||
        !fastfs_runtime_id_is_valid(&value->registration_token) ||
        fastfs_runtime_id_is_zero(&value->client_id) ||
        fastfs_runtime_id_is_zero(&value->mount_id) ||
        fastfs_runtime_id_is_zero(&value->view_id) ||
        fastfs_runtime_id_is_zero(&value->generation_id) ||
        fastfs_runtime_id_is_zero(&value->registration_token)) {
        return 0;
    }
    for (index = 0; index != sizeof(value->artifact_digest); ++index) {
        if (value->artifact_digest[index] != 0) digest_nonzero = 1;
    }
    return digest_nonzero;
}

typedef struct fastfs_service_generation_release_request {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t role;
    uint32_t reserved;
    fastfs_runtime_id client_id;
    fastfs_mount_id mount_id;
    fastfs_view_id view_id;
    fastfs_generation_id generation_id;
    uint64_t service_epoch;
    uint64_t fencing_revision;
    fastfs_runtime_id registration_token;
    fastfs_runtime_id generation_lease_id;
} fastfs_service_generation_release_request;

static inline void fastfs_service_generation_release_request_init(
    fastfs_service_generation_release_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    fastfs_runtime_id_init(&value->client_id);
    fastfs_runtime_id_init(&value->mount_id);
    fastfs_runtime_id_init(&value->view_id);
    fastfs_runtime_id_init(&value->generation_id);
    fastfs_runtime_id_init(&value->registration_token);
    fastfs_runtime_id_init(&value->generation_lease_id);
}

static inline int fastfs_service_generation_release_request_is_valid(
    const fastfs_service_generation_release_request *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           value->role == FASTFS_SERVICE_REGISTRATION_ROLE_WORKER &&
           value->reserved == 0 && value->service_epoch != 0 &&
           value->fencing_revision != 0 &&
           fastfs_runtime_id_is_valid(&value->client_id) &&
           fastfs_runtime_id_is_valid(&value->mount_id) &&
           fastfs_runtime_id_is_valid(&value->view_id) &&
           fastfs_runtime_id_is_valid(&value->generation_id) &&
           fastfs_runtime_id_is_valid(&value->registration_token) &&
           fastfs_runtime_id_is_valid(&value->generation_lease_id) &&
           !fastfs_runtime_id_is_zero(&value->client_id) &&
           !fastfs_runtime_id_is_zero(&value->mount_id) &&
           !fastfs_runtime_id_is_zero(&value->view_id) &&
           !fastfs_runtime_id_is_zero(&value->generation_id) &&
           !fastfs_runtime_id_is_zero(&value->registration_token) &&
           !fastfs_runtime_id_is_zero(&value->generation_lease_id);
}

typedef struct fastfs_service_generation_lease_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t role;
    uint32_t reserved;
    uint64_t service_epoch;
    uint64_t fencing_revision;
    fastfs_runtime_id client_id;
    fastfs_mount_id mount_id;
    fastfs_view_id view_id;
    fastfs_generation_id generation_id;
    fastfs_runtime_id generation_lease_id;
} fastfs_service_generation_lease_reply;

static inline void fastfs_service_generation_lease_reply_init(
    fastfs_service_generation_lease_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    value->role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    fastfs_runtime_id_init(&value->client_id);
    fastfs_runtime_id_init(&value->mount_id);
    fastfs_runtime_id_init(&value->view_id);
    fastfs_runtime_id_init(&value->generation_id);
    fastfs_runtime_id_init(&value->generation_lease_id);
}

static inline int fastfs_service_generation_lease_reply_is_valid(
    const fastfs_service_generation_lease_reply *value)
{
    if (!fastfs_struct_is_compatible(
            (const void *)value, (uint32_t)sizeof(*value)) ||
        value->status < FASTFS_STATUS_OK ||
        value->status > FASTFS_STATUS_PROTOCOL || value->reserved != 0) {
        return 0;
    }
    if (value->status != FASTFS_STATUS_OK) return 1;
    return value->role == FASTFS_SERVICE_REGISTRATION_ROLE_WORKER &&
           value->service_epoch != 0 && value->fencing_revision != 0 &&
           fastfs_runtime_id_is_valid(&value->client_id) &&
           fastfs_runtime_id_is_valid(&value->mount_id) &&
           fastfs_runtime_id_is_valid(&value->view_id) &&
           fastfs_runtime_id_is_valid(&value->generation_id) &&
           fastfs_runtime_id_is_valid(&value->generation_lease_id) &&
           !fastfs_runtime_id_is_zero(&value->client_id) &&
           !fastfs_runtime_id_is_zero(&value->mount_id) &&
           !fastfs_runtime_id_is_zero(&value->view_id) &&
           !fastfs_runtime_id_is_zero(&value->generation_id) &&
           !fastfs_runtime_id_is_zero(&value->generation_lease_id);
}

/*
 * Worker resource-control wire。所有请求都必须带当前 registration proof；
 * Service 重新捕获 named-pipe peer 后，才把它映射为内部 participant lease。
 * 这些消息只承载块状控制面记账，不承载文件内容，也不用于逐 read。
 */
typedef struct fastfs_service_budget_identity {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t role;
    uint32_t reserved;
    fastfs_runtime_id client_id;
    uint64_t service_epoch;
    fastfs_runtime_id registration_token;
} fastfs_service_budget_identity;

static inline void fastfs_service_budget_identity_init(
    fastfs_service_budget_identity *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    fastfs_runtime_id_init(&value->client_id);
    fastfs_runtime_id_init(&value->registration_token);
}

static inline int fastfs_service_budget_identity_is_valid(
    const fastfs_service_budget_identity *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           value->role == FASTFS_SERVICE_REGISTRATION_ROLE_WORKER &&
           value->reserved == 0 && value->service_epoch != 0 &&
           fastfs_runtime_id_is_valid(&value->client_id) &&
           fastfs_runtime_id_is_valid(&value->registration_token) &&
           !fastfs_runtime_id_is_zero(&value->client_id) &&
           !fastfs_runtime_id_is_zero(&value->registration_token);
}

/*
 * FA10A SharedContentStore control identity.  This is deliberately distinct
 * from the budget identity: cache_domain_id scopes the user Store domain and
 * is never an OS identity or an authorization proof.
 */
typedef struct fastfs_service_store_identity {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t role;
    uint32_t reserved;
    fastfs_runtime_id client_id;
    uint64_t service_epoch;
    fastfs_runtime_id registration_token;
    fastfs_runtime_id cache_domain_id;
} fastfs_service_store_identity;

static inline void fastfs_service_store_identity_init(
    fastfs_service_store_identity *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    fastfs_runtime_id_init(&value->client_id);
    fastfs_runtime_id_init(&value->registration_token);
    fastfs_runtime_id_init(&value->cache_domain_id);
}

static inline int fastfs_service_store_identity_is_valid(
    const fastfs_service_store_identity *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->role == FASTFS_SERVICE_REGISTRATION_ROLE_WORKER &&
           value->reserved == 0 && value->service_epoch != 0 &&
           fastfs_runtime_id_is_valid(&value->client_id) &&
           fastfs_runtime_id_is_valid(&value->registration_token) &&
           fastfs_runtime_id_is_valid(&value->cache_domain_id) &&
           !fastfs_runtime_id_is_zero(&value->client_id) &&
           !fastfs_runtime_id_is_zero(&value->registration_token) &&
           !fastfs_runtime_id_is_zero(&value->cache_domain_id);
}

static inline int fastfs_service_store_request_key_matches_identity(
    const fastfs_service_store_identity *identity,
    const fastfs_request_key *request_key)
{
    return identity != NULL && request_key != NULL &&
           fastfs_service_store_identity_is_valid(identity) &&
           fastfs_request_key_is_valid(request_key) &&
           fastfs_runtime_id_equal(&identity->client_id,
                                   &request_key->client_id);
}

enum {
    FASTFS_SERVICE_STORE_DISPOSITION_REJECTED = 0,
    FASTFS_SERVICE_STORE_DISPOSITION_BUILD = 1,
    FASTFS_SERVICE_STORE_DISPOSITION_WAIT = 2,
    FASTFS_SERVICE_STORE_DISPOSITION_EXISTING = 3
};

enum {
    FASTFS_SERVICE_STORE_RESERVATION_BUILDING = 1,
    FASTFS_SERVICE_STORE_RESERVATION_COMMITTED = 2,
    FASTFS_SERVICE_STORE_RESERVATION_ABORTED = 3,
    FASTFS_SERVICE_STORE_RESERVATION_RECOVERY_PENDING = 4,
    FASTFS_SERVICE_STORE_RESERVATION_EXPIRED = 5
};

enum {
    FASTFS_SERVICE_STORE_PIN_ACTIVE = 1,
    FASTFS_SERVICE_STORE_PIN_RECOVERY_PENDING = 2,
    FASTFS_SERVICE_STORE_PIN_RELEASED = 3
};

enum {
    FASTFS_SERVICE_STORE_RECONCILE_BUILDER = 1,
    FASTFS_SERVICE_STORE_RECONCILE_PIN = 2,
    /* 同域、原 request key 的无应答 pin intent；不能代替跨用户授权。 */
    FASTFS_SERVICE_STORE_RECONCILE_PIN_INTENT = 3
};

#define FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES (UINT64_C(64) * UINT64_C(1024))
#define FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS UINT32_C(256)

enum {
    FASTFS_SERVICE_STORE_MAINTENANCE_REMOVED = 1,
    FASTFS_SERVICE_STORE_MAINTENANCE_DEFERRED = 2
};

typedef struct fastfs_service_store_builder_lease {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_runtime_id lease_id;
    fastfs_runtime_id reservation_id;
    fastfs_request_key request_key;
    uint64_t service_epoch;
    uint64_t deadline_unix_ms;
    /* Monotonic per-Service proof version; renew/reconcile issue a new one. */
    uint64_t fencing_revision;
} fastfs_service_store_builder_lease;

static inline void fastfs_service_store_request_key_init(
    fastfs_request_key *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->client_id);
    fastfs_runtime_id_init(&value->request_id);
}

static inline void fastfs_service_store_builder_lease_init(
    fastfs_service_store_builder_lease *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->lease_id);
    fastfs_runtime_id_init(&value->reservation_id);
    fastfs_service_store_request_key_init(&value->request_key);
}

static inline int fastfs_service_store_builder_lease_is_valid(
    const fastfs_service_store_builder_lease *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_runtime_id_is_valid(&value->lease_id) &&
           fastfs_runtime_id_is_valid(&value->reservation_id) &&
           fastfs_request_key_is_valid(&value->request_key) &&
           !fastfs_runtime_id_is_zero(&value->lease_id) &&
           !fastfs_runtime_id_is_zero(&value->reservation_id) &&
           value->service_epoch != 0 && value->deadline_unix_ms != 0 &&
           value->fencing_revision != 0;
}

/*
 * Canonical BuildKey bytes are relative to the complete frame payload.  The
 * Service validates the bounded span here; the Store codec remains the
 * authority for the actual canonical BuildKey contents.
 */
typedef struct fastfs_service_store_reserve_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_service_store_identity identity;
    fastfs_request_key request_key;
    fastfs_wire_span build_key;
} fastfs_service_store_reserve_request;

static inline void fastfs_service_store_reserve_request_init(
    fastfs_service_store_reserve_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_service_store_identity_init(&value->identity);
    fastfs_service_store_request_key_init(&value->request_key);
    fastfs_wire_span_init(&value->build_key, sizeof(*value), 0);
}

static inline int fastfs_service_store_reserve_request_is_valid(
    const fastfs_service_store_reserve_request *value,
    uint64_t payload_size)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_service_store_request_key_matches_identity(
               &value->identity, &value->request_key) &&
           fastfs_wire_span_is_valid(&value->build_key, payload_size) &&
           value->build_key.offset >= sizeof(*value) &&
           value->build_key.size != 0 &&
           value->build_key.size <= FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES;
}

typedef struct fastfs_service_store_reserve_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t disposition;
    uint32_t reserved;
    uint64_t service_epoch;
    fastfs_runtime_id reservation_id;
} fastfs_service_store_reserve_reply;

static inline void fastfs_service_store_reserve_reply_init(
    fastfs_service_store_reserve_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    value->disposition = FASTFS_SERVICE_STORE_DISPOSITION_REJECTED;
    fastfs_runtime_id_init(&value->reservation_id);
}

static inline int fastfs_service_store_reserve_reply_is_valid(
    const fastfs_service_store_reserve_reply *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->reserved == 0 &&
           value->disposition <= FASTFS_SERVICE_STORE_DISPOSITION_EXISTING &&
           fastfs_runtime_id_is_valid(&value->reservation_id);
}

typedef struct fastfs_service_store_lookup_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t state;
    uint32_t reserved;
    uint64_t service_epoch;
    fastfs_runtime_id reservation_id;
} fastfs_service_store_lookup_reply;

static inline void fastfs_service_store_lookup_reply_init(
    fastfs_service_store_lookup_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    value->state = 0;
    fastfs_runtime_id_init(&value->reservation_id);
}

static inline int fastfs_service_store_lookup_reply_is_valid(
    const fastfs_service_store_lookup_reply *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->reserved == 0 && value->state <= 2 &&
           fastfs_runtime_id_is_valid(&value->reservation_id);
}

typedef fastfs_service_store_reserve_request
    fastfs_service_store_lookup_request;

static inline void fastfs_service_store_lookup_request_init(
    fastfs_service_store_lookup_request *value)
{
    fastfs_service_store_reserve_request_init(value);
}

static inline int fastfs_service_store_lookup_request_is_valid(
    const fastfs_service_store_lookup_request *value,
    uint64_t payload_size)
{
    return fastfs_service_store_reserve_request_is_valid(value, payload_size);
}

typedef struct fastfs_service_store_acquire_builder_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_service_store_identity identity;
    fastfs_request_key request_key;
    fastfs_runtime_id reservation_id;
    uint64_t now_unix_ms;
    uint64_t lease_duration_ms;
    fastfs_wire_span build_key;
} fastfs_service_store_acquire_builder_request;

static inline void fastfs_service_store_acquire_builder_request_init(
    fastfs_service_store_acquire_builder_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_service_store_identity_init(&value->identity);
    fastfs_service_store_request_key_init(&value->request_key);
    fastfs_runtime_id_init(&value->reservation_id);
    fastfs_wire_span_init(&value->build_key, sizeof(*value), 0);
}

static inline int fastfs_service_store_acquire_builder_request_is_valid(
    const fastfs_service_store_acquire_builder_request *value,
    uint64_t payload_size)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_service_store_request_key_matches_identity(
               &value->identity, &value->request_key) &&
           fastfs_runtime_id_is_valid(&value->reservation_id) &&
           !fastfs_runtime_id_is_zero(&value->reservation_id) &&
           value->now_unix_ms != 0 && value->lease_duration_ms != 0 &&
           fastfs_wire_span_is_valid(&value->build_key, payload_size) &&
           value->build_key.offset >= sizeof(*value) &&
           value->build_key.size != 0 &&
           value->build_key.size <= FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES;
}

typedef struct fastfs_service_store_renew_builder_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_service_store_identity identity;
    fastfs_service_store_builder_lease lease;
    uint64_t now_unix_ms;
    uint64_t lease_duration_ms;
    fastfs_wire_span build_key;
} fastfs_service_store_renew_builder_request;

static inline void fastfs_service_store_renew_builder_request_init(
    fastfs_service_store_renew_builder_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_service_store_identity_init(&value->identity);
    fastfs_service_store_builder_lease_init(&value->lease);
    fastfs_wire_span_init(&value->build_key, sizeof(*value), 0);
}

static inline int fastfs_service_store_renew_builder_request_is_valid(
    const fastfs_service_store_renew_builder_request *value,
    uint64_t payload_size)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_service_store_identity_is_valid(&value->identity) &&
           fastfs_service_store_builder_lease_is_valid(&value->lease) &&
           fastfs_runtime_id_equal(&value->identity.client_id,
                                   &value->lease.request_key.client_id) &&
           value->now_unix_ms != 0 && value->lease_duration_ms != 0 &&
           fastfs_wire_span_is_valid(&value->build_key, payload_size) &&
           value->build_key.offset >= sizeof(*value) &&
           value->build_key.size != 0 &&
           value->build_key.size <= FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES;
}

typedef struct fastfs_service_store_commit_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_service_store_identity identity;
    fastfs_service_store_builder_lease lease;
    uint64_t now_unix_ms;
    fastfs_wire_span build_key;
    fastfs_wire_span descriptor;
} fastfs_service_store_commit_request;

static inline void fastfs_service_store_commit_request_init(
    fastfs_service_store_commit_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_service_store_identity_init(&value->identity);
    fastfs_service_store_builder_lease_init(&value->lease);
    fastfs_wire_span_init(&value->build_key, sizeof(*value), 0);
    fastfs_wire_span_init(&value->descriptor, sizeof(*value), 0);
}

static inline int fastfs_service_store_commit_request_is_valid(
    const fastfs_service_store_commit_request *value,
    uint64_t payload_size)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_service_store_identity_is_valid(&value->identity) &&
           fastfs_service_store_builder_lease_is_valid(&value->lease) &&
           fastfs_runtime_id_equal(&value->identity.client_id,
                                   &value->lease.request_key.client_id) &&
           value->now_unix_ms != 0 &&
           fastfs_wire_span_is_valid(&value->build_key, payload_size) &&
           fastfs_wire_span_is_valid(&value->descriptor, payload_size) &&
           value->build_key.offset >= sizeof(*value) &&
           value->build_key.size != 0 &&
           value->build_key.size <= FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES &&
           value->descriptor.offset >= sizeof(*value) &&
           value->descriptor.size != 0 &&
           value->descriptor.size <= FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES;
}

typedef fastfs_service_store_commit_request fastfs_service_store_abort_request;

static inline void fastfs_service_store_abort_request_init(
    fastfs_service_store_abort_request *value)
{
    fastfs_service_store_commit_request_init(value);
}

static inline int fastfs_service_store_abort_request_is_valid(
    const fastfs_service_store_abort_request *value,
    uint64_t payload_size)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_service_store_identity_is_valid(&value->identity) &&
           fastfs_service_store_builder_lease_is_valid(&value->lease) &&
           fastfs_runtime_id_equal(&value->identity.client_id,
                                   &value->lease.request_key.client_id) &&
           value->now_unix_ms != 0 &&
           fastfs_wire_span_is_valid(&value->build_key, payload_size) &&
           value->build_key.offset >= sizeof(*value) &&
           value->build_key.size != 0 &&
           value->build_key.size <= FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES;
}

typedef struct fastfs_service_store_builder_lease_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t reserved;
    uint64_t service_epoch;
    fastfs_service_store_builder_lease lease;
} fastfs_service_store_builder_lease_reply;

static inline void fastfs_service_store_builder_lease_reply_init(
    fastfs_service_store_builder_lease_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    fastfs_service_store_builder_lease_init(&value->lease);
}

static inline int fastfs_service_store_builder_lease_reply_is_valid(
    const fastfs_service_store_builder_lease_reply *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->status <= FASTFS_STATUS_PROTOCOL && value->reserved == 0 &&
           (value->status != FASTFS_STATUS_OK ||
            (value->service_epoch != 0 &&
             fastfs_service_store_builder_lease_is_valid(&value->lease)));
}

typedef struct fastfs_service_store_operation_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t reserved;
    uint64_t service_epoch;
    fastfs_runtime_id reservation_id;
} fastfs_service_store_operation_reply;

static inline void fastfs_service_store_operation_reply_init(
    fastfs_service_store_operation_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    fastfs_runtime_id_init(&value->reservation_id);
}

/*
 * Service 重启后的显式恢复请求。identity 是当前注册 epoch/token；builder
 * lease 或 pin proof 保留旧 epoch，由 Service 在当前 authenticated peer 下
 * 重新核验。两个 span 只按 kind 使用，未使用的 span 必须保持空。
 */
typedef struct fastfs_service_store_reconcile_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_service_store_identity identity;
    uint32_t kind;
    uint32_t reserved;
    fastfs_service_store_builder_lease builder_lease;
    fastfs_request_key pin_request_key;
    fastfs_runtime_id pin_id;
    fastfs_runtime_id holder_id;
    fastfs_runtime_id generation_id;
    uint64_t old_service_epoch;
    uint64_t now_unix_ms;
    uint64_t lease_duration_ms;
    fastfs_wire_span build_key;
    fastfs_wire_span descriptor;
    /* The old pin proof version; it must be presented for UNPIN. */
    uint64_t fencing_revision;
} fastfs_service_store_reconcile_request;

static inline void fastfs_service_store_reconcile_request_init(
    fastfs_service_store_reconcile_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_service_store_identity_init(&value->identity);
    fastfs_service_store_builder_lease_init(&value->builder_lease);
    fastfs_service_store_request_key_init(&value->pin_request_key);
    fastfs_runtime_id_init(&value->pin_id);
    fastfs_runtime_id_init(&value->holder_id);
    fastfs_runtime_id_init(&value->generation_id);
    fastfs_wire_span_init(&value->build_key, sizeof(*value), 0);
    fastfs_wire_span_init(&value->descriptor, sizeof(*value), 0);
}

static inline int fastfs_service_store_reconcile_request_is_valid(
    const fastfs_service_store_reconcile_request *value,
    uint64_t payload_size)
{
    if (!fastfs_struct_is_compatible(
            (const fastfs_struct_header *)value,
            (uint32_t)sizeof(*value)) ||
        !fastfs_service_store_identity_is_valid(&value->identity) ||
        value->reserved != 0 ||
        !fastfs_wire_span_is_valid(&value->build_key, payload_size) ||
        !fastfs_wire_span_is_valid(&value->descriptor, payload_size)) {
        return 0;
    }
    const int empty_build = value->build_key.offset == sizeof(*value) &&
        value->build_key.size == 0;
    const int empty_descriptor = value->descriptor.offset == sizeof(*value) &&
        value->descriptor.size == 0;
    if (value->kind == FASTFS_SERVICE_STORE_RECONCILE_BUILDER) {
        return fastfs_service_store_builder_lease_is_valid(
                   &value->builder_lease) &&
               fastfs_runtime_id_equal(
                   &value->identity.client_id,
                   &value->builder_lease.request_key.client_id) &&
               value->builder_lease.service_epoch != value->identity.service_epoch &&
               value->now_unix_ms != 0 && value->lease_duration_ms != 0 &&
               value->build_key.offset >= sizeof(*value) &&
               value->build_key.size != 0 &&
               value->build_key.size <= FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES &&
               empty_descriptor;
    }
    if (value->kind == FASTFS_SERVICE_STORE_RECONCILE_PIN_INTENT) {
        return fastfs_service_store_request_key_matches_identity(
                   &value->identity, &value->pin_request_key) &&
               fastfs_runtime_id_is_valid(&value->holder_id) &&
               fastfs_runtime_id_is_valid(&value->generation_id) &&
               !fastfs_runtime_id_is_zero(&value->holder_id) &&
               !fastfs_runtime_id_is_zero(&value->generation_id) &&
               fastfs_runtime_id_is_zero(&value->pin_id) &&
               value->old_service_epoch == 0 &&
               value->fencing_revision == 0 &&
               value->now_unix_ms == 0 && value->lease_duration_ms == 0 &&
               empty_build && value->descriptor.offset == sizeof(*value) &&
               value->descriptor.size != 0 &&
               value->descriptor.size <= FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES;
    }
    if (value->kind == FASTFS_SERVICE_STORE_RECONCILE_PIN) {
        return fastfs_service_store_request_key_matches_identity(
                   &value->identity, &value->pin_request_key) &&
               fastfs_runtime_id_is_valid(&value->pin_id) &&
               fastfs_runtime_id_is_valid(&value->holder_id) &&
               fastfs_runtime_id_is_valid(&value->generation_id) &&
               !fastfs_runtime_id_is_zero(&value->pin_id) &&
               !fastfs_runtime_id_is_zero(&value->holder_id) &&
               !fastfs_runtime_id_is_zero(&value->generation_id) &&
               value->old_service_epoch != 0 &&
               value->fencing_revision != 0 &&
               value->old_service_epoch != value->identity.service_epoch &&
               empty_build &&
               value->descriptor.offset == sizeof(*value) &&
               value->descriptor.size != 0 &&
               value->descriptor.size <= FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES;
    }
    return 0;
}

typedef struct fastfs_service_store_pin_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_service_store_identity identity;
    fastfs_request_key request_key;
    fastfs_runtime_id holder_id;
    fastfs_runtime_id generation_id;
    fastfs_wire_span descriptor;
} fastfs_service_store_pin_request;

static inline void fastfs_service_store_pin_request_init(
    fastfs_service_store_pin_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_service_store_identity_init(&value->identity);
    fastfs_service_store_request_key_init(&value->request_key);
    fastfs_runtime_id_init(&value->holder_id);
    fastfs_runtime_id_init(&value->generation_id);
    fastfs_wire_span_init(&value->descriptor, sizeof(*value), 0);
}

static inline int fastfs_service_store_pin_request_is_valid(
    const fastfs_service_store_pin_request *value,
    uint64_t payload_size)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_service_store_request_key_matches_identity(
               &value->identity, &value->request_key) &&
           fastfs_runtime_id_is_valid(&value->holder_id) &&
           fastfs_runtime_id_is_valid(&value->generation_id) &&
           !fastfs_runtime_id_is_zero(&value->holder_id) &&
           !fastfs_runtime_id_is_zero(&value->generation_id) &&
           fastfs_wire_span_is_valid(&value->descriptor, payload_size) &&
           value->descriptor.offset == sizeof(*value) &&
           value->descriptor.size != 0 &&
           value->descriptor.size <= FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES;
}

typedef struct fastfs_service_store_unpin_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_service_store_identity identity;
    /* request_key is the idempotency key for this UNPIN operation. */
    fastfs_request_key request_key;
    /* The remaining fields identify the original PIN lease. */
    fastfs_request_key pin_request_key;
    fastfs_runtime_id pin_id;
    fastfs_runtime_id holder_id;
    fastfs_runtime_id generation_id;
    fastfs_wire_span descriptor;
    uint64_t fencing_revision;
} fastfs_service_store_unpin_request;

/* Service 持有每个 mount-view 的 pin intent/proof journal；Worker 只提交
 * 已导入 Store 对象的 canonical descriptor 与稳定 owner/request identity。 */
typedef struct fastfs_service_store_pin_view_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_service_store_identity identity;
    fastfs_view_id view_id;
    fastfs_generation_id generation_id;
    fastfs_runtime_id pin_request_id;
    fastfs_runtime_id unpin_request_id;
    fastfs_runtime_id holder_id;
    fastfs_wire_span descriptor;
} fastfs_service_store_pin_view_request;

/* Service epoch 变化后，由仍存活的原 Worker 按 view 请求重绑 pin proof。
 * 不接受客户端自报 pin id、descriptor 或 fencing revision。 */
typedef struct fastfs_service_store_reconcile_view_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_service_store_identity identity;
    fastfs_view_id view_id;
    fastfs_generation_id generation_id;
} fastfs_service_store_reconcile_view_request;

static inline void fastfs_service_store_reconcile_view_request_init(
    fastfs_service_store_reconcile_view_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_service_store_identity_init(&value->identity);
    fastfs_runtime_id_init(&value->view_id);
    fastfs_runtime_id_init(&value->generation_id);
}

static inline int fastfs_service_store_reconcile_view_request_is_valid(
    const fastfs_service_store_reconcile_view_request *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value, (uint32_t)sizeof(*value)) &&
           fastfs_service_store_identity_is_valid(&value->identity) &&
           fastfs_runtime_id_is_valid(&value->view_id) &&
           fastfs_runtime_id_is_valid(&value->generation_id) &&
           !fastfs_runtime_id_is_zero(&value->view_id) &&
           !fastfs_runtime_id_is_zero(&value->generation_id) &&
           !fastfs_runtime_id_equal(&value->view_id, &value->generation_id);
}

static inline void fastfs_service_store_pin_view_request_init(
    fastfs_service_store_pin_view_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_service_store_identity_init(&value->identity);
    fastfs_runtime_id_init(&value->view_id);
    fastfs_runtime_id_init(&value->generation_id);
    fastfs_runtime_id_init(&value->pin_request_id);
    fastfs_runtime_id_init(&value->unpin_request_id);
    fastfs_runtime_id_init(&value->holder_id);
    fastfs_wire_span_init(&value->descriptor, sizeof(*value), 0);
}

static inline int fastfs_service_store_pin_view_request_is_valid(
    const fastfs_service_store_pin_view_request *value,
    uint64_t payload_size)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value, (uint32_t)sizeof(*value)) &&
           fastfs_service_store_identity_is_valid(&value->identity) &&
           fastfs_runtime_id_is_valid(&value->view_id) &&
           fastfs_runtime_id_is_valid(&value->generation_id) &&
           fastfs_runtime_id_is_valid(&value->pin_request_id) &&
           fastfs_runtime_id_is_valid(&value->unpin_request_id) &&
           fastfs_runtime_id_is_valid(&value->holder_id) &&
           !fastfs_runtime_id_is_zero(&value->view_id) &&
           !fastfs_runtime_id_is_zero(&value->generation_id) &&
           !fastfs_runtime_id_is_zero(&value->pin_request_id) &&
           !fastfs_runtime_id_is_zero(&value->unpin_request_id) &&
           !fastfs_runtime_id_is_zero(&value->holder_id) &&
           !fastfs_runtime_id_equal(&value->view_id, &value->generation_id) &&
           !fastfs_runtime_id_equal(&value->pin_request_id,
                                    &value->unpin_request_id) &&
           fastfs_wire_span_is_valid(&value->descriptor, payload_size) &&
           value->descriptor.offset == sizeof(*value) &&
           value->descriptor.size != 0 &&
           value->descriptor.size <= FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES;
}

/* 只以 Service journal 中的 exact owner proof 定位 UNPIN，不接收客户端
 * 自报 pin id、fencing revision 或可替换 descriptor。 */
typedef struct fastfs_service_store_unpin_view_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_service_store_identity identity;
    fastfs_view_id view_id;
    fastfs_generation_id generation_id;
} fastfs_service_store_unpin_view_request;

static inline void fastfs_service_store_unpin_view_request_init(
    fastfs_service_store_unpin_view_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_service_store_identity_init(&value->identity);
    fastfs_runtime_id_init(&value->view_id);
    fastfs_runtime_id_init(&value->generation_id);
}

static inline int fastfs_service_store_unpin_view_request_is_valid(
    const fastfs_service_store_unpin_view_request *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value, (uint32_t)sizeof(*value)) &&
           fastfs_service_store_identity_is_valid(&value->identity) &&
           fastfs_runtime_id_is_valid(&value->view_id) &&
           fastfs_runtime_id_is_valid(&value->generation_id) &&
           !fastfs_runtime_id_is_zero(&value->view_id) &&
           !fastfs_runtime_id_is_zero(&value->generation_id);
}

static inline void fastfs_service_store_unpin_request_init(
    fastfs_service_store_unpin_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_service_store_identity_init(&value->identity);
    fastfs_service_store_request_key_init(&value->request_key);
    fastfs_service_store_request_key_init(&value->pin_request_key);
    fastfs_runtime_id_init(&value->pin_id);
    fastfs_runtime_id_init(&value->holder_id);
    fastfs_runtime_id_init(&value->generation_id);
    fastfs_wire_span_init(&value->descriptor, sizeof(*value), 0);
}

static inline int fastfs_service_store_unpin_request_is_valid(
    const fastfs_service_store_unpin_request *value,
    uint64_t payload_size)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_service_store_request_key_matches_identity(
               &value->identity, &value->request_key) &&
           fastfs_service_store_request_key_matches_identity(
               &value->identity, &value->pin_request_key) &&
           fastfs_runtime_id_is_valid(&value->pin_id) &&
           fastfs_runtime_id_is_valid(&value->holder_id) &&
           fastfs_runtime_id_is_valid(&value->generation_id) &&
           !fastfs_runtime_id_is_zero(&value->pin_id) &&
           !fastfs_runtime_id_is_zero(&value->holder_id) &&
           !fastfs_runtime_id_is_zero(&value->generation_id) &&
           value->fencing_revision != 0 &&
           fastfs_wire_span_is_valid(&value->descriptor, payload_size) &&
           value->descriptor.offset == sizeof(*value) &&
           value->descriptor.size != 0 &&
           value->descriptor.size <= FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES;
}

typedef struct fastfs_service_store_pin_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t state;
    uint32_t reserved;
    uint64_t service_epoch;
    fastfs_runtime_id pin_id;
    fastfs_runtime_id holder_id;
    fastfs_runtime_id generation_id;
    /* Current pin proof version returned for PIN/RECONCILE/UNPIN. */
    uint64_t fencing_revision;
} fastfs_service_store_pin_reply;

static inline void fastfs_service_store_pin_reply_init(
    fastfs_service_store_pin_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    fastfs_runtime_id_init(&value->pin_id);
    fastfs_runtime_id_init(&value->holder_id);
    fastfs_runtime_id_init(&value->generation_id);
}

#define FASTFS_SERVICE_STORE_SECTION_NAME_MAX 128

/* Service 仅按当前 Worker registration 与 view 的持久 owner proof 开映射。 */
typedef struct fastfs_service_store_open_section_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_service_store_identity identity;
    fastfs_runtime_id view_id;
    fastfs_runtime_id generation_id;
} fastfs_service_store_open_section_request;

static inline void fastfs_service_store_open_section_request_init(
    fastfs_service_store_open_section_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_service_store_identity_init(&value->identity);
    fastfs_runtime_id_init(&value->view_id);
    fastfs_runtime_id_init(&value->generation_id);
}

static inline int fastfs_service_store_open_section_request_is_valid(
    const fastfs_service_store_open_section_request *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_service_store_identity_is_valid(&value->identity) &&
           fastfs_runtime_id_is_valid(&value->view_id) &&
           fastfs_runtime_id_is_valid(&value->generation_id) &&
           !fastfs_runtime_id_is_zero(&value->view_id) &&
           !fastfs_runtime_id_is_zero(&value->generation_id);
}

static inline int fastfs_service_store_section_name_is_valid(
    const char *name)
{
    static const char local_prefix[] = "Local\\FastFS.Test.Section.v1.";
    static const char global_prefix[] = "Global\\FastFS.Section.v1.";
    static const char global_test_prefix[] =
        "Global\\FastFS.Test.Section.v1.";
    size_t prefix_size = 0;
    size_t name_size = 0;
    size_t index = 0;
    if (name == NULL) return 0;
    while (name_size < FASTFS_SERVICE_STORE_SECTION_NAME_MAX &&
           name[name_size] != '\0') ++name_size;
    if (name_size >= FASTFS_SERVICE_STORE_SECTION_NAME_MAX) return 0;
    if (name_size == sizeof(local_prefix) - 1 + 32 &&
        memcmp(name, local_prefix, sizeof(local_prefix) - 1) == 0)
        prefix_size = sizeof(local_prefix) - 1;
    else if (name_size == sizeof(global_prefix) - 1 + 32 &&
             memcmp(name, global_prefix, sizeof(global_prefix) - 1) == 0)
        prefix_size = sizeof(global_prefix) - 1;
    else if (name_size == sizeof(global_test_prefix) - 1 + 32 &&
             memcmp(name, global_test_prefix,
                    sizeof(global_test_prefix) - 1) == 0)
        prefix_size = sizeof(global_test_prefix) - 1;
    else
        return 0;
    for (index = 0; index != prefix_size + 32; ++index) {
        const char ch = name[index];
        if (index < prefix_size) continue;
        if (!((ch >= '0' && ch <= '9') ||
              (ch >= 'a' && ch <= 'f'))) return 0;
    }
    return name_size == prefix_size + 32 &&
           name[prefix_size + 32] == '\0';
}

typedef struct fastfs_service_store_open_section_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t reserved;
    uint64_t service_epoch;
    uint64_t section_size;
    fastfs_wire_span descriptor;
    char section_name[FASTFS_SERVICE_STORE_SECTION_NAME_MAX];
} fastfs_service_store_open_section_reply;

static inline void fastfs_service_store_open_section_reply_init(
    fastfs_service_store_open_section_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    fastfs_wire_span_init(&value->descriptor, sizeof(*value), 0);
}

static inline int fastfs_service_store_open_section_reply_is_valid(
    const fastfs_service_store_open_section_reply *value,
    uint64_t payload_size)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->status <= FASTFS_STATUS_PROTOCOL && value->reserved == 0 &&
           (value->status != FASTFS_STATUS_OK ||
            (value->service_epoch != 0 && value->section_size != 0 &&
             fastfs_service_store_section_name_is_valid(value->section_name) &&
             fastfs_wire_span_is_valid(&value->descriptor, payload_size) &&
             value->descriptor.offset == sizeof(*value) &&
             value->descriptor.size != 0 &&
             value->descriptor.size <= FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES));
}

typedef struct fastfs_service_store_close_section_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_service_store_identity identity;
    fastfs_runtime_id view_id;
    fastfs_runtime_id generation_id;
} fastfs_service_store_close_section_request;

static inline void fastfs_service_store_close_section_request_init(
    fastfs_service_store_close_section_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_service_store_identity_init(&value->identity);
    fastfs_runtime_id_init(&value->view_id);
    fastfs_runtime_id_init(&value->generation_id);
}

static inline int fastfs_service_store_close_section_request_is_valid(
    const fastfs_service_store_close_section_request *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_service_store_identity_is_valid(&value->identity) &&
           fastfs_runtime_id_is_valid(&value->view_id) &&
           fastfs_runtime_id_is_valid(&value->generation_id) &&
           !fastfs_runtime_id_is_zero(&value->view_id) &&
           !fastfs_runtime_id_is_zero(&value->generation_id);
}

typedef struct fastfs_service_store_close_section_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t reserved;
} fastfs_service_store_close_section_reply;

static inline void fastfs_service_store_close_section_reply_init(
    fastfs_service_store_close_section_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
}

static inline int fastfs_service_store_close_section_reply_is_valid(
    const fastfs_service_store_close_section_reply *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->status <= FASTFS_STATUS_PROTOCOL && value->reserved == 0;
}

static inline int fastfs_service_store_pin_reply_is_valid(
    const fastfs_service_store_pin_reply *value)
{
    if (!fastfs_struct_is_compatible(
            (const fastfs_struct_header *)value,
            (uint32_t)sizeof(*value)) ||
        value->status > FASTFS_STATUS_PROTOCOL || value->reserved != 0 ||
        value->state > FASTFS_SERVICE_STORE_PIN_RELEASED) return 0;
    return value->status != FASTFS_STATUS_OK ||
           (value->service_epoch != 0 &&
            (value->state == FASTFS_SERVICE_STORE_PIN_ACTIVE ||
             value->state == FASTFS_SERVICE_STORE_PIN_RELEASED) &&
            fastfs_runtime_id_is_valid(&value->pin_id) &&
            fastfs_runtime_id_is_valid(&value->holder_id) &&
            fastfs_runtime_id_is_valid(&value->generation_id) &&
            !fastfs_runtime_id_is_zero(&value->pin_id) &&
            !fastfs_runtime_id_is_zero(&value->holder_id) &&
            !fastfs_runtime_id_is_zero(&value->generation_id) &&
            value->fencing_revision != 0);
}

/* 26/27 号消息的可变部分只允许由这些固定 entry 承载 canonical descriptor。 */
typedef struct fastfs_service_store_maintenance_descriptor {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t reserved;
    uint32_t reserved2;
    fastfs_wire_span descriptor;
} fastfs_service_store_maintenance_descriptor;

static inline void fastfs_service_store_maintenance_descriptor_init(
    fastfs_service_store_maintenance_descriptor *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_wire_span_init(&value->descriptor, sizeof(*value), 0);
}

static inline int fastfs_service_store_maintenance_descriptor_is_valid(
    const fastfs_service_store_maintenance_descriptor *value,
    uint64_t payload_size)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->reserved == 0 && value->reserved2 == 0 &&
           fastfs_wire_span_is_valid(&value->descriptor, payload_size) &&
           value->descriptor.offset >= sizeof(*value) &&
           value->descriptor.size != 0 &&
           value->descriptor.size <= FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES;
}

typedef struct fastfs_service_store_maintenance_report_entry {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t disposition;
    uint32_t reserved;
    fastfs_wire_span descriptor;
} fastfs_service_store_maintenance_report_entry;

static inline void fastfs_service_store_maintenance_report_entry_init(
    fastfs_service_store_maintenance_report_entry *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->disposition = FASTFS_SERVICE_STORE_MAINTENANCE_DEFERRED;
    fastfs_wire_span_init(&value->descriptor, sizeof(*value), 0);
}

static inline int fastfs_service_store_maintenance_report_entry_is_valid(
    const fastfs_service_store_maintenance_report_entry *value,
    uint64_t payload_size)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->reserved == 0 &&
           (value->disposition == FASTFS_SERVICE_STORE_MAINTENANCE_REMOVED ||
            value->disposition == FASTFS_SERVICE_STORE_MAINTENANCE_DEFERRED) &&
           fastfs_wire_span_is_valid(&value->descriptor, payload_size) &&
           value->descriptor.offset >= sizeof(*value) &&
           value->descriptor.size != 0 &&
           value->descriptor.size <= FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES;
}

static inline int fastfs_service_store_maintenance_array_is_valid(
    const fastfs_wire_span *value,
    uint64_t payload_size)
{
    return value != NULL && fastfs_wire_span_is_valid(value, payload_size) &&
           value->size % sizeof(fastfs_service_store_maintenance_descriptor) == 0 &&
           value->size / sizeof(fastfs_service_store_maintenance_descriptor) <=
               FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS;
}

typedef struct fastfs_service_store_maintenance_plan_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_service_store_identity identity;
    fastfs_request_key request_key;
    uint64_t now_unix_ms;
    uint32_t max_object_candidates;
    uint32_t max_retained_roots;
    uint32_t reserved;
    uint32_t reserved2;
    fastfs_wire_span object_candidates;
    fastfs_wire_span retained_objects;
} fastfs_service_store_maintenance_plan_request;

static inline void fastfs_service_store_maintenance_plan_request_init(
    fastfs_service_store_maintenance_plan_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_service_store_identity_init(&value->identity);
    fastfs_service_store_request_key_init(&value->request_key);
    value->max_object_candidates = FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS;
    value->max_retained_roots = FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS;
    fastfs_wire_span_init(&value->object_candidates, sizeof(*value), 0);
    fastfs_wire_span_init(&value->retained_objects, sizeof(*value), 0);
}

static inline int fastfs_service_store_maintenance_plan_request_is_valid(
    const fastfs_service_store_maintenance_plan_request *value,
    uint64_t payload_size)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_service_store_request_key_matches_identity(
               &value->identity, &value->request_key) &&
           value->now_unix_ms != 0 && value->reserved == 0 &&
           value->reserved2 == 0 && value->max_object_candidates != 0 &&
           value->max_object_candidates <=
               FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS &&
           value->max_retained_roots != 0 &&
           value->max_retained_roots <=
               FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS &&
           fastfs_service_store_maintenance_array_is_valid(
               &value->object_candidates, payload_size) &&
           fastfs_service_store_maintenance_array_is_valid(
               &value->retained_objects, payload_size) &&
           value->object_candidates.offset >= sizeof(*value) &&
           value->retained_objects.offset >= sizeof(*value) &&
           value->object_candidates.size /
                   sizeof(fastfs_service_store_maintenance_descriptor) <=
               value->max_object_candidates &&
           value->retained_objects.size /
                   sizeof(fastfs_service_store_maintenance_descriptor) <=
               value->max_retained_roots;
}

typedef struct fastfs_service_store_maintenance_plan_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t reserved;
    uint64_t service_epoch;
    uint64_t fencing_revision;
    fastfs_request_key request_key;
    fastfs_runtime_id cache_domain_id;
    uint32_t object_candidate_count;
    uint32_t retained_root_count;
    uint32_t deferred_count;
    uint32_t reserved2;
    fastfs_wire_span object_candidates;
    fastfs_wire_span retained_objects;
    fastfs_wire_span deferred_objects;
} fastfs_service_store_maintenance_plan_reply;

static inline void fastfs_service_store_maintenance_plan_reply_init(
    fastfs_service_store_maintenance_plan_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    fastfs_service_store_request_key_init(&value->request_key);
    fastfs_runtime_id_init(&value->cache_domain_id);
    fastfs_wire_span_init(&value->object_candidates, sizeof(*value), 0);
    fastfs_wire_span_init(&value->retained_objects, sizeof(*value), 0);
    fastfs_wire_span_init(&value->deferred_objects, sizeof(*value), 0);
}

static inline int fastfs_service_store_maintenance_plan_reply_is_valid(
    const fastfs_service_store_maintenance_plan_reply *value,
    uint64_t payload_size)
{
    if (!fastfs_struct_is_compatible(
            (const fastfs_struct_header *)value,
            (uint32_t)sizeof(*value)) ||
        value->status > FASTFS_STATUS_PROTOCOL || value->reserved != 0 ||
        value->reserved2 != 0 ||
        !fastfs_service_store_maintenance_array_is_valid(
            &value->object_candidates, payload_size) ||
        !fastfs_service_store_maintenance_array_is_valid(
            &value->retained_objects, payload_size) ||
        !fastfs_service_store_maintenance_array_is_valid(
            &value->deferred_objects, payload_size) ||
        value->object_candidates.offset < sizeof(*value) ||
        value->retained_objects.offset < sizeof(*value) ||
        value->deferred_objects.offset < sizeof(*value)) return 0;
    if (value->status != FASTFS_STATUS_OK) return 1;
    return value->service_epoch != 0 && value->fencing_revision != 0 &&
           fastfs_request_key_is_valid(&value->request_key) &&
           fastfs_runtime_id_is_valid(&value->cache_domain_id) &&
           !fastfs_runtime_id_is_zero(&value->cache_domain_id) &&
           value->object_candidate_count == value->object_candidates.size /
               sizeof(fastfs_service_store_maintenance_descriptor) &&
           value->retained_root_count == value->retained_objects.size /
               sizeof(fastfs_service_store_maintenance_descriptor) &&
           value->deferred_count == value->deferred_objects.size /
               sizeof(fastfs_service_store_maintenance_descriptor) &&
           value->object_candidate_count <=
               FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS &&
           value->retained_root_count <=
               FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS &&
           value->deferred_count <= FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS;
}

typedef struct fastfs_service_store_maintenance_report_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_service_store_identity identity;
    fastfs_request_key request_key;
    fastfs_request_key plan_request_key;
    uint64_t plan_fencing_revision;
    fastfs_wire_span entries;
} fastfs_service_store_maintenance_report_request;

static inline void fastfs_service_store_maintenance_report_request_init(
    fastfs_service_store_maintenance_report_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_service_store_identity_init(&value->identity);
    fastfs_service_store_request_key_init(&value->request_key);
    fastfs_service_store_request_key_init(&value->plan_request_key);
    fastfs_wire_span_init(&value->entries, sizeof(*value), 0);
}

static inline int fastfs_service_store_maintenance_report_request_is_valid(
    const fastfs_service_store_maintenance_report_request *value,
    uint64_t payload_size)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_service_store_request_key_matches_identity(
               &value->identity, &value->request_key) &&
           fastfs_service_store_request_key_matches_identity(
               &value->identity, &value->plan_request_key) &&
           value->plan_fencing_revision != 0 &&
           fastfs_wire_span_is_valid(&value->entries, payload_size) &&
           value->entries.offset >= sizeof(*value) &&
           value->entries.size %
                   sizeof(fastfs_service_store_maintenance_report_entry) == 0 &&
           value->entries.size /
                   sizeof(fastfs_service_store_maintenance_report_entry) <=
               FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS;
}

typedef struct fastfs_service_store_maintenance_report_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t reserved;
    uint64_t service_epoch;
    uint64_t plan_fencing_revision;
    uint32_t object_candidate_count;
    uint32_t objects_removed;
    uint32_t object_deferred;
    uint32_t reserved2;
} fastfs_service_store_maintenance_report_reply;

static inline void fastfs_service_store_maintenance_report_reply_init(
    fastfs_service_store_maintenance_report_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
}

static inline int fastfs_service_store_maintenance_report_reply_is_valid(
    const fastfs_service_store_maintenance_report_reply *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->status <= FASTFS_STATUS_PROTOCOL && value->reserved == 0 &&
           value->reserved2 == 0 &&
           (value->status != FASTFS_STATUS_OK ||
            (value->service_epoch != 0 &&
             value->plan_fencing_revision != 0 &&
             value->object_candidate_count <=
                 FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS &&
             value->objects_removed <= value->object_candidate_count &&
             value->object_deferred <= value->object_candidate_count &&
             value->objects_removed + value->object_deferred ==
                 value->object_candidate_count));
}

static inline int fastfs_service_store_operation_reply_is_valid(
    const fastfs_service_store_operation_reply *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->status <= FASTFS_STATUS_PROTOCOL && value->reserved == 0 &&
           (value->status != FASTFS_STATUS_OK ||
            (value->service_epoch != 0 &&
             fastfs_runtime_id_is_valid(&value->reservation_id) &&
             !fastfs_runtime_id_is_zero(&value->reservation_id)));
}

typedef struct fastfs_service_budget_reserve_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_service_budget_identity identity;
    fastfs_request_key request_key;
    fastfs_build_key build_key;
    uint32_t category;
    uint32_t reserved;
    uint64_t requested_bytes;
    uint64_t lease_deadline_unix_ms;
} fastfs_service_budget_reserve_request;

static inline void fastfs_service_budget_reserve_request_init(
    fastfs_service_budget_reserve_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_service_budget_identity_init(&value->identity);
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    value->build_key.struct_size = (uint32_t)sizeof(value->build_key);
    value->build_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    memset(&value->build_key.source_digest,
           0,
           sizeof(value->build_key.source_digest));
    value->build_key.source_digest.struct_size =
        (uint32_t)sizeof(value->build_key.source_digest);
    value->build_key.source_digest.abi_version = FASTFS_CONTRACT_ABI_VERSION;
}

static inline int fastfs_service_budget_reserve_request_is_valid(
    const fastfs_service_budget_reserve_request *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           fastfs_service_budget_identity_is_valid(&value->identity) &&
           fastfs_request_key_is_valid(&value->request_key) &&
           fastfs_build_key_is_valid(&value->build_key) &&
           value->category >= FASTFS_BUDGET_CATEGORY_DECODER &&
           value->category <= FASTFS_BUDGET_CATEGORY_TRANSIENT &&
           value->reserved == 0 && value->requested_bytes != 0 &&
           value->lease_deadline_unix_ms != 0;
}

typedef struct fastfs_service_budget_reservation_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_service_budget_identity identity;
    fastfs_runtime_id reservation_id;
    uint64_t committed_bytes;
} fastfs_service_budget_reservation_request;

/*
 * Service 重启后 reservation 仍由 ledger 持有，但 registration token/epoch
 * 已失效。Worker 必须用完整的稳定 identity、BuildKey 和额度快照显式
 * reconcile；单独 report_usage 不得把未知 reservation 重新变成 READY。
 */
typedef struct fastfs_service_budget_reconcile_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_service_budget_identity identity;
    fastfs_runtime_id reservation_id;
    fastfs_request_key request_key;
    fastfs_build_key build_key;
    uint32_t category;
    uint32_t reserved;
    uint64_t requested_bytes;
    uint64_t granted_bytes;
    uint64_t committed_bytes;
    uint64_t lease_deadline_unix_ms;
} fastfs_service_budget_reconcile_request;

static inline void fastfs_service_budget_reconcile_request_init(
    fastfs_service_budget_reconcile_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_service_budget_identity_init(&value->identity);
    fastfs_runtime_id_init(&value->reservation_id);
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    value->build_key.struct_size = (uint32_t)sizeof(value->build_key);
    value->build_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->build_key.source_digest.struct_size =
        (uint32_t)sizeof(value->build_key.source_digest);
    value->build_key.source_digest.abi_version = FASTFS_CONTRACT_ABI_VERSION;
}

static inline int fastfs_service_budget_reconcile_request_is_valid(
    const fastfs_service_budget_reconcile_request *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           fastfs_service_budget_identity_is_valid(&value->identity) &&
           fastfs_runtime_id_is_valid(&value->reservation_id) &&
           !fastfs_runtime_id_is_zero(&value->reservation_id) &&
           fastfs_request_key_is_valid(&value->request_key) &&
           fastfs_build_key_is_valid(&value->build_key) &&
           value->category >= FASTFS_BUDGET_CATEGORY_DECODER &&
           value->category <= FASTFS_BUDGET_CATEGORY_TRANSIENT &&
           value->reserved == 0 && value->requested_bytes != 0 &&
           value->granted_bytes != 0 &&
           value->granted_bytes <= value->requested_bytes &&
           value->committed_bytes <= value->granted_bytes &&
           value->lease_deadline_unix_ms != 0;
}

static inline void fastfs_service_budget_reservation_request_init(
    fastfs_service_budget_reservation_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_service_budget_identity_init(&value->identity);
    fastfs_runtime_id_init(&value->reservation_id);
}

static inline int fastfs_service_budget_reservation_request_is_valid(
    const fastfs_service_budget_reservation_request *value,
    int committed_required)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           fastfs_service_budget_identity_is_valid(&value->identity) &&
           fastfs_runtime_id_is_valid(&value->reservation_id) &&
           !fastfs_runtime_id_is_zero(&value->reservation_id) &&
           (!committed_required || value->committed_bytes != 0);
}

typedef struct fastfs_service_budget_reservation_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t reserved;
    uint64_t service_epoch;
    fastfs_runtime_id client_id;
    fastfs_request_key request_key;
    fastfs_reservation_id reservation_id;
    fastfs_participant_id participant_id;
    fastfs_build_key build_key;
    uint32_t category;
    uint32_t state;
    uint32_t recovery_pending;
    uint32_t reserved2;
    uint64_t requested_bytes;
    uint64_t granted_bytes;
    uint64_t committed_bytes;
    uint64_t lease_deadline_unix_ms;
} fastfs_service_budget_reservation_reply;

static inline void fastfs_service_budget_reservation_reply_init(
    fastfs_service_budget_reservation_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    fastfs_runtime_id_init(&value->client_id);
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    fastfs_runtime_id_init(&value->reservation_id);
    fastfs_runtime_id_init(&value->participant_id);
    value->build_key.struct_size = (uint32_t)sizeof(value->build_key);
    value->build_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    memset(&value->build_key.source_digest,
           0,
           sizeof(value->build_key.source_digest));
    value->build_key.source_digest.struct_size =
        (uint32_t)sizeof(value->build_key.source_digest);
    value->build_key.source_digest.abi_version = FASTFS_CONTRACT_ABI_VERSION;
}

static inline int fastfs_service_budget_reservation_reply_is_valid(
    const fastfs_service_budget_reservation_reply *value)
{
    if (!fastfs_struct_is_compatible(
            (const void *)value, (uint32_t)sizeof(*value)) ||
        value->status > FASTFS_STATUS_PROTOCOL || value->reserved != 0 ||
        value->reserved2 != 0) return 0;
    if (value->status != FASTFS_STATUS_OK) return 1;
    return value->service_epoch != 0 &&
           fastfs_runtime_id_is_valid(&value->client_id) &&
           !fastfs_runtime_id_is_zero(&value->client_id) &&
           fastfs_request_key_is_valid(&value->request_key) &&
           fastfs_runtime_id_is_valid(&value->reservation_id) &&
           fastfs_runtime_id_is_valid(&value->participant_id) &&
           !fastfs_runtime_id_is_zero(&value->reservation_id) &&
           !fastfs_runtime_id_is_zero(&value->participant_id) &&
           fastfs_build_key_is_valid(&value->build_key) &&
           value->category >= FASTFS_BUDGET_CATEGORY_DECODER &&
           value->category <= FASTFS_BUDGET_CATEGORY_TRANSIENT &&
           value->state >= FASTFS_RESERVATION_PENDING &&
           value->state <= FASTFS_RESERVATION_EXPIRED &&
           value->recovery_pending <= 1 &&
           value->granted_bytes <= value->requested_bytes &&
           value->committed_bytes <= value->granted_bytes;
}

typedef struct fastfs_service_budget_usage_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_service_budget_identity identity;
    uint32_t category;
    uint32_t reserved;
    uint64_t reserved_bytes;
    uint64_t committed_bytes;
    uint64_t pinned_bytes;
} fastfs_service_budget_usage_request;

static inline void fastfs_service_budget_usage_request_init(
    fastfs_service_budget_usage_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_service_budget_identity_init(&value->identity);
}

static inline int fastfs_service_budget_usage_request_is_valid(
    const fastfs_service_budget_usage_request *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           fastfs_service_budget_identity_is_valid(&value->identity) &&
           value->category >= FASTFS_BUDGET_CATEGORY_DECODER &&
           value->category <= FASTFS_BUDGET_CATEGORY_TRANSIENT &&
           value->reserved == 0 &&
           value->committed_bytes <= value->reserved_bytes &&
           value->pinned_bytes <= value->committed_bytes;
}

typedef struct fastfs_service_budget_ack_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t reserved;
    uint64_t service_epoch;
    fastfs_runtime_id client_id;
} fastfs_service_budget_ack_reply;

static inline void fastfs_service_budget_ack_reply_init(
    fastfs_service_budget_ack_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    fastfs_runtime_id_init(&value->client_id);
}

static inline int fastfs_service_budget_ack_reply_is_valid(
    const fastfs_service_budget_ack_reply *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           value->status <= FASTFS_STATUS_PROTOCOL && value->reserved == 0 &&
           (value->status != FASTFS_STATUS_OK ||
            (value->service_epoch != 0 &&
             fastfs_runtime_id_is_valid(&value->client_id) &&
             !fastfs_runtime_id_is_zero(&value->client_id)));
}

typedef struct fastfs_service_budget_pressure_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_service_budget_identity identity;
} fastfs_service_budget_pressure_request;

static inline void fastfs_service_budget_pressure_request_init(
    fastfs_service_budget_pressure_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_service_budget_identity_init(&value->identity);
}

static inline int fastfs_service_budget_pressure_request_is_valid(
    const fastfs_service_budget_pressure_request *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           fastfs_service_budget_identity_is_valid(&value->identity);
}

typedef struct fastfs_service_budget_pressure_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t level;
    uint64_t service_epoch;
    fastfs_runtime_id client_id;
    uint64_t target_free_bytes;
    uint64_t total_reserved_bytes;
    uint64_t total_committed_bytes;
    uint64_t total_soft_bytes;
    uint64_t total_hard_bytes;
} fastfs_service_budget_pressure_reply;

static inline void fastfs_service_budget_pressure_reply_init(
    fastfs_service_budget_pressure_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    value->level = FASTFS_PRESSURE_NORMAL;
    fastfs_runtime_id_init(&value->client_id);
}

static inline int fastfs_service_budget_pressure_reply_is_valid(
    const fastfs_service_budget_pressure_reply *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           value->status <= FASTFS_STATUS_PROTOCOL &&
           (value->status != FASTFS_STATUS_OK ||
            (value->level >= FASTFS_PRESSURE_NORMAL &&
             value->level <= FASTFS_PRESSURE_CRITICAL &&
             value->service_epoch != 0 &&
             fastfs_runtime_id_is_valid(&value->client_id) &&
             !fastfs_runtime_id_is_zero(&value->client_id)));
}

static inline int fastfs_service_registration_reply_is_valid(
    const fastfs_service_registration_reply *value)
{
    if (!fastfs_struct_is_compatible(
            (const void *)value, (uint32_t)sizeof(*value)) ||
        value->status < FASTFS_STATUS_OK ||
        value->status > FASTFS_STATUS_PROTOCOL ||
        value->reserved != 0 ||
        !fastfs_runtime_id_is_valid(&value->client_id) ||
        !fastfs_runtime_id_is_valid(&value->challenge) ||
        !fastfs_runtime_id_is_valid(&value->registration_token)) {
        return 0;
    }
    if (value->status != FASTFS_STATUS_OK) return 1;
    return fastfs_service_registration_role_is_valid(value->role) &&
           value->service_epoch != 0 &&
           !fastfs_runtime_id_is_zero(&value->client_id) &&
           (fastfs_runtime_id_is_zero(&value->challenge) !=
            fastfs_runtime_id_is_zero(&value->registration_token));
}

/*
 * FA10 SHARE S1: Manager-authenticated source import. The Manager connects to
 * this operation while impersonating the authenticated Manager-pipe caller;
 * the Service captures that pipe token and opens source_path under it. The
 * wire never transports a token or a machine-Store path.
 */
typedef struct fastfs_service_store_import_raw_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_manager_id manager_id;
    uint64_t service_epoch;
    fastfs_runtime_id registration_token;
    fastfs_wire_span source_path;
} fastfs_service_store_import_raw_request;

static inline void fastfs_service_store_import_raw_request_init(
    fastfs_service_store_import_raw_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->manager_id);
    fastfs_runtime_id_init(&value->registration_token);
    fastfs_wire_span_init(&value->source_path, 0, 0);
}

static inline int fastfs_service_store_import_raw_request_is_valid(
    const fastfs_service_store_import_raw_request *value,
    uint64_t payload_size)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           value->abi_version == FASTFS_CONTRACT_ABI_VERSION &&
           value->struct_size <= payload_size &&
           fastfs_runtime_id_is_valid(&value->manager_id) &&
           !fastfs_runtime_id_is_zero(&value->manager_id) &&
           value->service_epoch != 0 &&
           fastfs_runtime_id_is_valid(&value->registration_token) &&
           !fastfs_runtime_id_is_zero(&value->registration_token) &&
           fastfs_wire_span_is_valid(&value->source_path, payload_size) &&
           value->source_path.offset >= value->struct_size &&
           value->source_path.size != 0 &&
           value->source_path.size <= UINT64_C(128) * UINT64_C(1024);
}

typedef struct fastfs_service_store_import_raw_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t reserved;
    fastfs_runtime_id cache_domain_id;
    fastfs_wire_span descriptor;
} fastfs_service_store_import_raw_reply;

static inline void fastfs_service_store_import_raw_reply_init(
    fastfs_service_store_import_raw_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    fastfs_runtime_id_init(&value->cache_domain_id);
    fastfs_wire_span_init(&value->descriptor, (uint64_t)sizeof(*value), 0);
}

/*
 * FA10 SHARE-161：Manager caller-authenticated machine shared prepare。
 * manager_id/epoch/token 只用于当前 Service registration 认证；内层合同
 * 仍只承载 source/view identity，mount_root 由 Service 在 caller Token 下
 * 打开并转换为受保护 file identity。40/41 仅由隔离 test pipe 消费；42/43
 * 由 SHARE-167 的显式 admission capability 控制，默认固定 Service 仍返回
 * UNSUPPORTED，且不改变 FASTFS_SERVICE_CAPABILITIES。
 */
typedef struct fastfs_service_machine_shared_prepare_request {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t reserved;
    uint32_t reserved2;
    fastfs_manager_id manager_id;
    uint64_t service_epoch;
    fastfs_runtime_id registration_token;
    fastfs_machine_shared_prepare_request prepare;
} fastfs_service_machine_shared_prepare_request;

static inline void fastfs_service_machine_shared_prepare_request_init(
    fastfs_service_machine_shared_prepare_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->manager_id);
    fastfs_runtime_id_init(&value->registration_token);
    fastfs_machine_shared_prepare_request_init(&value->prepare);
    fastfs_wire_span_init(&value->prepare.source_path, sizeof(*value), 0);
    fastfs_wire_span_init(&value->prepare.mount_root, sizeof(*value), 0);
}

static inline int fastfs_service_machine_shared_prepare_request_is_valid(
    const fastfs_service_machine_shared_prepare_request *value,
    uint64_t payload_size)
{
    if (!fastfs_struct_is_compatible(
            (const void *)value, (uint32_t)sizeof(*value)) ||
        value->abi_version != FASTFS_CONTRACT_ABI_VERSION ||
        value->struct_size > payload_size ||
        value->reserved != 0 || value->reserved2 != 0 ||
        !fastfs_runtime_id_is_valid(&value->manager_id) ||
        fastfs_runtime_id_is_zero(&value->manager_id) ||
        value->service_epoch == 0 ||
        !fastfs_runtime_id_is_valid(&value->registration_token) ||
        fastfs_runtime_id_is_zero(&value->registration_token) ||
        !fastfs_machine_shared_prepare_request_is_valid(
            &value->prepare, payload_size) ||
        !fastfs_runtime_id_equal(&value->prepare.request_key.client_id,
                                 &value->manager_id) ||
        value->prepare.source_path.offset < value->struct_size ||
        value->prepare.mount_root.offset < value->struct_size) {
        return 0;
    }
    return 1;
}

static inline int fastfs_service_store_import_raw_reply_is_valid(
    const fastfs_service_store_import_raw_reply *value,
    uint64_t payload_size)
{
    if (!fastfs_struct_is_compatible(
            (const void *)value, (uint32_t)sizeof(*value)) ||
        value->abi_version != FASTFS_CONTRACT_ABI_VERSION ||
        value->status > FASTFS_STATUS_PROTOCOL || value->reserved != 0 ||
        value->struct_size > payload_size ||
        !fastfs_wire_span_is_valid(&value->descriptor, payload_size)) {
        return 0;
    }
    if (value->status != FASTFS_STATUS_OK) {
        return value->descriptor.size == 0;
    }
    return fastfs_runtime_id_is_valid(&value->cache_domain_id) &&
           !fastfs_runtime_id_is_zero(&value->cache_domain_id) &&
           value->descriptor.offset >= value->struct_size &&
           value->descriptor.size != 0;
}

/*
 * FA10 S2: mount catalog writes are explicit persistent intent. The payload
 * carries the canonical catalog encoding, never an asserted OS identity.
 * expected_revision=0 means create-only; otherwise PUT is compare-and-swap.
 */
typedef struct fastfs_service_persistent_mount_put_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_manager_id manager_id;
    uint64_t service_epoch;
    fastfs_runtime_id registration_token;
    uint64_t expected_revision;
    fastfs_wire_span definition;
} fastfs_service_persistent_mount_put_request;

static inline void fastfs_service_persistent_mount_put_request_init(
    fastfs_service_persistent_mount_put_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->manager_id);
    fastfs_runtime_id_init(&value->registration_token);
    fastfs_wire_span_init(&value->definition, 0, 0);
}

static inline int fastfs_service_persistent_mount_put_request_is_valid(
    const fastfs_service_persistent_mount_put_request *value,
    uint64_t payload_size)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           value->abi_version == FASTFS_CONTRACT_ABI_VERSION &&
           value->struct_size <= payload_size &&
           fastfs_runtime_id_is_valid(&value->manager_id) &&
           !fastfs_runtime_id_is_zero(&value->manager_id) &&
           value->service_epoch != 0 &&
           fastfs_runtime_id_is_valid(&value->registration_token) &&
           !fastfs_runtime_id_is_zero(&value->registration_token) &&
           fastfs_wire_span_is_valid(&value->definition, payload_size) &&
           value->definition.offset >= value->struct_size &&
           value->definition.size != 0 &&
           value->definition.size <= UINT64_C(128) * UINT64_C(1024);
}

typedef struct fastfs_service_persistent_mount_remove_request {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_manager_id manager_id;
    uint64_t service_epoch;
    fastfs_runtime_id registration_token;
    fastfs_mount_id mount_id;
    uint64_t expected_revision;
} fastfs_service_persistent_mount_remove_request;

static inline void fastfs_service_persistent_mount_remove_request_init(
    fastfs_service_persistent_mount_remove_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->manager_id);
    fastfs_runtime_id_init(&value->registration_token);
    fastfs_runtime_id_init(&value->mount_id);
}

static inline int fastfs_service_persistent_mount_remove_request_is_valid(
    const fastfs_service_persistent_mount_remove_request *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           value->abi_version == FASTFS_CONTRACT_ABI_VERSION &&
           value->struct_size == sizeof(*value) &&
           fastfs_runtime_id_is_valid(&value->manager_id) &&
           !fastfs_runtime_id_is_zero(&value->manager_id) &&
           value->service_epoch != 0 &&
           fastfs_runtime_id_is_valid(&value->registration_token) &&
           !fastfs_runtime_id_is_zero(&value->registration_token) &&
           fastfs_runtime_id_is_valid(&value->mount_id) &&
           !fastfs_runtime_id_is_zero(&value->mount_id) &&
           value->expected_revision != 0;
}

typedef struct fastfs_service_persistent_mount_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t reserved;
    fastfs_mount_id mount_id;
    uint64_t revision;
} fastfs_service_persistent_mount_reply;

static inline void fastfs_service_persistent_mount_reply_init(
    fastfs_service_persistent_mount_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    fastfs_runtime_id_init(&value->mount_id);
}

static inline int fastfs_service_persistent_mount_reply_is_valid(
    const fastfs_service_persistent_mount_reply *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           value->abi_version == FASTFS_CONTRACT_ABI_VERSION &&
           value->status <= FASTFS_STATUS_PROTOCOL && value->reserved == 0 &&
           fastfs_runtime_id_is_valid(&value->mount_id) &&
           ((value->status == FASTFS_STATUS_OK &&
             !fastfs_runtime_id_is_zero(&value->mount_id) &&
             value->revision != 0) ||
            (value->status != FASTFS_STATUS_OK &&
             fastfs_runtime_id_is_zero(&value->mount_id) &&
             value->revision == 0));
}

enum {
    FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED = 1,
    FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_IN_PROGRESS = 2,
    /* READY means the current exact Worker/registration was verified, not journal history alone. */
    FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY = 3,
    FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_RECOVERY_PENDING = 4,
    FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED = 5,
    FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVING = 6,
    FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED = 7,
    /* 只供公告 Temporary V1 的 Service 对临时请求返回；不是 journal phase。 */
    FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_FAILED = 8
};

/*
 * SHARE-49: additive v5 durable operation submission schema. definition is the
 * canonical encoded PersistentMountDefinition (including its caller-chosen
 * mount ID); the Service must decode/re-encode it and calculate the durable
 * intent digest itself. request_key is caller-stable and deliberately need not
 * equal this process/lease's manager_id. No SID, PID, image path, or Token is
 * accepted from wire. Registration fields authenticate the current pipe peer;
 * they are refreshed after reconnect and are not part of caller outbox intent.
 */
typedef struct fastfs_service_persistent_mount_operation_submit_request {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t schema_version;
    uint32_t reserved;
    fastfs_manager_id manager_id;
    uint64_t service_epoch;
    fastfs_runtime_id registration_token;
    fastfs_request_key request_key;
    uint64_t expected_catalog_revision;
    fastfs_wire_span definition;
} fastfs_service_persistent_mount_operation_submit_request;

static inline void fastfs_service_persistent_mount_operation_submit_request_init(
    fastfs_service_persistent_mount_operation_submit_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->schema_version = FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_SCHEMA_VERSION;
    fastfs_runtime_id_init(&value->manager_id);
    fastfs_runtime_id_init(&value->registration_token);
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    fastfs_wire_span_init(&value->definition, (uint64_t)sizeof(*value), 0);
}

static inline int fastfs_service_persistent_mount_operation_submit_request_is_valid(
    const fastfs_service_persistent_mount_operation_submit_request *value,
    uint64_t payload_size)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->abi_version == FASTFS_CONTRACT_ABI_VERSION &&
           value->struct_size == sizeof(*value) &&
           payload_size >= value->struct_size &&
           value->schema_version ==
               FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_SCHEMA_VERSION &&
           value->reserved == 0 &&
           fastfs_runtime_id_is_valid(&value->manager_id) &&
           !fastfs_runtime_id_is_zero(&value->manager_id) &&
           value->service_epoch != 0 &&
           fastfs_runtime_id_is_valid(&value->registration_token) &&
           !fastfs_runtime_id_is_zero(&value->registration_token) &&
           fastfs_request_key_is_valid(&value->request_key) &&
           value->expected_catalog_revision != UINT64_MAX &&
           fastfs_wire_span_is_valid(&value->definition, payload_size) &&
           value->definition.offset >= value->struct_size &&
           value->definition.size != 0 &&
           value->definition.size <=
               FASTFS_SERVICE_PERSISTENT_MOUNT_DEFINITION_MAX_BYTES;
}

/*
 * Caller-key lookup only: the Service still authenticates the active Manager
 * lease, derives subject SID from its captured pipe Token, and returns the
 * same NOT_FOUND result for absent and foreign-SID records.
 */
typedef struct fastfs_service_persistent_mount_operation_status_request {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t schema_version;
    uint32_t reserved;
    fastfs_manager_id manager_id;
    uint64_t service_epoch;
    fastfs_runtime_id registration_token;
    fastfs_request_key request_key;
} fastfs_service_persistent_mount_operation_status_request;

static inline void fastfs_service_persistent_mount_operation_status_request_init(
    fastfs_service_persistent_mount_operation_status_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->schema_version = FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_SCHEMA_VERSION;
    fastfs_runtime_id_init(&value->manager_id);
    fastfs_runtime_id_init(&value->registration_token);
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
}

static inline int fastfs_service_persistent_mount_operation_status_request_is_valid(
    const fastfs_service_persistent_mount_operation_status_request *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->abi_version == FASTFS_CONTRACT_ABI_VERSION &&
           value->struct_size == sizeof(*value) &&
           value->schema_version ==
               FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_SCHEMA_VERSION &&
           value->reserved == 0 &&
           fastfs_runtime_id_is_valid(&value->manager_id) &&
           !fastfs_runtime_id_is_zero(&value->manager_id) &&
           value->service_epoch != 0 &&
           fastfs_runtime_id_is_valid(&value->registration_token) &&
           !fastfs_runtime_id_is_zero(&value->registration_token) &&
           fastfs_request_key_is_valid(&value->request_key);
}

/*
 * Accepted-only cancellation. The Service derives subject SID from the pipe
 * token, reads the current journal revision, then races cancel_accepted() with
 * arm_launch(); callers never supply SID, PID, or journal revision.
 */
typedef struct fastfs_service_persistent_mount_operation_cancel_request {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t schema_version;
    uint32_t reserved;
    fastfs_manager_id manager_id;
    uint64_t service_epoch;
    fastfs_runtime_id registration_token;
    fastfs_request_key request_key;
} fastfs_service_persistent_mount_operation_cancel_request;

static inline void fastfs_service_persistent_mount_operation_cancel_request_init(
    fastfs_service_persistent_mount_operation_cancel_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->schema_version = FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_SCHEMA_VERSION;
    fastfs_runtime_id_init(&value->manager_id);
    fastfs_runtime_id_init(&value->registration_token);
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
}

static inline int fastfs_service_persistent_mount_operation_cancel_request_is_valid(
    const fastfs_service_persistent_mount_operation_cancel_request *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->abi_version == FASTFS_CONTRACT_ABI_VERSION &&
           value->struct_size == sizeof(*value) &&
           value->schema_version ==
               FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_SCHEMA_VERSION &&
           value->reserved == 0 &&
           fastfs_runtime_id_is_valid(&value->manager_id) &&
           !fastfs_runtime_id_is_zero(&value->manager_id) &&
           value->service_epoch != 0 &&
           fastfs_runtime_id_is_valid(&value->registration_token) &&
           !fastfs_runtime_id_is_zero(&value->registration_token) &&
           fastfs_request_key_is_valid(&value->request_key);
}

/*
 * Operation-key REMOVE addresses the durable operation rather than the
 * mount-ID catalog declaration.  The Service derives the subject SID from the
 * authenticated pipe token and runs the Host removal coordinator; callers do
 * not supply a mount ID, PID, SID, or journal revision.
 */
typedef struct fastfs_service_persistent_mount_operation_remove_request {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t schema_version;
    uint32_t reserved;
    fastfs_manager_id manager_id;
    uint64_t service_epoch;
    fastfs_runtime_id registration_token;
    fastfs_request_key request_key;
} fastfs_service_persistent_mount_operation_remove_request;

static inline void fastfs_service_persistent_mount_operation_remove_request_init(
    fastfs_service_persistent_mount_operation_remove_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->schema_version = FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_SCHEMA_VERSION;
    fastfs_runtime_id_init(&value->manager_id);
    fastfs_runtime_id_init(&value->registration_token);
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
}

static inline int fastfs_service_persistent_mount_operation_remove_request_is_valid(
    const fastfs_service_persistent_mount_operation_remove_request *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->abi_version == FASTFS_CONTRACT_ABI_VERSION &&
           value->struct_size == sizeof(*value) &&
           value->schema_version ==
               FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_SCHEMA_VERSION &&
           value->reserved == 0 &&
           fastfs_runtime_id_is_valid(&value->manager_id) &&
           !fastfs_runtime_id_is_zero(&value->manager_id) &&
           value->service_epoch != 0 &&
           fastfs_runtime_id_is_valid(&value->registration_token) &&
           !fastfs_runtime_id_is_zero(&value->registration_token) &&
           fastfs_request_key_is_valid(&value->request_key);
}

/*
 * No source/mount/upper path or subject SID is returned. For non-OK status all
 * operation fields are zero; foreign-SID STATUS is indistinguishable from
 * NOT_FOUND. READY is only legal with freshly verified live Worker evidence.
 */
typedef struct fastfs_service_persistent_mount_operation_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t operation_state;
    uint32_t reserved;
    uint64_t service_epoch;
    uint64_t journal_revision;
    uint64_t target_revision;
    fastfs_request_key request_key;
    fastfs_mount_id mount_id;
} fastfs_service_persistent_mount_operation_reply;

static inline void fastfs_service_persistent_mount_operation_reply_init(
    fastfs_service_persistent_mount_operation_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    fastfs_runtime_id_init(&value->mount_id);
}

static inline int fastfs_service_persistent_mount_operation_reply_is_valid(
    const fastfs_service_persistent_mount_operation_reply *value)
{
    if (!fastfs_struct_is_compatible(
            (const fastfs_struct_header *)value,
            (uint32_t)sizeof(*value)) ||
        value->abi_version != FASTFS_CONTRACT_ABI_VERSION ||
        value->struct_size != sizeof(*value) ||
        value->status > FASTFS_STATUS_PROTOCOL || value->reserved != 0 ||
        value->operation_state >
            FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_FAILED) {
        return 0;
    }
    if (value->status != FASTFS_STATUS_OK) {
        return value->operation_state == 0 && value->service_epoch == 0 &&
               value->journal_revision == 0 && value->target_revision == 0 &&
               fastfs_runtime_id_is_zero(&value->request_key.client_id) &&
               fastfs_runtime_id_is_zero(&value->request_key.request_id) &&
               fastfs_runtime_id_is_zero(&value->mount_id);
    }
    return value->operation_state >=
               FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED &&
           value->service_epoch != 0 && value->journal_revision != 0 &&
           value->target_revision != 0 &&
           fastfs_request_key_is_valid(&value->request_key) &&
           fastfs_runtime_id_is_valid(&value->mount_id) &&
           !fastfs_runtime_id_is_zero(&value->mount_id);
}

/*
 * FA06.11 6.2: per-operation terminal state projection.
 *
 * The reply projects the Service-owned facts a Manager needs to write a
 * terminal retirement record: the operation phase, the terminal state
 * (READY / REMOVING / REMOVED / FAILED / CANCELLED / PENDING / UNKNOWN /
 * STALE_EPOCH), the live Worker observation, the owner disposition and
 * whether owner/claim have been released. It carries no path, no SID and
 * no handle. A record from an older Service epoch is reported as
 * STALE_EPOCH instead of being projected as a current fact.
 */
typedef struct fastfs_service_persistent_mount_operation_terminal_request {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t schema_version;
    uint32_t reserved;
    fastfs_manager_id manager_id;
    uint64_t service_epoch;
    fastfs_runtime_id registration_token;
    fastfs_request_key request_key;
} fastfs_service_persistent_mount_operation_terminal_request;

static inline void fastfs_service_persistent_mount_operation_terminal_request_init(
    fastfs_service_persistent_mount_operation_terminal_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->schema_version = FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_SCHEMA_VERSION;
    fastfs_runtime_id_init(&value->manager_id);
    fastfs_runtime_id_init(&value->registration_token);
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
}

static inline int fastfs_service_persistent_mount_operation_terminal_request_is_valid(
    const fastfs_service_persistent_mount_operation_terminal_request *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->abi_version == FASTFS_CONTRACT_ABI_VERSION &&
           value->struct_size == sizeof(*value) &&
           value->schema_version ==
               FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_SCHEMA_VERSION &&
           value->reserved == 0 &&
           fastfs_runtime_id_is_valid(&value->manager_id) &&
           !fastfs_runtime_id_is_zero(&value->manager_id) &&
           value->service_epoch != 0 &&
           fastfs_runtime_id_is_valid(&value->registration_token) &&
           !fastfs_runtime_id_is_zero(&value->registration_token) &&
           fastfs_request_key_is_valid(&value->request_key);
}

typedef struct fastfs_service_persistent_mount_operation_terminal_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t terminal_state;
    uint32_t operation_phase;
    uint32_t worker_observation;
    uint32_t owner_disposition;
    uint32_t owner_released;
    uint32_t claim_released;
    uint64_t record_service_epoch;
    uint64_t current_service_epoch;
    uint64_t registration_epoch;
    uint64_t owner_fence_service_epoch;
    uint64_t record_revision;
} fastfs_service_persistent_mount_operation_terminal_reply;

static inline void fastfs_service_persistent_mount_operation_terminal_reply_init(
    fastfs_service_persistent_mount_operation_terminal_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
}

static inline int fastfs_service_persistent_mount_operation_terminal_reply_is_valid(
    const fastfs_service_persistent_mount_operation_terminal_reply *value)
{
    if (value == NULL ||
        !fastfs_struct_is_compatible(
            (const fastfs_struct_header *)value,
            (uint32_t)sizeof(*value)) ||
        value->abi_version != FASTFS_CONTRACT_ABI_VERSION ||
        value->struct_size != sizeof(*value) ||
        value->status > FASTFS_STATUS_PROTOCOL ||
        value->terminal_state >
            FASTFS_OPERATION_TERMINAL_STALE_EPOCH ||
        value->worker_observation >
            FASTFS_OPERATION_WORKER_IDENTITY_MISMATCH ||
        value->owner_disposition >
            FASTFS_OPERATION_OWNER_PIN_REQUIRED ||
        value->owner_released > 1 || value->claim_released > 1) {
        return 0;
    }
    if (value->status != FASTFS_STATUS_OK) {
        return value->terminal_state ==
                   FASTFS_OPERATION_TERMINAL_UNKNOWN &&
               value->operation_phase == 0 &&
               value->record_service_epoch == 0 &&
               value->current_service_epoch == 0 &&
               value->registration_epoch == 0 &&
               value->owner_fence_service_epoch == 0 &&
               value->record_revision == 0;
    }
    return value->record_service_epoch != 0 &&
           value->current_service_epoch != 0 &&
           value->record_revision != 0;
}

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* FASTFS_SERVICE_PROTOCOL_H */
