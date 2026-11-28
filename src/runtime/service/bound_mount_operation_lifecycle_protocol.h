/**
 * @file bound_mount_operation_lifecycle_protocol.h
 *
 * FA07.40：受绑 CARRIER_BOUND_OPERATION_TERMINAL_V1 生命周期消息
 * （STATUS=47 / CANCEL=48 / REMOVE=49 / TERMINAL=50）独立默认关闭线协议布局。
 * 保持 service_protocol.h 与 bound_mount_operation_protocol.h 既有定义不变。
 */

#ifndef FASTFS_BOUND_MOUNT_OPERATION_LIFECYCLE_PROTOCOL_H
#define FASTFS_BOUND_MOUNT_OPERATION_LIFECYCLE_PROTOCOL_H

#include "bound_mount_operation_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 默认关闭且未加入 FASTFS_SERVICE_CAPABILITIES / FASTFS_SERVICE_SUPPORTED_CAPABILITIES。 */
#define FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_TERMINAL_V1 (UINT64_C(1) << 39)
#define FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_STATUS 47
#define FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_CANCEL 48
#define FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_REMOVE 49
#define FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_TERMINAL 50
#define FASTFS_BOUND_MOUNT_OPERATION_LIFECYCLE_WIRE_SCHEMA UINT32_C(1)

/* 248 B：自然对齐零填充请求头，除注册/key/mount_id 外强制绑定三重 SHA-256 摘要。 */
typedef struct fastfs_service_bound_mount_operation_ref_request {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t schema_version;
    uint32_t reserved;
    fastfs_manager_id manager_id;
    uint64_t service_epoch;
    fastfs_runtime_id registration_token;
    fastfs_request_key request_key;
    fastfs_mount_id mount_id;
    uint8_t intent_digest[32];
    uint8_t target_definition_digest[32];
    uint8_t binding_digest[32];
} fastfs_service_bound_mount_operation_ref_request;

/* 224 B：STATUS / CANCEL / REMOVE 统一生命周期回复；non-OK 全字段及嵌套 ID 字节全零。 */
typedef struct fastfs_service_bound_mount_operation_lifecycle_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t schema_version;
    uint32_t reserved;
    fastfs_status_t status;
    uint32_t operation_state;
    uint64_t service_epoch;
    uint64_t journal_revision;
    uint64_t target_revision;
    fastfs_request_key request_key;
    fastfs_mount_id mount_id;
    uint8_t intent_digest[32];
    uint8_t target_definition_digest[32];
    uint8_t binding_digest[32];
} fastfs_service_bound_mount_operation_lifecycle_reply;

/* 264 B：TERMINAL 终态投影回复（带精确 v2 绑定引用与五项释放证明投影，绝无路径/SID/句柄）。 */
typedef struct fastfs_service_bound_mount_operation_terminal_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t schema_version;
    uint32_t reserved;
    fastfs_status_t status;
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
    uint64_t record_revision;
    fastfs_request_key request_key;
    fastfs_mount_id mount_id;
    uint8_t intent_digest[32];
    uint8_t target_definition_digest[32];
    uint8_t binding_digest[32];
} fastfs_service_bound_mount_operation_terminal_reply;

static inline void fastfs_service_bound_mount_operation_ref_request_init(
    fastfs_service_bound_mount_operation_ref_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->schema_version = FASTFS_BOUND_MOUNT_OPERATION_LIFECYCLE_WIRE_SCHEMA;
    fastfs_runtime_id_init(&value->manager_id);
    fastfs_runtime_id_init(&value->registration_token);
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    fastfs_runtime_id_init(&value->mount_id);
}

static inline int fastfs_service_bound_mount_operation_ref_request_is_valid(
    const fastfs_service_bound_mount_operation_ref_request *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->abi_version == FASTFS_CONTRACT_ABI_VERSION &&
           value->struct_size == (uint32_t)sizeof(*value) &&
           value->schema_version == FASTFS_BOUND_MOUNT_OPERATION_LIFECYCLE_WIRE_SCHEMA &&
           value->reserved == 0 &&
           fastfs_runtime_id_is_valid(&value->manager_id) &&
           !fastfs_runtime_id_is_zero(&value->manager_id) &&
           value->service_epoch != 0 &&
           fastfs_runtime_id_is_valid(&value->registration_token) &&
           !fastfs_runtime_id_is_zero(&value->registration_token) &&
           fastfs_request_key_is_valid(&value->request_key) &&
           fastfs_runtime_id_is_valid(&value->mount_id) &&
           !fastfs_runtime_id_is_zero(&value->mount_id) &&
           !fastfs_bound_wire_digest_is_zero(value->intent_digest) &&
           !fastfs_bound_wire_digest_is_zero(value->target_definition_digest) &&
           !fastfs_bound_wire_digest_is_zero(value->binding_digest);
}

static inline void fastfs_service_bound_mount_operation_lifecycle_reply_init(
    fastfs_service_bound_mount_operation_lifecycle_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->schema_version = FASTFS_BOUND_MOUNT_OPERATION_LIFECYCLE_WIRE_SCHEMA;
    value->status = FASTFS_STATUS_OK;
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    fastfs_runtime_id_init(&value->mount_id);
}

static inline int fastfs_service_bound_mount_operation_lifecycle_reply_is_valid(
    const fastfs_service_bound_mount_operation_lifecycle_reply *value)
{
    if (!fastfs_struct_is_compatible(
            (const fastfs_struct_header *)value,
            (uint32_t)sizeof(*value)) ||
        value->abi_version != FASTFS_CONTRACT_ABI_VERSION ||
        value->struct_size != (uint32_t)sizeof(*value) ||
        value->schema_version != FASTFS_BOUND_MOUNT_OPERATION_LIFECYCLE_WIRE_SCHEMA ||
        value->reserved != 0 ||
        value->status > FASTFS_STATUS_PROTOCOL ||
        value->operation_state > FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_FAILED) {
        return 0;
    }
    if (value->status != FASTFS_STATUS_OK) {
        return value->operation_state == 0 &&
               value->service_epoch == 0 &&
               value->journal_revision == 0 &&
               value->target_revision == 0 &&
               value->request_key.struct_size == (uint32_t)sizeof(value->request_key) &&
               value->request_key.abi_version == FASTFS_CONTRACT_ABI_VERSION &&
               fastfs_runtime_id_is_valid(&value->request_key.client_id) &&
               fastfs_runtime_id_is_zero(&value->request_key.client_id) &&
               fastfs_runtime_id_is_valid(&value->request_key.request_id) &&
               fastfs_runtime_id_is_zero(&value->request_key.request_id) &&
               fastfs_runtime_id_is_valid(&value->mount_id) &&
               fastfs_runtime_id_is_zero(&value->mount_id) &&
               fastfs_bound_wire_digest_is_zero(value->intent_digest) &&
               fastfs_bound_wire_digest_is_zero(value->target_definition_digest) &&
               fastfs_bound_wire_digest_is_zero(value->binding_digest);
    }
    return value->operation_state >= FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED &&
           value->service_epoch != 0 &&
           value->journal_revision != 0 &&
           value->target_revision != 0 &&
           fastfs_request_key_is_valid(&value->request_key) &&
           fastfs_runtime_id_is_valid(&value->mount_id) &&
           !fastfs_runtime_id_is_zero(&value->mount_id) &&
           !fastfs_bound_wire_digest_is_zero(value->intent_digest) &&
           !fastfs_bound_wire_digest_is_zero(value->target_definition_digest) &&
           !fastfs_bound_wire_digest_is_zero(value->binding_digest);
}

static inline void fastfs_service_bound_mount_operation_terminal_reply_init(
    fastfs_service_bound_mount_operation_terminal_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->schema_version = FASTFS_BOUND_MOUNT_OPERATION_LIFECYCLE_WIRE_SCHEMA;
    value->status = FASTFS_STATUS_OK;
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    fastfs_runtime_id_init(&value->mount_id);
}

static inline int fastfs_service_bound_mount_operation_terminal_reply_is_valid(
    const fastfs_service_bound_mount_operation_terminal_reply *value)
{
    if (!fastfs_struct_is_compatible(
            (const fastfs_struct_header *)value,
            (uint32_t)sizeof(*value)) ||
        value->abi_version != FASTFS_CONTRACT_ABI_VERSION ||
        value->struct_size != (uint32_t)sizeof(*value) ||
        value->schema_version != FASTFS_BOUND_MOUNT_OPERATION_LIFECYCLE_WIRE_SCHEMA ||
        value->reserved != 0 ||
        value->reserved2 != 0 ||
        value->status > FASTFS_STATUS_PROTOCOL ||
        value->terminal_state > FASTFS_OPERATION_TERMINAL_STALE_EPOCH ||
        value->worker_observation > FASTFS_OPERATION_WORKER_IDENTITY_MISMATCH ||
        value->owner_disposition > FASTFS_OPERATION_OWNER_PIN_REQUIRED ||
        value->owner_released > 1 ||
        value->claim_released > 1) {
        return 0;
    }
    if (value->status != FASTFS_STATUS_OK) {
        return value->terminal_state == FASTFS_OPERATION_TERMINAL_UNKNOWN &&
               value->operation_phase == 0 &&
               value->worker_observation == FASTFS_OPERATION_WORKER_UNKNOWN &&
               value->owner_disposition == 0 &&
               value->owner_released == 0 &&
               value->claim_released == 0 &&
               value->record_service_epoch == 0 &&
               value->current_service_epoch == 0 &&
               value->registration_epoch == 0 &&
               value->owner_fence_service_epoch == 0 &&
               value->record_revision == 0 &&
               value->request_key.struct_size == (uint32_t)sizeof(value->request_key) &&
               value->request_key.abi_version == FASTFS_CONTRACT_ABI_VERSION &&
               fastfs_runtime_id_is_valid(&value->request_key.client_id) &&
               fastfs_runtime_id_is_zero(&value->request_key.client_id) &&
               fastfs_runtime_id_is_valid(&value->request_key.request_id) &&
               fastfs_runtime_id_is_zero(&value->request_key.request_id) &&
               fastfs_runtime_id_is_valid(&value->mount_id) &&
               fastfs_runtime_id_is_zero(&value->mount_id) &&
               fastfs_bound_wire_digest_is_zero(value->intent_digest) &&
               fastfs_bound_wire_digest_is_zero(value->target_definition_digest) &&
               fastfs_bound_wire_digest_is_zero(value->binding_digest);
    }
    return value->record_service_epoch != 0 &&
           value->current_service_epoch != 0 &&
           value->record_revision != 0 &&
           fastfs_request_key_is_valid(&value->request_key) &&
           fastfs_runtime_id_is_valid(&value->mount_id) &&
           !fastfs_runtime_id_is_zero(&value->mount_id) &&
           !fastfs_bound_wire_digest_is_zero(value->intent_digest) &&
           !fastfs_bound_wire_digest_is_zero(value->target_definition_digest) &&
           !fastfs_bound_wire_digest_is_zero(value->binding_digest);
}

#ifdef __cplusplus
}
#endif

#endif /* FASTFS_BOUND_MOUNT_OPERATION_LIFECYCLE_PROTOCOL_H */
