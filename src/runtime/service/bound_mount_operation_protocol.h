/**
 * @file bound_mount_operation_protocol.h
 *
 * FA07.36：受绑 CARRIER_BOUND_OPERATION_V1 SUBMIT 请求与回复线协议布局（默认关闭）。
 * 保持 service_protocol.h 既有消息与能力公告不变；本头文件仅保留候选扩展空间。
 */

#ifndef FASTFS_BOUND_MOUNT_OPERATION_PROTOCOL_H
#define FASTFS_BOUND_MOUNT_OPERATION_PROTOCOL_H

#include "service_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 默认关闭且未加入 FASTFS_SERVICE_CAPABILITIES / FASTFS_SERVICE_SUPPORTED_CAPABILITIES。 */
#define FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1 (UINT64_C(1) << 37)
#define FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_SUBMIT 45
#define FASTFS_BOUND_MOUNT_OPERATION_WIRE_SCHEMA UINT32_C(1)

#define FASTFS_BOUND_MOUNT_OPERATION_DISPOSITION_NONE UINT32_C(0)
#define FASTFS_BOUND_MOUNT_OPERATION_DISPOSITION_CREATED UINT32_C(1)
#define FASTFS_BOUND_MOUNT_OPERATION_DISPOSITION_REPLAYED UINT32_C(2)

typedef struct fastfs_service_bound_mount_operation_submit_request {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t schema_version;
    uint32_t reserved;
    fastfs_manager_id manager_id;
    uint64_t service_epoch;
    fastfs_runtime_id registration_token;
    fastfs_request_key request_key;
    uint64_t expected_catalog_revision;
    uint32_t requested_roles;
    uint32_t reserved_flags;
    fastfs_wire_span definition;
} fastfs_service_bound_mount_operation_submit_request;

typedef struct fastfs_service_bound_mount_operation_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t schema_version;
    uint32_t reserved;
    fastfs_status_t status;
    uint32_t operation_state;
    uint32_t disposition;
    uint32_t reserved2;
    uint64_t service_epoch;
    uint64_t journal_revision;
    uint64_t target_revision;
    fastfs_request_key request_key;
    fastfs_mount_id mount_id;
    uint8_t intent_digest[32];
    uint8_t target_definition_digest[32];
} fastfs_service_bound_mount_operation_reply;

static inline int fastfs_bound_wire_digest_is_zero(const uint8_t digest[32])
{
    size_t i;
    if (digest == NULL) return 1;
    for (i = 0; i < 32; ++i) {
        if (digest[i] != 0) return 0;
    }
    return 1;
}

static inline void fastfs_service_bound_mount_operation_submit_request_init(
    fastfs_service_bound_mount_operation_submit_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->schema_version = FASTFS_BOUND_MOUNT_OPERATION_WIRE_SCHEMA;
    fastfs_runtime_id_init(&value->manager_id);
    fastfs_runtime_id_init(&value->registration_token);
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    fastfs_wire_span_init(&value->definition, (uint64_t)sizeof(*value), 0);
}

static inline int fastfs_service_bound_mount_operation_submit_request_is_valid(
    const fastfs_service_bound_mount_operation_submit_request *value,
    uint64_t payload_size)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->abi_version == FASTFS_CONTRACT_ABI_VERSION &&
           value->struct_size == (uint32_t)sizeof(*value) &&
           payload_size >= value->struct_size &&
           value->schema_version == FASTFS_BOUND_MOUNT_OPERATION_WIRE_SCHEMA &&
           value->reserved == 0 &&
           value->reserved_flags == 0 &&
           value->requested_roles != 0 &&
           fastfs_runtime_id_is_valid(&value->manager_id) &&
           !fastfs_runtime_id_is_zero(&value->manager_id) &&
           value->service_epoch != 0 &&
           fastfs_runtime_id_is_valid(&value->registration_token) &&
           !fastfs_runtime_id_is_zero(&value->registration_token) &&
           fastfs_request_key_is_valid(&value->request_key) &&
           value->expected_catalog_revision != UINT64_MAX &&
           fastfs_wire_span_is_valid(&value->definition, payload_size) &&
           value->definition.offset == (uint64_t)value->struct_size &&
           value->definition.size != 0 &&
           value->definition.size <= FASTFS_SERVICE_PERSISTENT_MOUNT_DEFINITION_MAX_BYTES &&
           value->definition.offset + value->definition.size == payload_size;
}

static inline void fastfs_service_bound_mount_operation_reply_init(
    fastfs_service_bound_mount_operation_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->schema_version = FASTFS_BOUND_MOUNT_OPERATION_WIRE_SCHEMA;
    value->status = FASTFS_STATUS_OK;
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    fastfs_runtime_id_init(&value->mount_id);
}

static inline int fastfs_service_bound_mount_operation_reply_is_valid(
    const fastfs_service_bound_mount_operation_reply *value)
{
    if (!fastfs_struct_is_compatible(
            (const fastfs_struct_header *)value,
            (uint32_t)sizeof(*value)) ||
        value->abi_version != FASTFS_CONTRACT_ABI_VERSION ||
        value->struct_size != (uint32_t)sizeof(*value) ||
        value->schema_version != FASTFS_BOUND_MOUNT_OPERATION_WIRE_SCHEMA ||
        value->reserved != 0 ||
        value->reserved2 != 0 ||
        value->status > FASTFS_STATUS_PROTOCOL ||
        value->operation_state > FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_FAILED ||
        value->disposition > FASTFS_BOUND_MOUNT_OPERATION_DISPOSITION_REPLAYED) {
        return 0;
    }
    if (value->status != FASTFS_STATUS_OK) {
        return value->operation_state == 0 &&
               value->disposition == FASTFS_BOUND_MOUNT_OPERATION_DISPOSITION_NONE &&
               value->service_epoch == 0 &&
               value->journal_revision == 0 &&
               value->target_revision == 0 &&
               fastfs_runtime_id_is_zero(&value->request_key.client_id) &&
               fastfs_runtime_id_is_zero(&value->request_key.request_id) &&
               fastfs_runtime_id_is_zero(&value->mount_id) &&
               fastfs_bound_wire_digest_is_zero(value->intent_digest) &&
               fastfs_bound_wire_digest_is_zero(value->target_definition_digest);
    }
    return value->operation_state >= FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED &&
           (value->disposition == FASTFS_BOUND_MOUNT_OPERATION_DISPOSITION_CREATED ||
            value->disposition == FASTFS_BOUND_MOUNT_OPERATION_DISPOSITION_REPLAYED) &&
           value->service_epoch != 0 &&
           value->journal_revision != 0 &&
           value->target_revision != 0 &&
           fastfs_request_key_is_valid(&value->request_key) &&
           fastfs_runtime_id_is_valid(&value->mount_id) &&
           !fastfs_runtime_id_is_zero(&value->mount_id) &&
           !fastfs_bound_wire_digest_is_zero(value->intent_digest) &&
           !fastfs_bound_wire_digest_is_zero(value->target_definition_digest);
}

#ifdef __cplusplus
}
#endif

#endif /* FASTFS_BOUND_MOUNT_OPERATION_PROTOCOL_H */
