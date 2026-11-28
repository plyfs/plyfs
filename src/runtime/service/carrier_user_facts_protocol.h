/**
 * @file carrier_user_facts_protocol.h
 *
 * FA07.37：受绑 Worker 在线 carrier-user-facts v1 交换 wire 布局（默认关闭）。
 * 保持 service_protocol.h 既有消息与能力公告不变；本头文件仅保留候选扩展空间。
 */

#ifndef FASTFS_CARRIER_USER_FACTS_PROTOCOL_H
#define FASTFS_CARRIER_USER_FACTS_PROTOCOL_H

#include "service_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 默认关闭且未加入 FASTFS_SERVICE_CAPABILITIES / FASTFS_SERVICE_SUPPORTED_CAPABILITIES。 */
#define FASTFS_SERVICE_CAP_CARRIER_USER_FACTS_V1 (UINT64_C(1) << 38)
#define FASTFS_SERVICE_MESSAGE_CARRIER_USER_FACTS 46
#define FASTFS_CARRIER_USER_FACTS_WIRE_SCHEMA UINT32_C(1)
#define FASTFS_CARRIER_USER_FACTS_MAX_REPLY_BYTES (UINT64_C(16) * UINT64_C(1024))

typedef struct fastfs_service_carrier_user_facts_request {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t schema_version;
    uint32_t reserved;
    fastfs_worker_id worker_id;
    uint64_t service_epoch;
    fastfs_runtime_id registration_token;
    fastfs_runtime_id request_nonce;
    fastfs_request_key request_key;
    fastfs_mount_id mount_id;
} fastfs_service_carrier_user_facts_request;

typedef struct fastfs_service_carrier_user_facts_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t schema_version;
    uint32_t reserved;
    fastfs_status_t status;
    uint32_t worker_pid;
    uint64_t worker_creation_time;
    uint64_t service_epoch;
    uint64_t record_revision;
    fastfs_worker_id worker_id;
    fastfs_runtime_id registration_token;
    fastfs_runtime_id request_nonce;
    fastfs_request_key request_key;
    fastfs_mount_id mount_id;
    uint8_t intent_digest[32];
    uint8_t target_definition_digest[32];
    uint8_t plan_digest[32];
    fastfs_wire_span binding;
    fastfs_wire_span user_facts;
} fastfs_service_carrier_user_facts_reply;

static inline int fastfs_carrier_facts_digest_is_zero(const uint8_t digest[32])
{
    size_t i;
    if (digest == NULL) return 1;
    for (i = 0; i < 32; ++i) {
        if (digest[i] != 0) return 0;
    }
    return 1;
}

static inline void fastfs_service_carrier_user_facts_request_init(
    fastfs_service_carrier_user_facts_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->schema_version = FASTFS_CARRIER_USER_FACTS_WIRE_SCHEMA;
    fastfs_runtime_id_init(&value->worker_id);
    fastfs_runtime_id_init(&value->registration_token);
    fastfs_runtime_id_init(&value->request_nonce);
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    fastfs_runtime_id_init(&value->mount_id);
}

static inline int fastfs_service_carrier_user_facts_request_is_valid(
    const fastfs_service_carrier_user_facts_request *value,
    uint64_t payload_size)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->abi_version == FASTFS_CONTRACT_ABI_VERSION &&
           value->struct_size == (uint32_t)sizeof(*value) &&
           payload_size == (uint64_t)sizeof(*value) &&
           value->schema_version == FASTFS_CARRIER_USER_FACTS_WIRE_SCHEMA &&
           value->reserved == 0 &&
           fastfs_runtime_id_is_valid(&value->worker_id) &&
           !fastfs_runtime_id_is_zero(&value->worker_id) &&
           value->service_epoch != 0 &&
           fastfs_runtime_id_is_valid(&value->registration_token) &&
           !fastfs_runtime_id_is_zero(&value->registration_token) &&
           fastfs_runtime_id_is_valid(&value->request_nonce) &&
           !fastfs_runtime_id_is_zero(&value->request_nonce) &&
           fastfs_request_key_is_valid(&value->request_key) &&
           fastfs_runtime_id_is_valid(&value->mount_id) &&
           !fastfs_runtime_id_is_zero(&value->mount_id);
}

static inline void fastfs_service_carrier_user_facts_reply_init(
    fastfs_service_carrier_user_facts_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->schema_version = FASTFS_CARRIER_USER_FACTS_WIRE_SCHEMA;
    value->status = FASTFS_STATUS_OK;
    fastfs_runtime_id_init(&value->worker_id);
    fastfs_runtime_id_init(&value->registration_token);
    fastfs_runtime_id_init(&value->request_nonce);
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    fastfs_runtime_id_init(&value->mount_id);
    fastfs_wire_span_init(&value->binding, (uint64_t)sizeof(*value), 0);
    fastfs_wire_span_init(&value->user_facts, (uint64_t)sizeof(*value), 0);
}

static inline int fastfs_service_carrier_user_facts_reply_is_valid(
    const fastfs_service_carrier_user_facts_reply *value,
    uint64_t payload_size)
{
    if (!fastfs_struct_is_compatible(
            (const fastfs_struct_header *)value,
            (uint32_t)sizeof(*value)) ||
        value->abi_version != FASTFS_CONTRACT_ABI_VERSION ||
        value->struct_size != (uint32_t)sizeof(*value) ||
        payload_size < (uint64_t)sizeof(*value) ||
        payload_size > FASTFS_CARRIER_USER_FACTS_MAX_REPLY_BYTES ||
        value->schema_version != FASTFS_CARRIER_USER_FACTS_WIRE_SCHEMA ||
        value->reserved != 0 ||
        value->status > FASTFS_STATUS_PROTOCOL) {
        return 0;
    }
    if (value->status != FASTFS_STATUS_OK) {
        return payload_size == (uint64_t)sizeof(*value) &&
               value->worker_pid == 0 &&
               value->worker_creation_time == 0 &&
               value->service_epoch == 0 &&
               value->record_revision == 0 &&
               fastfs_runtime_id_is_valid(&value->worker_id) &&
               fastfs_runtime_id_is_zero(&value->worker_id) &&
               fastfs_runtime_id_is_valid(&value->registration_token) &&
               fastfs_runtime_id_is_zero(&value->registration_token) &&
               fastfs_runtime_id_is_valid(&value->request_nonce) &&
               fastfs_runtime_id_is_zero(&value->request_nonce) &&
               value->request_key.struct_size == (uint32_t)sizeof(value->request_key) &&
               value->request_key.abi_version == FASTFS_CONTRACT_ABI_VERSION &&
               fastfs_runtime_id_is_valid(&value->request_key.client_id) &&
               fastfs_runtime_id_is_zero(&value->request_key.client_id) &&
               fastfs_runtime_id_is_valid(&value->request_key.request_id) &&
               fastfs_runtime_id_is_zero(&value->request_key.request_id) &&
               fastfs_runtime_id_is_valid(&value->mount_id) &&
               fastfs_runtime_id_is_zero(&value->mount_id) &&
               fastfs_carrier_facts_digest_is_zero(value->intent_digest) &&
               fastfs_carrier_facts_digest_is_zero(value->target_definition_digest) &&
               fastfs_carrier_facts_digest_is_zero(value->plan_digest) &&
               value->binding.struct_size == (uint32_t)sizeof(value->binding) &&
               value->binding.abi_version == FASTFS_CONTRACT_ABI_VERSION &&
               value->binding.offset == (uint64_t)sizeof(*value) &&
               value->binding.size == 0 &&
               value->user_facts.struct_size == (uint32_t)sizeof(value->user_facts) &&
               value->user_facts.abi_version == FASTFS_CONTRACT_ABI_VERSION &&
               value->user_facts.offset == (uint64_t)sizeof(*value) &&
               value->user_facts.size == 0;
    }
    return value->worker_pid != 0 &&
           value->worker_creation_time != 0 &&
           value->service_epoch != 0 &&
           value->record_revision != 0 &&
           fastfs_runtime_id_is_valid(&value->worker_id) &&
           !fastfs_runtime_id_is_zero(&value->worker_id) &&
           fastfs_runtime_id_is_valid(&value->registration_token) &&
           !fastfs_runtime_id_is_zero(&value->registration_token) &&
           fastfs_runtime_id_is_valid(&value->request_nonce) &&
           !fastfs_runtime_id_is_zero(&value->request_nonce) &&
           fastfs_request_key_is_valid(&value->request_key) &&
           fastfs_runtime_id_is_valid(&value->mount_id) &&
           !fastfs_runtime_id_is_zero(&value->mount_id) &&
           !fastfs_carrier_facts_digest_is_zero(value->intent_digest) &&
           !fastfs_carrier_facts_digest_is_zero(value->target_definition_digest) &&
           !fastfs_carrier_facts_digest_is_zero(value->plan_digest) &&
           fastfs_wire_span_is_valid(&value->binding, payload_size) &&
           fastfs_wire_span_is_valid(&value->user_facts, payload_size) &&
           value->binding.offset == (uint64_t)sizeof(*value) &&
           value->binding.size != 0 &&
           value->binding.size <= UINT64_C(12) * UINT64_C(1024) &&
           value->user_facts.offset == value->binding.offset + value->binding.size &&
           value->user_facts.size >= UINT64_C(72) &&
           value->user_facts.size <= UINT64_C(208) &&
           value->user_facts.offset + value->user_facts.size == payload_size;
}

#ifdef __cplusplus
}
#endif

#endif /* FASTFS_CARRIER_USER_FACTS_PROTOCOL_H */
