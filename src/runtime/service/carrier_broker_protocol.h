#pragma once
#include "service_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

#define FASTFS_CARRIER_PREPARE_SCHEMA UINT32_C(1)
#define FASTFS_CARRIER_PREPARE_NAMESPACE UINT32_C(2)
#define FASTFS_CARRIER_PREPARE_POLICY UINT32_C(1)
#define FASTFS_CARRIER_PREPARE_RECORD_MAX UINT64_C(16384)

typedef struct fastfs_service_carrier_peer {
    uint32_t process_id, session_id;
    uint64_t process_creation_time, logon_session;
    uint32_t integrity_rid, reserved;
} fastfs_service_carrier_peer;

typedef struct fastfs_service_carrier_prepare_request {
    uint32_t struct_size, abi_version, schema_version, namespace_version, role_policy_version, reserved;
    fastfs_manager_id manager_id;
    uint64_t service_epoch;
    fastfs_runtime_id registration_token, prepare_id;
} fastfs_service_carrier_prepare_request;

typedef struct fastfs_service_carrier_prepare_reply {
    uint32_t struct_size, abi_version, schema_version, namespace_version, role_policy_version, status, reserved, record_count;
    fastfs_manager_id manager_id;
    uint64_t service_epoch;
    fastfs_runtime_id registration_token, prepare_id;
    fastfs_service_carrier_peer peer;
    fastfs_wire_span records[4];
} fastfs_service_carrier_prepare_reply;

static inline int fastfs_carrier_id_valid(const fastfs_runtime_id *id) {
    return id && id->struct_size == sizeof(*id) && fastfs_runtime_id_is_valid(id);
}
static inline void fastfs_service_carrier_prepare_request_init(fastfs_service_carrier_prepare_request *v) {
    if (!v) return;
    memset(v, 0, sizeof(*v)); v->struct_size = sizeof(*v); v->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    v->schema_version = FASTFS_CARRIER_PREPARE_SCHEMA; v->namespace_version = FASTFS_CARRIER_PREPARE_NAMESPACE;
    v->role_policy_version = FASTFS_CARRIER_PREPARE_POLICY;
    fastfs_runtime_id_init(&v->manager_id); fastfs_runtime_id_init(&v->registration_token); fastfs_runtime_id_init(&v->prepare_id);
}
static inline int fastfs_service_carrier_prepare_request_is_valid(const fastfs_service_carrier_prepare_request *v, uint64_t size) {
    return v && size == sizeof(*v) && v->struct_size == sizeof(*v) && v->abi_version == FASTFS_CONTRACT_ABI_VERSION &&
        v->schema_version == FASTFS_CARRIER_PREPARE_SCHEMA && v->namespace_version == FASTFS_CARRIER_PREPARE_NAMESPACE &&
        v->role_policy_version == FASTFS_CARRIER_PREPARE_POLICY && !v->reserved && v->service_epoch &&
        fastfs_carrier_id_valid(&v->manager_id) && !fastfs_runtime_id_is_zero(&v->manager_id) &&
        fastfs_carrier_id_valid(&v->registration_token) && !fastfs_runtime_id_is_zero(&v->registration_token) &&
        fastfs_carrier_id_valid(&v->prepare_id) && !fastfs_runtime_id_is_zero(&v->prepare_id);
}
static inline void fastfs_service_carrier_prepare_reply_init(fastfs_service_carrier_prepare_reply *v) {
    unsigned i; if (!v) return;
    memset(v, 0, sizeof(*v)); v->struct_size = sizeof(*v); v->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    v->schema_version = FASTFS_CARRIER_PREPARE_SCHEMA; v->namespace_version = FASTFS_CARRIER_PREPARE_NAMESPACE;
    v->role_policy_version = FASTFS_CARRIER_PREPARE_POLICY;
    fastfs_runtime_id_init(&v->manager_id); fastfs_runtime_id_init(&v->registration_token); fastfs_runtime_id_init(&v->prepare_id);
    for (i = 0; i < 4; ++i) fastfs_wire_span_init(&v->records[i], sizeof(*v), 0);
}
static inline int fastfs_service_carrier_prepare_reply_is_valid(const fastfs_service_carrier_prepare_reply *v, uint64_t size) {
    unsigned i; uint64_t end = sizeof(*v);
    if (!v || size < sizeof(*v) || v->struct_size != sizeof(*v) || v->abi_version != FASTFS_CONTRACT_ABI_VERSION ||
        v->schema_version != FASTFS_CARRIER_PREPARE_SCHEMA || v->namespace_version != FASTFS_CARRIER_PREPARE_NAMESPACE ||
        v->role_policy_version != FASTFS_CARRIER_PREPARE_POLICY || v->status > FASTFS_STATUS_PROTOCOL || v->reserved ||
        !fastfs_carrier_id_valid(&v->manager_id) || !fastfs_carrier_id_valid(&v->registration_token) || !fastfs_carrier_id_valid(&v->prepare_id)) return 0;
    if (v->status == FASTFS_STATUS_OK) {
        if (v->record_count != 4 || !v->service_epoch || fastfs_runtime_id_is_zero(&v->manager_id) ||
            fastfs_runtime_id_is_zero(&v->registration_token) || fastfs_runtime_id_is_zero(&v->prepare_id) ||
            !v->peer.process_id || !v->peer.process_creation_time || !v->peer.logon_session || !v->peer.integrity_rid || v->peer.reserved) return 0;
    } else {
        fastfs_service_carrier_peer zero; memset(&zero, 0, sizeof(zero));
        if (v->record_count || v->service_epoch || !fastfs_runtime_id_is_zero(&v->manager_id) ||
            !fastfs_runtime_id_is_zero(&v->registration_token) || !fastfs_runtime_id_is_zero(&v->prepare_id) || memcmp(&zero, &v->peer, sizeof(zero))) return 0;
    }
    for (i = 0; i < 4; ++i) {
        const fastfs_wire_span *span = &v->records[i];
        if (span->struct_size != sizeof(*span) || !fastfs_wire_span_is_valid(span, size) || span->offset != end ||
            (v->status == FASTFS_STATUS_OK ? !span->size || span->size > FASTFS_CARRIER_PREPARE_RECORD_MAX : span->size != 0)) return 0;
        end += span->size;
    }
    return end == size;
}
#ifdef __cplusplus
}
#endif
