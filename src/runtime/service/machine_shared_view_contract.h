/**
 * @file machine_shared_view_contract.h
 *
 * FA10 SHARE-152：machine shared readonly view 的版本化组合合同。
 *
 * 本文件只定义 bounded wire shape 和本地结构校验；不分配 Service message ID，
 * 不执行 caller Token、Windows ACL、grant registry、OwnerPin 或 section handoff。
 * 这些授权与生命周期证明必须由后续 Service route 按本文档的组合顺序完成。
 */

#ifndef FASTFS_MACHINE_SHARED_VIEW_CONTRACT_H
#define FASTFS_MACHINE_SHARED_VIEW_CONTRACT_H

#include "../../contracts/fastfs_runtime_contract.h"

#ifdef __cplusplus
extern "C" {
#endif

#define FASTFS_MACHINE_SHARED_VIEW_CONTRACT_VERSION UINT32_C(1)
#define FASTFS_MACHINE_SHARED_VIEW_FLAG_READ_ONLY UINT32_C(1)
#define FASTFS_MACHINE_SHARED_SOURCE_PATH_MAX_BYTES \
    (UINT64_C(128) * UINT64_C(1024))
#define FASTFS_MACHINE_SHARED_MOUNT_ROOT_MAX_BYTES \
    (UINT64_C(128) * UINT64_C(1024))

/*
 * prepare/import 只携带调用者希望导入的源路径和逻辑 view identity。
 * cache_domain、grant ID、descriptor 和任何 Token/HANDLE 均由 Service 产生
 * 或保留在 Service 内部，不能由请求方自报。
 */
typedef struct fastfs_machine_shared_prepare_request {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t contract_version;
    uint32_t flags;
    uint32_t reserved;
    fastfs_request_key request_key;
    fastfs_mount_id mount_id;
    fastfs_view_id view_id;
    fastfs_generation_id generation_id;
    fastfs_wire_span source_path;
    fastfs_wire_span mount_root;
} fastfs_machine_shared_prepare_request;

static inline void fastfs_machine_shared_prepare_request_init(
    fastfs_machine_shared_prepare_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->contract_version = FASTFS_MACHINE_SHARED_VIEW_CONTRACT_VERSION;
    value->flags = FASTFS_MACHINE_SHARED_VIEW_FLAG_READ_ONLY;
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    fastfs_runtime_id_init(&value->mount_id);
    fastfs_runtime_id_init(&value->view_id);
    fastfs_runtime_id_init(&value->generation_id);
    fastfs_wire_span_init(&value->source_path, sizeof(*value), 0);
    fastfs_wire_span_init(&value->mount_root, sizeof(*value), 0);
}

static inline int fastfs_machine_shared_view_ids_are_valid(
    const fastfs_mount_id *mount_id,
    const fastfs_view_id *view_id,
    const fastfs_generation_id *generation_id)
{
    return mount_id != NULL && view_id != NULL && generation_id != NULL &&
           fastfs_runtime_id_is_valid(mount_id) &&
           fastfs_runtime_id_is_valid(view_id) &&
           fastfs_runtime_id_is_valid(generation_id) &&
           !fastfs_runtime_id_is_zero(mount_id) &&
           !fastfs_runtime_id_is_zero(view_id) &&
           !fastfs_runtime_id_is_zero(generation_id) &&
           !fastfs_runtime_id_equal(view_id, generation_id);
}

static inline int fastfs_machine_shared_prepare_request_is_valid(
    const fastfs_machine_shared_prepare_request *value,
    uint64_t payload_size)
{
    if (!fastfs_struct_is_compatible(
            (const void *)value, (uint32_t)sizeof(*value)) ||
        value->contract_version != FASTFS_MACHINE_SHARED_VIEW_CONTRACT_VERSION ||
        value->flags != FASTFS_MACHINE_SHARED_VIEW_FLAG_READ_ONLY ||
        value->reserved != 0 ||
        !fastfs_request_key_is_valid(&value->request_key) ||
        !fastfs_machine_shared_view_ids_are_valid(
            &value->mount_id, &value->view_id, &value->generation_id) ||
        !fastfs_wire_span_is_valid(&value->source_path, payload_size) ||
        !fastfs_wire_span_is_valid(&value->mount_root, payload_size) ||
        value->source_path.offset < value->struct_size ||
        value->mount_root.offset < value->struct_size ||
        value->source_path.size == 0 ||
        value->source_path.size > FASTFS_MACHINE_SHARED_SOURCE_PATH_MAX_BYTES ||
        value->mount_root.size == 0 ||
        value->mount_root.size > FASTFS_MACHINE_SHARED_MOUNT_ROOT_MAX_BYTES) {
        return 0;
    }
    /* 两个 UTF-8 path span 必须各自指向 payload 数据区，避免把合同头部
     * 或彼此重叠的字节解释成两个不同的授权输入。 */
    if (value->source_path.offset < value->mount_root.offset) {
        if (value->source_path.offset + value->source_path.size >
            value->mount_root.offset) return 0;
    } else if (value->mount_root.offset + value->mount_root.size >
               value->source_path.offset) {
        return 0;
    }
    return 1;
}

/*
 * prepare/import 成功只返回 opaque grant identity。descriptor、source path、
 * cache domain 和任何 section information 不通过此回执泄露给调用方。
 */
typedef struct fastfs_machine_shared_prepare_reply {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t status;
    uint32_t reserved;
    fastfs_runtime_id grant_id;
    uint64_t grant_revision;
    fastfs_mount_id mount_id;
    fastfs_view_id view_id;
    fastfs_generation_id generation_id;
} fastfs_machine_shared_prepare_reply;

static inline void fastfs_machine_shared_prepare_reply_init(
    fastfs_machine_shared_prepare_reply *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->status = FASTFS_STATUS_OK;
    fastfs_runtime_id_init(&value->grant_id);
    fastfs_runtime_id_init(&value->mount_id);
    fastfs_runtime_id_init(&value->view_id);
    fastfs_runtime_id_init(&value->generation_id);
}

static inline int fastfs_machine_shared_prepare_reply_is_valid(
    const fastfs_machine_shared_prepare_reply *value)
{
    if (!fastfs_struct_is_compatible(
            (const void *)value, (uint32_t)sizeof(*value)) ||
        value->status > FASTFS_STATUS_PROTOCOL || value->reserved != 0) {
        return 0;
    }
    if (value->status != FASTFS_STATUS_OK) {
        return value->grant_revision == 0 &&
               fastfs_runtime_id_is_zero(&value->grant_id) &&
               fastfs_runtime_id_is_zero(&value->mount_id) &&
               fastfs_runtime_id_is_zero(&value->view_id) &&
               fastfs_runtime_id_is_zero(&value->generation_id);
    }
    return value->grant_revision != 0 &&
           fastfs_runtime_id_is_valid(&value->grant_id) &&
           !fastfs_runtime_id_is_zero(&value->grant_id) &&
           fastfs_machine_shared_view_ids_are_valid(
               &value->mount_id, &value->view_id, &value->generation_id);
}

/*
 * claim/attach 只引用已发布 grant 和经过认证的 Worker registration。
 * 不接受客户端自报 pin ID、descriptor、fencing revision、cache domain 或 section。
 */
typedef struct fastfs_machine_shared_attach_request {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t contract_version;
    uint32_t flags;
    uint32_t reserved;
    fastfs_request_key request_key;
    fastfs_runtime_id grant_id;
    uint64_t grant_revision;
    fastfs_mount_id mount_id;
    fastfs_view_id view_id;
    fastfs_generation_id generation_id;
    fastfs_worker_id worker_id;
    uint64_t service_epoch;
    fastfs_runtime_id registration_token;
} fastfs_machine_shared_attach_request;

static inline void fastfs_machine_shared_attach_request_init(
    fastfs_machine_shared_attach_request *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->contract_version = FASTFS_MACHINE_SHARED_VIEW_CONTRACT_VERSION;
    value->flags = FASTFS_MACHINE_SHARED_VIEW_FLAG_READ_ONLY;
    value->request_key.struct_size = (uint32_t)sizeof(value->request_key);
    value->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&value->request_key.client_id);
    fastfs_runtime_id_init(&value->request_key.request_id);
    fastfs_runtime_id_init(&value->grant_id);
    fastfs_runtime_id_init(&value->mount_id);
    fastfs_runtime_id_init(&value->view_id);
    fastfs_runtime_id_init(&value->generation_id);
    fastfs_runtime_id_init(&value->worker_id);
    fastfs_runtime_id_init(&value->registration_token);
}

static inline int fastfs_machine_shared_attach_request_is_valid(
    const fastfs_machine_shared_attach_request *value)
{
    return fastfs_struct_is_compatible(
               (const void *)value, (uint32_t)sizeof(*value)) &&
           value->contract_version == FASTFS_MACHINE_SHARED_VIEW_CONTRACT_VERSION &&
           value->flags == FASTFS_MACHINE_SHARED_VIEW_FLAG_READ_ONLY &&
           value->reserved == 0 &&
           fastfs_request_key_is_valid(&value->request_key) &&
           fastfs_runtime_id_is_valid(&value->grant_id) &&
           !fastfs_runtime_id_is_zero(&value->grant_id) &&
           value->grant_revision != 0 &&
           fastfs_machine_shared_view_ids_are_valid(
               &value->mount_id, &value->view_id, &value->generation_id) &&
           fastfs_runtime_id_is_valid(&value->worker_id) &&
           !fastfs_runtime_id_is_zero(&value->worker_id) &&
           value->service_epoch != 0 &&
           fastfs_runtime_id_is_valid(&value->registration_token) &&
           !fastfs_runtime_id_is_zero(&value->registration_token);
}

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* FASTFS_MACHINE_SHARED_VIEW_CONTRACT_H */
