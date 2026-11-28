/**
 * @file manager_service_client.h
 *
 * FA05-I01 Manager -> Service registration client。
 */

#ifndef FASTFS_MANAGER_SERVICE_CLIENT_H
#define FASTFS_MANAGER_SERVICE_CLIENT_H

#include "manager_instance.h"

#include "../service/service_protocol.h"
#include "../service/bound_mount_operation_protocol.h"
#include "../service/bound_mount_operation_lifecycle_protocol.h"

#include <windows.h>

#include <cstdint>
#include <string>
#include <vector>

namespace fastfs::manager {

struct ManagerRegistrationLease final {
    fastfs_manager_id manager_id{};
    uint64_t service_epoch = 0;
    fastfs_runtime_id registration_token{};
    bool valid = false;

    ManagerRegistrationLease();
};

/* 只读能力协商；连接与全部 I/O 共用 deadline，失败不发送持久操作。 */
bool query_service_capabilities_with_service(
    const std::wstring &service_pipe_name,
    uint32_t timeout_ms,
    fastfs_service_reply *reply,
    fastfs_status_t *status,
    std::string *error);

bool register_manager_with_service(const std::wstring &service_pipe_name,
                                   const fastfs_manager_id &manager_id,
                                   uint32_t timeout_ms,
                                   ManagerRegistrationLease *out,
                                   fastfs_status_t *status,
                                   std::string *error);

/* 只在捕获并复制的 Manager-pipe caller token 下请求 Service 导入源文件。 */
bool import_raw_source_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    HANDLE caller_impersonation_token,
    const std::wstring &source_path,
    uint32_t timeout_ms,
    fastfs_runtime_id *cache_domain_id,
    std::vector<uint8_t> *encoded_descriptor,
    fastfs_status_t *status,
    std::string *error);

/* 显式持久化声明写入；Service 以 pipe peer token 做 OS ACL 检查并分配 revision。 */
bool put_persistent_mount_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const std::vector<uint8_t> &encoded_definition,
    uint64_t expected_revision,
    uint32_t timeout_ms,
    uint64_t *published_revision,
    fastfs_status_t *status,
    std::string *error);

/* 以 caller outbox 的稳定 request key 提交 canonical operation intent。 */
bool submit_persistent_mount_operation_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &encoded_definition,
    uint64_t expected_catalog_revision,
    uint32_t timeout_ms,
    fastfs_service_persistent_mount_operation_reply *reply,
    fastfs_status_t *status,
    std::string *error);

bool remove_persistent_mount_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const fastfs_mount_id &mount_id,
    uint64_t expected_revision,
    uint32_t timeout_ms,
    fastfs_status_t *status,
    std::string *error);

/* 以 caller outbox 保存的稳定 request key 做只读 STATUS 查询。 */
bool query_persistent_mount_operation_status_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const fastfs_request_key &request_key,
    uint32_t timeout_ms,
    fastfs_service_persistent_mount_operation_reply *reply,
    fastfs_status_t *status,
    std::string *error);

/*
 * FA06.11 6.2: read the per-operation terminal projection (phase, terminal
 * state, Worker observation, owner/claim release, epoch). The query is
 * capability gated: a Service that does not advertise
 * FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_TERMINAL_V1 keeps the
 * existing STATUS reply byte compatible and the projection stays
 * unavailable instead of being guessed.
 */
bool query_persistent_mount_operation_terminal_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const fastfs_request_key &request_key,
    uint32_t timeout_ms,
    fastfs_service_persistent_mount_operation_terminal_reply *reply,
    fastfs_status_t *status,
    std::string *error);

/* 以 caller outbox 保存的稳定 request key 执行 Accepted-only CANCEL。 */
bool cancel_persistent_mount_operation_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const fastfs_request_key &request_key,
    uint32_t timeout_ms,
    fastfs_service_persistent_mount_operation_reply *reply,
    fastfs_status_t *status,
    std::string *error);

/* 以 caller outbox 保存的稳定 request key 请求 Host coordinator 收口 REMOVE。 */
bool remove_persistent_mount_operation_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const fastfs_request_key &request_key,
    uint32_t timeout_ms,
    fastfs_service_persistent_mount_operation_reply *reply,
    fastfs_status_t *status,
    std::string *error);

struct BoundOperationRef final {
    fastfs_request_key request_key{};
    fastfs_mount_id mount_id{};
    uint8_t intent_digest[32]{};
    uint8_t target_definition_digest[32]{};
    uint8_t binding_digest[32]{};
};

bool submit_bound_mount_operation_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &encoded_bound_definition,
    uint64_t expected_catalog_revision,
    uint32_t requested_roles,
    uint32_t timeout_ms,
    fastfs_service_bound_mount_operation_reply *reply,
    fastfs_status_t *status,
    std::string *error);

bool query_bound_mount_operation_status_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const BoundOperationRef &ref,
    uint32_t timeout_ms,
    fastfs_service_bound_mount_operation_lifecycle_reply *reply,
    fastfs_status_t *status,
    std::string *error);

bool cancel_bound_mount_operation_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const BoundOperationRef &ref,
    uint32_t timeout_ms,
    fastfs_service_bound_mount_operation_lifecycle_reply *reply,
    fastfs_status_t *status,
    std::string *error);

bool remove_bound_mount_operation_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const BoundOperationRef &ref,
    uint32_t timeout_ms,
    fastfs_service_bound_mount_operation_lifecycle_reply *reply,
    fastfs_status_t *status,
    std::string *error);

bool query_bound_mount_operation_terminal_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const BoundOperationRef &ref,
    uint32_t timeout_ms,
    fastfs_service_bound_mount_operation_terminal_reply *reply,
    fastfs_status_t *status,
    std::string *error);

} // namespace fastfs::manager

#endif /* FASTFS_MANAGER_SERVICE_CLIENT_H */
