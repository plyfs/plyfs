/**
 * @file manager_client.h
 *
 * FA05/FA06 的最小产品 Manager client。该接口只承载产品 CLI 的
 * LIST/MOUNT/OPEN/STATUS/RUN/UNMOUNT 控制流，不暴露 HANDLE，也不把 public pipe
 * 当作数据面。
 */

#ifndef FASTFS_MANAGER_CLIENT_H
#define FASTFS_MANAGER_CLIENT_H

#include "manager_protocol.h"

#include <cstdint>
#include <string>
#include <vector>

namespace fastfs::manager {

struct ProductManagerMountConfig final {
    std::wstring source;
    /* 为空时使用 temporary OPEN 自动目录；此时 operation ID/flags 必须为零。 */
    std::wstring mount_point;
    uint32_t timeout_ms = 300000;
    /* 默认临时；持久模式仅承诺 Service-owned readonly storage plane。 */
    uint32_t lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY;
    /* 持久模式必填 caller-owned operation ID；临时模式必须为零。 */
    fastfs_runtime_id operation_id{};
    /* 非空仅供隔离测试复用带 namespace suffix 的既有 Manager；产品默认空。 */
    std::wstring manager_namespace_suffix;
    /*
     * FA10 第 2 票：per-mount reparse 策略覆盖（FASTFS_MOUNT_FLAG_REPARSE_POLICY_*）。
     * 0 = 未指定（用机器级 ProgramData 默认）。调用方只能填策略位；READ_ONLY
     * 等既有位由产品路径固定设置，调用方覆盖不了。
     */
    uint64_t mount_flags = 0;
};

struct ProductManagerMountResult final {
    fastfs_manager_mount_reply mount_reply{};
    fastfs_runtime_capabilities_t manager_capabilities = 0;
    bool manager_started = false;
    bool persistent_intent_saved = false;
    fastfs_runtime_id operation_id{};
    fastfs_mount_id persistent_mount_id{};
    /* OPEN 自动目录返回的 Manager 实际 UTF-8 路径；显式 MOUNT 为空。 */
    std::string mount_point;
    /* OPEN 已获可信 OK 受理，即使后续 STATUS/READY 失败仍保留事实。 */
    bool open_accepted = false;
};

struct ProductManagerMountControlConfig final {
    fastfs_mount_id mount_id{};
    uint32_t timeout_ms = 300000;
    /* 可选 caller outbox operation ID；用于 Service-owned 持久挂载控制。
     * 为空时先按临时挂载的 immutable .fplan，再按 mount ID 查 outbox。 */
    fastfs_runtime_id operation_id{};
    /* 非空仅供隔离测试复用带 namespace suffix 的既有 Manager；产品默认空。 */
    std::wstring manager_namespace_suffix;
};

struct ProductManagerMountControlResult final {
    fastfs_manager_mount_status_reply status_reply{};
    fastfs_manager_mount_reply unmount_reply{};
    fastfs_runtime_capabilities_t manager_capabilities = 0;
    bool manager_started = false;
};

struct ProductManagerOperationStatusConfig final {
    fastfs_runtime_id operation_id{};
    uint32_t timeout_ms = 300000;
    std::wstring manager_namespace_suffix;
};

struct ProductManagerOperationStatusResult final {
    fastfs_manager_operation_status_reply status_reply{};
    fastfs_runtime_id operation_id{};
    fastfs_runtime_capabilities_t manager_capabilities = 0;
    bool manager_started = false;
};

struct ProductManagerOperationCancelConfig final {
    fastfs_runtime_id operation_id{};
    uint32_t timeout_ms = 300000;
    std::wstring manager_namespace_suffix;
};

struct ProductManagerOperationCancelResult final {
    fastfs_manager_operation_status_reply cancel_reply{};
    fastfs_runtime_id operation_id{};
    fastfs_runtime_capabilities_t manager_capabilities = 0;
    bool manager_started = false;
    bool cancel_request_attempted = false;
};

struct ProductManagerListConfig final {
    uint32_t timeout_ms = 300000;
    std::wstring manager_namespace_suffix;
};

struct ProductManagerListResult final {
    fastfs_manager_mount_list_reply list_reply{};
    std::vector<fastfs_manager_mount_record> records;
    fastfs_runtime_capabilities_t manager_capabilities = 0;
    bool manager_started = false;
};

struct ProductManagerRunConfig final {
    std::wstring source;
    std::wstring mount_point;
    std::wstring executable_path;
    std::wstring working_directory;
    /* 当前产品 wire 将 argument_blob 作为一个完整参数；空值表示无参数。 */
    std::wstring argument;
    uint32_t timeout_ms = 300000;
    std::wstring manager_namespace_suffix;
};

struct ProductManagerRunResult final {
    fastfs_manager_mount_reply mount_reply{};
    fastfs_manager_mount_status_reply status_reply{};
    fastfs_manager_run_reply run_reply{};
    fastfs_runtime_capabilities_t manager_capabilities = 0;
    bool manager_started = false;
    bool reconnected = false;
};

/* 执行一次 bounded 的产品 MOUNT -> RUN -> UNMOUNT 生命周期。 */
bool run_product_manager_entry(const ProductManagerRunConfig &config,
                               ProductManagerRunResult *result,
                               std::string *error);

/* 创建 readonly ProjFS 挂载，等待 READY 后断开客户端但保留 Manager/Worker。 */
bool mount_product_manager_entry(const ProductManagerMountConfig &config,
                                 ProductManagerMountResult *result,
                                 std::string *error);

/* 从当前用户受保护的 immutable mount plan 恢复 request key 后查询状态。 */
bool status_product_manager_entry(
    const ProductManagerMountControlConfig &config,
    ProductManagerMountControlResult *result,
    std::string *error);

/* 从当前用户 caller outbox 读取稳定 request key，再查询持久操作状态。 */
bool operation_status_product_manager_entry(
    const ProductManagerOperationStatusConfig &config,
    ProductManagerOperationStatusResult *result,
    std::string *error);

/* 通过 caller outbox 证明身份，取消尚未 arm launch 的持久操作。 */
bool operation_cancel_product_manager_entry(
    const ProductManagerOperationCancelConfig &config,
    ProductManagerOperationCancelResult *result,
    std::string *error);

/* 从当前用户受保护的 immutable mount plan 恢复 request key 后卸载。 */
bool unmount_product_manager_entry(
    const ProductManagerMountControlConfig &config,
    ProductManagerMountControlResult *result,
    std::string *error);

/* 通过 Manager public pipe 获取 bounded 的只读 mount/session 投影。 */
bool list_product_manager_entry(const ProductManagerListConfig &config,
                                ProductManagerListResult *result,
                                std::string *error);

} // namespace fastfs::manager

#endif /* FASTFS_MANAGER_CLIENT_H */
