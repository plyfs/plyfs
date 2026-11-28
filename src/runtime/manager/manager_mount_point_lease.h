#pragma once

#include "manager_runtime.h"
#include "manager_carrier_binding.h"
#include <array>
#include <memory>
#include <mutex>

namespace fastfs::manager {

// 只读解析；显式测试根错误时绝不回退 Known Folder。
struct ManagerMountRootPaths final {
    std::wstring anchor;
    std::wstring mount_root;
    bool isolated = false;
};
fastfs_status_t resolve_manager_mount_root(ManagerMountRootPaths *out, std::string *error);
// 共用纯文本门禁；不打开目录、不探测 source、不规范化设备/UNC 别名。
bool normalize_manager_mount_path(const std::wstring &input, std::wstring *out);
// 仅复核根与 source/upper/cache 的真实路径排除关系；不赋予根的创建 authority。
bool manager_mount_root_excludes(const std::wstring &root,
    const std::vector<std::wstring> &excluded, std::string *error);

enum class MountPointLeaseState { Reserved, Starting, Ready, Draining, Failed, ReleasePending, Released };
struct MountPointLeaseSnapshot final {
    fastfs_mount_id mount_id{};
    fastfs_request_key request_key{};
    std::wstring path;
    MountDirectoryIdentity directory;
    MountPointLeaseState state = MountPointLeaseState::Reserved;
    std::optional<CarrierBinding> carrier_binding; // absent 是原 v1，不隐式升级。
};
/*
 * FA06.13：只读目录探测结果。用于在**占用路径文本不同**的情况下比较同一目录
 * （别名、链接、其它路径形式）：捕获最终目标的 identity 与最终路径。
 */
struct ManagerMountDirectoryProbe final {
    MountDirectoryIdentity directory;
    std::wstring final_path;
};
/*
 * 只读探测一个目录：打开并解析到最终目标，捕获 identity 与最终路径。
 * 不做 carrier ACL 审计、不创建或修改任何内容、失败不改写现场。
 * 目录不存在、不可打开或 identity/最终路径不能确认时返回 false（调用方据此
 * 视为"没有 identity 事实"，而不是"没有占用"）。
 */
bool probe_manager_mount_directory(const std::wstring &path,
                                    ManagerMountDirectoryProbe *out,
                                    std::string *error);
// 内部 Host 接线应提供经过真实 HANDLE/Service 事实核对的证明，不能由客户端自报。
struct MountPointReleaseProof final {
    bool frontend_stopped = false;
    bool worker_exited = false;
    bool owner_joined = false;
    bool claim_released = false;
    bool directory_retained = false;
};

// 单一 Manager 内的共用索引基础；尚不包含 wire、持久账本或跨进程授权。
class MountPointLeaseRegistry final {
public:
    explicit MountPointLeaseRegistry(const UserSessionIdentity &identity,
                                    size_t capacity = FASTFS_MANAGER_MAX_MOUNTS);
    ~MountPointLeaseRegistry();
    MountPointLeaseRegistry(const MountPointLeaseRegistry &) = delete;
    MountPointLeaseRegistry &operator=(const MountPointLeaseRegistry &) = delete;

    fastfs_status_t reserve_automatic(const ManagerMountRootPaths &paths,
        const fastfs_mount_id &mount, const fastfs_request_key &key,
        const std::vector<std::wstring> &excluded_paths, MountPointLeaseSnapshot *out,
        bool *replayed, std::string *error);
    fastfs_status_t bind_existing(const std::wstring &path, const fastfs_mount_id &mount,
        const fastfs_request_key &key, MountPointLeaseSnapshot *out, bool *replayed,
        std::string *error);
    fastfs_status_t restore(const MountPointLeaseSnapshot &saved, MountPointLeaseSnapshot *out,
                            bool *replayed, std::string *error);
    fastfs_status_t transition(const fastfs_mount_id &mount, const fastfs_request_key &key,
                              MountPointLeaseState next, std::string *error);
    fastfs_status_t release_retained(const fastfs_mount_id &mount, const fastfs_request_key &key,
                                   const MountPointReleaseProof &proof, std::string *error);
    fastfs_status_t revalidate(const fastfs_mount_id &mount, const fastfs_request_key &key,
                              std::string *error);
    fastfs_status_t snapshot(const fastfs_mount_id &mount, const fastfs_request_key &key,
                            MountPointLeaseSnapshot *out) const;
    fastfs_status_t forget_released(const fastfs_mount_id &mount, const fastfs_request_key &key);
    /* 只读诊断：当前条目数；不改变占用、恢复或释放语义。 */
    size_t size() const;

private:
    struct Entry;
    bool caller_matches() const;
    Entry *find(const fastfs_mount_id &mount, const fastfs_request_key &key) const;
    fastfs_status_t insert(const std::wstring &path, const fastfs_mount_id &mount,
        const fastfs_request_key &key, const MountPointLeaseSnapshot *saved,
        MountPointLeaseSnapshot *out, bool *replayed, std::string *error);
    UserSessionIdentity identity_;
    size_t capacity_;
    mutable std::mutex mutex_;
    std::vector<std::unique_ptr<Entry>> entries_;
};
}
