#pragma once

#include "../../contracts/fastfs_runtime_contract.h"
#include "mount_policy.h"

#include <windows.h>
#include <string>
#include <vector>

namespace fastfs::security {

// Windows 原生只读载体：读者沿用父目录范围，数据写者仅允许固定 FastFS
// Service（或已认证 Service-owned Worker 当前 token 的 Service SID）、SYSTEM
// 和 Administrators。WRITE_DAC/WRITE_OWNER 仍属于原生 ACL 管理权。
// 已有目录永不改 ACL；创建失败也不递归删除现场。只在挂载/恢复边界核查。
class ReadonlyMountRoot final {
public:
    ReadonlyMountRoot() = default;
    ~ReadonlyMountRoot();
    ReadonlyMountRoot(const ReadonlyMountRoot &) = delete;
    ReadonlyMountRoot &operator=(const ReadonlyMountRoot &) = delete;

    /*
     * open() 的 reparse_policy_override 是 FA10 第 2 票的 per-mount 覆盖：
     * 非空表示该挂载显式指定了策略；为空表示使用机器级 ProgramData 默认。
     * 只影响 reparse 条目的处置（fail/warn/ignore），不放松逐项 DACL/可写检查、
     * 类型合法性、owner/provider ACE 与 shared_base_section 的 fail 语义。
     */
    bool open(const std::wstring &path, bool allow_create,
              bool require_provider_write, std::string *error,
              bool use_current_service_provider = false,
              const int *reparse_policy_override = nullptr,
              bool skip_children_if_projfs_root = false);
    bool revalidate(std::string *error) const;
    void reset() noexcept;

    /*
     * FA06.11 §6.1：已 pin 载体的目录 identity（128-bit FileIdInfo 形状）。
     * 只在 open() 成功后有值；它标识被 pin 的那个目录对象，调用方可用它
     * 核对"准入时看到的目录"与"现在要挂载的目录"是不是同一个。
     */
    bool directory_identity(fastfs_mount_directory_identity_v1 *out) const;

    // 审计实际扫描到的已有条目数（含被 warn 跳过者），供告警/诊断取数。
    size_t scanned_entries() const noexcept { return scanned_entries_; }

private:
    // 本次 open() 生效的 reparse 策略（per-mount 覆盖优先，否则机器级默认）。
    // 内部以 ReparsePolicy 的枚举值（0/1/2）保存，-1 表示"未指定"。
    int reparse_policy_ = -1;
    ReparsePolicy effective_reparse_policy() const;
    bool audit_handle(HANDLE handle, std::string *error) const;
    bool audit_existing_children(const std::wstring &path,
                                 size_t *remaining, std::string *error,
                                 unsigned depth = 0,
                                 std::vector<std::wstring> *visited = nullptr) const;
    bool create_carrier(HANDLE parent, const std::wstring &path,
                        std::string *error);
    std::wstring path_;
    std::vector<HANDLE> handles_;
    std::vector<unsigned char> provider_sid_;
    bool require_provider_write_ = false;
    mutable size_t scanned_entries_ = 0;
};

// 接受规范化的本地绝对路径；不接受 UNC、设备路径、ADS、dotdot 或 reparse 祖先。
bool readonly_mount_parent(const std::wstring &path, std::wstring *parent);

} // namespace fastfs::security
