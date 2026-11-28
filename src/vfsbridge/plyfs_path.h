/**
 * @file plyfs_path.h
 *
 * plyfs 统一路径模型（FA11 层规范 v1 §3.1 / 可移植性决议 v2 §1）。
 *
 * 单一类型 + flavor（Filesystem / Content）：
 *   - 构造即校验，不做 Unicode 归一，不隐式消解 . / ..；
 *   - 大小写折叠仅限 ASCII A-Z；
 *   - 哈希与相等按同一折叠规则计算。
 *
 * 注：本头为 C++ 源码级接口，不依赖任何平台头或产品侧头；
 * 仅在非内联自由/成员函数上使用 VFSBRIDGE_API。
 */

#pragma once

#include "plyfs_error.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace plyfs {

enum class PathFlavor : uint8_t {
    Filesystem = 0,
    Content = 1,
};

enum class PathRootKind : uint8_t {
    None = 0,
    Drive = 1,
    Unc = 2,
    PosixRoot = 3,
};

enum class CasePolicy : uint8_t {
    Sensitive = 0,
    Insensitive = 1,
    PlatformDefault = 2,
};

enum class HostPlatform : uint8_t {
    Windows = 0,
    Posix = 1,
    MacOs = 2,
};

class Path;
struct PathResult;

struct PosixRenderResult {
    Error error = Error::Ok;
    std::string value;
    bool ok() const { return error == Error::Ok; }
};

struct WindowsRenderResult {
    Error error = Error::Ok;
    std::wstring value;
    bool ok() const { return error == Error::Ok; }
};

/// 返回编译目标对应的当前宿主平台（用于 PlatformDefault 默认参数）。
VFSBRIDGE_API HostPlatform current_host_platform();

/// 解析 CasePolicy；MacOs + PlatformDefault 拒绝猜测，返回 InvalidArgument。
VFSBRIDGE_API Error resolve_case_policy(CasePolicy policy,
                                        HostPlatform platform,
                                        CasePolicy *out);

/// 校验单个目录项名称是否安全（禁空串、`.`、`..`、`/`、`\`、`\0` 与控制字符 `<0x20`；
/// 当 `enforce_windows_rules=true` 时同步拒绝 Windows 保留设备名、非法字符及尾随空格/点）。
VFSBRIDGE_API bool is_safe_vfs_entry_name(std::string_view name,
                                          bool enforce_windows_rules = false);

/// 净化虚拟 VFS 相对路径：拒绝嵌入 `\0`/控制字符、UNC（`\\`/`//`）、盘符前缀（`[A-Za-z]:`）与 `..` 段，
/// 折叠 `.` 与冗余分隔符，输出以 `/` 连接的无前导/尾随斜杠相对路径（根路径返回 `""` 且返回 `true`）。
VFSBRIDGE_API bool sanitize_relative_vfs_path(std::string_view raw,
                                              std::string *normalized_out,
                                              bool enforce_windows_rules = false);

class Path {
public:
    Path() = default;

    /// 按 flavor 解析路径（不做 Unicode 校验/归一，不隐式消解 ./..）。
    VFSBRIDGE_API static PathResult parse(
        std::string_view text,
        PathFlavor flavor,
        CasePolicy case_policy = CasePolicy::PlatformDefault,
        HostPlatform platform = current_host_platform());

    /// 显式消解 . 与 ..；.. 越过根时返回 PathEscapesRoot。
    VFSBRIDGE_API PathResult normalized() const;

    /// flavor 校验（不匹配时返回 InvalidArgument）。
    VFSBRIDGE_API Error require_flavor(PathFlavor expected) const;

    /// 转换 flavor 为 Filesystem（Content 段按 Filesystem 分隔符切分，字节不丢失）。
    VFSBRIDGE_API PathResult to_filesystem(
        CasePolicy case_policy = CasePolicy::PlatformDefault,
        HostPlatform platform = current_host_platform()) const;

    /// 渲染为 POSIX 路径字节串（Drive/Unc 返回 PathNotRepresentable）。
    VFSBRIDGE_API PosixRenderResult to_posix() const;

    /// 渲染为 Windows 宽字符路径（PosixRoot 返回 PathNotRepresentable；执行保留名/尾随空格点校验）。
    VFSBRIDGE_API WindowsRenderResult to_windows() const;

    /// 仅接受 Filesystem flavor 的宿主 POSIX 渲染入口（Content 返回 InvalidArgument）。
    VFSBRIDGE_API PosixRenderResult to_host_posix() const;

    /// 仅接受 Filesystem flavor 的宿主 Windows 渲染入口（Content 返回 InvalidArgument）。
    VFSBRIDGE_API WindowsRenderResult to_host_windows() const;

    /// 相等比较与哈希（仅 ASCII A-Z 折叠，与 case_policy 一致）。
    VFSBRIDGE_API bool equals(const Path &other) const;
    VFSBRIDGE_API uint64_t hash_value() const;

    bool operator==(const Path &other) const { return equals(other); }
    bool operator!=(const Path &other) const { return !equals(other); }

    PathFlavor flavor() const { return flavor_; }
    PathRootKind root_kind() const { return root_kind_; }
    CasePolicy case_policy() const { return case_policy_; }
    char drive_letter() const { return drive_letter_; }
    const std::string &unc_server() const { return unc_server_; }
    const std::string &unc_share() const { return unc_share_; }
    const std::vector<std::string> &segments() const { return segments_; }

private:
    friend struct PathAccess;

    PathFlavor flavor_ = PathFlavor::Filesystem;
    PathRootKind root_kind_ = PathRootKind::None;
    CasePolicy case_policy_ = CasePolicy::Sensitive;
    char drive_letter_ = '\0';
    std::string unc_server_;
    std::string unc_share_;
    std::vector<std::string> segments_;
};

struct PathResult {
    Error error = Error::Ok;
    Path value;
    bool ok() const { return error == Error::Ok; }
};

} // namespace plyfs

namespace std {

template <>
struct hash<plyfs::Path> {
    size_t operator()(const plyfs::Path &path) const noexcept {
        return static_cast<size_t>(path.hash_value());
    }
};

} // namespace std
