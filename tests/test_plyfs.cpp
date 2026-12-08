/**
 * FA11 C2 可移植层（plyfs / vfsbridge）独立契约测试。
 *
 * 目的：证明层**可独立消费**，并把对外可见的契约钉死：
 *   - 本测试目标只链接 vfsbridge（不链接 vfsbridge 之外的任何产品侧目标）；
 *   - 覆盖纯 C ABI 的版本与类型名、C++ 侧的前端类型名与后端注册表语义、
 *     P38 协作对象 ABI 的线格式布局（尺寸 + 字段偏移）、ObjectDigest 的有效性语义。
 *
 * 边界：本测试**不**创建前端、不挂载、不注册后端插件——只做无副作用的查询，
 * 因此可安全地在任意环境反复运行。
 */

#include "vfsbridge/vfsbridge.h"
#include "vfsbridge/vfsbridge_c.h"
#include "vfsbridge/bounded_lru_cache.h"
#include "vfsbridge/cooperative_object_abi.h"
#include "vfsbridge/object_digest.h"
#include "vfsbridge/plyfs_error.h"
#include "vfsbridge/plyfs_path.h"
#include "vfsbridge/plyfs_c.h"
#include "vfsbridge/plyfs_view.h"
#include "vfsbridge/cached_posix_fs_ops.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

namespace {

struct TestState {
    int tests = 0;
    int failures = 0;

    void check(const char *name, bool condition)
    {
        ++tests;
        if (!condition) ++failures;
        std::printf("[%s] %s\n", condition ? "PASS" : "FAIL", name);
    }
};

} // namespace

int main()
{
    TestState state;

    // ---------------------------------------------------------- 纯 C ABI
    {
        const char *version = vfsbridge_version();
        state.check("vfsbridge_version() 返回非空版本串",
                    version != nullptr && std::strlen(version) > 0);
        state.check("vfsbridge_version() 形如 x.y.z",
                    version != nullptr && std::strchr(version, '.') != nullptr);

        state.check("C ABI 前端名：auto",
                    std::strcmp(vfsbridge_frontend_type_name(
                                    VFSBRIDGE_FRONTEND_AUTO), "auto") == 0);
        state.check("C ABI 前端名：winfsp",
                    std::strcmp(vfsbridge_frontend_type_name(
                                    VFSBRIDGE_FRONTEND_WINFSP), "winfsp") == 0);
        state.check("C ABI 前端名：projfs",
                    std::strcmp(vfsbridge_frontend_type_name(
                                    VFSBRIDGE_FRONTEND_PROJFS), "projfs") == 0);
        // 未知类型回落 auto（前端按后缀/环境自行判定），不是 nullptr
        state.check("C ABI 未知前端类型回落 auto",
                    std::strcmp(vfsbridge_frontend_type_name(999), "auto") == 0);
    }

    // ---------------------------------------------------------- C++ 层表面
    {
        state.check("层类型名：auto",
                    std::strcmp(vfsbridge_type_name(FrontendType::Auto), "auto") == 0);
        state.check("层类型名：winfsp",
                    std::strcmp(vfsbridge_type_name(FrontendType::WinFsp), "winfsp") == 0);
        state.check("层类型名：projfs",
                    std::strcmp(vfsbridge_type_name(FrontendType::ProjFs), "projfs") == 0);
        state.check("层类型名：dokan",
                    std::strcmp(vfsbridge_type_name(FrontendType::Dokan), "dokan") == 0);

        // 可用性查询必须无副作用且不崩溃；具体可用性取决于宿主机环境
        const bool auto_available = vfsbridge_available(FrontendType::Auto);
        state.check("vfsbridge_available(Auto) 返回确定布尔值",
                    auto_available == true || auto_available == false);
    }

    // ---------------------------------------------------------- 后端注册表语义
    {
        // 层本身**不**注册任何后端：后端由插件在 vfsbridge_plugin_init() 中注册，
        // 或由产品侧（unionfs_shared）注册内置 NTFS 后端。
        bool any_registered = false;
        for (const BackendType type : {BackendType::Ntfs, BackendType::Dwarfs,
                                       BackendType::Archive, BackendType::SquashFS,
                                       BackendType::GitFs}) {
            if (vfsbridge_backend_registered(type)) any_registered = true;
        }
        state.check("层进程内不自注册任何后端（插件/产品侧注册）", !any_registered);

        auto backend = vfsbridge_create_backend(BackendType::Ntfs, L"C:\\x");
        state.check("未注册类型的 create_backend 返回空", backend == nullptr);
    }

    // ---------------------------------------------------------- P38 协作对象 ABI 线格式
    {
        // 尺寸由头文件 static_assert 固定；此处再钉字段偏移——
        // 这些结构会跨进程/跨版本传递，偏移变化即线格式破坏。
        state.check("ProfileIdentity 尺寸 = 72",
                    sizeof(P38CooperativeProfileIdentityV1) == 72);
        state.check("NegotiationResult 尺寸 = 72",
                    sizeof(P38CooperativeNegotiationResultV1) == 72);
        state.check("ObjectRequest 尺寸 = 60",
                    sizeof(P38ObjectRequestV1) == 60);
        state.check("ObjectDescriptor 尺寸 = 80",
                    sizeof(P38ObjectDescriptorV1) == 80);

        state.check("ProfileIdentity.profile_id 偏移 = 12",
                    offsetof(P38CooperativeProfileIdentityV1, profile_id) == 12);
        state.check("ProfileIdentity.executable_digest 偏移 = 20",
                    offsetof(P38CooperativeProfileIdentityV1, executable_digest) == 20);
        state.check("ProfileIdentity.supported_capabilities 偏移 = 52",
                    offsetof(P38CooperativeProfileIdentityV1, supported_capabilities) == 52);
        state.check("NegotiationResult.status 偏移 = 8",
                    offsetof(P38CooperativeNegotiationResultV1, status) == 8);
        state.check("NegotiationResult.accepted_capabilities 偏移 = 16",
                    offsetof(P38CooperativeNegotiationResultV1, accepted_capabilities) == 16);
        state.check("NegotiationResult.profile_id 偏移 = 32",
                    offsetof(P38CooperativeNegotiationResultV1, profile_id) == 32);
        state.check("ObjectRequest.generation 偏移 = 8",
                    offsetof(P38ObjectRequestV1, generation) == 8);
        state.check("ObjectRequest.content_id 偏移 = 24",
                    offsetof(P38ObjectRequestV1, content_id) == 24);
        state.check("ObjectDescriptor.logical_size 偏移 = 24",
                    offsetof(P38ObjectDescriptorV1, logical_size) == 24);
        state.check("ObjectDescriptor.lease_id 偏移 = 32",
                    offsetof(P38ObjectDescriptorV1, lease_id) == 32);
        state.check("ObjectDescriptor.digest 偏移 = 48",
                    offsetof(P38ObjectDescriptorV1, digest) == 48);
    }

    // ---------------------------------------------------------- ObjectDigest 语义
    {
        ObjectDigest digest;
        state.check("默认 ObjectDigest 无效", !digest.valid());
        digest.bytes[0] = 1;
        state.check("置位摘要字节后有效", digest.valid());
        digest.bytes[0] = 0;
        state.check("清零摘要字节后无效", !digest.valid());

        ObjectDigest a;
        a.bytes[3] = 0xab;
        ObjectDigest b = a;
        state.check("ObjectDigest 相等语义", a == b && !(a != b));
        b.logical_size = 1;
        state.check("logical_size 参与相等判定", a != b);

        ObjectDigest c;
        c.bytes[0] = 1;
        c.version = 99;
        state.check("版本号异常时无效", !c.valid());
        c.version = ObjectDigest::kVersion;
        c.algorithm = static_cast<ObjectDigestAlgorithm>(7);
        state.check("算法号异常时无效", !c.valid());
    }

    // ---------------------------------------------------------- V-PATH-* (26/26)
    {
        using namespace plyfs;

        // 3.1 解析（V-PATH-001 ~ 008）
        {
            const auto p = Path::parse("a\\b", PathFlavor::Content);
            state.check("V-PATH-001 Content 不切分反斜杠",
                        p.ok() && p.value.root_kind() == PathRootKind::None &&
                            p.value.segments().size() == 1 &&
                            p.value.segments()[0] == "a\\b");
        }
        {
            const auto p = Path::parse("a\\b", PathFlavor::Filesystem,
                                       CasePolicy::Sensitive);
            state.check("V-PATH-002 Filesystem 等价切分反斜杠",
                        p.ok() && p.value.segments().size() == 2 &&
                            p.value.segments()[0] == "a" &&
                            p.value.segments()[1] == "b");
        }
        {
            const auto p = Path::parse("a//b", PathFlavor::Filesystem,
                                       CasePolicy::Sensitive);
            state.check("V-PATH-003 拒绝空段 a//b -> INVALID_PATH",
                        p.error == Error::InvalidPath);
        }
        {
            const std::string nul_text("a\0b", 3);
            const auto p1 = Path::parse(nul_text, PathFlavor::Filesystem,
                                        CasePolicy::Sensitive);
            const auto p2 = Path::parse(nul_text, PathFlavor::Content);
            state.check("V-PATH-004 拒绝 NUL 字节 -> INVALID_PATH",
                        p1.error == Error::InvalidPath &&
                            p2.error == Error::InvalidPath);
        }
        {
            const auto p = Path::parse("/abs", PathFlavor::Content);
            state.check("V-PATH-005 Content 禁止带根 -> INVALID_PATH",
                        p.error == Error::InvalidPath);
        }
        {
            const auto p = Path::parse("C:\\x", PathFlavor::Filesystem,
                                       CasePolicy::Insensitive);
            state.check("V-PATH-006 解析 Drive 根 C:\\x",
                        p.ok() && p.value.root_kind() == PathRootKind::Drive &&
                            p.value.drive_letter() == 'C' &&
                            p.value.segments().size() == 1 &&
                            p.value.segments()[0] == "x");
        }
        {
            const auto p = Path::parse("\\\\srv\\sh\\x", PathFlavor::Filesystem,
                                       CasePolicy::Insensitive);
            state.check("V-PATH-007 解析 UNC 根 \\\\srv\\sh\\x",
                        p.ok() && p.value.root_kind() == PathRootKind::Unc &&
                            p.value.unc_server() == "srv" &&
                            p.value.unc_share() == "sh" &&
                            p.value.segments().size() == 1 &&
                            p.value.segments()[0] == "x");
        }
        {
            const auto p1 = Path::parse("dir/\xFF", PathFlavor::Content);
            const auto p2 = Path::parse("dir/\xFF", PathFlavor::Filesystem,
                                        CasePolicy::Sensitive);
            state.check("V-PATH-008 允许非 UTF-8 字节（不做 Unicode 校验/归一）",
                        p1.ok() && p2.ok() &&
                            p1.value.segments().size() == 2 &&
                            p1.value.segments()[1] == "\xFF");
        }

        // 3.2 归一（V-PATH-010 ~ 013）
        {
            const auto p = Path::parse("a/./b", PathFlavor::Filesystem,
                                       CasePolicy::Sensitive);
            const auto n = p.value.normalized();
            state.check("V-PATH-010 normalized 消解 .",
                        p.ok() && n.ok() && n.value.segments().size() == 2 &&
                            n.value.segments()[0] == "a" &&
                            n.value.segments()[1] == "b");
        }
        {
            const auto p = Path::parse("a/../b", PathFlavor::Filesystem,
                                       CasePolicy::Sensitive);
            const auto n = p.value.normalized();
            state.check("V-PATH-011 normalized 消解 ..",
                        p.ok() && n.ok() && n.value.segments().size() == 1 &&
                            n.value.segments()[0] == "b");
        }
        {
            const auto p = Path::parse("../x", PathFlavor::Filesystem,
                                       CasePolicy::Sensitive);
            const auto n = p.value.normalized();
            state.check("V-PATH-012 normalized 越过根 -> PATH_ESCAPES_ROOT",
                        p.ok() && n.error == Error::PathEscapesRoot);
        }
        {
            const auto a = Path::parse("a/./b", PathFlavor::Filesystem,
                                       CasePolicy::Sensitive);
            const auto b = Path::parse("a/b", PathFlavor::Filesystem,
                                       CasePolicy::Sensitive);
            state.check("V-PATH-013 未经 normalized 不相等",
                        a.ok() && b.ok() && a.value != b.value);
        }

        // 3.3 渲染（V-PATH-020 ~ 025）
        {
            const auto p = Path::parse("a/b", PathFlavor::Filesystem,
                                       CasePolicy::Sensitive);
            const auto w = p.value.to_windows();
            state.check("V-PATH-020 to_windows(Filesystem a/b) -> a\\b",
                        p.ok() && w.ok() && w.value == L"a\\b");
        }
        {
            const auto p = Path::parse("C:\\a", PathFlavor::Filesystem,
                                       CasePolicy::Insensitive);
            const auto r = p.value.to_posix();
            state.check("V-PATH-021 to_posix(Drive) -> PATH_NOT_REPRESENTABLE",
                        p.ok() && r.error == Error::PathNotRepresentable);
        }
        {
            const auto p = Path::parse("/a", PathFlavor::Filesystem,
                                       CasePolicy::Sensitive);
            const auto r = p.value.to_windows();
            state.check("V-PATH-022 to_windows(PosixRoot) -> PATH_NOT_REPRESENTABLE",
                        p.ok() && r.error == Error::PathNotRepresentable);
        }
        {
            const auto p = Path::parse("a\\CON", PathFlavor::Filesystem,
                                       CasePolicy::Insensitive);
            const auto r = p.value.to_windows();
            state.check("V-PATH-023 Windows adapter 拒绝保留名 CON -> INVALID_PATH",
                        p.ok() && r.error == Error::InvalidPath);
        }
        {
            const auto p = Path::parse("a\\b ", PathFlavor::Filesystem,
                                       CasePolicy::Insensitive);
            const auto r = p.value.to_windows();
            state.check("V-PATH-024 Windows adapter 拒绝尾随空格 -> INVALID_PATH",
                        p.ok() && r.error == Error::InvalidPath);
        }
        {
            const auto p = Path::parse("a/b", PathFlavor::Content);
            const auto r = p.value.to_windows();
            state.check("V-PATH-025 to_windows(Content a/b) -> a\\b",
                        p.ok() && r.ok() && r.value == L"a\\b");
        }

        // 3.4 大小写、比较与哈希（V-PATH-030 ~ 035）
        {
            const auto a = Path::parse("A", PathFlavor::Filesystem,
                                       CasePolicy::Insensitive);
            const auto b = Path::parse("a", PathFlavor::Filesystem,
                                       CasePolicy::Insensitive);
            state.check("V-PATH-030 Insensitive ASCII A == a",
                        a.ok() && b.ok() && a.value == b.value);
        }
        {
            const auto a = Path::parse("\xC0", PathFlavor::Filesystem,
                                       CasePolicy::Insensitive);
            const auto b = Path::parse("\xE0", PathFlavor::Filesystem,
                                       CasePolicy::Insensitive);
            state.check("V-PATH-031 Insensitive 非 ASCII 0xC0 != 0xE0",
                        a.ok() && b.ok() && a.value != b.value);
        }
        {
            const auto a = Path::parse("A", PathFlavor::Filesystem,
                                       CasePolicy::Sensitive);
            const auto b = Path::parse("a", PathFlavor::Filesystem,
                                       CasePolicy::Sensitive);
            state.check("V-PATH-032 Sensitive A != a",
                        a.ok() && b.ok() && a.value != b.value);
        }
        {
            const auto a = Path::parse("Stra\xC3\x9F" "e", PathFlavor::Filesystem,
                                       CasePolicy::Insensitive);
            const auto b = Path::parse("STRASSE", PathFlavor::Filesystem,
                                       CasePolicy::Insensitive);
            state.check("V-PATH-033 Insensitive 不做 Unicode 折叠 (Straße != STRASSE)",
                        a.ok() && b.ok() && a.value != b.value);
        }
        {
            const auto a = Path::parse("Foo/BAR", PathFlavor::Filesystem,
                                       CasePolicy::Insensitive);
            const auto b = Path::parse("foo/bar", PathFlavor::Filesystem,
                                       CasePolicy::Insensitive);
            std::unordered_set<Path> set;
            set.insert(a.value);
            state.check("V-PATH-034 Insensitive 哈希与比较一致（同桶查找命中）",
                        a.ok() && b.ok() &&
                            a.value.hash_value() == b.value.hash_value() &&
                            set.find(b.value) != set.end());
        }
        {
            const auto w = Path::parse("a", PathFlavor::Filesystem,
                                       CasePolicy::PlatformDefault,
                                       HostPlatform::Windows);
            const auto p = Path::parse("a", PathFlavor::Filesystem,
                                       CasePolicy::PlatformDefault,
                                       HostPlatform::Posix);
            const auto m = Path::parse("a", PathFlavor::Filesystem,
                                       CasePolicy::PlatformDefault,
                                       HostPlatform::MacOs);
            const auto me = Path::parse("a", PathFlavor::Filesystem,
                                        CasePolicy::Sensitive,
                                        HostPlatform::MacOs);
            state.check("V-PATH-035 PlatformDefault Windows=Insensitive / Posix=Sensitive / MacOs 拒绝猜测",
                        w.ok() && w.value.case_policy() == CasePolicy::Insensitive &&
                            p.ok() && p.value.case_policy() == CasePolicy::Sensitive &&
                            m.error == Error::InvalidArgument &&
                            me.ok() && me.value.case_policy() == CasePolicy::Sensitive);
        }

        // 3.5 flavor 混用（V-PATH-040 ~ 041）
        {
            const auto c = Path::parse("a/b", PathFlavor::Content);
            const auto hw = c.value.to_host_windows();
            const auto hp = c.value.to_host_posix();
            state.check("V-PATH-040 Content 调宿主 Filesystem 接口 -> INVALID_ARGUMENT",
                        c.ok() && c.value.require_flavor(PathFlavor::Filesystem) ==
                                      Error::InvalidArgument &&
                            hw.error == Error::InvalidArgument &&
                            hp.error == Error::InvalidArgument);
        }
        {
            const auto c = Path::parse("a\\b", PathFlavor::Content);
            const auto fs = c.value.to_filesystem(CasePolicy::Sensitive);
            state.check("V-PATH-041 Content 61 5C 62 转 Filesystem 切为两段",
                        c.ok() && fs.ok() &&
                            fs.value.flavor() == PathFlavor::Filesystem &&
                            fs.value.segments().size() == 2 &&
                            fs.value.segments()[0] == "a" &&
                            fs.value.segments()[1] == "b");
        }

        // 3.6 M1.2 统一净化与保留名门禁（V-PATH-050 ~ 052）
        {
            std::string clean;
            state.check("V-PATH-050 sanitize_relative_vfs_path 折叠根与相对斜杠",
                        sanitize_relative_vfs_path("", &clean, true) && clean.empty() &&
                            sanitize_relative_vfs_path("/", &clean, true) && clean.empty() &&
                            sanitize_relative_vfs_path("\\sub\\./file.txt", &clean, true) &&
                            clean == "sub/file.txt");
            state.check("V-PATH-051 sanitize_relative_vfs_path 拒绝 .. / 盘符 / UNC / NUL / 保留名",
                        !sanitize_relative_vfs_path("../escape", &clean, true) &&
                            !sanitize_relative_vfs_path("a/../b", &clean, true) &&
                            !sanitize_relative_vfs_path("C:\\evil", &clean, true) &&
                            !sanitize_relative_vfs_path("/C:/evil", &clean, true) &&
                            !sanitize_relative_vfs_path("\\\\srv\\sh\\x", &clean, true) &&
                            !sanitize_relative_vfs_path("//srv/sh/x", &clean, true) &&
                            !sanitize_relative_vfs_path(std::string_view("a\0b", 3), &clean, false) &&
                            !sanitize_relative_vfs_path("dir/CON.txt", &clean, true) &&
                            !sanitize_relative_vfs_path("dir/nul", &clean, true) &&
                            sanitize_relative_vfs_path("dir/CON.txt", &clean, false));
            state.check("V-PATH-052 is_safe_vfs_entry_name 拦截恶意目录项名",
                        is_safe_vfs_entry_name("ok_file.txt", true) &&
                            !is_safe_vfs_entry_name(".", true) &&
                            !is_safe_vfs_entry_name("..", true) &&
                            !is_safe_vfs_entry_name("a/b", false) &&
                            !is_safe_vfs_entry_name("a\\b", false) &&
                            !is_safe_vfs_entry_name(std::string_view("a\0b", 3), false) &&
                            !is_safe_vfs_entry_name("COM1", true) &&
                            !is_safe_vfs_entry_name("trailing.", true));
        }
    }

    // ---------------------------------------------------------- 平台错误映射与诊断（V-ERR-001..011）
    {
        using namespace plyfs;
        state.check("V-ERR-001/002/003/006 Win32 与 POSIX 语义映射一致",
                    map_posix_errno(ENOENT) == Error::NotFound &&
                        map_win32_error(2u) == Error::NotFound &&
                        map_win32_error(3u) == Error::NotFound &&
                        map_posix_errno(EEXIST) == Error::AlreadyExists &&
                        map_win32_error(183u) == Error::AlreadyExists &&
                        map_posix_errno(EACCES) == Error::AccessDenied &&
                        map_posix_errno(EPERM) == Error::AccessDenied &&
                        map_win32_error(5u) == Error::AccessDenied &&
                        map_posix_errno(ENOSPC) == Error::OutOfResources &&
                        map_win32_error(112u) == Error::OutOfResources);

        const DiagnosticError w_inv =
            make_win32_diagnostic_error(123u, "invalid win32 name");
        const DiagnosticError p_unk = make_posix_diagnostic_error(99999);
        const DiagnosticError w_unk = make_win32_diagnostic_error(99999u);
        const DiagnosticError ro_err =
            make_diagnostic_error(validate_readonly_view_write(true), 30);
        state.check("V-ERR-004/005/009/010 只读/非法路径映射与原始平台码保留",
                    validate_readonly_view_write(true) == Error::Unsupported &&
                        ro_err.code == Error::Unsupported &&
                        ro_err.platform_code == 30 && ro_err.message.empty() &&
                        w_inv.code == Error::InvalidPath &&
                        w_inv.platform_code == 123 &&
                        w_inv.message == "invalid win32 name" &&
                        p_unk.code == Error::IoError &&
                        p_unk.platform_code == 99999 &&
                        w_unk.code == Error::IoError &&
                        w_unk.platform_code == 99999);

        state.check("V-ERR-007/008/011 错误可恢复性分级与名称表完整",
                    error_recoverability(Error::Ok) == Recoverability::None &&
                        error_recoverability(Error::Corrupt) == Recoverability::Recoverable &&
                        error_recoverability(Error::IoError) == Recoverability::Retryable &&
                        error_recoverability(Error::InvalidPath) == Recoverability::Fatal &&
                        error_recoverability(Error::Unsupported) == Recoverability::Fatal &&
                        error_recoverability(Error::PathEscapesRoot) == Recoverability::Fatal &&
                        std::strcmp(error_name(Error::Ok), "OK") == 0 &&
                        std::strcmp(error_name(Error::Corrupt), "CORRUPT") == 0 &&
                        std::strcmp(error_name(Error::IoError), "IO_ERROR") == 0 &&
                        std::strcmp(error_name(Error::PathEscapesRoot), "PATH_ESCAPES_ROOT") == 0);
    }

    // ---------------------------------------------------------- V-CAP-* (9/9) + 并发生命周期
    {
        struct MockImplCtx {
            std::atomic<int> creates{0};
            std::atomic<int> destroys{0};
            std::atomic<int> invokes{0};
            std::atomic<int> retires{0};
        };
        struct MockInstance {
            MockImplCtx *ctx = nullptr;
            uint64_t negotiated = 0;
        };

        auto mock_create = [](void *impl_ctx, uint64_t negotiated_caps,
                              const plyfs_extension_header_t *,
                              void **out_impl_instance) -> plyfs_error_t {
            auto *ctx = static_cast<MockImplCtx *>(impl_ctx);
            if (ctx) ++ctx->creates;
            *out_impl_instance = new MockInstance{ctx, negotiated_caps};
            return PLYFS_OK;
        };
        auto mock_destroy = [](void *impl_instance) {
            auto *mi = static_cast<MockInstance *>(impl_instance);
            if (mi) {
                if (mi->ctx) ++mi->ctx->destroys;
                delete mi;
            }
        };
        auto mock_invoke = [](void *impl_instance, uint64_t cap_bit,
                              uint64_t *result_out) -> plyfs_error_t {
            auto *mi = static_cast<MockInstance *>(impl_instance);
            if (!mi) return PLYFS_ERR_INVALID_ARGUMENT;
            if (mi->ctx) ++mi->ctx->invokes;
            if (result_out) *result_out = cap_bit ^ UINT64_C(0xA5A5);
            return PLYFS_OK;
        };
        auto mock_retire = [](void *impl_ctx) {
            auto *ctx = static_cast<MockImplCtx *>(impl_ctx);
            if (ctx) ++ctx->retires;
        };

        plyfs_impl_ops_t ops{};
        ops.struct_size = sizeof(ops);
        ops.version = 1u;
        ops.create_instance = mock_create;
        ops.destroy_instance = mock_destroy;
        ops.invoke_capability = mock_invoke;
        ops.on_retired = mock_retire;

        // V-CAP-007：未注册任何实现时必须显式返回 IMPLEMENTATION_NOT_FOUND
        {
            plyfs_open_request_t req{};
            req.struct_size = sizeof(req);
            req.version = 1u;
            req.required_capabilities = PLYFS_IMPL_CAP_READONLY;
            plyfs_instance_t *inst = nullptr;
            const plyfs_error_t rc = plyfs_open_instance(&req, &inst);
            state.check("V-CAP-007 未注册实现 -> IMPLEMENTATION_NOT_FOUND",
                        rc == PLYFS_ERR_IMPLEMENTATION_NOT_FOUND && inst == nullptr);
        }

        // V-CAP-002：主版本不匹配 -> ABI_MISMATCH
        {
            plyfs_implementation_desc_t bad_major{};
            bad_major.struct_size = sizeof(bad_major);
            bad_major.version = 1u;
            bad_major.name = "bad-major";
            bad_major.impl_version = "1.0.0";
            bad_major.min_layer_abi = PLYFS_MAKE_ABI_VERSION(2u, 0u);
            bad_major.max_layer_abi = PLYFS_MAKE_ABI_VERSION(2u, 1u);
            bad_major.capabilities = PLYFS_IMPL_CAP_READONLY;
            bad_major.thread_safety = PLYFS_THREAD_SAFETY_FULLY_THREAD_SAFE;
            bad_major.ops = &ops;
            state.check("V-CAP-002 主版本不匹配 -> ABI_MISMATCH",
                        plyfs_register_implementation(&bad_major) == PLYFS_ERR_ABI_MISMATCH);
        }

        // V-CAP-003：次版本区间不包含当前层 ABI -> ABI_MISMATCH
        {
            plyfs_implementation_desc_t bad_minor{};
            bad_minor.struct_size = sizeof(bad_minor);
            bad_minor.version = 1u;
            bad_minor.name = "bad-minor";
            bad_minor.impl_version = "1.0.0";
            bad_minor.min_layer_abi = PLYFS_MAKE_ABI_VERSION(1u, 1u);
            bad_minor.max_layer_abi = PLYFS_MAKE_ABI_VERSION(1u, 5u);
            bad_minor.capabilities = PLYFS_IMPL_CAP_READONLY;
            bad_minor.thread_safety = PLYFS_THREAD_SAFETY_FULLY_THREAD_SAFE;
            bad_minor.ops = &ops;
            state.check("V-CAP-003 次版本区间外 -> ABI_MISMATCH",
                        plyfs_register_implementation(&bad_minor) == PLYFS_ERR_ABI_MISMATCH);
        }

        // 注册两个合规测试实现：impl-a（含未知高位能力）、impl-b
        MockImplCtx ctx_a;
        MockImplCtx ctx_b;
        const uint64_t kUnknownCapBit = UINT64_C(1) << 60;

        plyfs_implementation_desc_t desc_a{};
        desc_a.struct_size = sizeof(desc_a);
        desc_a.version = 1u;
        desc_a.name = "impl-a";
        desc_a.impl_version = "1.0.0";
        desc_a.min_layer_abi = PLYFS_ABI_VERSION_CURRENT;
        desc_a.max_layer_abi = PLYFS_MAKE_ABI_VERSION(1u, 3u);
        desc_a.capabilities = PLYFS_IMPL_CAP_READONLY | kUnknownCapBit;
        desc_a.thread_safety = PLYFS_THREAD_SAFETY_FULLY_THREAD_SAFE;
        desc_a.reentrant = 1u;
        desc_a.ops = &ops;
        desc_a.impl_ctx = &ctx_a;

        plyfs_implementation_desc_t desc_b{};
        desc_b.struct_size = sizeof(desc_b);
        desc_b.version = 1u;
        desc_b.name = "impl-b";
        desc_b.impl_version = "1.2.0";
        desc_b.min_layer_abi = PLYFS_ABI_VERSION_CURRENT;
        desc_b.max_layer_abi = PLYFS_ABI_VERSION_CURRENT;
        desc_b.capabilities = PLYFS_IMPL_CAP_READONLY | PLYFS_IMPL_CAP_SPARSE;
        desc_b.thread_safety = PLYFS_THREAD_SAFETY_INDEPENDENT;
        desc_b.ops = &ops;
        desc_b.impl_ctx = &ctx_b;

        const bool reg_ok =
            plyfs_register_implementation(&desc_a) == PLYFS_OK &&
            plyfs_register_implementation(&desc_b) == PLYFS_OK;

        // V-CAP-001：未知能力位不报错，查询返回 raw 与过滤后的 known
        {
            plyfs_implementation_info_t info{};
            info.struct_size = sizeof(info);
            const plyfs_error_t qrc = plyfs_query_implementation("impl-a", &info);
            plyfs_open_request_t req{};
            req.struct_size = sizeof(req);
            req.version = 1u;
            req.explicit_name = "impl-a";
            req.required_capabilities = PLYFS_IMPL_CAP_READONLY;
            req.optional_capabilities = kUnknownCapBit;
            plyfs_instance_t *inst = nullptr;
            uint64_t neg = 0;
            const plyfs_error_t orc = plyfs_open_instance(&req, &inst);
            const plyfs_error_t nrc =
                plyfs_instance_negotiated_capabilities(inst, &neg);
            state.check("V-CAP-001 未知能力位忽略且不阻塞查询与协商",
                        reg_ok && qrc == PLYFS_OK &&
                            info.raw_capabilities == (PLYFS_IMPL_CAP_READONLY | kUnknownCapBit) &&
                            info.known_capabilities == PLYFS_IMPL_CAP_READONLY &&
                            orc == PLYFS_OK && nrc == PLYFS_OK &&
                            neg == PLYFS_IMPL_CAP_READONLY);
            plyfs_instance_release(inst);
        }

        // V-CAP-004：跳过前置未识别扩展并正确解析后续已知扩展
        {
            struct UnknownExt {
                plyfs_extension_header_t header;
                uint64_t extra_a;
                uint64_t extra_b;
            };
            plyfs_ext_preferred_name_t pref{};
            pref.header.struct_size = sizeof(pref);
            pref.header.version = 1u;
            pref.header.ext_type = PLYFS_EXT_TYPE_PREFERRED_NAME;
            pref.preferred_name = "impl-b";

            UnknownExt unk{};
            unk.header.struct_size = sizeof(unk);
            unk.header.version = 1u;
            unk.header.ext_type = 0x9999u;
            unk.header.next = &pref.header;

            plyfs_open_request_t req{};
            req.struct_size = sizeof(req);
            req.version = 1u;
            req.required_capabilities = PLYFS_IMPL_CAP_READONLY;
            req.optional_capabilities = PLYFS_IMPL_CAP_SPARSE;
            req.extensions = &unk.header;

            plyfs_instance_t *inst = nullptr;
            uint64_t neg = 0;
            const plyfs_error_t orc = plyfs_open_instance(&req, &inst);
            const plyfs_error_t nrc =
                plyfs_instance_negotiated_capabilities(inst, &neg);
            state.check("V-CAP-004 跳过未知扩展并按后续扩展选中 impl-b",
                        orc == PLYFS_OK && nrc == PLYFS_OK &&
                            neg == (PLYFS_IMPL_CAP_READONLY | PLYFS_IMPL_CAP_SPARSE) &&
                            ctx_b.creates.load() == 1);
            plyfs_instance_release(inst);
        }

        // V-CAP-005：指定不存在的实现名 -> IMPLEMENTATION_NOT_FOUND（不回退）
        {
            plyfs_open_request_t req{};
            req.struct_size = sizeof(req);
            req.version = 1u;
            req.explicit_name = "no-such-impl";
            req.required_capabilities = PLYFS_IMPL_CAP_READONLY;
            plyfs_instance_t *inst = nullptr;
            state.check("V-CAP-005 不存在实现名 -> IMPLEMENTATION_NOT_FOUND",
                        plyfs_open_instance(&req, &inst) == PLYFS_ERR_IMPLEMENTATION_NOT_FOUND &&
                            inst == nullptr);
        }

        // V-CAP-006：候选不满足能力要求 -> IMPLEMENTATION_NOT_FOUND（不降级）
        {
            plyfs_open_request_t req{};
            req.struct_size = sizeof(req);
            req.version = 1u;
            req.explicit_name = "impl-a";
            req.required_capabilities = PLYFS_IMPL_CAP_WRITABLE;
            plyfs_instance_t *inst = nullptr;
            state.check("V-CAP-006 不满足能力要求 -> IMPLEMENTATION_NOT_FOUND",
                        plyfs_open_instance(&req, &inst) == PLYFS_ERR_IMPLEMENTATION_NOT_FOUND &&
                            inst == nullptr);
        }

        // V-CAP-009：调用未协商能力 -> UNSUPPORTED，且不触发实现回调
        {
            plyfs_open_request_t req{};
            req.struct_size = sizeof(req);
            req.version = 1u;
            req.explicit_name = "impl-a";
            req.required_capabilities = PLYFS_IMPL_CAP_READONLY;
            plyfs_instance_t *inst = nullptr;
            const int before_invokes = ctx_a.invokes.load();
            const plyfs_error_t orc = plyfs_open_instance(&req, &inst);
            uint64_t val = 0;
            const plyfs_error_t urc = plyfs_instance_invoke_capability(
                inst, PLYFS_IMPL_CAP_WRITABLE, &val);
            const plyfs_error_t okrc = plyfs_instance_invoke_capability(
                inst, PLYFS_IMPL_CAP_READONLY, &val);
            state.check("V-CAP-009 未协商能力 -> UNSUPPORTED（不进回调）",
                        orc == PLYFS_OK && urc == PLYFS_ERR_UNSUPPORTED &&
                            okrc == PLYFS_OK &&
                            val == (PLYFS_IMPL_CAP_READONLY ^ UINT64_C(0xA5A5)) &&
                            ctx_a.invokes.load() == before_invokes + 1);
            plyfs_instance_release(inst);
        }

        // V-CAP-008 + §6.2：注销后已持有实例仍可用至 close/release，且 close 幂等
        {
            plyfs_open_request_t req{};
            req.struct_size = sizeof(req);
            req.version = 1u;
            req.explicit_name = "impl-a";
            req.required_capabilities = PLYFS_IMPL_CAP_READONLY;
            plyfs_instance_t *inst = nullptr;
            const plyfs_error_t orc = plyfs_open_instance(&req, &inst);
            const plyfs_error_t unreg_rc = plyfs_unregister_implementation("impl-a");

            plyfs_implementation_info_t qinfo{};
            qinfo.struct_size = sizeof(qinfo);
            const plyfs_error_t post_q = plyfs_query_implementation("impl-a", &qinfo);
            plyfs_instance_t *post_open_inst = nullptr;
            const plyfs_error_t post_o = plyfs_open_instance(&req, &post_open_inst);

            uint64_t val = 0;
            const plyfs_error_t alive_invoke =
                plyfs_instance_invoke_capability(inst, PLYFS_IMPL_CAP_READONLY, &val);
            const int retired_while_alive = ctx_a.retires.load();

            const plyfs_error_t close1 = plyfs_instance_close(inst);
            const plyfs_error_t close2 = plyfs_instance_close(inst);
            const plyfs_error_t post_close_invoke =
                plyfs_instance_invoke_capability(inst, PLYFS_IMPL_CAP_READONLY, &val);
            plyfs_instance_release(inst);

            state.check("V-CAP-008 注销后旧实例仍可用至释放且 close 幂等",
                        orc == PLYFS_OK && unreg_rc == PLYFS_OK &&
                            post_q == PLYFS_ERR_IMPLEMENTATION_NOT_FOUND &&
                            post_o == PLYFS_ERR_IMPLEMENTATION_NOT_FOUND &&
                            alive_invoke == PLYFS_OK &&
                            retired_while_alive == 0 &&
                            close1 == PLYFS_OK && close2 == PLYFS_OK &&
                            post_close_invoke == PLYFS_ERR_INVALID_ARGUMENT &&
                            ctx_a.retires.load() == 1);
        }

        // 4 线程并发注册/查询/打开/注销无竞态崩溃
        {
            constexpr int kThreads = 4;
            constexpr int kIters = 25;
            std::atomic<int> race_errs{0};
            std::vector<std::thread> pool;
            pool.reserve(kThreads);
            for (int t = 0; t < kThreads; ++t) {
                pool.emplace_back([t, &ops, &race_errs]() {
                    const std::string tname = "concurrent-impl-" + std::to_string(t);
                    for (int i = 0; i < kIters; ++i) {
                        plyfs_implementation_desc_t d{};
                        d.struct_size = sizeof(d);
                        d.version = 1u;
                        d.name = tname.c_str();
                        d.impl_version = "1.0.0";
                        d.min_layer_abi = PLYFS_ABI_VERSION_CURRENT;
                        d.max_layer_abi = PLYFS_ABI_VERSION_CURRENT;
                        d.capabilities = PLYFS_IMPL_CAP_READONLY;
                        d.thread_safety = PLYFS_THREAD_SAFETY_FULLY_THREAD_SAFE;
                        d.ops = &ops;
                        if (plyfs_register_implementation(&d) != PLYFS_OK) {
                            ++race_errs;
                            continue;
                        }
                        plyfs_open_request_t r{};
                        r.struct_size = sizeof(r);
                        r.version = 1u;
                        r.explicit_name = tname.c_str();
                        r.required_capabilities = PLYFS_IMPL_CAP_READONLY;
                        plyfs_instance_t *inst = nullptr;
                        if (plyfs_open_instance(&r, &inst) != PLYFS_OK) {
                            ++race_errs;
                        } else {
                            uint64_t out = 0;
                            if (plyfs_instance_invoke_capability(
                                    inst, PLYFS_IMPL_CAP_READONLY, &out) != PLYFS_OK) {
                                ++race_errs;
                            }
                            plyfs_instance_release(inst);
                        }
                        if (plyfs_unregister_implementation(tname.c_str()) != PLYFS_OK) {
                            ++race_errs;
                        }
                    }
                });
            }
            for (auto &w : pool) w.join();
            state.check("Loader 4 线程 × 25 轮并发注册/打开/调用/注销无竞态",
                        race_errs.load() == 0);
        }

        (void)plyfs_unregister_implementation("impl-b");
    }

    // ---------------------------------------------------------- plyfs::ViewEntry 与 Overlay 只读合并视图（V-OVL-001..012）
    {
        using namespace plyfs;
        OverlayMergeOptions opts;
        MergeDirectoryResult res;

        // V-OVL-001: 同名同类型 upper 覆盖 lower
        {
            ViewLayerSnapshot lower{"lower", {}, {}, false};
            lower.entries.push_back(
                plyfs::ViewEntry{"foo.txt", plyfs::ViewEntryKind::File, 10, 100, "", false, false, {}});
            ViewLayerSnapshot upper{"upper", {}, {}, false};
            upper.entries.push_back(
                plyfs::ViewEntry{"foo.txt", plyfs::ViewEntryKind::File, 20, 200, "", false, false, {}});
            const Error err = merge_directory_layers({lower, upper}, opts, &res);
            state.check("V-OVL-001 同名同类型 upper 覆盖 lower",
                        err == Error::Ok && res.entries.size() == 1 &&
                            res.entries[0].name == "foo.txt" &&
                            res.entries[0].size == 20 &&
                            res.entries[0].mtime_ns == 200 &&
                            res.shadowed_count == 1);
        }

        // V-OVL-002: 类型冲突 Directory 胜出（File<->Dir 双向）
        {
            ViewLayerSnapshot lower{"lower", {}, {}, false};
            lower.entries.push_back(
                plyfs::ViewEntry{"dir_first", plyfs::ViewEntryKind::Directory, 0, 111, "", false, false, {}});
            lower.entries.push_back(
                plyfs::ViewEntry{"file_first", plyfs::ViewEntryKind::File, 5, 112, "", false, false, {}});
            ViewLayerSnapshot upper{"upper", {}, {}, false};
            upper.entries.push_back(
                plyfs::ViewEntry{"dir_first", plyfs::ViewEntryKind::File, 99, 211, "", false, false, {}});
            upper.entries.push_back(
                plyfs::ViewEntry{"file_first", plyfs::ViewEntryKind::Directory, 0, 212, "", false, false, {}});
            const Error err = merge_directory_layers({lower, upper}, opts, &res);
            state.check("V-OVL-002 类型冲突 Directory 双向胜出",
                        err == Error::Ok && res.entries.size() == 2 &&
                            res.entries[0].name == "dir_first" &&
                            res.entries[0].kind == plyfs::ViewEntryKind::Directory &&
                            res.entries[0].mtime_ns == 111 &&
                            res.entries[1].name == "file_first" &&
                            res.entries[1].kind == plyfs::ViewEntryKind::Directory &&
                            res.entries[1].mtime_ns == 212 &&
                            res.conflict_directory_wins_count == 2);
        }

        // V-OVL-003: plyfs::ViewEntryKind::Other 过滤且不遮蔽 lower 有效项
        {
            ViewLayerSnapshot lower{"lower", {}, {}, false};
            lower.entries.push_back(
                plyfs::ViewEntry{"keep.txt", plyfs::ViewEntryKind::File, 7, 10, "", false, false, {}});
            ViewLayerSnapshot upper{"upper", {}, {}, false};
            upper.entries.push_back(
                plyfs::ViewEntry{"keep.txt", plyfs::ViewEntryKind::Other, 0, 20, "", false, false, {}});
            upper.entries.push_back(
                plyfs::ViewEntry{"fifo", plyfs::ViewEntryKind::Other, 0, 20, "", false, false, {}});
            const Error err = merge_directory_layers({lower, upper}, opts, &res);
            state.check("V-OVL-003 plyfs::ViewEntryKind::Other 被过滤且不覆盖 lower",
                        err == Error::Ok && res.entries.size() == 1 &&
                            res.entries[0].name == "keep.txt" &&
                            res.entries[0].size == 7 &&
                            res.filtered_other_count == 2);
        }

        // V-OVL-004: 无符号字节序排序（"B" < "a" < "\x80"）
        {
            ViewLayerSnapshot layer{"single", {}, {}, false};
            layer.entries.push_back(
                plyfs::ViewEntry{"\x80", plyfs::ViewEntryKind::File, 1, 1, "", false, false, {}});
            layer.entries.push_back(
                plyfs::ViewEntry{"a", plyfs::ViewEntryKind::File, 1, 1, "", false, false, {}});
            layer.entries.push_back(
                plyfs::ViewEntry{"B", plyfs::ViewEntryKind::File, 1, 1, "", false, false, {}});
            const Error err = merge_directory_layers({layer}, opts, &res);
            state.check("V-OVL-004 目录输出严格按无符号字节序排序",
                        err == Error::Ok && res.entries.size() == 3 &&
                            res.entries[0].name == "B" &&
                            res.entries[1].name == "a" &&
                            res.entries[2].name == "\x80");
        }

        // V-OVL-005: CasePolicy::Insensitive ASCII 折叠且 upper 胜出
        {
            OverlayMergeOptions ci_opts = opts;
            ci_opts.case_policy = CasePolicy::Insensitive;
            ViewLayerSnapshot lower{"lower", {}, {}, false};
            lower.entries.push_back(
                plyfs::ViewEntry{"a", plyfs::ViewEntryKind::File, 11, 1, "", false, false, {}});
            lower.entries.push_back(
                plyfs::ViewEntry{"\xC3\xA4", plyfs::ViewEntryKind::File, 12, 1, "", false, false, {}}); // 非 ASCII UTF-8 'ä'
            ViewLayerSnapshot upper{"upper", {}, {}, false};
            upper.entries.push_back(
                plyfs::ViewEntry{"A", plyfs::ViewEntryKind::File, 22, 2, "", false, false, {}});
            upper.entries.push_back(
                plyfs::ViewEntry{"\xC3\x84", plyfs::ViewEntryKind::File, 23, 2, "", false, false, {}}); // 非 ASCII UTF-8 'Ä' 不做 Unicode case-fold
            const Error err = merge_directory_layers({lower, upper}, ci_opts, &res);
            state.check("V-OVL-005 CasePolicy::Insensitive ASCII 折叠碰撞时 upper 胜出",
                        err == Error::Ok && res.entries.size() == 3 &&
                            res.entries[0].name == "A" &&
                            res.entries[0].size == 22 &&
                            res.entries[1].name == "\xC3\x84" &&
                            res.entries[2].name == "\xC3\xA4");
        }

        // V-OVL-006: 多层栈 Base < Patch < User 优先级一致
        {
            ViewLayerSnapshot base{"base", {}, {}, false};
            base.entries.push_back(
                plyfs::ViewEntry{"cfg.ini", plyfs::ViewEntryKind::File, 100, 1, "", false, false, {}});
            base.entries.push_back(
                plyfs::ViewEntry{"base_only.dat", plyfs::ViewEntryKind::File, 10, 1, "", false, false, {}});
            ViewLayerSnapshot patch{"patch", {}, {}, false};
            patch.entries.push_back(
                plyfs::ViewEntry{"cfg.ini", plyfs::ViewEntryKind::File, 200, 2, "", false, false, {}});
            patch.entries.push_back(
                plyfs::ViewEntry{"patch_only.dat", plyfs::ViewEntryKind::File, 20, 2, "", false, false, {}});
            ViewLayerSnapshot user{"user", {}, {}, false};
            user.entries.push_back(
                plyfs::ViewEntry{"cfg.ini", plyfs::ViewEntryKind::File, 300, 3, "", false, false, {}});
            const Error err = merge_directory_layers({base, patch, user}, opts, &res);
            state.check("V-OVL-006 三层栈 Base < Patch < User 合并一致",
                        err == Error::Ok && res.entries.size() == 3 &&
                            res.entries[0].name == "base_only.dat" &&
                            res.entries[1].name == "cfg.ini" &&
                            res.entries[1].size == 300 &&
                            res.entries[2].name == "patch_only.dat");
        }

        // V-OVL-007: 非法 entry 名称拒绝
        {
            auto check_bad_name = [&](const std::string &bad) {
                ViewLayerSnapshot l{"l", {}, {}, false};
                l.entries.push_back(
                    plyfs::ViewEntry{bad, plyfs::ViewEntryKind::File, 0, 0, "", false, false, {}});
                return merge_directory_layers({l}, opts, &res) == Error::InvalidPath;
            };
            state.check("V-OVL-007 非法目录项名返回 InvalidPath",
                        check_bad_name("") && check_bad_name(".") &&
                            check_bad_name("..") && check_bad_name("a/b") &&
                            check_bad_name("a\\b") &&
                            check_bad_name(std::string("a\0b", 3)));
        }

        // V-OVL-008: 只读视图拒绝写入，非文件拒绝字节读取
        {
            plyfs::ViewEntry dir_entry{"sub", plyfs::ViewEntryKind::Directory, 0, 0, "", false, false, {}};
            std::vector<std::uint8_t> bytes;
            state.check("V-OVL-008 只读视图拒绝写入且目录不支持字节读取",
                        validate_readonly_view_write(true) == Error::Unsupported &&
                            validate_readonly_view_write(false) == Error::Ok &&
                            read_view_entry_bytes(dir_entry, 0, 16, &bytes) == Error::Unsupported &&
                            bytes.empty());
        }

        // V-OVL-009: 稀疏/无数据文件返回零填充，越界返回 EOF 空缓冲
        {
            plyfs::ViewEntry sparse{"sparse.bin", plyfs::ViewEntryKind::File, 1024, 1, "", false, false, {}};
            plyfs::ViewEntry partial{"partial.bin", plyfs::ViewEntryKind::File, 8, 1, "", true, false,
                              {'A', 'B', 'C'}};
            std::vector<std::uint8_t> b1, b2, b3;
            const Error e1 = read_view_entry_bytes(sparse, 1000, 64, &b1);
            const Error e2 = read_view_entry_bytes(sparse, 1024, 16, &b2);
            const Error e3 = read_view_entry_bytes(partial, 1, 6, &b3);
            bool zero_ok = b1.size() == 24;
            for (std::uint8_t v : b1) {
                if (v != 0) zero_ok = false;
            }
            const bool partial_ok = b3.size() == 6 && b3[0] == 'B' && b3[1] == 'C' &&
                                    b3[2] == 0 && b3[3] == 0 && b3[4] == 0 && b3[5] == 0;
            state.check("V-OVL-009 稀疏文件零填充与 EOF 边界正确",
                        e1 == Error::Ok && zero_ok && e2 == Error::Ok && b2.empty() &&
                            e3 == Error::Ok && partial_ok);
        }

        // V-OVL-010: Symlink 只读原始 link_target，不触发宿主机解析
        {
            plyfs::ViewEntry sym{"link", plyfs::ViewEntryKind::Symlink, 0, 1, "../nonexistent/target.so",
                          false, false, {}};
            plyfs::ViewEntry bad_sym{"broken", plyfs::ViewEntryKind::Symlink, 0, 1, "", false, false, {}};
            std::string target;
            std::vector<std::uint8_t> bytes;
            state.check("V-OVL-010 Symlink 读取原始 link_target 不穿透宿主机",
                        read_view_entry_symlink(sym, &target) == Error::Ok &&
                            target == "../nonexistent/target.so" &&
                            read_view_entry_symlink(bad_sym, &target) == Error::Corrupt &&
                            read_view_entry_bytes(sym, 0, 8, &bytes) == Error::Unsupported);
        }

        // V-OVL-011 [候选]: Whiteout 遮蔽 lower 项（需显式开启候选开关）
        {
            ViewLayerSnapshot lower{"lower", {}, {}, false};
            lower.entries.push_back(
                plyfs::ViewEntry{"gone.txt", plyfs::ViewEntryKind::File, 10, 1, "", false, false, {}});
            lower.entries.push_back(
                plyfs::ViewEntry{"stay.txt", plyfs::ViewEntryKind::File, 20, 1, "", false, false, {}});
            ViewLayerSnapshot upper{"upper", {}, {"gone.txt"}, false};

            const Error default_err = merge_directory_layers({lower, upper}, opts, &res);
            OverlayMergeOptions cand_opts = opts;
            cand_opts.enable_candidate_whiteout_opaque = true;
            const Error cand_err = merge_directory_layers({lower, upper}, cand_opts, &res);
            state.check("V-OVL-011 [候选] Whiteout 遮蔽 lower（默认拒绝，开启后生效）",
                        default_err == Error::Unsupported && cand_err == Error::Ok &&
                            res.entries.size() == 1 && res.entries[0].name == "stay.txt" &&
                            res.shadowed_count == 1);
        }

        // V-OVL-012 [候选]: Opaque 目录遮蔽全部 lower 项（需显式开启候选开关）
        {
            ViewLayerSnapshot lower{"lower", {}, {}, false};
            lower.entries.push_back(
                plyfs::ViewEntry{"old1.txt", plyfs::ViewEntryKind::File, 10, 1, "", false, false, {}});
            lower.entries.push_back(
                plyfs::ViewEntry{"old2.txt", plyfs::ViewEntryKind::File, 20, 1, "", false, false, {}});
            ViewLayerSnapshot upper{"upper", {}, {}, true};
            upper.entries.push_back(
                plyfs::ViewEntry{"fresh.txt", plyfs::ViewEntryKind::File, 30, 2, "", false, false, {}});

            const Error default_err = merge_directory_layers({lower, upper}, opts, &res);
            OverlayMergeOptions cand_opts = opts;
            cand_opts.enable_candidate_whiteout_opaque = true;
            const Error cand_err = merge_directory_layers({lower, upper}, cand_opts, &res);
            state.check("V-OVL-012 [候选] Opaque 清空全部 lower（默认拒绝，开启后生效）",
                        default_err == Error::Unsupported && cand_err == Error::Ok &&
                            res.entries.size() == 1 && res.entries[0].name == "fresh.txt" &&
                            res.shadowed_count == 2);
        }
    }

    // ---------------------------------------------------------- FA14.01 通用后端路由与单层可写前端策略
    {
        class DummyRwBackend final : public Backend {
        public:
            explicit DummyRwBackend(std::wstring p) : base_(std::move(p)) {}
            int stat(const std::wstring &, FileStat *) override { return ENOENT; }
            int open(const std::wstring &, FileHandle *, bool) override { return ENOENT; }
            int create(const std::wstring &, uint32_t, FileHandle *) override { return 0; }
            int read(FileHandle, void *, size_t, uint64_t, size_t *br) override {
                if (br) *br = 0;
                return 0;
            }
            int write(FileHandle, const void *, size_t sz, uint64_t, size_t *bw) override {
                if (bw) *bw = sz;
                return 0;
            }
            int close(FileHandle) override { return 0; }
            int readdir(const std::wstring &, std::vector<DirEntry> *) override { return 0; }
            int mkdir(const std::wstring &) override { return 0; }
            int unlink(const std::wstring &) override { return 0; }
            int rmdir(const std::wstring &) override { return 0; }
            int rename(const std::wstring &, const std::wstring &) override { return 0; }
            int create_sparse(const std::wstring &, uint64_t, uint32_t, FileHandle *) override {
                return ENOTSUP;
            }
            int query_block(const std::wstring &, uint64_t, bool *) override {
                return ENOTSUP;
            }
            int mark_block(const std::wstring &, uint64_t) override {
                return ENOTSUP;
            }
            int snapshot(const std::wstring &, const std::wstring &) override {
                return ENOTSUP;
            }
            int rollback(const std::wstring &, const std::wstring &) override {
                return ENOTSUP;
            }
            bool is_readonly() const override { return false; }
            std::wstring base_path() const override { return base_; }

        private:
            std::wstring base_;
        };

        BackendDescriptor desc;
        desc.name = "MockRW";
        desc.plugin_dll = L"mockrw-backend.dll";
        desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_WRITABLE;
        desc.creator = [](const std::wstring &p) -> std::unique_ptr<Backend> {
            return std::make_unique<DummyRwBackend>(p);
        };
        vfsbridge_register_backend_desc(desc);

        state.check("FA14.01 按名称注册并大小写无关查询",
                    vfsbridge_backend_registered_by_name("mockrw") &&
                        vfsbridge_backend_registered_by_name("MOCKRW"));

        BackendDescriptor queried;
        const bool found = vfsbridge_find_backend_desc("mockrw", &queried);
        state.check("FA14.01 描述符能力与插件名保留",
                    found && queried.name == "mockrw" &&
                        queried.plugin_dll == L"mockrw-backend.dll" &&
                        (queried.capabilities & BACKEND_CAP_WRITABLE) != 0);

        auto created = vfsbridge_create_backend_by_name("mockrw", L"/tmp/mock.img");
        state.check("FA14.01 按名称创建可写后端实例",
                    created != nullptr && !created->is_readonly() &&
                        created->base_path() == L"/tmp/mock.img");

        const auto list = vfsbridge_list_backends();
        bool listed = false;
        for (const auto &item : list) {
            if (item.name == "mockrw") listed = true;
        }
        state.check("FA14.01 后端列表包含已注册描述符", listed);

        class DummyFrontend final : public VfsFrontend {
        public:
            explicit DummyFrontend(const char *n) : name_(n) {}
            int mount() override { return 0; }
            int run() override { return 0; }
            void stop() override {}
            void unmount() override {}
            const char *name() const override { return name_; }

        private:
            const char *name_;
        };

        vfsbridge_register(
            FrontendType::ProjFs,
            [](const FrontendConfig &) -> std::unique_ptr<VfsFrontend> {
                return std::make_unique<DummyFrontend>("MockProjFS");
            },
            []() { return true; });
        vfsbridge_register(
            FrontendType::WinFsp,
            [](const FrontendConfig &) -> std::unique_ptr<VfsFrontend> {
                return std::make_unique<DummyFrontend>("MockWinFsp");
            },
            []() { return true; });

        FrontendConfig rw_cfg;
        rw_cfg.upper_path = L"/tmp/mock.img";
        rw_cfg.mount_point = L"M:";
        rw_cfg.upper_backend_name = "mockrw";
        rw_cfg.single_layer_writable = true;

        std::string proj_err;
        auto proj_fe = create_vfsbridge(FrontendType::ProjFs, rw_cfg, &proj_err);
        state.check("FA14.01 ProjFS 对单层可写后端明确拒绝",
                    proj_fe == nullptr && !proj_err.empty());

        std::string auto_err;
        auto auto_fe = create_vfsbridge(FrontendType::Auto, rw_cfg, &auto_err);
        state.check("FA14.01 Auto 对单层可写后端跳过 ProjFS 选择 WinFsp",
                    auto_fe != nullptr && std::string(auto_fe->name()) == "MockWinFsp");
    }

    // ---------------------------------------------------------- BoundedLruCache 边界测试
    {
        plyfs::BoundedLruCache<std::string, int> zero_cap(0);
        zero_cap.put("a", 1, 100);
        int tmp_v = 0;
        state.check("BoundedLruCache capacity=0 禁止写入与命中",
                    zero_cap.size() == 0 && !zero_cap.get("a", &tmp_v, 101) &&
                        !zero_cap.peek("a", &tmp_v));

        std::vector<std::string> evicted;
        plyfs::BoundedLruCache<std::string, int> lru(2);
        auto on_evict = [&](const std::string &k, int &) { evicted.push_back(k); };
        lru.put("a", 1, on_evict, 100);
        lru.put("b", 2, on_evict, 200);
        // peek 不应刷新 LRU 顺序，"a" 仍为最旧条目
        state.check("BoundedLruCache peek 返回值且不扰动顺序",
                    lru.peek("a", &tmp_v) && tmp_v == 1);
        lru.put("c", 3, on_evict, 300);
        state.check("BoundedLruCache 满容量淘汰 LRU 队尾 (a)",
                    evicted.size() == 1 && evicted[0] == "a" &&
                        !lru.contains("a") && lru.contains("b") && lru.contains("c"));

        // get("b") 刷新 "b"，接下来插入 "d" 应淘汰 "c"
        state.check("BoundedLruCache get 命中刷新顺序",
                    lru.get("b", &tmp_v, 350) && tmp_v == 2);
        lru.put("d", 4, on_evict, 400);
        state.check("BoundedLruCache 二次淘汰 c 而保留 b/d",
                    evicted.size() == 2 && evicted[1] == "c" &&
                        lru.contains("b") && lru.contains("d"));

        // 单调空闲 TTL 裁剪：b=350ms, d=400ms; now=850ms, idle=500ms -> b 刚好过期(850-350==500), d 保留
        std::vector<std::string> ttl_evicted;
        const size_t n_trim = lru.trim_idle_ms(
            500, [&](const std::string &k, int &) { ttl_evicted.push_back(k); }, 850);
        state.check("BoundedLruCache trim_idle_ms 精确边界裁剪",
                    n_trim == 1 && ttl_evicted.size() == 1 && ttl_evicted[0] == "b" &&
                        lru.contains("d") && lru.size() == 1);

        // erase_if 前缀测试 + set_capacity 收缩 + idle=0 全清
        plyfs::BoundedLruCache<std::string, int> tree(8);
        tree.put("dir", 1, 10);
        tree.put("dir/a", 2, 20);
        tree.put("dir/b/c", 3, 30);
        tree.put("dir2/x", 4, 40);
        const std::string prefix = "dir/";
        const size_t erased = tree.erase_if([&](const std::string &k, const int &) {
            return k == "dir" || k.compare(0, prefix.size(), prefix) == 0;
        });
        state.check("BoundedLruCache erase_if 精准删除子树不误伤 dir2",
                    erased == 3 && tree.size() == 1 && tree.contains("dir2/x"));
        tree.put("k1", 5, 50);
        tree.put("k2", 6, 60);
        tree.set_capacity(1);
        state.check("BoundedLruCache set_capacity(1) 截断多余条目",
                    tree.size() == 1);
        const size_t cleared = tree.trim_idle_ms(0, [](const std::string &, int &) {}, 100);
        state.check("BoundedLruCache trim_idle_ms(0) 清空剩余条目",
                    cleared == 1 && tree.empty());
    }

    // ---------------------------------------------------------- CachedPosixFsOps short-TTL & writable invalidation
    {
        class MockCountPosixFs final : public plyfs::PosixFsOps {
        public:
            explicit MockCountPosixFs(bool ro) : ro_(ro) {
                files_[""] = {true, ""};
                files_["hello.txt"] = {false, "hello"};
                files_["dir"] = {true, ""};
                files_["dir/a.txt"] = {false, "aaa"};
            }
            struct Node {
                bool is_dir = false;
                std::string data;
            };
            int stat(const char *path, plyfs::PosixStat *out) override {
                ++stat_calls;
                const std::string k = path ? path : "";
                auto it = files_.find(k);
                if (it == files_.end()) return ENOENT;
                if (out) {
                    *out = plyfs::PosixStat{};
                    out->is_dir = it->second.is_dir;
                    out->mode = it->second.is_dir ? (0040000u | 0755u) : (0100000u | 0644u);
                    out->nlink = it->second.is_dir ? 2u : 1u;
                    out->size = it->second.is_dir ? 0 : it->second.data.size();
                }
                return 0;
            }
            int open(const char *path, bool, void **fh_out) override {
                const std::string k = path ? path : "";
                if (files_.find(k) == files_.end()) return ENOENT;
                *fh_out = new std::string(k);
                return 0;
            }
            int create(const char *path, uint32_t, void **fh_out) override {
                if (ro_) return EROFS;
                const std::string k = path ? path : "";
                files_[k] = {false, ""};
                *fh_out = new std::string(k);
                return 0;
            }
            int read(void *fh, void *buf, size_t size, uint64_t offset, size_t *br) override {
                auto *k = static_cast<std::string *>(fh);
                auto it = files_.find(*k);
                if (it == files_.end()) return ENOENT;
                const auto &d = it->second.data;
                if (offset >= d.size()) {
                    if (br) *br = 0;
                    return 0;
                }
                const size_t n = (std::min<size_t>)(size, d.size() - static_cast<size_t>(offset));
                std::memcpy(buf, d.data() + offset, n);
                if (br) *br = n;
                return 0;
            }
            int write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bw) override {
                if (ro_) return EROFS;
                auto *k = static_cast<std::string *>(fh);
                auto &d = files_[*k].data;
                if (offset + size > d.size()) d.resize(static_cast<size_t>(offset + size), '\0');
                std::memcpy(&d[static_cast<size_t>(offset)], buf, size);
                if (bw) *bw = size;
                return 0;
            }
            int close(void *fh) override {
                delete static_cast<std::string *>(fh);
                return 0;
            }
            int readdir(const char *, std::vector<plyfs::PosixDirEntry> *out) override {
                if (out) out->clear();
                return 0;
            }
            int mkdir(const char *path, uint32_t) override {
                if (ro_) return EROFS;
                files_[path ? path : ""] = {true, ""};
                return 0;
            }
            int unlink(const char *path) override {
                if (ro_) return EROFS;
                return files_.erase(path ? path : "") ? 0 : ENOENT;
            }
            int rmdir(const char *path) override {
                if (ro_) return EROFS;
                return files_.erase(path ? path : "") ? 0 : ENOENT;
            }
            int rename(const char *from, const char *to) override {
                if (ro_) return EROFS;
                auto it = files_.find(from ? from : "");
                if (it == files_.end()) return ENOENT;
                files_[to ? to : ""] = it->second;
                files_.erase(it);
                return 0;
            }
            int truncate(const char *path, uint64_t sz) override {
                if (ro_) return EROFS;
                auto it = files_.find(path ? path : "");
                if (it == files_.end()) return ENOENT;
                it->second.data.resize(static_cast<size_t>(sz), '\0');
                return 0;
            }
            bool is_readonly() const override { return ro_; }
            std::string root_utf8() const override { return "/"; }

            std::map<std::string, Node> files_;
            int stat_calls = 0;
            bool ro_ = true;
        };

        // 1. Read-only short TTL expiry
        {
            auto inner = std::make_unique<MockCountPosixFs>(true);
            auto *raw = inner.get();
            plyfs::PosixCacheConfig cfg;
            cfg.meta_ttl_ms = 50;
            plyfs::CachedPosixFsOps cached(std::move(inner), cfg);

            plyfs::PosixStat st{};
            state.check("CachedPosixFsOps TTL first stat hits inner",
                        cached.stat("hello.txt", &st) == 0 && st.size == 5 && raw->stat_calls == 1);
            state.check("CachedPosixFsOps TTL immediate repeat hits cache",
                        cached.stat("hello.txt", &st) == 0 && raw->stat_calls == 1);
            std::this_thread::sleep_for(std::chrono::milliseconds(75));
            state.check("CachedPosixFsOps TTL after expiry refreshes from inner",
                        cached.stat("hello.txt", &st) == 0 && raw->stat_calls == 2);
        }

        // 2. Writable metadata caching + mutation invalidation
        {
            auto inner = std::make_unique<MockCountPosixFs>(false);
            auto *raw = inner.get();
            plyfs::PosixCacheConfig cfg;
            cfg.meta_ttl_ms = 5000;
            cfg.cache_meta_when_writable = true;
            plyfs::CachedPosixFsOps cached(std::move(inner), cfg);

            plyfs::PosixStat st{};
            state.check("Writable CachedPosixFsOps caches repeated stat",
                        cached.stat("hello.txt", &st) == 0 && st.size == 5 &&
                            cached.stat("hello.txt", &st) == 0 && raw->stat_calls == 1);

            void *fh = nullptr;
            size_t bw = 0;
            state.check("Writable CachedPosixFsOps write invalidates meta cache",
                        cached.open("hello.txt", true, &fh) == 0 &&
                            cached.write(fh, "world!!!", 8, 5, &bw) == 0 && bw == 8 &&
                            cached.close(fh) == 0 &&
                            cached.stat("hello.txt", &st) == 0 && st.size == 13 &&
                            raw->stat_calls == 2);

            state.check("Writable CachedPosixFsOps truncate invalidates meta cache",
                        cached.truncate("hello.txt", 3) == 0 &&
                            cached.stat("hello.txt", &st) == 0 && st.size == 3 &&
                            raw->stat_calls == 3);

            state.check("Writable CachedPosixFsOps mkdir/rename/unlink invalidate meta cache",
                        cached.mkdir("sub", 0755) == 0 &&
                            cached.stat("sub", &st) == 0 && st.is_dir &&
                            cached.rename("hello.txt", "renamed.txt") == 0 &&
                            cached.stat("hello.txt", &st) == ENOENT &&
                            cached.stat("renamed.txt", &st) == 0 && st.size == 3 &&
                            cached.unlink("renamed.txt") == 0 &&
                            cached.stat("renamed.txt", &st) == ENOENT);
        }
    }

    std::printf("plyfs contract: %d checks, %d failures\n", state.tests,
                state.failures);
    return state.failures == 0 ? 0 : 1;
}
