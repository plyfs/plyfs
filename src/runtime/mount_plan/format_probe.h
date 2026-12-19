/**
 * @file format_probe.h
 *
 * 统一的四级声明式格式探测与 BackendPlan（FA15.13 重构）。
 *
 * 探测管线严格分层：
 *   Transport (Local / Directory / HTTP)
 *     → BlockContainer (Sparse / VHDX / QCOW2 / VHD)
 *     → VolumePartition (super.img liblp / GPT / MBR)
 *     → FileSystem / Archive (强魔数优先，UDF 优先 ISO9660，支持清单声明式扩展名与 --backend 覆盖)
 */

#pragma once

#include "../../vfsbridge/vfsbridge.h"
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace unionfs_backends {
class BlockImagePort;
}
namespace fastfs::manifest {
struct PluginManifest;
}

/// 探测证据强度。Signature 高于 ExtensionHint；Explicit 为用户显式指定 `--backend`。
enum class FormatProbeConfidence {
    Directory,
    Signature,
    ExtensionHint,
    Explicit,
};

/// 四级探测输入选项与安全策略上下文。
struct FormatProbeOptions {
    std::wstring plugins_dir;             // 为空时自动读取 exe 同目录 plugins/
    std::string backend_override;         // 来自 CLI `--backend` 或源后缀 `#backend=`
    std::vector<std::pair<std::string, std::string>> options;
    bool want_writable = false;           // `--rw`
    bool prefer_host_directory = false;   // `--cow` 本地目录叠层：优先宿主 ntfs-directory，不被 gitfs 抢占
    bool is_projfs = false;               // ProjFS 拒绝单层 rw
    bool allow_remote_http = false;       // `--allow-remote`；Service/Shell 始终拒绝
    bool service_or_shell_context = false;
};

/// 一个 lower source 的统一四级探测结果与路由计划。
struct BackendPlan {
    BackendType backend = BackendType::Ntfs;
    FormatProbeConfidence confidence = FormatProbeConfidence::Directory;
    std::string format_id;
    bool is_directory = false;

    // FA15.13：四级结构化字段（支持零代码新后端按名称/插件 DLL 路由）
    std::string backend_name;
    std::wstring plugin_dll;
    uint32_t capabilities = BACKEND_CAP_READONLY;
    std::string license = "mit";
    std::string transport = "local";
    std::string block_container = "none";
    std::string volume_layer = "none";
    std::string selected_partition;
    std::string selected_slot;
    std::string selected_image;
    std::wstring effective_source_path;
    bool explicit_backend_override = false;
    std::vector<std::pair<std::string, std::string>> validated_options;
};

/// 完整四级声明式探测入口（支持 `--backend`、`--opt`、HTTP 与 rw 策略校验）。
bool fastfs_resolve_backend_ex(
    const std::wstring &spec,
    const FormatProbeOptions &options,
    BackendPlan *out,
    std::string *error_out = nullptr);

/// 兼容既有调用方的默认只读本地探测入口（禁止静默 HTTP 与 rw）。
bool vfsbridge_resolve_backend(
    const std::wstring &path,
    BackendPlan *out,
    std::string *error_out = nullptr);

/// 返回固定 allowlist 中的后端插件文件名；内置后端返回 nullptr。
const wchar_t *vfsbridge_backend_plugin_name(BackendType type);

/// 目录 lower 的三选一：路径是否为 git 仓库目录。
bool fastfs_is_git_repo_dir(const std::wstring &path);

/// 路径是否是 ArchiveBackend 支持的常见压缩档案文件（只做存在性 + 后缀判定）。
bool fastfs_is_archive_path(const std::wstring &path);

/// 共享强文件系统/归档魔数探测命中结果（FA15.05 / FA15.13）。
struct FastfsFsMagicMatch {
    std::string backend_name;
    std::string format_id;
    BackendType legacy_type = BackendType::Ntfs;
    std::wstring fallback_plugin;
};

/// 共享源限定符解析结果（#backend= / #part= / #slot= / #img= / #opt=）。
struct FastfsParsedSourceSpec {
    std::wstring base_path;
    std::string backend_override;
    std::string part_spec;
    std::string slot_spec;
    std::string img_spec;
    std::vector<std::pair<std::string, std::string>> extra_options;
};

/// 检查块端口（或分区切片端口）头部强文件系统/归档魔数（只读有界，不加载插件 DLL）。
bool fastfs_probe_port_fs_magic(
    unionfs_backends::BlockImagePort &port,
    const fastfs::manifest::PluginManifest *manifest_opt,
    FastfsFsMagicMatch *out);

/// 从路径或 URL 尾部反向剥离 #backend= / #part= / #slot= / #img= / #opt= 限定符。
bool fastfs_parse_source_specifiers(
    const std::wstring &spec,
    FastfsParsedSourceSpec *out,
    std::string *error_out = nullptr);
