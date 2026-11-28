#pragma once

/**
 * @file overlay_diff.h
 * @brief FA15.08 只读镜像 + COW 变更差异导出（export-diff / apply-diff）与基线重打包（repack）。
 *
 * 纯 MIT 实现，通过 Backend 抽象与 OverlayFs 操作上下层：
 *   - 导出 upper 层实体文件（含 .cowmap 稀疏 COW 物化）、whiteout（.wh）与 .opaque 目录标记；
 *   - 支持结构化目录或自包含 .zip 差异包（manifest.json + SHA-256 完整性校验）；
 *   - 支持把差异包回放到空/已有 upper 目录，或将 lower(s) + (upper | diff) 重打包为新目录 / .zip / .dwarfs。
 */

#include "../vfsbridge/backend.h"

#include <cstdint>
#include <string>
#include <vector>

namespace fastfs::diff {

enum class DiffPackageFormat {
    Auto,
    Dir,
    Zip,
};

enum class RepackFormat {
    Auto,
    Dir,
    Zip,
    Dwarfs,
};

struct DiffFileEntry {
    std::string path;   // UTF-8, '/' 分隔相对路径（不含前导 '/' 或 '..'）
    std::string op;     // "add" | "modify" | "upsert"
    uint64_t size = 0;
    std::string sha256; // 64 位小写十六进制
};

struct DiffManifest {
    uint32_t schema_version = 1;
    bool has_lower_baseline = false;
    std::vector<std::string> opaque_dirs;
    std::vector<std::string> deleted;
    std::vector<std::string> created_dirs;
    std::vector<DiffFileEntry> files;
    uint64_t sparse_cow_materialized = 0;
    uint64_t total_payload_bytes = 0;
};

struct ExportDiffOptions {
    std::wstring upper_dir;
    std::vector<Backend *> lowers; // 非拥有指针，从底到顶排列；可为空
    std::wstring output_path;
    DiffPackageFormat format = DiffPackageFormat::Auto;
};

struct ApplyDiffSummary {
    uint64_t opaque_dirs_applied = 0;
    uint64_t whiteouts_applied = 0;
    uint64_t dirs_created = 0;
    uint64_t files_written = 0;
    uint64_t bytes_written = 0;
};

struct RepackOptions {
    std::vector<Backend *> lowers; // 从底到顶排列（至少 1 个）
    std::wstring upper_dir;        // 与 diff_path 二选一
    std::wstring diff_path;        // 与 upper_dir 二选一
    std::wstring output_path;
    RepackFormat format = RepackFormat::Auto;
    std::wstring mkdwarfs_exe;     // 可选；仅 RepackFormat::Dwarfs 使用
};

struct RepackSummary {
    std::string format_name; // "dir" | "zip" | "dwarfs"
    uint64_t dirs_written = 0;
    uint64_t files_written = 0;
    uint64_t total_bytes_written = 0;
};

bool export_overlay_diff(const ExportDiffOptions &opts,
                         DiffManifest *out_manifest,
                         std::string *error_out);

bool inspect_overlay_diff(const std::wstring &diff_path,
                          DiffManifest *out_manifest,
                          std::string *error_out);

bool apply_overlay_diff(const std::wstring &diff_path,
                        const std::wstring &target_upper_dir,
                        ApplyDiffSummary *out_summary,
                        std::string *error_out);

bool repack_overlay_baseline(const RepackOptions &opts,
                             RepackSummary *out_summary,
                             std::string *error_out);

std::string format_diff_manifest_json(const DiffManifest &manifest);
std::string format_apply_summary_json(const ApplyDiffSummary &summary);
std::string format_repack_summary_json(const RepackSummary &summary);

} // namespace fastfs::diff
