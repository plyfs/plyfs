/**
 * @file container_inspect.h
 *
 * 只读容器与文件系统结构检视器（FA15.05）。
 * 复用 FA15.13 声明式清单与纯 MIT 容器适配端口，穿透
 * Transport -> BlockContainer -> VolumePartition -> FileSystem / WimImage
 * 输出完整结构树、可复制挂载命令模板、支持参数列表及 JSON 视图。
 * 全程只读有界头部与元数据探测，不挂载、不加载内容后端 DLL。
 */

#pragma once

#include <cstdint>
#include <string>
#include <vector>

struct InspectOptions {
    std::wstring plugins_dir;          // 为空时自动读取 exe 同目录 plugins/
    int slot_override = -1;            // Android super.img 槽位覆盖；-1 表示自动枚举所有有效槽位
    bool has_slot_override = false;    // 命令行显式传了 --slot 或 #slot=
    bool allow_remote_http = false;    // --allow-remote 显式授权远程 URL
    bool service_or_shell_context = false; // Service/Explorer 上下文始终禁止远端 HTTP
};

struct InspectFsLeaf {
    bool detected = false;
    std::string backend_name;
    std::string format_id;
    std::string confidence;            // "directory" | "signature" | "extension_hint" | "none"
    std::string license = "mit";
    std::wstring plugin_dll;
    std::string mount_command_template;
    std::vector<std::string> supported_options;
};

struct InspectWimImageInfo {
    uint32_t index = 0;                // 1-based WIM image index
    std::string name;
    std::string description;
    uint64_t total_bytes = 0;
    uint64_t file_count = 0;
    uint64_t dir_count = 0;
    bool is_boot = false;
    std::string mount_command_template;
};

struct InspectPartitionNode {
    uint32_t index = 0;                // 1-based partition index
    std::string name;                  // GPT UTF-16LE name or super partition name
    std::string table_kind;            // "super" | "gpt" | "mbr"
    uint32_t metadata_slot = 0;        // super.img slot (0 / 1 / ...)
    uint32_t super_attributes = 0;
    uint8_t mbr_type = 0;
    uint64_t byte_offset = 0;
    uint64_t byte_length = 0;
    InspectFsLeaf filesystem;
    std::vector<InspectWimImageInfo> wim_images;
};

struct InspectSuperSlotGroup {
    uint32_t slot = 0;
    bool is_default_active = false;
    std::vector<InspectPartitionNode> partitions;
};

struct InspectResult {
    std::wstring raw_source;
    std::wstring base_source;
    std::string transport;             // "local" | "directory" | "http"
    uint64_t physical_bytes = 0;
    uint64_t virtual_bytes = 0;

    std::vector<std::string> containers; // e.g. ["sparse"], ["vhdx"], ["qcow2"]
    std::string volume_layer = "none";   // "none" | "super" | "gpt" | "mbr"

    std::vector<InspectSuperSlotGroup> super_slots;
    std::vector<InspectPartitionNode> partitions;
    InspectFsLeaf root_filesystem;
    std::vector<InspectWimImageInfo> wim_images;

    std::string recommended_mount_command;
};

/// 对本地路径、目录或 http(s):// URL 执行只读分层结构检视。
bool fastfs_inspect_source(
    const std::wstring &source_spec,
    const InspectOptions &options,
    InspectResult *out,
    std::string *error_out = nullptr);

/// 渲染面向终端人类的缩进结构树（包含挂载模板与可传参数）。
std::string fastfs_format_inspect_text(const InspectResult &result);

/// 渲染结构化 JSON（UTF-8）。
std::string fastfs_format_inspect_json(const InspectResult &result);
