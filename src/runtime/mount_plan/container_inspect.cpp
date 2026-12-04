/**
 * @file container_inspect.cpp
 *
 * 只读容器与文件系统结构检视实现（FA15.05）。
 */

#include "container_inspect.h"
#include "format_probe.h"
#include "../manifest/plugin_manifest.h"
#include "backends/sftp/sftp_uri.h"
#include "backends/common/android_container.h"
#include "backends/common/block_image_port.h"
#include "backends/common/dmg_container.h"
#include "backends/common/encrypted_container.h"
#include "backends/common/http_range_port.h"
#include "backends/common/partition_container.h"
#include "backends/common/virtual_disk_container.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <memory>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {

using unionfs_backends::AndroidSuperBlockImagePort;
using unionfs_backends::BlockImagePort;
using unionfs_backends::DynamicVhdBlockImagePort;
using unionfs_backends::FileBlockImagePort;
using unionfs_backends::FixedVhdBlockImagePort;
using unionfs_backends::HttpRangeBlockImagePort;
using unionfs_backends::PartitionInfo;
using unionfs_backends::PartitionSliceBlockImagePort;
using unionfs_backends::Qcow2BlockImagePort;
using unionfs_backends::SparseBlockImagePort;
using unionfs_backends::SuperPartitionInfo;
using unionfs_backends::VhdxBlockImagePort;

class BorrowedPort final : public BlockImagePort {
public:
    explicit BorrowedPort(BlockImagePort *p) : p_(p) {}
    bool is_open() const noexcept override { return p_ && p_->is_open(); }
    bool is_readonly() const noexcept override { return true; }
    uint64_t size() const noexcept override { return p_ ? p_->size() : 0; }
    bool pread(void *buf, size_t sz, uint64_t off) override {
        return p_ && p_->pread(buf, sz, off);
    }
    bool pwrite(const void *, size_t, uint64_t) override { return false; }
    bool flush() override { return true; }

private:
    BlockImagePort *p_ = nullptr;
};

void set_error(std::string *error_out, const std::string &message)
{
    if (error_out) {
        *error_out = message.empty() ? std::string("inspect failed") : message;
    }
}

std::string wide_to_utf8(const std::wstring &ws)
{
    if (ws.empty()) return {};
    const int needed = WideCharToMultiByte(
        CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    const int written = WideCharToMultiByte(
        CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), out.data(), needed, nullptr, nullptr);
    if (written <= 0) return {};
    return out;
}

std::string to_lower_ascii(std::string s)
{
    for (char &c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

std::string trim_ascii(const std::string &s)
{
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

std::string json_escape(const std::string &input)
{
    std::string out;
    out.reserve(input.size() + 8);
    for (unsigned char uc : input) {
        switch (uc) {
        case '\"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (uc < 0x20u) {
                char buf[8]{};
                std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(uc));
                out += buf;
            } else {
                out.push_back(static_cast<char>(uc));
            }
            break;
        }
    }
    return out;
}

std::string quote_cli_arg(const std::string &s)
{
    std::string out = "\"";
    for (char c : s) {
        if (c == '\"') out += "\\\"";
        else out.push_back(c);
    }
    out.push_back('\"');
    return out;
}

std::string format_bytes_human(uint64_t bytes)
{
    char buf[64]{};
    if (bytes >= (1ULL << 30)) {
        std::snprintf(buf, sizeof(buf), "%.2f GiB",
                      static_cast<double>(bytes) / static_cast<double>(1ULL << 30));
    } else if (bytes >= (1ULL << 20)) {
        std::snprintf(buf, sizeof(buf), "%.2f MiB",
                      static_cast<double>(bytes) / static_cast<double>(1ULL << 20));
    } else if (bytes >= 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%.2f KiB",
                      static_cast<double>(bytes) / 1024.0);
    } else {
        std::snprintf(buf, sizeof(buf), "%llu B", static_cast<unsigned long long>(bytes));
    }
    return std::string(buf);
}

std::string mbr_type_label(uint8_t ptype)
{
    char hex[16]{};
    std::snprintf(hex, sizeof(hex), "0x%02X", static_cast<unsigned>(ptype));
    switch (ptype) {
    case 0x07: return std::string(hex) + " (NTFS/exFAT)";
    case 0x0B:
    case 0x0C: return std::string(hex) + " (FAT32)";
    case 0x0E:
    case 0x06: return std::string(hex) + " (FAT16)";
    case 0x01: return std::string(hex) + " (FAT12)";
    case 0x82: return std::string(hex) + " (Linux Swap)";
    case 0x83: return std::string(hex) + " (Linux)";
    case 0xEF: return std::string(hex) + " (EFI System)";
    default:   return std::string(hex);
    }
}

uint16_t rd16_le(const uint8_t *p) noexcept
{
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t rd32_le(const uint8_t *p) noexcept
{
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t rd64_le(const uint8_t *p) noexcept
{
    return static_cast<uint64_t>(rd32_le(p)) |
           (static_cast<uint64_t>(rd32_le(p + 4)) << 32);
}

bool parse_strict_nonneg_int(const std::string &s, int *out)
{
    if (s.empty() || !out) return false;
    uint64_t acc = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        acc = acc * 10ULL + static_cast<uint64_t>(c - '0');
        if (acc > 0x7FFFFFFFULL) return false;
    }
    *out = static_cast<int>(acc);
    return true;
}

bool is_http_spec(const std::wstring &path)
{
    return (path.size() >= 7 && _wcsnicmp(path.c_str(), L"http://", 7) == 0) ||
           (path.size() >= 8 && _wcsnicmp(path.c_str(), L"https://", 8) == 0);
}

std::string build_mount_command(const std::string &effective_source,
                                const std::string &backend_name,
                                bool is_http,
                                const std::vector<std::string> &required_opts)
{
    std::string cmd = "plyfs mount " + quote_cli_arg(effective_source) +
                      " --mount-point <mount_dir> --mode readonly --wait-ready";
    if (!backend_name.empty()) {
        cmd += " --backend " + backend_name;
    }
    if (is_http) {
        cmd += " --allow-remote";
    }
    for (const auto &opt : required_opts) {
        cmd += " --opt " + opt + "=<value>";
    }
    return cmd;
}

void populate_leaf_from_manifest(const fastfs::manifest::PluginManifest *manifest_opt,
                                 const std::string &backend_name,
                                 const std::string &format_id,
                                 const std::wstring &fallback_dll,
                                 const std::string &confidence,
                                 const std::string &effective_source,
                                 bool is_http,
                                 const std::vector<std::string> &context_opts,
                                 InspectFsLeaf *leaf)
{
    leaf->detected = !backend_name.empty();
    leaf->backend_name = backend_name;
    leaf->format_id = format_id.empty() ? backend_name : format_id;
    leaf->confidence = confidence;
    leaf->plugin_dll = fallback_dll;
    leaf->license = fastfs::manifest::fallback_backend_license(backend_name);

    std::vector<std::string> required_opts;
    auto push_unique_opt = [](std::vector<std::string> &dst, const std::string &v) {
        if (std::find(dst.begin(), dst.end(), v) == dst.end()) dst.push_back(v);
    };

    for (const auto &co : context_opts) {
        push_unique_opt(leaf->supported_options, co);
    }

    fastfs::manifest::ManifestBackendEntry entry;
    if (manifest_opt && fastfs::manifest::find_backend(*manifest_opt, backend_name, &entry, true)) {
        leaf->plugin_dll = entry.plugin_dll;
        leaf->license = entry.license;
        for (const auto &spec : entry.options) {
            std::string label = spec.name;
            if (spec.sensitive || spec.type == fastfs::manifest::ManifestOptionType::Secret) {
                label += " (secret)";
            } else if (!spec.default_value.empty()) {
                label += " (default=" + spec.default_value + ")";
            }
            push_unique_opt(leaf->supported_options, label);
            if (spec.required) {
                push_unique_opt(required_opts, spec.name);
            }
        }
    } else if (backend_name == "ntfs") {
        auto b = fastfs::manifest::builtin_ntfs_backend_entry();
        leaf->plugin_dll.clear();
        leaf->license = b.license;
    }

    if (leaf->detected) {
        leaf->mount_command_template = build_mount_command(
            effective_source, backend_name, is_http, required_opts);
    }
}

// =====================================================================
// WIM 头与 UTF-16LE XML 映像列表解析（纯只读有界，不依赖第三方 XML 库）
// =====================================================================

struct WimXmlResHdr {
    uint64_t comp_size = 0;
    uint8_t flags = 0;
    uint64_t offset = 0;
    uint64_t orig_size = 0;
};

WimXmlResHdr parse_wim_reshdr(const uint8_t *p24) noexcept
{
    WimXmlResHdr r{};
    for (int i = 0; i < 7; ++i) {
        r.comp_size |= static_cast<uint64_t>(p24[i]) << (8 * i);
    }
    r.flags = p24[7];
    r.offset = rd64_le(p24 + 8);
    r.orig_size = rd64_le(p24 + 16);
    return r;
}

std::string utf16le_bytes_to_utf8(const uint8_t *data, size_t len)
{
    size_t start = 0;
    if (len >= 2 && data[0] == 0xFF && data[1] == 0xFE) {
        start = 2;
    }
    std::string out;
    out.reserve((len - start) / 2 + 16);
    for (size_t i = start; i + 1 < len; i += 2) {
        uint32_t cp = static_cast<uint32_t>(data[i]) |
                      (static_cast<uint32_t>(data[i + 1]) << 8);
        if (cp == 0) break;
        if (cp >= 0xD800u && cp <= 0xDBFFu && i + 3 < len) {
            const uint32_t lo = static_cast<uint32_t>(data[i + 2]) |
                                (static_cast<uint32_t>(data[i + 3]) << 8);
            if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                i += 2;
            }
        }
        if (cp < 0x80u) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800u) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp < 0x10000u) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }
    return out;
}

std::string unescape_xml_entities(const std::string &s)
{
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '&') {
            if (s.compare(i, 5, "&amp;") == 0) { out.push_back('&'); i += 4; continue; }
            if (s.compare(i, 4, "&lt;") == 0) { out.push_back('<'); i += 3; continue; }
            if (s.compare(i, 4, "&gt;") == 0) { out.push_back('>'); i += 3; continue; }
            if (s.compare(i, 6, "&quot;") == 0) { out.push_back('\"'); i += 5; continue; }
            if (s.compare(i, 6, "&apos;") == 0) { out.push_back('\''); i += 5; continue; }
        }
        out.push_back(s[i]);
    }
    return out;
}

std::string extract_xml_tag_text(const std::string &block_lower,
                                 const std::string &block_orig,
                                 const char *tag_lower)
{
    const std::string open_tag = std::string("<") + tag_lower + ">";
    const std::string close_tag = std::string("</") + tag_lower + ">";
    const size_t pos = block_lower.find(open_tag);
    if (pos == std::string::npos) return {};
    const size_t val_start = pos + open_tag.size();
    const size_t end = block_lower.find(close_tag, val_start);
    if (end == std::string::npos || end < val_start) return {};
    return trim_ascii(unescape_xml_entities(block_orig.substr(val_start, end - val_start)));
}

uint64_t parse_u64_ascii(const std::string &s)
{
    if (s.empty()) return 0;
    uint64_t acc = 0;
    for (char c : s) {
        if (c < '0' || c > '9') break;
        acc = acc * 10ULL + static_cast<uint64_t>(c - '0');
    }
    return acc;
}

void inspect_wim_images(BlockImagePort &port,
                        const std::string &base_source_utf8,
                        bool is_http,
                        std::vector<InspectWimImageInfo> *out_images)
{
    out_images->clear();
    if (port.size() < 208ULL) return;

    uint8_t hdr[208]{};
    if (!port.pread(hdr, sizeof(hdr), 0)) return;
    if (std::memcmp(hdr, "MSWIM\0\0\0", 8) != 0 || rd32_le(hdr + 8) < 208u) return;

    const uint32_t image_count = rd32_le(hdr + 44);
    const uint32_t boot_index = rd32_le(hdr + 120);
    const WimXmlResHdr xml_res = parse_wim_reshdr(hdr + 72);

    std::string xml_utf8;
    constexpr uint64_t kMaxXmlBytes = 4ULL * 1024ULL * 1024ULL;
    const bool xml_uncompressed = ((xml_res.flags & 0x04u) == 0u) ||
                                  (xml_res.comp_size == xml_res.orig_size);
    if (xml_uncompressed &&
        xml_res.orig_size >= 16ULL &&
        xml_res.orig_size <= kMaxXmlBytes &&
        xml_res.offset <= port.size() &&
        xml_res.orig_size <= port.size() - xml_res.offset) {
        std::vector<uint8_t> raw(static_cast<size_t>(xml_res.orig_size));
        if (port.pread(raw.data(), raw.size(), xml_res.offset)) {
            xml_utf8 = utf16le_bytes_to_utf8(raw.data(), raw.size());
        }
    }

    if (!xml_utf8.empty()) {
        const std::string lower = to_lower_ascii(xml_utf8);
        size_t pos = 0;
        while (out_images->size() < 256u) {
            const size_t open = lower.find("<image", pos);
            if (open == std::string::npos) break;
            const size_t gt = lower.find('>', open);
            if (gt == std::string::npos) break;
            const size_t close = lower.find("</image>", gt);
            if (close == std::string::npos) break;

            const std::string open_attr = lower.substr(open, gt - open);
            uint32_t idx = static_cast<uint32_t>(out_images->size() + 1u);
            const size_t idx_pos = open_attr.find("index=");
            if (idx_pos != std::string::npos) {
                size_t p = idx_pos + 6;
                if (p < open_attr.size() && (open_attr[p] == '\"' || open_attr[p] == '\'')) {
                    ++p;
                }
                const uint64_t parsed_idx = parse_u64_ascii(open_attr.substr(p));
                if (parsed_idx > 0 && parsed_idx <= 0xFFFFFFFFULL) {
                    idx = static_cast<uint32_t>(parsed_idx);
                }
            }

            const std::string body_orig = xml_utf8.substr(gt + 1, close - (gt + 1));
            const std::string body_lower = lower.substr(gt + 1, close - (gt + 1));

            InspectWimImageInfo img;
            img.index = idx;
            img.name = extract_xml_tag_text(body_lower, body_orig, "name");
            img.description = extract_xml_tag_text(body_lower, body_orig, "description");
            img.dir_count = parse_u64_ascii(extract_xml_tag_text(body_lower, body_orig, "dircount"));
            img.file_count = parse_u64_ascii(extract_xml_tag_text(body_lower, body_orig, "filecount"));
            img.total_bytes = parse_u64_ascii(extract_xml_tag_text(body_lower, body_orig, "totalbytes"));
            img.is_boot = (boot_index != 0 && img.index == boot_index);
            img.mount_command_template = build_mount_command(
                base_source_utf8 + "#img=" + std::to_string(img.index),
                "wim",
                is_http,
                {});
            out_images->push_back(std::move(img));

            pos = close + 8;
        }
    }

    if (out_images->empty() && image_count > 0 && image_count <= 256u) {
        for (uint32_t idx = 1; idx <= image_count; ++idx) {
            InspectWimImageInfo img;
            img.index = idx;
            img.is_boot = (boot_index != 0 && idx == boot_index);
            img.mount_command_template = build_mount_command(
                base_source_utf8 + "#img=" + std::to_string(idx),
                "wim",
                is_http,
                {});
            out_images->push_back(std::move(img));
        }
    }
}

bool match_extension_hint(const fastfs::manifest::PluginManifest *manifest_opt,
                          bool manifest_loaded,
                          const std::wstring &base_path,
                          FastfsFsMagicMatch *hit)
{
    if (manifest_loaded && manifest_opt) {
        auto cands = fastfs::manifest::match_backends_by_extension(*manifest_opt, base_path);
        for (const auto &cand : cands) {
            hit->backend_name = cand.name;
            hit->format_id = cand.name;
            hit->legacy_type = BackendType::Ntfs;
            hit->fallback_plugin = cand.plugin_dll;
            return true;
        }
    }
    return false;
}

} // namespace

bool fastfs_inspect_source(const std::wstring &source_spec,
                           const InspectOptions &options,
                           InspectResult *out,
                           std::string *error_out)
{
    if (out) *out = InspectResult{};
    if (error_out) error_out->clear();
    if (!out || source_spec.empty()) {
        set_error(error_out, "inspect: empty source path");
        return false;
    }

    FastfsParsedSourceSpec parsed;
    if (!fastfs_parse_source_specifiers(source_spec, &parsed, error_out)) {
        if (error_out && error_out->empty()) {
            set_error(error_out, "inspect: invalid source specifier");
        }
        return false;
    }

    int effective_slot = options.slot_override;
    bool has_slot = options.has_slot_override;
    if (has_slot && (effective_slot < 0 || effective_slot >= 8)) {
        set_error(error_out, "inspect: --slot must be an integer in range 0..7");
        return false;
    }
    if (!parsed.slot_spec.empty()) {
        int spec_slot = -1;
        if (!parse_strict_nonneg_int(parsed.slot_spec, &spec_slot) || spec_slot >= 8) {
            set_error(error_out, "inspect: invalid #slot= value in source (expected 0..7)");
            return false;
        }
        if (has_slot && effective_slot != spec_slot) {
            set_error(error_out, "inspect: conflicting #slot= and --slot values");
            return false;
        }
        effective_slot = spec_slot;
        has_slot = true;
    }

    out->raw_source = source_spec;
    out->base_source = parsed.base_path;

    const std::wstring plugins_dir = options.plugins_dir.empty()
        ? fastfs::manifest::executable_plugins_directory()
        : options.plugins_dir;
    fastfs::manifest::PluginManifest manifest;
    std::string manifest_error;
    const bool manifest_loaded = !plugins_dir.empty() &&
        fastfs::manifest::load_plugin_manifest(plugins_dir, &manifest, &manifest_error);
    const fastfs::manifest::PluginManifest *manifest_ptr = manifest_loaded ? &manifest : nullptr;

    const std::string base_utf8 = wide_to_utf8(parsed.base_path);
    if (sftp_backend::is_sftp_uri_w(parsed.base_path)) {
        if (options.service_or_shell_context) {
            set_error(error_out,
                      "inspect: remote sftp:// sources are forbidden in Service or Explorer shell context");
            return false;
        }
        sftp_backend::SftpUriSpec parsed_sftp;
        std::string uri_err;
        if (!sftp_backend::parse_sftp_uri(base_utf8, &parsed_sftp, &uri_err, false)) {
            set_error(error_out, "inspect: " + uri_err);
            return false;
        }
        out->transport = "sftp";
        out->raw_source = sftp_backend::redact_sftp_spec_w(source_spec);
        out->base_source = sftp_backend::redact_sftp_spec_w(parsed.base_path);
        const std::string redacted = sftp_backend::redact_sftp_spec(base_utf8);
        populate_leaf_from_manifest(
            manifest_ptr, "sftp", "sftp", L"sftp-backend.dll", "sftp",
            redacted, false, {}, &out->root_filesystem);
        out->recommended_mount_command = "plyfs mount \"" + redacted + "\" <mount_dir>";
        return true;
    }

    const bool is_http = is_http_spec(parsed.base_path);
    out->transport = is_http ? "http" : "local";

    if (is_http) {
        if (options.service_or_shell_context) {
            set_error(error_out,
                      "inspect: remote http(s):// sources are forbidden in Service or Explorer shell context");
            return false;
        }
        if (!options.allow_remote_http) {
            set_error(error_out,
                      "inspect: remote http(s):// source requires explicit --allow-remote flag");
            return false;
        }
    }

    if (!is_http) {
        const DWORD attrs = GetFileAttributesW(parsed.base_path.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            set_error(error_out, "inspect: source path does not exist");
            return false;
        }
        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            if (has_slot) {
                set_error(error_out, "inspect: --slot is not valid on a directory source");
                return false;
            }
            out->transport = "directory";
            const bool is_git = fastfs_is_git_repo_dir(parsed.base_path);
            const std::string backend = is_git ? "gitfs" : "ntfs";
            populate_leaf_from_manifest(
                manifest_ptr, backend, is_git ? "gitfs" : "ntfs-directory",
                is_git ? L"git-backend.dll" : L"", "directory",
                base_utf8, false, {}, &out->root_filesystem);
            out->recommended_mount_command = out->root_filesystem.mount_command_template;
            return true;
        }
    }

    // 打开底层端口（Local File / HTTP Range）
    std::unique_ptr<BlockImagePort> port;
    if (is_http) {
        port = std::make_unique<HttpRangeBlockImagePort>(parsed.base_path);
        if (!port->is_open()) {
            set_error(error_out, "inspect: HTTP endpoint unreachable or Range unsupported");
            return false;
        }
    } else {
        port = std::make_unique<FileBlockImagePort>(parsed.base_path, true);
        if (!port->is_open()) {
            set_error(error_out, "inspect: cannot open source file");
            return false;
        }
    }
    out->physical_bytes = port->size();

    // Stage 2: BlockContainer 解包层（Sparse -> VHDX / QCOW2 / VHD）
    if (SparseBlockImagePort::is_sparse_image(port.get())) {
        auto sparse = std::make_unique<SparseBlockImagePort>(std::move(port));
        if (!sparse->is_open()) {
            set_error(error_out, "inspect: invalid Android sparse container");
            return false;
        }
        port = std::move(sparse);
        out->containers.push_back("sparse");
    }

    if (VhdxBlockImagePort::is_vhdx(port.get())) {
        auto vhdx = std::make_unique<VhdxBlockImagePort>(std::move(port));
        if (!vhdx->is_open()) {
            set_error(error_out, "inspect: invalid VHDX container");
            return false;
        }
        port = std::move(vhdx);
        out->containers.push_back("vhdx");
    } else if (Qcow2BlockImagePort::is_qcow2(port.get())) {
        auto qcow2 = std::make_unique<Qcow2BlockImagePort>(std::move(port));
        if (!qcow2->is_open()) {
            set_error(error_out, "inspect: invalid QCOW2 container");
            return false;
        }
        port = std::move(qcow2);
        out->containers.push_back("qcow2");
    } else if (DynamicVhdBlockImagePort::is_dynamic_vhd(port.get())) {
        auto dvhd = std::make_unique<DynamicVhdBlockImagePort>(std::move(port));
        if (!dvhd->is_open()) {
            set_error(error_out, "inspect: invalid dynamic VHD container");
            return false;
        }
        port = std::move(dvhd);
        out->containers.push_back("vhd-dynamic");
    } else if (FixedVhdBlockImagePort::is_fixed_vhd(port.get())) {
        auto vhd = std::make_unique<FixedVhdBlockImagePort>(std::move(port));
        if (!vhd->is_open()) {
            set_error(error_out, "inspect: invalid fixed VHD container");
            return false;
        }
        port = std::move(vhd);
        out->containers.push_back("vhd-fixed");
    } else if (unionfs_backends::DmgBlockImagePort::is_dmg(port.get())) {
        auto dmg = std::make_unique<unionfs_backends::DmgBlockImagePort>(std::move(port));
        if (!dmg->is_open()) {
            set_error(error_out, "inspect: invalid UDIF DMG container");
            return false;
        }
        port = std::move(dmg);
        out->containers.push_back("dmg");
    }
    out->virtual_bytes = port->size();

    // Stage 3/4A: Android super.img (liblp A/B slots)
    if (AndroidSuperBlockImagePort::is_super_image(port.get())) {
        out->volume_layer = "super";

        uint32_t default_active_slot = 0;
        std::vector<SuperPartitionInfo> auto_parts;
        if (AndroidSuperBlockImagePort::list_super_partitions(port.get(), &auto_parts, nullptr, -1) &&
            !auto_parts.empty()) {
            default_active_slot = auto_parts[0].metadata_slot;
        }

        if (has_slot) {
            std::vector<SuperPartitionInfo> slot_parts;
            std::string super_err;
            if (!AndroidSuperBlockImagePort::list_super_partitions(
                    port.get(), &slot_parts, &super_err, effective_slot)) {
                set_error(error_out, super_err.empty()
                    ? ("inspect: invalid super.img slot " + std::to_string(effective_slot))
                    : ("inspect: " + super_err));
                return false;
            }

            InspectSuperSlotGroup grp;
            grp.slot = static_cast<uint32_t>(effective_slot);
            grp.is_default_active = (grp.slot == default_active_slot);
            for (const auto &sp : slot_parts) {
                InspectPartitionNode pnode;
                pnode.index = sp.index;
                pnode.name = sp.name;
                pnode.table_kind = "super";
                pnode.metadata_slot = sp.metadata_slot;
                pnode.super_attributes = sp.attributes;
                pnode.byte_length = sp.byte_length;
                if (sp.byte_length > 0 && !sp.name.empty()) {
                    auto sliced = AndroidSuperBlockImagePort::open_super_partition_by_name(
                        std::make_unique<BorrowedPort>(port.get()), sp.name, nullptr,
                        static_cast<int>(grp.slot));
                    FastfsFsMagicMatch hit;
                    if (sliced && sliced->is_open() &&
                        fastfs_probe_port_fs_magic(*sliced, manifest_ptr, &hit)) {
                        const std::string eff = base_utf8 + "#slot=" +
                            std::to_string(grp.slot) + "#part=" + sp.name;
                        populate_leaf_from_manifest(
                            manifest_ptr, hit.backend_name, hit.format_id, hit.fallback_plugin,
                            "signature", eff, is_http, {"slot", "part"}, &pnode.filesystem);
                        if (out->recommended_mount_command.empty()) {
                            out->recommended_mount_command = pnode.filesystem.mount_command_template;
                        }
                    }
                }
                grp.partitions.push_back(std::move(pnode));
            }
            out->super_slots.push_back(std::move(grp));
            return true;
        }

        // 未显式传 --slot：按 0..3 枚举所有存在且合法的 A/B 元数据槽位
        std::string last_err;
        for (int s = 0; s < 4; ++s) {
            std::vector<SuperPartitionInfo> slot_parts;
            std::string slot_err;
            if (!AndroidSuperBlockImagePort::list_super_partitions(
                    port.get(), &slot_parts, &slot_err, s)) {
                last_err = slot_err;
                if (slot_err.find("out of range") != std::string::npos) {
                    break;
                }
                continue;
            }
            InspectSuperSlotGroup grp;
            grp.slot = static_cast<uint32_t>(s);
            grp.is_default_active = (grp.slot == default_active_slot);
            for (const auto &sp : slot_parts) {
                InspectPartitionNode pnode;
                pnode.index = sp.index;
                pnode.name = sp.name;
                pnode.table_kind = "super";
                pnode.metadata_slot = sp.metadata_slot;
                pnode.super_attributes = sp.attributes;
                pnode.byte_length = sp.byte_length;
                if (sp.byte_length > 0 && !sp.name.empty()) {
                    auto sliced = AndroidSuperBlockImagePort::open_super_partition_by_name(
                        std::make_unique<BorrowedPort>(port.get()), sp.name, nullptr, s);
                    FastfsFsMagicMatch hit;
                    if (sliced && sliced->is_open() &&
                        fastfs_probe_port_fs_magic(*sliced, manifest_ptr, &hit)) {
                        const std::string eff = base_utf8 + "#slot=" +
                            std::to_string(grp.slot) + "#part=" + sp.name;
                        populate_leaf_from_manifest(
                            manifest_ptr, hit.backend_name, hit.format_id, hit.fallback_plugin,
                            "signature", eff, is_http, {"slot", "part"}, &pnode.filesystem);
                    }
                }
                grp.partitions.push_back(std::move(pnode));
            }
            out->super_slots.push_back(std::move(grp));
        }

        if (out->super_slots.empty()) {
            set_error(error_out, last_err.empty()
                ? "inspect: no valid metadata slot in super.img"
                : ("inspect: " + last_err));
            return false;
        }

        // 优先从默认激活槽位挑第一个可挂载分区作推荐命令
        for (const auto &grp : out->super_slots) {
            if (!grp.is_default_active) continue;
            for (const auto &p : grp.partitions) {
                if (p.filesystem.detected && !p.filesystem.mount_command_template.empty()) {
                    out->recommended_mount_command = p.filesystem.mount_command_template;
                    break;
                }
            }
            if (!out->recommended_mount_command.empty()) break;
        }
        if (out->recommended_mount_command.empty()) {
            for (const auto &grp : out->super_slots) {
                for (const auto &p : grp.partitions) {
                    if (p.filesystem.detected && !p.filesystem.mount_command_template.empty()) {
                        out->recommended_mount_command = p.filesystem.mount_command_template;
                        break;
                    }
                }
                if (!out->recommended_mount_command.empty()) break;
            }
        }
        return true;
    }

    // 非 super.img 不接受 --slot
    if (has_slot) {
        set_error(error_out, "inspect: --slot is only valid on Android super.img");
        return false;
    }

    // Stage 2b: Encrypted Volume Detection (LUKS2 / BitLocker, metadata header only, zero secret retention)
    if (unionfs_backends::Luks2BlockImagePort::is_luks2(port.get())) {
        out->containers.push_back("luks2");
        out->volume_layer = "encrypted";
        out->root_filesystem.detected = true;
        out->root_filesystem.confidence = "signature";
        out->root_filesystem.format_id = "luks2";
        out->root_filesystem.supported_options = {"passphrase (secret)"};
        return true;
    }
    if (unionfs_backends::BitLockerBlockImagePort::is_bitlocker(port.get())) {
        out->containers.push_back("bitlocker");
        out->volume_layer = "encrypted";
        out->root_filesystem.detected = true;
        out->root_filesystem.confidence = "signature";
        out->root_filesystem.format_id = "bitlocker";
        out->root_filesystem.supported_options = {"passphrase (secret)", "recovery_key (secret)"};
        return true;
    }

    // Stage 3/4B: Offset-0 强文件系统/WIM/混合光盘魔数（UDF 严格优先于 ISO9660）
    FastfsFsMagicMatch root_hit;
    if (fastfs_probe_port_fs_magic(*port, manifest_ptr, &root_hit)) {
        std::vector<std::string> ctx_opts;
        if (root_hit.backend_name == "wim") ctx_opts.push_back("img");
        populate_leaf_from_manifest(
            manifest_ptr, root_hit.backend_name, root_hit.format_id, root_hit.fallback_plugin,
            "signature", base_utf8, is_http, ctx_opts, &out->root_filesystem);

        if (root_hit.backend_name == "wim") {
            inspect_wim_images(*port, base_utf8, is_http, &out->wim_images);
            for (const auto &wi : out->wim_images) {
                if (wi.is_boot && !wi.mount_command_template.empty()) {
                    out->recommended_mount_command = wi.mount_command_template;
                    break;
                }
            }
            if (out->recommended_mount_command.empty() && !out->wim_images.empty()) {
                out->recommended_mount_command = out->wim_images[0].mount_command_template;
            }
        }
        if (out->recommended_mount_command.empty()) {
            out->recommended_mount_command = out->root_filesystem.mount_command_template;
        }
        return true;
    }

    // Stage 3C: GPT / MBR 多分区表探测
    std::vector<PartitionInfo> disk_parts;
    std::string part_err;
    if (PartitionSliceBlockImagePort::list_partitions(port.get(), &disk_parts, &part_err) &&
        !disk_parts.empty()) {
        out->volume_layer = disk_parts[0].is_gpt ? "gpt" : "mbr";
        for (const auto &pi : disk_parts) {
            InspectPartitionNode pnode;
            pnode.index = pi.index;
            pnode.name = pi.name;
            pnode.table_kind = pi.is_gpt ? "gpt" : "mbr";
            pnode.mbr_type = pi.mbr_type;
            pnode.byte_offset = pi.byte_offset;
            pnode.byte_length = pi.byte_length;

            auto sliced = std::make_unique<PartitionSliceBlockImagePort>(
                std::make_unique<BorrowedPort>(port.get()), pi.byte_offset, pi.byte_length);
            FastfsFsMagicMatch p_hit;
            if (sliced->is_open() && fastfs_probe_port_fs_magic(*sliced, manifest_ptr, &p_hit)) {
                const std::string eff = base_utf8 + "#part=" + std::to_string(pi.index);
                std::vector<std::string> ctx_opts = {"part"};
                if (p_hit.backend_name == "wim") ctx_opts.push_back("img");
                populate_leaf_from_manifest(
                    manifest_ptr, p_hit.backend_name, p_hit.format_id, p_hit.fallback_plugin,
                    "signature", eff, is_http, ctx_opts, &pnode.filesystem);
                if (p_hit.backend_name == "wim") {
                    inspect_wim_images(*sliced, eff, is_http, &pnode.wim_images);
                }
                if (out->recommended_mount_command.empty()) {
                    out->recommended_mount_command = pnode.filesystem.mount_command_template;
                }
            }
            out->partitions.push_back(std::move(pnode));
        }
        return true;
    }

    // Stage 4D: 扩展名提示回退（仅识别到块容器或带已知后缀归档）
    FastfsFsMagicMatch ext_hit;
    if (match_extension_hint(manifest_ptr, manifest_loaded, parsed.base_path, &ext_hit)) {
        populate_leaf_from_manifest(
            manifest_ptr, ext_hit.backend_name, ext_hit.format_id, ext_hit.fallback_plugin,
            "extension_hint", base_utf8, is_http, {}, &out->root_filesystem);
        out->recommended_mount_command = out->root_filesystem.mount_command_template;
        return true;
    }

    out->root_filesystem.detected = false;
    out->root_filesystem.confidence = "none";
    return true;
}

static void append_leaf_text(std::ostringstream &oss,
                             const std::string &indent,
                             const InspectFsLeaf &leaf)
{
    if (!leaf.detected) {
        oss << indent << "filesystem: (unrecognized / unformatted)\n";
        return;
    }
    oss << indent << "filesystem: " << leaf.format_id
        << " (backend=" << leaf.backend_name
        << ", confidence=" << leaf.confidence
        << ", license=" << leaf.license << ")\n";
    if (!leaf.plugin_dll.empty()) {
        oss << indent << "plugin:     " << wide_to_utf8(leaf.plugin_dll) << "\n";
    }
    if (!leaf.supported_options.empty()) {
        oss << indent << "options:    ";
        for (size_t i = 0; i < leaf.supported_options.size(); ++i) {
            if (i > 0) oss << ", ";
            oss << leaf.supported_options[i];
        }
        oss << "\n";
    }
    if (!leaf.mount_command_template.empty()) {
        oss << indent << "mount:      " << leaf.mount_command_template << "\n";
    }
}

static void append_wim_images_text(std::ostringstream &oss,
                                   const std::string &indent,
                                   const std::vector<InspectWimImageInfo> &imgs)
{
    if (imgs.empty()) return;
    oss << indent << "wim_images (" << imgs.size() << "):\n";
    for (const auto &im : imgs) {
        oss << indent << "  - #img=" << im.index;
        if (im.is_boot) oss << " [BOOT]";
        if (!im.name.empty()) oss << " name=" << quote_cli_arg(im.name);
        if (im.total_bytes > 0) {
            oss << " size=" << format_bytes_human(im.total_bytes)
                << " (" << im.total_bytes << " B)";
        }
        if (im.file_count > 0 || im.dir_count > 0) {
            oss << " files=" << im.file_count << " dirs=" << im.dir_count;
        }
        oss << "\n";
        if (!im.description.empty()) {
            oss << indent << "      desc:  " << im.description << "\n";
        }
        if (!im.mount_command_template.empty()) {
            oss << indent << "      mount: " << im.mount_command_template << "\n";
        }
    }
}

std::string fastfs_format_inspect_text(const InspectResult &r)
{
    std::ostringstream oss;
    oss << "Source:     " << wide_to_utf8(r.base_source) << "\n";
    oss << "Transport:  " << r.transport << "\n";
    if (r.transport != "directory") {
        oss << "Size:       " << format_bytes_human(r.physical_bytes)
            << " (" << r.physical_bytes << " B)";
        if (r.virtual_bytes != r.physical_bytes && r.virtual_bytes > 0) {
            oss << " -> virtual " << format_bytes_human(r.virtual_bytes)
                << " (" << r.virtual_bytes << " B)";
        }
        oss << "\n";
    }
    oss << "Containers: ";
    if (r.containers.empty()) {
        oss << "none\n";
    } else {
        for (size_t i = 0; i < r.containers.size(); ++i) {
            if (i > 0) oss << " -> ";
            oss << r.containers[i];
        }
        oss << "\n";
    }
    oss << "Volume:     " << r.volume_layer << "\n";

    if (!r.super_slots.empty()) {
        oss << "Super Slots (" << r.super_slots.size() << "):\n";
        for (const auto &grp : r.super_slots) {
            oss << "  [slot " << grp.slot << "]"
                << (grp.is_default_active ? " (active/default)" : "") << "\n";
            for (const auto &p : grp.partitions) {
                oss << "    part #" << p.index << " " << quote_cli_arg(p.name)
                    << " size=" << format_bytes_human(p.byte_length)
                    << " (" << p.byte_length << " B)\n";
                append_leaf_text(oss, "      ", p.filesystem);
                append_wim_images_text(oss, "      ", p.wim_images);
            }
        }
    } else if (!r.partitions.empty()) {
        oss << "Partitions (" << r.partitions.size() << "):\n";
        for (const auto &p : r.partitions) {
            oss << "  part #" << p.index;
            if (!p.name.empty()) oss << " name=" << quote_cli_arg(p.name);
            if (p.table_kind == "mbr") oss << " type=" << mbr_type_label(p.mbr_type);
            oss << " offset=" << p.byte_offset
                << " size=" << format_bytes_human(p.byte_length)
                << " (" << p.byte_length << " B)\n";
            append_leaf_text(oss, "    ", p.filesystem);
            append_wim_images_text(oss, "    ", p.wim_images);
        }
    } else {
        append_leaf_text(oss, "", r.root_filesystem);
        append_wim_images_text(oss, "", r.wim_images);
    }

    if (!r.recommended_mount_command.empty()) {
        oss << "Recommended Mount:\n  " << r.recommended_mount_command << "\n";
    }
    return oss.str();
}

static void append_leaf_json(std::ostringstream &oss, const InspectFsLeaf &leaf)
{
    oss << "{"
        << "\"detected\":" << (leaf.detected ? "true" : "false") << ","
        << "\"backend\":\"" << json_escape(leaf.backend_name) << "\","
        << "\"format_id\":\"" << json_escape(leaf.format_id) << "\","
        << "\"confidence\":\"" << json_escape(leaf.confidence) << "\","
        << "\"license\":\"" << json_escape(leaf.license) << "\","
        << "\"plugin\":\"" << json_escape(wide_to_utf8(leaf.plugin_dll)) << "\","
        << "\"mount_command\":\"" << json_escape(leaf.mount_command_template) << "\","
        << "\"supported_options\":[";
    for (size_t i = 0; i < leaf.supported_options.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "\"" << json_escape(leaf.supported_options[i]) << "\"";
    }
    oss << "]}";
}

static void append_wim_images_json(std::ostringstream &oss,
                                   const std::vector<InspectWimImageInfo> &imgs)
{
    oss << "[";
    for (size_t i = 0; i < imgs.size(); ++i) {
        const auto &im = imgs[i];
        if (i > 0) oss << ",";
        oss << "{"
            << "\"index\":" << im.index << ","
            << "\"is_boot\":" << (im.is_boot ? "true" : "false") << ","
            << "\"name\":\"" << json_escape(im.name) << "\","
            << "\"description\":\"" << json_escape(im.description) << "\","
            << "\"total_bytes\":" << im.total_bytes << ","
            << "\"file_count\":" << im.file_count << ","
            << "\"dir_count\":" << im.dir_count << ","
            << "\"mount_command\":\"" << json_escape(im.mount_command_template) << "\""
            << "}";
    }
    oss << "]";
}

static void append_partition_json(std::ostringstream &oss, const InspectPartitionNode &p)
{
    oss << "{"
        << "\"index\":" << p.index << ","
        << "\"name\":\"" << json_escape(p.name) << "\","
        << "\"table_kind\":\"" << json_escape(p.table_kind) << "\","
        << "\"metadata_slot\":" << p.metadata_slot << ","
        << "\"mbr_type\":" << static_cast<unsigned>(p.mbr_type) << ","
        << "\"byte_offset\":" << p.byte_offset << ","
        << "\"byte_length\":" << p.byte_length << ","
        << "\"filesystem\":";
    append_leaf_json(oss, p.filesystem);
    oss << ",\"wim_images\":";
    append_wim_images_json(oss, p.wim_images);
    oss << "}";
}

std::string fastfs_format_inspect_json(const InspectResult &r)
{
    std::ostringstream oss;
    oss << "{"
        << "\"ok\":true,"
        << "\"source\":\"" << json_escape(wide_to_utf8(r.base_source)) << "\","
        << "\"transport\":\"" << json_escape(r.transport) << "\","
        << "\"physical_bytes\":" << r.physical_bytes << ","
        << "\"virtual_bytes\":" << r.virtual_bytes << ","
        << "\"containers\":[";
    for (size_t i = 0; i < r.containers.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "\"" << json_escape(r.containers[i]) << "\"";
    }
    oss << "],"
        << "\"volume_layer\":\"" << json_escape(r.volume_layer) << "\","
        << "\"super_slots\":[";
    for (size_t gi = 0; gi < r.super_slots.size(); ++gi) {
        const auto &grp = r.super_slots[gi];
        if (gi > 0) oss << ",";
        oss << "{"
            << "\"slot\":" << grp.slot << ","
            << "\"default_active\":" << (grp.is_default_active ? "true" : "false") << ","
            << "\"partitions\":[";
        for (size_t pi = 0; pi < grp.partitions.size(); ++pi) {
            if (pi > 0) oss << ",";
            append_partition_json(oss, grp.partitions[pi]);
        }
        oss << "]}";
    }
    oss << "],"
        << "\"partitions\":[";
    for (size_t i = 0; i < r.partitions.size(); ++i) {
        if (i > 0) oss << ",";
        append_partition_json(oss, r.partitions[i]);
    }
    oss << "],"
        << "\"root_filesystem\":";
    append_leaf_json(oss, r.root_filesystem);
    oss << ",\"wim_images\":";
    append_wim_images_json(oss, r.wim_images);
    oss << ",\"recommended_mount_command\":\"" << json_escape(r.recommended_mount_command) << "\""
        << "}";
    return oss.str();
}
