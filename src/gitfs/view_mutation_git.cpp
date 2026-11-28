#include "view_mutation_git.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>

namespace gitfs {
namespace {
namespace fs = std::filesystem;
struct Failure { MutationGitError error; DWORD system; std::string detail; };
[[noreturn]] void fail(MutationGitError error, const char *detail, DWORD system = 0) {
    throw Failure{error, system, detail};
}
struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    ~Handle() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    void close(MutationGitError error) {
        const auto old = value; value = INVALID_HANDLE_VALUE;
        if (old != INVALID_HANDLE_VALUE && !CloseHandle(old)) fail(error, "关闭文件失败", GetLastError());
    }
};
std::string identity(const BY_HANDLE_FILE_INFORMATION &info) {
    std::ostringstream text;
    text << std::hex << info.dwVolumeSerialNumber << ':' << info.nFileIndexHigh << ':' << info.nFileIndexLow;
    return text.str();
}
bool is_projfs_dir_reparse(HANDLE file) {
    BYTE data[MAXIMUM_REPARSE_DATA_BUFFER_SIZE]{};
    DWORD bytes = 0;
    if (!DeviceIoControl(file, FSCTL_GET_REPARSE_POINT, nullptr, 0, data, sizeof(data), &bytes, nullptr)) return false;
    return bytes >= sizeof(ULONG) && *reinterpret_cast<const ULONG *>(data) == 0x9000001Cu;
}
bool is_overlay_volume_reparse(HANDLE file) {
    BYTE data[MAXIMUM_REPARSE_DATA_BUFFER_SIZE]{};
    DWORD bytes = 0;
    if (!DeviceIoControl(file, FSCTL_GET_REPARSE_POINT, nullptr, 0, data, sizeof(data), &bytes, nullptr)) return false;
    if (bytes < 16 || *reinterpret_cast<const ULONG *>(data) != IO_REPARSE_TAG_MOUNT_POINT) return false;
    const USHORT data_len = *reinterpret_cast<const USHORT *>(data + 4);
    const USHORT sub_off = *reinterpret_cast<const USHORT *>(data + 8);
    const USHORT sub_len = *reinterpret_cast<const USHORT *>(data + 10);
    if (data_len < 8 || sub_len == 0 || (sub_len % sizeof(wchar_t)) != 0 || (sub_off % sizeof(wchar_t)) != 0)
        return false;
    if (static_cast<size_t>(sub_off) + sub_len > static_cast<size_t>(data_len) - 8) return false;
    if (16u + static_cast<size_t>(sub_off) + sub_len > bytes) return false;
    std::wstring sub(reinterpret_cast<const wchar_t *>(data + 16 + sub_off), sub_len / sizeof(wchar_t));
    for (wchar_t &c : sub) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c + 32);
    }
    return sub.rfind(L"\\device\\volume{", 0) == 0 ||
           sub.rfind(L"\\??\\volume{", 0) == 0 ||
           sub.rfind(L"\\device\\dokan", 0) == 0 ||
           sub.rfind(L"\\device\\winfsp", 0) == 0;
}
BY_HANDLE_FILE_INFORMATION information(HANDLE file, bool directory = false) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(file, &info)) fail(MutationGitError::Read, "文件身份读取失败", GetLastError());
    const bool is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    const bool is_reparse = (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    const bool allowed_reparse = directory && is_dir && is_reparse && is_projfs_dir_reparse(file);
    if ((is_reparse && !allowed_reparse) || is_dir != directory || (!directory && info.nNumberOfLinks != 1))
        fail(MutationGitError::Binding, "拒绝重解析、硬链接或文件类型失配");
    return info;
}
std::wstring normal_path(const std::wstring &value) {
    fs::path path(value);
    if (value.find(L'\0') != std::wstring::npos || !path.is_absolute() || path.root_name().wstring().size() != 2)
        fail(MutationGitError::Binding, "绑定须为本机绝对盘符路径");
    for (const auto &part : path.relative_path())
        if (part == L"." || part == L"..") fail(MutationGitError::Binding, "绑定不得含点路径");
    return path.lexically_normal().wstring();
}
void safe_directory(const fs::path &path, bool allow_overlay_leaf = false) {
    auto cursor = path.root_path();
    const fs::path normal = path.lexically_normal();
    for (const auto &part : path.relative_path()) {
        cursor /= part;
        const bool is_leaf = (cursor.lexically_normal() == normal);
        const auto attr = GetFileAttributesW(cursor.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES) fail(MutationGitError::Binding, "目录绑定不存在", GetLastError());
        if (!(attr & FILE_ATTRIBUTE_DIRECTORY))
            fail(MutationGitError::Binding, "目录绑定经过重解析或非目录");
        if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
            Handle h;
            h.value = CreateFileW(cursor.c_str(), FILE_READ_ATTRIBUTES,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                  OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
            const bool ok_reparse = h.value != INVALID_HANDLE_VALUE &&
                (is_projfs_dir_reparse(h.value) || (allow_overlay_leaf && is_leaf && is_overlay_volume_reparse(h.value)));
            if (!ok_reparse)
                fail(MutationGitError::Binding, "目录绑定经过重解析或非目录");
        }
    }
}
std::string directory_identity(const std::wstring &path) {
    Handle handle;
    handle.value = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle.value == INVALID_HANDLE_VALUE) fail(MutationGitError::Read, "目录身份读取失败", GetLastError());
    const auto id = identity(information(handle.value, true));
    handle.close(MutationGitError::Read);
    return id;
}
std::string read_file(const std::wstring &path, std::string *id = nullptr) {
    Handle file;
    file.value = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file.value == INVALID_HANDLE_VALUE) fail(MutationGitError::Read, "读取文件失败", GetLastError());
    const auto before = information(file.value);
    const uint64_t size = (uint64_t(before.nFileSizeHigh) << 32) | before.nFileSizeLow;
    if (size > 64u * 1024u * 1024u) fail(MutationGitError::Read, "文件超出首期64MiB范围");
    std::string bytes(static_cast<size_t>(size), '\0');
    size_t offset = 0;
    while (offset < bytes.size()) {
        DWORD count = 0;
        if (!ReadFile(file.value, bytes.data() + offset, static_cast<DWORD>(bytes.size() - offset), &count, nullptr))
            fail(MutationGitError::Read, "文件读取不完整", GetLastError());
        if (!count) fail(MutationGitError::Read, "文件提前EOF");
        offset += count;
    }
    const auto after = information(file.value);
    if (identity(before) != identity(after) || before.nFileSizeHigh != after.nFileSizeHigh ||
        before.nFileSizeLow != after.nFileSizeLow || CompareFileTime(&before.ftLastWriteTime, &after.ftLastWriteTime))
        fail(MutationGitError::Generation, "读取期间文件代际变化");
    if (id) *id = identity(before);
    file.close(MutationGitError::Read);
    return bytes;
}
void write_all(HANDLE file, const std::string &bytes) {
    size_t offset = 0;
    while (offset != bytes.size()) {
        DWORD count = 0;
        if (!WriteFile(file, bytes.data() + offset, static_cast<DWORD>(bytes.size() - offset), &count, nullptr))
            fail(MutationGitError::Write, "写入文件失败", GetLastError());
        if (!count) fail(MutationGitError::Write, "零字节写入");
        offset += count;
    }
    if (!FlushFileBuffers(file)) fail(MutationGitError::Write, "提交文件缓冲失败", GetLastError());
}
std::string trim(std::string text) {
    const auto first = text.find_first_not_of(" \t\r");
    return first == std::string::npos ? "" : text.substr(first, text.find_last_not_of(" \t\r") - first + 1);
}
std::string to_lower_ascii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(c >= 'A' && c <= 'Z' ? c + 32 : c);
    });
    return s;
}
void plain_config(const std::string &bytes) {
    std::istringstream input(bytes);
    std::string line, section;
    std::map<std::string, std::string> core_values;
    std::set<std::string> remote_keys, branch_keys;
    size_t section_idx = 0;
    while (std::getline(input, line)) {
        line = trim(line);
        if (line.empty() || line[0] == '#' || line[0] == ';') continue;
        if (line.front() == '[') {
            if (line.back() != ']' || line.size() < 3)
                fail(MutationGitError::Config, "无效配置段头");
            const std::string inner = trim(line.substr(1, line.size() - 2));
            const std::string lower_inner = to_lower_ascii(inner);
            if (lower_inner == "core") {
                section = "core";
                continue;
            }
            const auto parse_named_section = [&](const char *prefix) -> bool {
                const size_t plen = std::strlen(prefix);
                if (lower_inner.size() < plen + 3) return false;
                if (lower_inner.compare(0, plen, prefix) != 0) return false;
                size_t sp = plen;
                while (sp < inner.size() && (inner[sp] == ' ' || inner[sp] == '\t')) ++sp;
                if (sp == plen || sp >= inner.size() || inner[sp] != '"' || inner.back() != '"' || sp + 1 >= inner.size() - 1)
                    return false;
                return true;
            };
            if (parse_named_section("remote")) {
                section = "remote#" + std::to_string(++section_idx);
                remote_keys.clear();
                continue;
            }
            if (parse_named_section("branch")) {
                section = "branch#" + std::to_string(++section_idx);
                branch_keys.clear();
                continue;
            }
            fail(MutationGitError::Config, "首期拒绝include、虚拟化、split/sparse及未知配置");
        }
        const auto equal = line.find('=');
        if (section.empty() || equal == std::string::npos)
            fail(MutationGitError::Config, "仅支持普通core及声明式remote/branch配置");
        const auto key = to_lower_ascii(trim(line.substr(0, equal)));
        const auto raw_value = trim(line.substr(equal + 1));
        if (section == "core") {
            const auto value = to_lower_ascii(raw_value);
            if (!core_values.emplace(key, value).second) fail(MutationGitError::Config, "重复本地配置");
            if (key == "repositoryformatversion") {
                if (value != "0") fail(MutationGitError::Config, "首期仅SHA-1普通仓库格式0");
            } else if (key == "bare") {
                if (value != "false") fail(MutationGitError::Config, "拒绝bare仓库");
            } else if (key == "filemode" || key == "logallrefupdates" || key == "symlinks" || key == "ignorecase") {
                if (value != "true" && value != "false") fail(MutationGitError::Config, "不支持的core值");
            } else fail(MutationGitError::Config, "首期拒绝include、虚拟化、split/sparse及未知配置");
        } else if (section.rfind("remote#", 0) == 0) {
            if (key != "url" && key != "fetch" && key != "pushurl" && key != "tagopt")
                fail(MutationGitError::Config, "remote段仅允许纯元数据键");
            if (key != "fetch" && !remote_keys.insert(key).second)
                fail(MutationGitError::Config, "重复remote元数据键");
        } else if (section.rfind("branch#", 0) == 0) {
            if (key != "remote" && key != "merge" && key != "rebase" && key != "pushremote")
                fail(MutationGitError::Config, "branch段仅允许纯元数据键");
            if (!branch_keys.insert(key).second)
                fail(MutationGitError::Config, "重复branch元数据键");
        }
    }
    if (core_values["repositoryformatversion"] != "0" || core_values["bare"] != "false")
        fail(MutationGitError::Config, "缺少普通仓库绑定配置");
}
bool ini_truthy(const std::string &v) {
    return v == "true" || v == "1" || v == "yes" || v == "on";
}
bool ini_falsey(const std::string &v) {
    return v == "false" || v == "0" || v == "no" || v == "off";
}
void native_compatible_config(const std::string &bytes) {
    std::istringstream input(bytes);
    std::string line, section;
    std::string repo_format_ver, bare_val;
    while (std::getline(input, line)) {
        line = trim(line);
        if (line.empty() || line[0] == '#' || line[0] == ';') continue;
        if (line.front() == '[') {
            const auto close = line.find(']');
            if (close == std::string::npos || close < 2)
                fail(MutationGitError::Config, "无效配置段头");
            const std::string inner = trim(line.substr(1, close - 1));
            const auto sp = inner.find_first_of(" \t");
            section = to_lower_ascii(sp == std::string::npos ? inner : inner.substr(0, sp));
            continue;
        }
        const auto equal = line.find('=');
        if (section.empty() || equal == std::string::npos) continue;
        const auto key = to_lower_ascii(trim(line.substr(0, equal)));
        auto raw_val = trim(line.substr(equal + 1));
        if (raw_val.size() >= 2 && raw_val.front() == '"' && raw_val.back() == '"')
            raw_val = raw_val.substr(1, raw_val.size() - 2);
        const auto val = to_lower_ascii(raw_val);
        if (section == "core") {
            if (key == "repositoryformatversion") repo_format_ver = val;
            else if (key == "bare") bare_val = val;
            else if (key == "splitindex" && ini_truthy(val))
                fail(MutationGitError::Config, "拒绝split-index仓库");
            else if (key == "sparsecheckout" && ini_truthy(val))
                fail(MutationGitError::Config, "拒绝sparse-checkout仓库");
            else if (key == "worktree" && !trim(raw_val).empty())
                fail(MutationGitError::Config, "拒绝core.worktree重定向仓库");
        } else if (section == "extensions") {
            if (key == "objectformat" && val != "sha1")
                fail(MutationGitError::Config, "首期仅支持SHA-1对象格式");
        }
    }
    if (repo_format_ver != "0" || !ini_falsey(bare_val))
        fail(MutationGitError::Config, "仅支持repositoryformatversion=0且bare=false的普通仓库");
}
uint32_t be32(const std::string &bytes, size_t at) {
    uint32_t value = 0;
    for (unsigned n = 0; n < 4; ++n) value = (value << 8) | static_cast<unsigned char>(bytes.at(at + n));
    return value;
}
uint16_t be16(const std::string &bytes, size_t at) {
    return static_cast<uint16_t>((static_cast<unsigned char>(bytes.at(at)) << 8) |
        static_cast<unsigned char>(bytes.at(at + 1)));
}
void append_be16(std::string &out, uint16_t v) {
    out.push_back(static_cast<char>((v >> 8) & 0xFFu));
    out.push_back(static_cast<char>(v & 0xFFu));
}
void append_be32(std::string &out, uint32_t v) {
    out.push_back(static_cast<char>((v >> 24) & 0xFFu));
    out.push_back(static_cast<char>((v >> 16) & 0xFFu));
    out.push_back(static_cast<char>((v >> 8) & 0xFFu));
    out.push_back(static_cast<char>(v & 0xFFu));
}
std::array<unsigned char, 20> sha1(const std::string &bytes, size_t size) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA1_ALGORITHM, nullptr, 0) < 0)
        fail(MutationGitError::IndexFormat, "SHA-1算法不可用");
    struct Algorithm { BCRYPT_ALG_HANDLE value; ~Algorithm() { BCryptCloseAlgorithmProvider(value, 0); } } owner{algorithm};
    DWORD length = 0, received = 0;
    if (BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&length), sizeof(length), &received, 0) < 0)
        fail(MutationGitError::IndexFormat, "SHA-1状态长度失败");
    std::vector<unsigned char> object(length);
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCryptCreateHash(algorithm, &hash, object.data(), length, nullptr, 0, 0) < 0)
        fail(MutationGitError::IndexFormat, "SHA-1创建失败");
    struct Hash { BCRYPT_HASH_HANDLE value; ~Hash() { BCryptDestroyHash(value); } } hash_owner{hash};
    std::array<unsigned char, 20> digest{};
    if (BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char *>(bytes.data())), static_cast<ULONG>(size), 0) < 0 ||
        BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0) < 0)
        fail(MutationGitError::IndexFormat, "SHA-1计算失败");
    return digest;
}
struct Entry {
    std::string path, mode, oid;
    bool skip = false, assume = false;
};
std::vector<Entry> parse_index(const std::string &bytes) {
    if (bytes.size() < 32 || bytes.compare(0, 4, "DIRC") || (be32(bytes, 4) != 2 && be32(bytes, 4) != 3))
        fail(MutationGitError::IndexFormat, "仅支持DIRC v2/v3");
    const size_t end = bytes.size() - 20;
    const auto digest = sha1(bytes, end);
    if (!std::equal(digest.begin(), digest.end(), reinterpret_cast<const unsigned char *>(bytes.data() + end)))
        fail(MutationGitError::IndexFormat, "index尾SHA-1失配");
    const auto count = be32(bytes, 8);
    if (count > (end - 12) / 64) fail(MutationGitError::IndexFormat, "index条数越界");
    size_t at = 12;
    std::vector<Entry> entries;
    for (uint32_t n = 0; n != count; ++n) {
        const auto start = at;
        if (at > end || end - at < 62) fail(MutationGitError::IndexFormat, "index条目头越界");
        const auto mode = be32(bytes, at + 24);
        const auto flags = be16(bytes, at + 60);
        if ((flags & 0x3000) || (mode != 0100644 && mode != 0100755 && mode != 0120000))
            fail(MutationGitError::IndexFormat, "拒绝多stage、gitlink/sparse及未知mode");
        Entry entry;
        std::ostringstream mode_text; mode_text << std::oct << mode; entry.mode = mode_text.str();
        static const char hex[] = "0123456789abcdef";
        for (size_t k = at + 40; k != at + 60; ++k) {
            const auto ch = static_cast<unsigned char>(bytes[k]);
            entry.oid += hex[ch >> 4]; entry.oid += hex[ch & 15];
        }
        entry.assume = (flags & 0x8000) != 0;
        at += 62;
        if (flags & 0x4000) {
            if (be32(bytes, 4) != 3 || end - at < 2) fail(MutationGitError::IndexFormat, "无效扩展flags");
            const auto extended = be16(bytes, at); at += 2;
            if (extended & ~0x4000) fail(MutationGitError::IndexFormat, "拒绝ITA及未知持久flags");
            entry.skip = (extended & 0x4000) != 0;
        }
        const auto nul = bytes.find('\0', at);
        if (nul == std::string::npos || nul >= end || nul == at) fail(MutationGitError::IndexFormat, "index路径边界无效");
        entry.path = bytes.substr(at, nul - at);
        if ((flags & 0xfff) != std::min<size_t>(entry.path.size(), 0xfff)) fail(MutationGitError::IndexFormat, "index路径长度flags失配");
        at = start + ((nul - start + 1 + 7) & ~size_t(7));
        if (at > end || !std::all_of(bytes.begin() + nul, bytes.begin() + at, [](char ch) { return ch == 0; }))
            fail(MutationGitError::IndexFormat, "index填充越界或非零");
        if (!entries.empty() && !std::lexicographical_compare(entries.back().path.begin(), entries.back().path.end(),
                entry.path.begin(), entry.path.end(), [](unsigned char a, unsigned char b) { return a < b; }))
            fail(MutationGitError::IndexFormat, "index路径不严格排序");
        entries.push_back(std::move(entry));
    }
    bool tree = false;
    while (at < end) {
        if (end - at < 8 || bytes.compare(at, 4, "TREE") || tree)
            fail(MutationGitError::IndexFormat, "首期扩展仅允许一个TREE");
        tree = true;
        const auto length = be32(bytes, at + 4); at += 8;
        if (length > end - at) fail(MutationGitError::IndexFormat, "TREE扩展越界");
        at += length; // TREE缓存内容由Git验证/失效；不宣称逐字节保持。
    }
    return entries;
}
std::string stage_bytes(const std::vector<Entry> &entries) {
    std::string bytes;
    for (const auto &entry : entries) { bytes += entry.mode + " " + entry.oid + " 0\t" + entry.path; bytes += '\0'; }
    return bytes;
}
bool same_semantics(const std::vector<Entry> &before, const std::vector<Entry> &after, const std::vector<std::string> &candidates) {
    if (before.size() != after.size()) return false;
    for (size_t n = 0; n != before.size(); ++n) {
        const auto &a = before[n], &b = after[n];
        const bool candidate = std::find(candidates.begin(), candidates.end(), a.path) != candidates.end();
        if (a.path != b.path || a.mode != b.mode || a.oid != b.oid || a.assume != b.assume || b.skip != (candidate ? false : a.skip))
            return false;
    }
    return true;
}
struct NativeEntry {
    std::array<char, 62> head{};
    std::string path, mode, oid;
    uint16_t flags = 0;
    uint16_t extended_flags = 0;
    uint8_t stage = 0;
    bool skip = false;
    bool intent_to_add = false;
    bool assume = false;
};
struct NativeExtension {
    std::string signature;
    std::string payload;
};
struct NativeIndex {
    uint32_t version = 2;
    std::vector<NativeEntry> entries;
    std::vector<NativeExtension> extensions;
};
NativeIndex parse_index_native(const std::string &bytes) {
    if (bytes.size() < 32 || bytes.compare(0, 4, "DIRC") != 0)
        fail(MutationGitError::IndexFormat, "仅支持DIRC标准Git index");
    const uint32_t version = be32(bytes, 4);
    if (version == 4) fail(MutationGitError::IndexFormat, "暂不支持DIRC v4索引格式");
    if (version != 2 && version != 3) fail(MutationGitError::IndexFormat, "仅支持DIRC v2/v3索引格式");
    const size_t end = bytes.size() - 20;
    const auto expected_sha = sha1(bytes, end);
    if (!std::equal(expected_sha.begin(), expected_sha.end(), reinterpret_cast<const unsigned char *>(bytes.data() + end)))
        fail(MutationGitError::IndexFormat, "index尾SHA-1失配");
    const uint32_t count = be32(bytes, 8);
    if (count > (end - 12) / 64) fail(MutationGitError::IndexFormat, "index条数越界");

    NativeIndex idx;
    idx.version = version;
    idx.entries.reserve(count);
    size_t at = 12;
    for (uint32_t n = 0; n != count; ++n) {
        const size_t start = at;
        if (at > end || end - at < 62) fail(MutationGitError::IndexFormat, "index条目头越界");
        const uint32_t mode = be32(bytes, at + 24);
        const uint16_t flags = be16(bytes, at + 60);
        if (mode != 0100644 && mode != 0100755 && mode != 0120000 && mode != 0160000)
            fail(MutationGitError::IndexFormat, "拒绝sparse-dir或未知文件mode");

        NativeEntry entry;
        std::memcpy(entry.head.data(), bytes.data() + at, 62);
        std::ostringstream mode_text;
        mode_text << std::oct << mode;
        entry.mode = mode_text.str();
        static const char hex_digits[] = "0123456789abcdef";
        for (size_t k = at + 40; k != at + 60; ++k) {
            const auto ch = static_cast<unsigned char>(bytes[k]);
            entry.oid += hex_digits[ch >> 4];
            entry.oid += hex_digits[ch & 15];
        }
        entry.flags = flags;
        entry.stage = static_cast<uint8_t>((flags >> 12) & 3u);
        entry.assume = (flags & 0x8000u) != 0;
        at += 62;

        if (flags & 0x4000u) {
            if (version != 3 || end - at < 2) fail(MutationGitError::IndexFormat, "无效扩展flags");
            const uint16_t extended = be16(bytes, at);
            at += 2;
            if (extended & static_cast<uint16_t>(~(0x4000u | 0x2000u)))
                fail(MutationGitError::IndexFormat, "拒绝未知持久extended_flags");
            entry.extended_flags = extended;
            entry.skip = (extended & 0x4000u) != 0;
            entry.intent_to_add = (extended & 0x2000u) != 0;
        }

        const size_t nul = bytes.find('\0', at);
        if (nul == std::string::npos || nul >= end || nul == at)
            fail(MutationGitError::IndexFormat, "index路径边界无效");
        entry.path = bytes.substr(at, nul - at);
        if ((flags & 0x0FFFu) != std::min<size_t>(entry.path.size(), 0x0FFFu))
            fail(MutationGitError::IndexFormat, "index路径长度flags失配");
        at = start + ((nul - start + 1 + 7) & ~size_t(7));
        if (at > end || !std::all_of(bytes.begin() + nul, bytes.begin() + at, [](char ch) { return ch == 0; }))
            fail(MutationGitError::IndexFormat, "index填充越界或非零");
        if (!idx.entries.empty()) {
            const auto &prev = idx.entries.back();
            const bool path_less = std::lexicographical_compare(
                prev.path.begin(), prev.path.end(), entry.path.begin(), entry.path.end(),
                [](unsigned char a, unsigned char b) { return a < b; });
            const bool same_path_higher_stage = (prev.path == entry.path && prev.stage < entry.stage);
            if (!path_less && !same_path_higher_stage)
                fail(MutationGitError::IndexFormat, "index条目顺序未严格排序");
        }
        idx.entries.push_back(std::move(entry));
    }

    while (at < end) {
        if (end - at < 8) fail(MutationGitError::IndexFormat, "index扩展头越界");
        const std::string sig = bytes.substr(at, 4);
        const unsigned char first = static_cast<unsigned char>(sig[0]);
        if (first >= 'a' && first <= 'z')
            fail(MutationGitError::IndexFormat, "拒绝未知强制语义index扩展");
        if (first < 'A' || first > 'Z')
            fail(MutationGitError::IndexFormat, "无效index扩展签名");
        for (size_t k = 1; k < 4; ++k) {
            const unsigned char ch = static_cast<unsigned char>(sig[k]);
            if (ch < 0x20u || ch > 0x7Eu) fail(MutationGitError::IndexFormat, "无效index扩展签名字符");
        }
        const uint32_t ext_len = be32(bytes, at + 4);
        at += 8;
        if (ext_len > end - at) fail(MutationGitError::IndexFormat, "index扩展体越界");
        idx.extensions.push_back({sig, bytes.substr(at, ext_len)});
        at += ext_len;
    }
    return idx;
}
std::string stage_bytes_native(const std::vector<NativeEntry> &entries, bool only_stage0_regular) {
    std::string bytes;
    for (const auto &entry : entries) {
        if (only_stage0_regular &&
            (entry.stage != 0 || (entry.mode != "100644" && entry.mode != "100755" && entry.mode != "120000")))
            continue;
        bytes += entry.mode + " " + entry.oid + " " + static_cast<char>('0' + entry.stage) + "\t" + entry.path;
        bytes += '\0';
    }
    return bytes;
}
void append_be64(std::string &out, uint64_t v) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((v >> shift) & 0xFFu));
    }
}
uint64_t be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | static_cast<uint64_t>(p[i]);
    return v;
}
void encode_varint_git(uint64_t value, std::string &out) {
    unsigned char varint[16];
    unsigned pos = sizeof(varint) - 1;
    varint[pos] = static_cast<unsigned char>(value & 127u);
    while (value >>= 7) {
        varint[--pos] = static_cast<unsigned char>(128u | (--value & 127u));
    }
    out.append(reinterpret_cast<const char *>(varint + pos), sizeof(varint) - pos);
}
void encode_ewah(const std::vector<bool> &bits, std::string &out) {
    int64_t last_one = -1;
    for (size_t i = bits.size(); i > 0; --i) {
        if (bits[i - 1]) { last_one = static_cast<int64_t>(i - 1); break; }
    }
    if (last_one < 0) {
        append_be32(out, 0u);
        append_be32(out, 1u);
        append_be64(out, 0ULL);
        append_be32(out, 0u);
        return;
    }
    const uint32_t bit_size = static_cast<uint32_t>(last_one + 1);
    const uint32_t nwords = (bit_size + 63u) / 64u;
    std::vector<uint64_t> words(nwords, 0ULL);
    for (size_t i = 0; i < bit_size; ++i) {
        if (bits[i]) words[i / 64u] |= (1ULL << (i % 64u));
    }
    append_be32(out, bit_size);
    append_be32(out, 1u + nwords);
    append_be64(out, static_cast<uint64_t>(nwords) << 33);
    for (uint64_t w : words) append_be64(out, w);
    append_be32(out, 0u);
}
bool decode_ewah(const uint8_t *data, size_t len, size_t max_bits, std::vector<bool> *bits) {
    if (len < 12) return false;
    const uint32_t bit_size =
        (static_cast<uint32_t>(data[0]) << 24) | (static_cast<uint32_t>(data[1]) << 16) |
        (static_cast<uint32_t>(data[2]) << 8) | static_cast<uint32_t>(data[3]);
    const uint32_t buffer_size =
        (static_cast<uint32_t>(data[4]) << 24) | (static_cast<uint32_t>(data[5]) << 16) |
        (static_cast<uint32_t>(data[6]) << 8) | static_cast<uint32_t>(data[7]);
    if (buffer_size == 0 || bit_size > max_bits) return false;
    const uint64_t expected_len = 12ULL + static_cast<uint64_t>(buffer_size) * 8ULL;
    if (expected_len != len) return false;
    bits->assign(max_bits, false);
    const uint8_t *wptr = data + 8;
    size_t widx = 0;
    uint64_t pos_bit = 0;
    while (widx < buffer_size) {
        const uint64_t rlw = be64(wptr + widx * 8);
        ++widx;
        const bool run_bit = (rlw & 1ULL) != 0;
        const uint64_t run_len = (rlw >> 1) & 0xFFFFFFFFULL;
        const uint64_t lit_words = (rlw >> 33) & 0x7FFFFFFFULL;
        const uint64_t run_bits = (run_len > (UINT64_MAX / 64ULL)) ? UINT64_MAX : (run_len * 64ULL);
        if (run_bit && pos_bit < bit_size) {
            const uint64_t end_bit = (run_bits > bit_size - pos_bit) ? bit_size : (pos_bit + run_bits);
            for (uint64_t b = pos_bit; b < end_bit; ++b) (*bits)[static_cast<size_t>(b)] = true;
        }
        pos_bit = (run_bits > UINT64_MAX - pos_bit) ? UINT64_MAX : (pos_bit + run_bits);
        if (lit_words > buffer_size - widx) return false;
        for (uint64_t k = 0; k < lit_words; ++k) {
            const uint64_t w = be64(wptr + widx * 8);
            ++widx;
            if (pos_bit < bit_size) {
                const size_t limit = static_cast<size_t>(std::min<uint64_t>(64ULL, bit_size - pos_bit));
                for (size_t b = 0; b < limit; ++b) {
                    if (w & (1ULL << b)) (*bits)[static_cast<size_t>(pos_bit) + b] = true;
                }
            }
            pos_bit = (64ULL > UINT64_MAX - pos_bit) ? UINT64_MAX : (pos_bit + 64ULL);
        }
    }
    return true;
}
bool hex40_to_raw20(const std::string &hex, uint8_t out[20]) {
    if (hex.size() != 40) return false;
    auto nib = [](char c, uint8_t &v) -> bool {
        if (c >= '0' && c <= '9') { v = static_cast<uint8_t>(c - '0'); return true; }
        if (c >= 'a' && c <= 'f') { v = static_cast<uint8_t>(c - 'a' + 10); return true; }
        if (c >= 'A' && c <= 'F') { v = static_cast<uint8_t>(c - 'A' + 10); return true; }
        return false;
    };
    for (size_t i = 0; i < 20; ++i) {
        uint8_t hi = 0, lo = 0;
        if (!nib(hex[i * 2], hi) || !nib(hex[i * 2 + 1], lo)) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}
void read_exclude_oid_stat(const fs::path &path, uint8_t out_stat[36], uint8_t out_oid[20]) {
    std::memset(out_stat, 0, 36);
    std::memset(out_oid, 0, 20);
    if (path.empty()) return;
    Handle f;
    f.value = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (f.value == INVALID_HANDLE_VALUE) return;
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(f.value, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        info.nFileSizeHigh != 0 || info.nFileSizeLow > 16u * 1024u * 1024u) {
        return;
    }

    auto filetime_to_unix = [](const FILETIME &ft, uint32_t &sec_out, uint32_t &nsec_out) {
        const uint64_t ticks = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
        constexpr uint64_t kEpochDiff = 116444736000000000ULL;
        if (ticks < kEpochDiff) {
            sec_out = 0;
            nsec_out = 0;
            return;
        }
        const uint64_t rel = ticks - kEpochDiff;
        sec_out = static_cast<uint32_t>(rel / 10000000ULL);
        nsec_out = static_cast<uint32_t>((rel % 10000000ULL) * 100ULL);
    };
    auto put_be32 = [](uint8_t *dst, uint32_t v) {
        dst[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
        dst[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
        dst[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
        dst[3] = static_cast<uint8_t>(v & 0xFFu);
    };

    uint32_t c_sec = 0, c_nsec = 0, m_sec = 0, m_nsec = 0;
    filetime_to_unix(info.ftCreationTime, c_sec, c_nsec);
    filetime_to_unix(info.ftLastWriteTime, m_sec, m_nsec);
    put_be32(out_stat + 0, c_sec);
    put_be32(out_stat + 4, c_nsec);
    put_be32(out_stat + 8, m_sec);
    put_be32(out_stat + 12, m_nsec);
    put_be32(out_stat + 32, info.nFileSizeLow);

    if (info.nFileSizeLow == 0) {
        const std::string empty_hdr("blob 0\0", 7);
        const auto d = sha1(empty_hdr, empty_hdr.size());
        std::memcpy(out_oid, d.data(), 20);
        return;
    }

    std::string content(info.nFileSizeLow, '\0');
    size_t off = 0;
    while (off < content.size()) {
        DWORD got = 0;
        if (!ReadFile(f.value, content.data() + off, static_cast<DWORD>(content.size() - off), &got, nullptr) || !got) {
            std::memset(out_stat, 0, 36);
            return;
        }
        off += got;
    }
    content.push_back('\n'); // 对齐 dir.c add_patterns() buf[size++] = '\n'
    std::string blob = "blob " + std::to_string(content.size());
    blob.push_back('\0');
    blob.append(content);
    const auto d = sha1(blob, blob.size());
    std::memcpy(out_oid, d.data(), 20);
}
fs::path resolve_default_excludes_file() {
    auto read_env = [](const wchar_t *name) -> std::wstring {
        wchar_t buf[MAX_PATH]{};
        const DWORD n = GetEnvironmentVariableW(name, buf, MAX_PATH);
        if (n == 0) return {};
        if (n < MAX_PATH) return std::wstring(buf, n);
        std::wstring large(n + 1, L'\0');
        const DWORD n2 = GetEnvironmentVariableW(name, large.data(), n + 1);
        return (n2 > 0 && n2 <= n) ? std::wstring(large.data(), n2) : std::wstring{};
    };
    if (const std::wstring xdg = read_env(L"XDG_CONFIG_HOME"); !xdg.empty())
        return fs::path(xdg) / L"git" / L"ignore";
    if (const std::wstring home = read_env(L"HOME"); !home.empty())
        return fs::path(home) / L".config" / L"git" / L"ignore";
    if (const std::wstring profile = read_env(L"USERPROFILE"); !profile.empty())
        return fs::path(profile) / L".config" / L"git" / L"ignore";
    return {};
}
std::string normalize_untr_worktree_utf8(const std::wstring &wt) {
    wchar_t full_buf[MAX_PATH]{};
    DWORD fn = GetFullPathNameW(wt.c_str(), MAX_PATH, full_buf, nullptr);
    std::wstring w = (fn > 0 && fn < MAX_PATH) ? std::wstring(full_buf, fn) : wt;
    wchar_t long_buf[MAX_PATH]{};
    DWORD ln = GetLongPathNameW(w.c_str(), long_buf, MAX_PATH);
    if (ln > 0 && ln < MAX_PATH) w.assign(long_buf, ln);
    while (w.size() > 3 && (w.back() == L'\\' || w.back() == L'/')) w.pop_back();
    if (w.size() >= 2 && w[1] == L':' && w[0] >= L'a' && w[0] <= L'z')
        w[0] = static_cast<wchar_t>(w[0] - L'a' + L'A');
    for (wchar_t &c : w) if (c == L'\\') c = L'/';
    if (w.empty()) return {};
    int ulen = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (ulen <= 0) return {};
    std::string u(static_cast<size_t>(ulen), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), u.data(), ulen, nullptr, nullptr);
    return u;
}
struct UnsignedStrLess {
    bool operator()(const std::string &a, const std::string &b) const {
        return std::lexicographical_compare(
            a.begin(), a.end(), b.begin(), b.end(),
            [](unsigned char x, unsigned char y) { return x < y; });
    }
};
struct UntrNode {
    std::string name;
    bool has_gitignore = false;
    std::array<uint8_t, 20> exclude_oid{};
    std::map<std::string, UntrNode, UnsignedStrLess> children;
};
NativeExtension build_untr_extension(const NativeIndex &idx, const std::wstring &work_tree,
                                     const std::wstring &git_dir) {
    UntrNode root;
    std::string last_dir_key;
    UntrNode *last_dir_node = &root;
    bool has_last_dir = false;
    for (const auto &e : idx.entries) {
        const size_t slash = e.path.rfind('/');
        const std::string dir_key = (slash == std::string::npos) ? std::string() : e.path.substr(0, slash);
        const std::string leaf = (slash == std::string::npos) ? e.path : e.path.substr(slash + 1);
        UntrNode *node = &root;
        if (!dir_key.empty()) {
            if (has_last_dir && dir_key == last_dir_key) {
                node = last_dir_node;
            } else {
                size_t pos = 0;
                while (pos < dir_key.size()) {
                    const size_t next = dir_key.find('/', pos);
                    const std::string comp = (next == std::string::npos)
                        ? dir_key.substr(pos)
                        : dir_key.substr(pos, next - pos);
                    if (!comp.empty()) {
                        auto &ch = node->children[comp];
                        if (ch.name.empty()) ch.name = comp;
                        node = &ch;
                    }
                    if (next == std::string::npos) break;
                    pos = next + 1;
                }
                last_dir_key = dir_key;
                last_dir_node = node;
                has_last_dir = true;
            }
        }
        if (e.stage == 0 && leaf == ".gitignore") {
            if (hex40_to_raw20(e.oid, node->exclude_oid.data()))
                node->has_gitignore = true;
        }
    }

    std::string nodes_stream;
    std::vector<bool> valid_bits;
    std::vector<bool> sha1_valid_bits;
    std::string sb_sha1;
    uint32_t dir_count = 0;
    auto encode_node = [&](auto &self, const UntrNode &n) -> void {
        const uint32_t my_idx = dir_count++;
        valid_bits.push_back(true);
        sha1_valid_bits.push_back(n.has_gitignore);
        if (n.has_gitignore) {
            sb_sha1.append(reinterpret_cast<const char *>(n.exclude_oid.data()), 20);
        }
        encode_varint_git(0u, nodes_stream);
        encode_varint_git(static_cast<uint64_t>(n.children.size()), nodes_stream);
        nodes_stream.append(n.name);
        nodes_stream.push_back('\0');
        for (const auto &kv : n.children) {
            self(self, kv.second);
        }
        (void)my_idx;
    };
    encode_node(encode_node, root);

    std::string payload;
    std::string ident = "Location " + normalize_untr_worktree_utf8(work_tree) + ", system Windows";
    ident.push_back('\0');
    encode_varint_git(ident.size(), payload);
    payload.append(ident);

    // struct ondisk_untracked_cache: info_exclude_stat(36B) + excludes_file_stat(36B) + dir_flags(4B BE)
    uint8_t info_exclude_stat[36]{};
    uint8_t info_exclude_oid[20]{};
    if (!git_dir.empty()) {
        read_exclude_oid_stat(fs::path(git_dir) / L"info" / L"exclude", info_exclude_stat, info_exclude_oid);
    }
    uint8_t excludes_file_stat[36]{};
    uint8_t excludes_file_oid[20]{};
    read_exclude_oid_stat(resolve_default_excludes_file(), excludes_file_stat, excludes_file_oid);

    payload.append(reinterpret_cast<const char *>(info_exclude_stat), 36);
    payload.append(reinterpret_cast<const char *>(excludes_file_stat), 36);
    append_be32(payload, 0x00000006u); // DIR_SHOW_OTHER_DIRECTORIES | DIR_HIDE_EMPTY_DIRECTORIES

    payload.append(reinterpret_cast<const char *>(info_exclude_oid), 20);
    payload.append(reinterpret_cast<const char *>(excludes_file_oid), 20);
    payload.append(".gitignore", 10);
    payload.push_back('\0');

    encode_varint_git(dir_count, payload);
    payload.append(nodes_stream);
    encode_ewah(valid_bits, payload);
    std::vector<bool> all_zero;
    encode_ewah(all_zero, payload);
    encode_ewah(sha1_valid_bits, payload);
    payload.append(static_cast<size_t>(dir_count) * 36u, '\0'); // sb_stat (valid=1 的 36B stat_data 占位)
    payload.append(sb_sha1);
    payload.push_back('\0');
    return {"UNTR", std::move(payload)};
}
NativeExtension build_fsmn_extension(const std::string &token, const std::vector<bool> &dirty_bits) {
    std::string ewah;
    encode_ewah(dirty_bits, ewah);
    std::string payload;
    payload.reserve(8 + token.size() + 1 + ewah.size());
    append_be32(payload, 2u); // INDEX_EXTENSION_VERSION2
    payload.append(token);
    payload.push_back('\0');
    append_be32(payload, static_cast<uint32_t>(ewah.size()));
    payload.append(ewah);
    return {"FSMN", std::move(payload)};
}
bool update_fsmn_extension(const NativeExtension &existing, size_t entry_count,
                           const std::vector<uint16_t> &next_ext,
                           const std::vector<NativeEntry> &before_entries,
                           NativeExtension *out) {
    const std::string &p = existing.payload;
    if (p.size() < 9) return false;
    const uint32_t hdr_ver = be32(p, 0);
    std::string token;
    size_t pos = 4;
    if (hdr_ver == 1u) {
        if (p.size() < 16) return false;
        const uint64_t ts = be64(reinterpret_cast<const uint8_t *>(p.data() + 4));
        token = std::to_string(ts);
        pos = 12;
    } else if (hdr_ver == 2u) {
        const size_t nul = p.find('\0', 4);
        if (nul == std::string::npos || nul == 4) return false;
        token = p.substr(4, nul - 4);
        pos = nul + 1;
    } else {
        return false;
    }
    if (p.size() - pos < 4) return false;
    const uint32_t ewah_len = be32(p, pos);
    pos += 4;
    if (ewah_len != p.size() - pos) return false;
    std::vector<bool> dirty_bits;
    if (!decode_ewah(reinterpret_cast<const uint8_t *>(p.data() + pos), ewah_len, entry_count, &dirty_bits))
        return false;
    for (size_t i = 0; i < entry_count; ++i) {
        if (next_ext[i] != before_entries[i].extended_flags)
            dirty_bits[i] = true;
    }
    *out = build_fsmn_extension(token, dirty_bits);
    return true;
}
std::string serialize_index_native(const NativeIndex &idx, const std::vector<uint16_t> &next_ext,
                                   bool seed_fsmonitor, bool preserve_fsmonitor,
                                   const std::wstring &work_tree, const std::wstring &git_dir,
                                   bool *any_changed) {
    bool need_v3 = false;
    bool changed = false;
    for (size_t i = 0; i < idx.entries.size(); ++i) {
        if (next_ext[i] != 0) need_v3 = true;
        if (next_ext[i] != idx.entries[i].extended_flags) changed = true;
    }

    std::vector<NativeExtension> out_exts;
    if (seed_fsmonitor) {
        for (const auto &ext : idx.extensions) {
            if (ext.signature == "TREE" || ext.signature == "REUC")
                out_exts.push_back(ext);
        }
        out_exts.push_back(build_untr_extension(idx, work_tree, git_dir));
        out_exts.push_back(build_fsmn_extension("fg:seed:0", {}));
        changed = true;
    } else if (preserve_fsmonitor) {
        for (const auto &ext : idx.extensions) {
            if (ext.signature == "TREE" || ext.signature == "REUC" || ext.signature == "UNTR") {
                out_exts.push_back(ext);
            } else if (ext.signature == "FSMN") {
                NativeExtension updated_fsmn;
                if (update_fsmn_extension(ext, idx.entries.size(), next_ext, idx.entries, &updated_fsmn))
                    out_exts.push_back(std::move(updated_fsmn));
            }
        }
    } else {
        for (const auto &ext : idx.extensions) {
            // 丢弃字节偏移依赖扩展(EOIE/IEOT)及缓存统计(UNTR/FSMN等)，仅保留语义安全的TREE/REUC。
            if (ext.signature == "TREE" || ext.signature == "REUC")
                out_exts.push_back(ext);
        }
    }
    if (any_changed) *any_changed = changed;

    std::string out;
    out.reserve(idx.entries.size() * 96 + 64);
    out.append("DIRC", 4);
    append_be32(out, need_v3 ? 3u : 2u);
    append_be32(out, static_cast<uint32_t>(idx.entries.size()));

    for (size_t i = 0; i < idx.entries.size(); ++i) {
        const auto &e = idx.entries[i];
        const uint16_t ext = next_ext[i];
        uint16_t out_flags = e.flags;
        if (ext != 0) out_flags |= 0x4000u;
        else out_flags &= static_cast<uint16_t>(~0x4000u);

        out.append(e.head.data(), 60);
        append_be16(out, out_flags);
        if (ext != 0) append_be16(out, ext);
        out.append(e.path);

        const size_t body_len = 62u + (ext != 0 ? 2u : 0u) + e.path.size();
        const size_t pad = 8u - (body_len & 7u);
        out.append(pad, '\0');
    }

    for (const auto &ext : out_exts) {
        out.append(ext.signature);
        append_be32(out, static_cast<uint32_t>(ext.payload.size()));
        out.append(ext.payload);
    }

    const auto digest = sha1(out, out.size());
    out.append(reinterpret_cast<const char *>(digest.data()), digest.size());
    return out;
}
bool same_semantics_native(const std::vector<NativeEntry> &before, const std::vector<NativeEntry> &after,
                           const std::vector<uint16_t> &expected_ext) {
    if (before.size() != after.size() || before.size() != expected_ext.size()) return false;
    for (size_t n = 0; n != before.size(); ++n) {
        const auto &a = before[n], &b = after[n];
        if (a.path != b.path || a.mode != b.mode || a.oid != b.oid || a.stage != b.stage ||
            a.assume != b.assume || std::memcmp(a.head.data(), b.head.data(), 60) != 0 ||
            b.extended_flags != expected_ext[n])
            return false;
    }
    return true;
}
struct Transaction {
    const MutationGitRequest &request;
    MutationGitResult &result;
    Handle lock;
    std::wstring live, lock_path, scratch, directory, empty_config, hooks;
    std::string lock_id, original, live_id, config, config_id;
    bool lock_owned = false;
    Transaction(const MutationGitRequest &input, MutationGitResult &output) : request(input), result(output) {}

    void create_file(const std::wstring &path, const std::string &bytes) {
        Handle file;
        file.value = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
            nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file.value == INVALID_HANDLE_VALUE) fail(MutationGitError::Write, "独占创建自有文件失败", GetLastError());
        result.artifacts.push_back({path, identity(information(file.value)), "retained", true});
        write_all(file.value, bytes); file.close(MutationGitError::Write);
    }
    void bind() {
        live = normal_path(request.index);
        const fs::path work = normal_path(request.work_tree), git = normal_path(request.git_dir);
        if (!request.native_index_io) normal_path(request.executable);
        const bool git_path_ok = (git == work / L".git") ||
            (request.allow_detached_git_dir && git.filename() == L".git");
        if (!git_path_ok || fs::path(live) != git / L"index" || !request.timeout_ms)
            fail(MutationGitError::Binding, "仅支持显式work-tree/.git/index普通绑定");
        safe_directory(work, request.allow_overlay_work_tree);
        safe_directory(git, false);
        for (const auto *name : {L"commondir", L"gitdir"})
            if (GetFileAttributesW((git / name).c_str()) != INVALID_FILE_ATTRIBUTES)
                fail(MutationGitError::Binding, "拒绝linked/common-dir仓库");
        config = read_file((git / L"config").wstring(), &config_id);
        if (request.native_index_io) native_compatible_config(config);
        else plain_config(config);
        // exe、仓库配置与路径的信任来自owner；本组件不验证任意程序签名。
    }
    void acquire() {
        lock_path = live + L".lock";
        lock.value = CreateFileW(lock_path.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE,
            FILE_SHARE_READ, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (lock.value == INVALID_HANDLE_VALUE) {
            const auto code = GetLastError();
            result.artifacts.push_back({lock_path, "", "not-owned-untouched", false});
            fail(MutationGitError::Lock, "真实index.lock独占取得失败", code);
        }
        lock_owned = true;
        lock_id = identity(information(lock.value));
        result.artifacts.push_back({lock_path, lock_id, "owned", true});
        original = read_file(live, &live_id);
        result.artifacts.push_back({live, live_id, "original", false});
    }
    void make_scratch() {
        static std::atomic<uint64_t> sequence{0};
        directory = (fs::path(live).parent_path() / (L"fastgit-index-txn-" + std::to_wstring(GetCurrentProcessId()) +
            L"-" + std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(sequence++))).wstring();
        if (!CreateDirectoryW(directory.c_str(), nullptr)) fail(MutationGitError::Write, "独占创建事务目录失败", GetLastError());
        result.artifacts.push_back({directory, directory_identity(directory), "retained-directory", true});
        hooks = (fs::path(directory) / L"hooks").wstring();
        if (!CreateDirectoryW(hooks.c_str(), nullptr)) fail(MutationGitError::Write, "创建本次空hooks目录失败", GetLastError());
        result.artifacts.push_back({hooks, directory_identity(hooks), "retained-empty-directory", true});
        empty_config = (fs::path(directory) / L"empty-config").wstring();
        create_file(empty_config, "");
        scratch = (fs::path(directory) / L"index").wstring();
        create_file(scratch, original);
        result.artifacts.push_back({scratch + L".lock", "", "absent-before-Git", true});
    }
    ProcessRequest command(const std::vector<std::wstring> &arguments) {
        ProcessRequest process;
        process.executable = request.executable; process.cwd = request.work_tree; process.timeout_ms = request.timeout_ms;
        process.arguments = {L"--git-dir=" + request.git_dir, L"--work-tree=" + request.work_tree,
            L"-c", L"core.hooksPath=" + hooks, L"-c", L"core.fsmonitor=false", L"-c", L"core.untrackedCache=false",
            L"-c", L"core.splitIndex=false", L"-c", L"core.lockfilePid=false", L"-c", L"index.threads=1", L"-c", L"index.version=2",
            L"-c", L"safe.directory=" + request.work_tree};
        process.arguments.insert(process.arguments.end(), arguments.begin(), arguments.end());
        LPWCH environment = GetEnvironmentStringsW();
        if (!environment) fail(MutationGitError::Process, "无法枚举继承Git环境", GetLastError());
        struct Environment { LPWCH value; ~Environment() { FreeEnvironmentStringsW(value); } } owner{environment};
        std::set<std::wstring> keys;
        for (const wchar_t *p = environment; *p; ) {
            const std::wstring value(p); p += value.size() + 1;
            const auto equal = value.find(L'=');
            auto key = value.substr(0, equal);
            std::transform(key.begin(), key.end(), key.begin(), [](wchar_t ch) { return ch >= L'a' && ch <= L'z' ? ch - 32 : ch; });
            if (key.rfind(L"GIT_", 0) == 0) keys.insert(key);
        }
        std::map<std::wstring, std::optional<std::wstring>> edits;
        for (const auto &key : keys) edits[key] = std::nullopt;
        for (const auto *key : {L"GIT_CONFIG_NOSYSTEM", L"GIT_NO_LAZY_FETCH", L"GIT_NO_REPLACE_OBJECTS", L"GIT_ATTR_NOSYSTEM"}) edits[key] = L"1";
        for (const auto *key : {L"GIT_CONFIG_SYSTEM", L"GIT_CONFIG_GLOBAL"}) edits[key] = empty_config;
        edits[L"GIT_INDEX_FILE"] = scratch;
        edits[L"GIT_EXEC_PATH"] = hooks; // 仅运行两个builtin，阻止额外exec-path程序来源。
        edits[L"GIT_OPTIONAL_LOCKS"] = L"0"; edits[L"GIT_TERMINAL_PROMPT"] = L"0";
        for (const auto &edit : edits) process.environment.push_back({edit.first, edit.second});
        return process;
    }
#ifdef FASTGIT_MUTATION_GIT_TESTING
    void hook(MutationGitTestPoint point, const std::string &phase = "", ProcessRequest *process = nullptr) {
        if (request.test_hook) request.test_hook(point, phase, scratch, process);
    }
#endif
    std::string run(const std::string &phase, const std::vector<std::wstring> &arguments, const std::string &input = "") {
        auto process = command(arguments); process.input = input;
#ifdef FASTGIT_MUTATION_GIT_TESTING
        hook(MutationGitTestPoint::BeforeCommand, phase, &process);
#endif
        auto executed = run_process(process);
        result.writers_closed = result.writers_closed && executed.cleanup_complete && executed.tree_complete;
        result.commands.push_back({phase, std::move(process), std::move(executed)});
        const auto &record = result.commands.back();
        if (!record.result.success()) fail(MutationGitError::Process, "Git命令或传输/进程树收束失败");
        return record.result.out;
    }
    void publish_index_bytes(const std::string &updated) {
#ifdef FASTGIT_MUTATION_GIT_TESTING
        hook(MutationGitTestPoint::BeforePublish);
#endif
        std::string id;
        if (read_file(live, &id) != original || id != live_id)
            fail(MutationGitError::Generation, "发布前live身份或原字节失配");
        if (read_file((fs::path(request.git_dir) / L"config").wstring(), &id) != config || id != config_id)
            fail(MutationGitError::Generation, "发布前本地配置代际变化");
        if (identity(information(lock.value)) != lock_id) fail(MutationGitError::Lock, "自有锁身份失配");
        write_all(lock.value, updated);
        lock.close(MutationGitError::Write);
        // 再次读取路径身份；不进行COPY_ALLOWED，不删除目标，限定同目录替换。
        // 使用 FileRenameInfoEx + POSIX_SEMANTICS：Dokan/WinFsp 挂载下内核 Cc 缓存可能尚未对只读
        // 句柄下发 IRP_MJ_CLOSE，传统 MoveFileExW 会误报 ERROR_ACCESS_DENIED；POSIX 语义仅要求现有句柄带 FILE_SHARE_DELETE。
        if (read_file(lock_path, &id) != updated || id != lock_id) fail(MutationGitError::Lock, "关闭后锁内容/身份失配");
        {
            Handle publish_handle;
            publish_handle.value = CreateFileW(lock_path.c_str(), DELETE | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (publish_handle.value == INVALID_HANDLE_VALUE)
                fail(MutationGitError::Publish, "重开自有锁以发布失败", GetLastError());
            if (identity(information(publish_handle.value)) != lock_id)
                fail(MutationGitError::Lock, "发布前自有锁身份失配");

            struct PosixRenameInfo {
                DWORD Flags;
                HANDLE RootDirectory;
                DWORD FileNameLength;
                WCHAR FileName[1];
            };
            const DWORD name_bytes = static_cast<DWORD>(live.size() * sizeof(WCHAR));
            std::vector<BYTE> rename_buf(sizeof(PosixRenameInfo) + name_bytes, 0);
            auto *rename_info = reinterpret_cast<PosixRenameInfo *>(rename_buf.data());
            rename_info->Flags = 0x00000001u | 0x00000002u; // REPLACE_IF_EXISTS | POSIX_SEMANTICS
            rename_info->RootDirectory = nullptr;
            rename_info->FileNameLength = name_bytes;
            if (!live.empty()) std::memcpy(rename_info->FileName, live.data(), name_bytes);

            constexpr auto kFileRenameInfoEx = static_cast<FILE_INFO_BY_HANDLE_CLASS>(22);
            const BOOL posix_ok = SetFileInformationByHandle(
                publish_handle.value, kFileRenameInfoEx, rename_buf.data(), static_cast<DWORD>(rename_buf.size()));
            DWORD pub_err = posix_ok ? ERROR_SUCCESS : GetLastError();
            publish_handle.close(MutationGitError::Publish);
            if (!posix_ok) {
                if (pub_err == ERROR_INVALID_PARAMETER || pub_err == ERROR_INVALID_FUNCTION ||
                    pub_err == ERROR_NOT_SUPPORTED) {
                    if (!MoveFileExW(lock_path.c_str(), live.c_str(), MOVEFILE_REPLACE_EXISTING))
                        fail(MutationGitError::Publish, "同目录index发布失败", GetLastError());
                } else {
                    fail(MutationGitError::Publish, "同目录index发布失败", pub_err);
                }
            }
        }
        result.publication = IndexPublication::Published;
        lock_owned = false;
        if (read_file(live, &id) != updated || id != lock_id) fail(MutationGitError::Postcondition, "已发布后身份/字节核对失败");
        if (request.allow_overlay_work_tree) {
            // Dokan/WinFsp 视图代理 .git\index，外部直改 NTFS index 后需通过一次只读
            // FILE_FLAG_NO_BUFFERING 打开触发内核 FSD 清空旧段缓存（零写入、不触发变更事件）。
            const std::wstring view_index = (fs::path(request.work_tree) / L".git" / L"index").wstring();
            HANDLE purge = CreateFileW(view_index.c_str(), GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr, OPEN_EXISTING, FILE_FLAG_NO_BUFFERING, nullptr);
            if (purge != INVALID_HANDLE_VALUE) CloseHandle(purge);
        }
#ifdef FASTGIT_MUTATION_GIT_TESTING
        hook(MutationGitTestPoint::AfterPublish);
#endif
    }
    void execute(bool set_all_mode = false) {
        bind(); acquire();
        if (request.native_index_io) {
            const auto before = parse_index_native(original);
            result.stage_snapshot = stage_bytes_native(before.entries, false);
            std::vector<uint16_t> expected_ext(before.entries.size());
            if (set_all_mode) {
                for (size_t i = 0; i < before.entries.size(); ++i) {
                    const auto &e = before.entries[i];
                    const bool reg = e.stage == 0 && (e.mode == "100644" || e.mode == "100755" || e.mode == "120000");
                    expected_ext[i] = reg ? static_cast<uint16_t>(e.extended_flags | 0x4000u) : e.extended_flags;
                }
            } else {
                const auto plan_stage = stage_bytes_native(before.entries, true);
                result.plan = plan_view_mutations(request.binding, plan_stage, request.events);
                if (!result.plan) fail(MutationGitError::Plan, "完成事件批次无法规划");
                if (result.plan.paths.empty()) { result.publication = IndexPublication::NoChange; return; }
                const std::set<std::string> targets(result.plan.paths.begin(), result.plan.paths.end());
                for (size_t i = 0; i < before.entries.size(); ++i) {
                    const auto &e = before.entries[i];
                    if (e.stage == 0 && targets.count(e.path))
                        expected_ext[i] = static_cast<uint16_t>(e.extended_flags & ~0x4000u);
                    else
                        expected_ext[i] = e.extended_flags;
                }
            }
            bool any_changed = false;
            const auto updated = serialize_index_native(
                before, expected_ext,
                request.seed_fsmonitor_extensions,
                request.preserve_fsmonitor_extensions,
                request.work_tree, request.git_dir, &any_changed);
            if (!any_changed) { result.publication = IndexPublication::NoChange; return; }
#ifdef FASTGIT_MUTATION_GIT_TESTING
            hook(MutationGitTestPoint::AfterUpdate);
#endif
            const auto after = parse_index_native(updated);
            if (!same_semantics_native(before.entries, after.entries, expected_ext))
                fail(MutationGitError::Postcondition, "纯二进制index后置语义核对失败");
            publish_index_bytes(updated);
            return;
        }
        const auto before = parse_index(original);
        make_scratch();
        const auto stage = run("snapshot", {L"ls-files", L"--stage", L"--full-name", L"-z", L"--abbrev=40"});
        if (stage != stage_bytes(before)) fail(MutationGitError::Postcondition, "Git快照与二进制index内容不一致");
        result.plan = plan_view_mutations(request.binding, stage, request.events);
        if (!result.plan) fail(MutationGitError::Plan, "完成事件批次无法规划");
        if (result.plan.paths.empty()) { result.publication = IndexPublication::NoChange; return; }
        std::string input;
        for (const auto &path : result.plan.paths) { input += path; input += '\0'; }
        run("update", {L"update-index", L"--no-skip-worktree", L"-z", L"--stdin"}, input);
#ifdef FASTGIT_MUTATION_GIT_TESTING
        hook(MutationGitTestPoint::AfterUpdate);
#endif
        const auto updated = read_file(scratch);
        const auto after = parse_index(updated);
        if (!same_semantics(before, after, result.plan.paths))
            fail(MutationGitError::Postcondition, "完整index内容/skip/assume-unchanged后置核对失败");
        if (run("verify", {L"ls-files", L"--stage", L"--full-name", L"-z", L"--abbrev=40"}) != stage)
            fail(MutationGitError::Postcondition, "Git完整stage后置核对失败");
        if (read_file(scratch) != updated) fail(MutationGitError::Postcondition, "验证命令期间scratch字节变化");
        publish_index_bytes(updated);
    }
    void cleanup() {
        // scratch诊断明确保留，不做递归清理。真实lock仅在本次取得且身份匹配时回收。
        try {
#ifdef FASTGIT_MUTATION_GIT_TESTING
            hook(MutationGitTestPoint::BeforeCleanup);
#endif
            if (lock_owned) {
                if (lock.value == INVALID_HANDLE_VALUE) {
                    lock.value = CreateFileW(lock_path.c_str(), DELETE | FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
                        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
                    if (lock.value == INVALID_HANDLE_VALUE) fail(MutationGitError::Lock, "重开自有锁以回收失败", GetLastError());
                }
                if (identity(information(lock.value)) != lock_id || !result.writers_closed)
                    fail(MutationGitError::Lock, "自有锁身份或写入者收束未证，不回收");
                FILE_DISPOSITION_INFO disposition{TRUE};
                if (!SetFileInformationByHandle(lock.value, FileDispositionInfo, &disposition, sizeof(disposition)))
                    fail(MutationGitError::Lock, "按自有句柄回收锁失败", GetLastError());
                lock.close(MutationGitError::Lock); lock_owned = false;
            }
            for (auto &artifact : result.artifacts) {
                const auto attributes = GetFileAttributesW(artifact.path.c_str());
                if (artifact.path == lock_path && artifact.owned) artifact.final_state = result.publication == IndexPublication::Published ? "published-as-index" :
                    (attributes == INVALID_FILE_ATTRIBUTES ? "removed-owned-lock" : "retained-lock");
                else if (artifact.path == lock_path && !artifact.owned) continue;
                else if (attributes == INVALID_FILE_ATTRIBUTES) artifact.final_state = "absent";
                else if (!(attributes & FILE_ATTRIBUTE_DIRECTORY)) {
                    std::string id; read_file(artifact.path, &id);
                    artifact.final_identity = id;
                    artifact.final_state = artifact.path == live ? "live" : "retained-diagnostic";
                } else artifact.final_identity = directory_identity(artifact.path);
            }
            result.cleanup_complete = result.writers_closed && !result.cleanup_error && !lock_owned;
        } catch (const Failure &error) {
            result.cleanup_error = error.system ? error.system : ERROR_INVALID_DATA;
        } catch (...) { result.cleanup_error = ERROR_UNHANDLED_EXCEPTION; }
        if (result.cleanup_error)
            for (auto &artifact : result.artifacts) artifact.final_state = "cleanup-unverified";
    }
};
} // namespace
MutationGitResult apply_view_mutations_git(const MutationGitRequest &request) {
    MutationGitResult result;
    Transaction transaction(request, result);
    try {
        result.events = request.events;
        result.artifacts.reserve(8);
        transaction.execute(false);
    } catch (const Failure &error) {
        result.error = error.error; result.system_error = error.system; result.detail = error.detail;
    } catch (...) { result.error = MutationGitError::Internal; result.detail = "事务内部异常"; }
    transaction.cleanup();
    return result;
}
MutationGitResult apply_set_all_skip_worktree_native(const MutationGitRequest &request) {
    MutationGitResult result;
    auto req = request;
    req.native_index_io = true;
    req.events.clear();
    Transaction transaction(req, result);
    try {
        result.artifacts.reserve(4);
        transaction.execute(true);
    } catch (const Failure &error) {
        result.error = error.error; result.system_error = error.system; result.detail = error.detail;
    } catch (...) { result.error = MutationGitError::Internal; result.detail = "事务内部异常"; }
    transaction.cleanup();
    return result;
}
MutationGitResult write_skip_index_from_tree_native(
    const std::wstring &git_dir,
    const std::wstring &work_tree,
    const std::vector<NativeTreeIndexEntry> &entries,
    bool seed_fsmonitor) {
    MutationGitResult result;
    std::wstring lock_path;
    Handle lock_handle;
    bool lock_owned = false;
    try {
        const fs::path git = normal_path(git_dir);
        const fs::path work = normal_path(work_tree);
        if (git.empty() || work.empty() || git.filename() != L".git")
            fail(MutationGitError::Binding, "write_skip_index_from_tree_native 要求有效的 .git 目录与工作树路径");
        safe_directory(git, false);
        safe_directory(work, false);
        for (const auto *name : {L"commondir", L"gitdir"})
            if (GetFileAttributesW((git / name).c_str()) != INVALID_FILE_ATTRIBUTES)
                fail(MutationGitError::Binding, "拒绝 linked/common-dir 仓库生成 skip index");

        const fs::path cfg_path = git / L"config";
        std::string cfg_id;
        const std::string cfg_bytes = read_file(cfg_path.wstring(), &cfg_id);
        native_compatible_config(cfg_bytes);

        std::vector<NativeTreeIndexEntry> sorted = entries;
        for (const auto &e : sorted) {
            if (e.path.empty() || e.path.find('\0') != std::string::npos ||
                e.path.find('\\') != std::string::npos ||
                e.path.front() == '/' || e.path.back() == '/' ||
                e.path.find("//") != std::string::npos) {
                fail(MutationGitError::IndexFormat, "非法 tree 相对路径");
            }
            if (e.mode != "100644" && e.mode != "100755" && e.mode != "120000" && e.mode != "160000")
                fail(MutationGitError::IndexFormat, "不支持的 tree 条目 mode");
            unsigned char raw20[20]{};
            if (!hex40_to_raw20(e.oid, raw20))
                fail(MutationGitError::IndexFormat, "非法 tree SHA-1");
        }
        std::sort(sorted.begin(), sorted.end(), [](const NativeTreeIndexEntry &a, const NativeTreeIndexEntry &b) {
            return std::lexicographical_compare(
                a.path.begin(), a.path.end(),
                b.path.begin(), b.path.end(),
                [](char x, char y) { return static_cast<unsigned char>(x) < static_cast<unsigned char>(y); });
        });
        for (size_t i = 1; i < sorted.size(); ++i) {
            if (sorted[i - 1].path == sorted[i].path)
                fail(MutationGitError::IndexFormat, "tree 条目存在重复路径");
        }

        NativeIndex idx;
        idx.version = 3;
        idx.entries.reserve(sorted.size());
        std::vector<uint16_t> next_ext;
        next_ext.reserve(sorted.size());
        for (const auto &e : sorted) {
            NativeEntry ne;
            ne.head.fill(0);
            uint32_t mval = 0;
            if (e.mode == "100644") mval = 0100644u;
            else if (e.mode == "100755") mval = 0100755u;
            else if (e.mode == "120000") mval = 0120000u;
            else mval = 0160000u;
            ne.head[24] = static_cast<char>((mval >> 24) & 0xffu);
            ne.head[25] = static_cast<char>((mval >> 16) & 0xffu);
            ne.head[26] = static_cast<char>((mval >> 8) & 0xffu);
            ne.head[27] = static_cast<char>(mval & 0xffu);
            unsigned char raw20[20]{};
            hex40_to_raw20(e.oid, raw20);
            std::memcpy(ne.head.data() + 40, raw20, 20);
            ne.path = e.path;
            ne.mode = e.mode;
            ne.oid = to_lower_ascii(e.oid);
            ne.stage = 0;
            ne.flags = static_cast<uint16_t>(std::min<size_t>(e.path.size(), 0xfffu));
            const bool reg = (e.mode == "100644" || e.mode == "100755" || e.mode == "120000");
            const uint16_t ext = (reg && e.skip_worktree) ? 0x4000u : 0u;
            ne.extended_flags = ext;
            ne.skip = (ext != 0);
            idx.entries.push_back(std::move(ne));
            next_ext.push_back(ext);
        }

        const std::string serialized = serialize_index_native(
            idx, next_ext, seed_fsmonitor, false, work.wstring(), git.wstring(), nullptr);

        const std::wstring live = (git / L"index").wstring();
        lock_path = live + L".lock";
        lock_handle.value = CreateFileW(lock_path.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE,
            FILE_SHARE_READ, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (lock_handle.value == INVALID_HANDLE_VALUE) {
            const DWORD code = GetLastError();
            result.artifacts.push_back({lock_path, "", "not-owned-untouched", false});
            fail(MutationGitError::Lock, "独占获取 index.lock 失败", code);
        }
        lock_owned = true;
        const std::string lock_id = identity(information(lock_handle.value));
        result.artifacts.push_back({lock_path, lock_id, "owned", true});
        write_all(lock_handle.value, serialized);
        lock_handle.close(MutationGitError::Write);

        std::string verify_lock;
        if (read_file(lock_path, &verify_lock) != serialized || verify_lock != lock_id)
            fail(MutationGitError::Lock, "写后核对 index.lock 身份/内容失败");

        {
            Handle publish_handle;
            publish_handle.value = CreateFileW(lock_path.c_str(), DELETE | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (publish_handle.value == INVALID_HANDLE_VALUE)
                fail(MutationGitError::Publish, "重开 index.lock 以发布失败", GetLastError());
            if (identity(information(publish_handle.value)) != lock_id)
                fail(MutationGitError::Lock, "发布前 index.lock 身份失配");

            struct PosixRenameInfo {
                DWORD Flags;
                HANDLE RootDirectory;
                DWORD FileNameLength;
                WCHAR FileName[1];
            };
            const DWORD name_bytes = static_cast<DWORD>(live.size() * sizeof(WCHAR));
            std::vector<BYTE> rename_buf(sizeof(PosixRenameInfo) + name_bytes, 0);
            auto *rename_info = reinterpret_cast<PosixRenameInfo *>(rename_buf.data());
            rename_info->Flags = 0x00000001u | 0x00000002u;
            rename_info->RootDirectory = nullptr;
            rename_info->FileNameLength = name_bytes;
            if (!live.empty()) std::memcpy(rename_info->FileName, live.data(), name_bytes);

            constexpr auto kFileRenameInfoEx = static_cast<FILE_INFO_BY_HANDLE_CLASS>(22);
            const BOOL posix_ok = SetFileInformationByHandle(
                publish_handle.value, kFileRenameInfoEx, rename_buf.data(), static_cast<DWORD>(rename_buf.size()));
            DWORD pub_err = posix_ok ? ERROR_SUCCESS : GetLastError();
            publish_handle.close(MutationGitError::Publish);
            if (!posix_ok) {
                if (pub_err == ERROR_INVALID_PARAMETER || pub_err == ERROR_INVALID_FUNCTION ||
                    pub_err == ERROR_NOT_SUPPORTED) {
                    if (!MoveFileExW(lock_path.c_str(), live.c_str(), MOVEFILE_REPLACE_EXISTING))
                        fail(MutationGitError::Publish, "发布 skip index 失败", GetLastError());
                } else {
                    fail(MutationGitError::Publish, "发布 skip index 失败", pub_err);
                }
            }
        }
        lock_owned = false;
        result.publication = IndexPublication::Published;
        result.stage_snapshot = stage_bytes_native(idx.entries, false);
        result.cleanup_complete = true;
    } catch (const Failure &error) {
        result.error = error.error;
        result.system_error = error.system;
        result.detail = error.detail;
        if (lock_owned) {
            if (lock_handle.value != INVALID_HANDLE_VALUE) {
                CloseHandle(lock_handle.value);
                lock_handle.value = INVALID_HANDLE_VALUE;
            }
            if (!DeleteFileW(lock_path.c_str()))
                result.cleanup_error = GetLastError();
            else
                result.cleanup_complete = true;
        }
    } catch (...) {
        result.error = MutationGitError::Internal;
        result.detail = "生成 skip index 内部异常";
        if (lock_owned) {
            if (lock_handle.value != INVALID_HANDLE_VALUE) {
                CloseHandle(lock_handle.value);
                lock_handle.value = INVALID_HANDLE_VALUE;
            }
            if (!DeleteFileW(lock_path.c_str()))
                result.cleanup_error = GetLastError();
            else
                result.cleanup_complete = true;
        }
    }
    return result;
}
} // namespace gitfs
