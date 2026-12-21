#include "plyfs_config.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#include <shlobj.h>
#elif defined(__APPLE__)
#include <sys/sysctl.h>
#include <unistd.h>
#else
#include <unistd.h>
#endif

namespace plyfs::config {
namespace {

std::string trim(std::string_view sv) {
    size_t start = 0;
    while (start < sv.size() && std::isspace(static_cast<unsigned char>(sv[start]))) {
        ++start;
    }
    size_t end = sv.size();
    while (end > start && std::isspace(static_cast<unsigned char>(sv[end - 1]))) {
        --end;
    }
    return std::string(sv.substr(start, end - start));
}

std::string to_lower_ascii(std::string_view sv) {
    std::string out(sv);
    for (char &ch : out) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return out;
}

/// 剥离行尾 # 注释（保留单/双引号字符串内部的 #）。
std::string strip_toml_comment(std::string_view line) {
    bool in_double = false;
    bool in_single = false;
    bool escaped = false;
    for (size_t i = 0; i < line.size(); ++i) {
        const char ch = line[i];
        if (in_double) {
            if (escaped) {
                escaped = false;
            } else if (ch == '\\') {
                escaped = true;
            } else if (ch == '"') {
                in_double = false;
            }
        } else if (in_single) {
            if (ch == '\'') {
                in_single = false;
            }
        } else {
            if (ch == '"') {
                in_double = true;
            } else if (ch == '\'') {
                in_single = true;
            } else if (ch == '#') {
                return std::string(line.substr(0, i));
            }
        }
    }
    return std::string(line);
}

bool parse_toml_string(const std::string &raw, std::string *out) {
    if (!out) return false;
    if (raw.size() >= 2 && raw.front() == '\'' && raw.back() == '\'') {
        // TOML literal string：不转义反斜杠，天然适合 Windows 路径
        *out = raw.substr(1, raw.size() - 2);
        return true;
    }
    if (raw.size() >= 2 && raw.front() == '"' && raw.back() == '"') {
        std::string res;
        res.reserve(raw.size() - 2);
        for (size_t i = 1; i + 1 < raw.size(); ++i) {
            const char ch = raw[i];
            if (ch == '\\' && i + 2 < raw.size()) {
                const char next = raw[++i];
                switch (next) {
                case '\\': res.push_back('\\'); break;
                case '"':  res.push_back('"'); break;
                case 'n':  res.push_back('\n'); break;
                case 'r':  res.push_back('\r'); break;
                case 't':  res.push_back('\t'); break;
                default:
                    // 容错：用户手写未双写的 Windows 路径如 "D:\Cache" 时保留原反斜杠
                    res.push_back('\\');
                    res.push_back(next);
                    break;
                }
            } else {
                res.push_back(ch);
            }
        }
        *out = std::move(res);
        return true;
    }
    *out = raw;
    return true;
}

bool parse_u64_strict(const std::string &raw, uint64_t *out) {
    if (!out || raw.empty()) return false;
    std::string cleaned;
    cleaned.reserve(raw.size());
    for (char ch : raw) {
        if (ch == '_') continue; // TOML 允许数字下划线分隔符
        cleaned.push_back(ch);
    }
    if (cleaned.empty()) return false;
    uint64_t val = 0;
    for (char ch : cleaned) {
        if (ch < '0' || ch > '9') return false;
        const uint64_t digit = static_cast<uint64_t>(ch - '0');
        if (val > (UINT64_MAX - digit) / 10ULL) return false;
        val = val * 10ULL + digit;
    }
    *out = val;
    return true;
}

std::string normalize_key(const std::string &section, const std::string &key) {
    const std::string sec = to_lower_ascii(section);
    const std::string k = to_lower_ascii(key);
    if (sec.empty()) return k;
    if (sec == "memory") {
        if (k == "profile" || k == "memory_profile") return "memory_profile";
        if (k == "idle_ttl_sec") return "idle_ttl_sec";
        if (k == "dwarfs_block_cache_mb" || k == "block_cache_mb") return "dwarfs_block_cache_mb";
        if (k == "dwarfs_data_cache_mb" || k == "data_cache_mb") return "dwarfs_data_cache_mb";
        if (k == "dwarfs_small_file_max_kb" || k == "small_file_max_kb") return "dwarfs_small_file_max_kb";
        if (k == "dwarfs_workers" || k == "workers") return "dwarfs_workers";
        if (k == "dwarfs_alloc_mode" || k == "alloc_mode") return "dwarfs_alloc_mode";
        if (k == "dir_cache_max_entries") return "dir_cache_max_entries";
        if (k == "neg_cache_max_entries") return "neg_cache_max_entries";
    } else if (sec == "mount") {
        if (k == "default_frontend" || k == "frontend") return "default_frontend";
        if (k == "allow_unsigned_driver_dll") return "allow_unsigned_driver_dll";
    } else if (sec == "security") {
        if (k == "allow_unsigned_driver_dll") return "allow_unsigned_driver_dll";
    } else if (sec == "cache") {
        if (k == "disk_cache_dir" || k == "dir") return "disk_cache_dir";
        if (k == "disk_cache_budget_mb" || k == "budget_mb") return "disk_cache_budget_mb";
    } else if (sec == "update") {
        if (k == "mode" || k == "update_mode") return "update_mode";
        if (k == "channel" || k == "update_channel") return "update_channel";
        if (k == "check_interval_hours" || k == "update_check_interval_hours") return "update_check_interval_hours";
        if (k == "auto_driver" || k == "update_auto_driver") return "update_auto_driver";
    }
    return sec + "." + k;
}

bool is_valid_frontend(const std::string &s) {
    if (s == "auto" || s == "projfs" || s == "winfsp" || s == "dokan") {
        return true;
    }
    // 兼容中性的外部前端插件名（ASCII 小写字母开头，仅含 [a-z0-9_-]，长度 <= 48）
    if (s.empty() || s.size() > 48) return false;
    if (!(s[0] >= 'a' && s[0] <= 'z')) return false;
    for (char ch : s) {
        if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
              ch == '-' || ch == '_')) {
            return false;
        }
    }
    return true;
}

void push_warning(std::vector<std::string> *warnings, const std::string &msg) {
    if (warnings) warnings->push_back(msg);
}

#ifdef _WIN32
std::string wide_to_utf8(const std::wstring &ws) {
    if (ws.empty()) return {};
    const int needed = WideCharToMultiByte(
        CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
        nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    const int written = WideCharToMultiByte(
        CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
        out.data(), needed, nullptr, nullptr);
    if (written != needed) return {};
    return out;
}

std::wstring utf8_to_wide(const std::string &s) {
    if (s.empty()) return {};
    const int needed = MultiByteToWideChar(
        CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    const int written = MultiByteToWideChar(
        CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), needed);
    if (written != needed) return {};
    return out;
}

bool get_env_utf8(const char *name, std::string *out, bool *is_present = nullptr) {
    const std::wstring wname = utf8_to_wide(name);
    std::vector<wchar_t> buf(32768, L'\0');
    SetLastError(ERROR_SUCCESS);
    const DWORD len = GetEnvironmentVariableW(
        wname.c_str(), buf.data(), static_cast<DWORD>(buf.size()));
    const DWORD err = GetLastError();
    const bool present = (len > 0) || (err == ERROR_SUCCESS);
    if (is_present) *is_present = present;
    if (!present) return false;
    if (len == 0 || len >= buf.size()) {
        if (out) out->clear();
        return true;
    }
    if (out) *out = wide_to_utf8(std::wstring(buf.data(), len));
    return true;
}

void set_env_if_absent(const char *name, const std::string &value) {
    bool present = false;
    get_env_utf8(name, nullptr, &present);
    if (present) return;
    const std::wstring wname = utf8_to_wide(name);
    const std::wstring wval = utf8_to_wide(value);
    SetEnvironmentVariableW(wname.c_str(), wval.c_str());
}

std::string known_folder_utf8(REFKNOWNFOLDERID id) {
    PWSTR known = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(id, 0, nullptr, &known)) && known != nullptr) {
        std::wstring ws(known);
        CoTaskMemFree(known);
        return wide_to_utf8(ws);
    }
    return {};
}

bool read_file_utf8(const std::string &path, std::string *out) {
    if (!out || path.empty()) return false;
    const std::wstring wpath = utf8_to_wide(path);
    HANDLE h = CreateFileW(wpath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > (1024LL * 1024LL)) {
        CloseHandle(h);
        return false;
    }
    std::string content(static_cast<size_t>(sz.QuadPart), '\0');
    size_t total = 0;
    while (total < content.size()) {
        DWORD chunk = 0;
        const DWORD to_read = static_cast<DWORD>(
            std::min<size_t>(content.size() - total, 65536));
        if (!ReadFile(h, content.data() + total, to_read, &chunk, nullptr) || chunk == 0) {
            CloseHandle(h);
            return false;
        }
        total += chunk;
    }
    CloseHandle(h);
    *out = std::move(content);
    return true;
}
#else
bool get_env_utf8(const char *name, std::string *out, bool *is_present = nullptr) {
    const char *v = std::getenv(name);
    if (is_present) *is_present = (v != nullptr);
    if (!v) return false;
    if (out) *out = v;
    return true;
}

void set_env_if_absent(const char *name, const std::string &value) {
    if (std::getenv(name) != nullptr) return;
    setenv(name, value.c_str(), 0);
}

bool read_file_utf8(const std::string &path, std::string *out) {
    if (!out || path.empty()) return false;
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    *out = oss.str();
    return true;
}
#endif

uint64_t detect_host_ram_mb() noexcept {
#ifdef _WIN32
    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms) && ms.ullTotalPhys > 0) {
        return static_cast<uint64_t>(ms.ullTotalPhys >> 20);
    }
    return 8192ULL;
#elif defined(__APPLE__)
    uint64_t mem_bytes = 0;
    size_t len = sizeof(mem_bytes);
    if (sysctlbyname("hw.memsize", &mem_bytes, &len, nullptr, 0) == 0 && mem_bytes > 0) {
        return mem_bytes >> 20;
    }
    return 8192ULL;
#else
    const long pages = sysconf(_SC_PHYS_PAGES);
    const long page_sz = sysconf(_SC_PAGE_SIZE);
    if (pages > 0 && page_sz > 0) {
        return (static_cast<uint64_t>(pages) * static_cast<uint64_t>(page_sz)) >> 20;
    }
    return 8192ULL;
#endif
}

} // namespace

size_t recommended_balanced_block_cache_mb() {
    const uint64_t ram_mb = detect_host_ram_mb();
    // 均衡档目标约为物理内存的 1/16，按 64 MiB 四舍五入并夹紧在 [256, 2048] MiB：
    //   8 GB -> 512 MiB, 16 GB -> 1024 MiB, 32+ GB -> 2048 MiB
    const uint64_t aligned = (((ram_mb / 16ULL) + 32ULL) / 64ULL) * 64ULL;
    return static_cast<size_t>(std::clamp<uint64_t>(aligned, 256ULL, 2048ULL));
}

size_t recommended_performance_block_cache_mb() {
    const uint64_t ram_mb = detect_host_ram_mb();
    // 性能档目标约为物理内存的 1/8，按 64 MiB 四舍五入并夹紧在 [1024, 4096] MiB：
    //   <=8 GB -> 1024 MiB, 16 GB -> 2048 MiB, 32+ GB -> 4096 MiB
    const uint64_t aligned = (((ram_mb / 8ULL) + 32ULL) / 64ULL) * 64ULL;
    return static_cast<size_t>(std::clamp<uint64_t>(aligned, 1024ULL, 4096ULL));
}

void apply_memory_profile_defaults(MemoryProfile profile, PlyfsConfig *cfg) {
    if (!cfg) return;
    cfg->memory_profile = profile;
    switch (profile) {
    case MemoryProfile::Low:
        cfg->idle_ttl_sec = 60;
        cfg->dwarfs_block_cache_mb = 256;
        cfg->dwarfs_winfsp_default_data_cache_mb = 64;
        cfg->dwarfs_small_file_max_kb = 128;
        cfg->dir_cache_max_entries = 32768;
        cfg->neg_cache_max_entries = 8192;
        break;
    case MemoryProfile::Performance:
        cfg->idle_ttl_sec = 300;
        cfg->dwarfs_block_cache_mb = recommended_performance_block_cache_mb();
        cfg->dwarfs_winfsp_default_data_cache_mb = 384;
        cfg->dwarfs_small_file_max_kb = 512;
        cfg->dir_cache_max_entries = 131072;
        cfg->neg_cache_max_entries = 32768;
        break;
    case MemoryProfile::Balanced:
    default:
        cfg->idle_ttl_sec = 180;
        cfg->dwarfs_block_cache_mb = recommended_balanced_block_cache_mb();
        cfg->dwarfs_winfsp_default_data_cache_mb = 256;
        cfg->dwarfs_small_file_max_kb = 256;
        cfg->dir_cache_max_entries = 65536;
        cfg->neg_cache_max_entries = 16384;
        break;
    }
    if (!cfg->has_explicit_dwarfs_data_cache_mb) {
        cfg->dwarfs_data_cache_mb = cfg->dwarfs_winfsp_default_data_cache_mb;
    }
}

bool parse_memory_profile(const std::string &text, MemoryProfile *out) {
    if (!out) return false;
    const std::string low = to_lower_ascii(trim(text));
    if (low == "low" || low == "eco" || low == "minimal") {
        *out = MemoryProfile::Low;
        return true;
    }
    if (low == "balanced" || low == "default" || low == "normal") {
        *out = MemoryProfile::Balanced;
        return true;
    }
    if (low == "performance" || low == "perf" || low == "fast" || low == "high") {
        *out = MemoryProfile::Performance;
        return true;
    }
    return false;
}

const char *memory_profile_name(MemoryProfile profile) {
    switch (profile) {
    case MemoryProfile::Low: return "low";
    case MemoryProfile::Performance: return "performance";
    case MemoryProfile::Balanced:
    default: return "balanced";
    }
}

bool parse_dwarfs_alloc_mode(const std::string &text, DwarfsAllocMode *out) {
    if (!out) return false;
    const std::string low = to_lower_ascii(trim(text));
    if (low == "mmap" || low == "virtual") {
        *out = DwarfsAllocMode::Mmap;
        return true;
    }
    if (low == "malloc" || low == "heap") {
        *out = DwarfsAllocMode::Malloc;
        return true;
    }
    return false;
}

const char *dwarfs_alloc_mode_name(DwarfsAllocMode mode) {
    switch (mode) {
    case DwarfsAllocMode::Malloc: return "malloc";
    case DwarfsAllocMode::Mmap:
    default: return "mmap";
    }
}

void parse_config_toml_into(const std::string &toml_text,
                            PlyfsConfig *cfg,
                            std::vector<std::string> *warnings) {
    if (!cfg) return;

    // 第一遍先记录键值对（保持出现顺序），但保证同一文件内 memory_profile 先于单项数值生效
    struct Entry {
        size_t line_no;
        std::string key;
        std::string raw_val;
    };
    std::vector<Entry> entries;
    std::string current_section;

    // 兼容 UTF-8 BOM
    size_t start_offset = 0;
    if (toml_text.size() >= 3 &&
        static_cast<unsigned char>(toml_text[0]) == 0xEF &&
        static_cast<unsigned char>(toml_text[1]) == 0xBB &&
        static_cast<unsigned char>(toml_text[2]) == 0xBF) {
        start_offset = 3;
    }

    std::istringstream iss(toml_text.substr(start_offset));
    std::string line;
    size_t line_no = 0;
    while (std::getline(iss, line)) {
        ++line_no;
        std::string clean = trim(strip_toml_comment(line));
        if (clean.empty()) continue;

        if (clean.front() == '[') {
            if (clean.back() == ']' && clean.size() >= 2) {
                current_section = trim(clean.substr(1, clean.size() - 2));
            } else {
                push_warning(warnings, "line " + std::to_string(line_no) + ": malformed section header");
            }
            continue;
        }

        const size_t eq = clean.find('=');
        if (eq == std::string::npos) {
            push_warning(warnings, "line " + std::to_string(line_no) + ": expected key = value");
            continue;
        }
        const std::string k = trim(clean.substr(0, eq));
        const std::string v = trim(clean.substr(eq + 1));
        if (k.empty() || v.empty()) {
            push_warning(warnings, "line " + std::to_string(line_no) + ": empty key or value");
            continue;
        }
        entries.push_back(Entry{line_no, normalize_key(current_section, k), v});
    }

    // 先应用 memory_profile，使同文件内后续显式字段可覆盖档位默认值
    for (const auto &e : entries) {
        if (e.key != "memory_profile") continue;
        std::string val;
        parse_toml_string(e.raw_val, &val);
        MemoryProfile profile{};
        if (parse_memory_profile(val, &profile)) {
            apply_memory_profile_defaults(profile, cfg);
        } else {
            push_warning(warnings, "line " + std::to_string(e.line_no) +
                                       ": invalid memory_profile '" + val + "'");
        }
    }

    for (const auto &e : entries) {
        if (e.key == "memory_profile") continue;

        if (e.key == "idle_ttl_sec") {
            uint64_t n = 0;
            if (parse_u64_strict(e.raw_val, &n) && n <= 86400ULL) {
                cfg->idle_ttl_sec = n;
            } else {
                push_warning(warnings, "line " + std::to_string(e.line_no) + ": invalid idle_ttl_sec");
            }
        } else if (e.key == "dwarfs_block_cache_mb") {
            uint64_t n = 0;
            if (parse_u64_strict(e.raw_val, &n) && n >= 16ULL && n <= 8192ULL) {
                cfg->dwarfs_block_cache_mb = static_cast<size_t>(n);
            } else {
                push_warning(warnings, "line " + std::to_string(e.line_no) +
                                           ": dwarfs_block_cache_mb out of range [16, 8192]");
            }
        } else if (e.key == "dwarfs_data_cache_mb") {
            uint64_t n = 0;
            if (parse_u64_strict(e.raw_val, &n) && n <= 2048ULL) {
                cfg->has_explicit_dwarfs_data_cache_mb = true;
                cfg->dwarfs_data_cache_mb = static_cast<size_t>(n);
            } else {
                push_warning(warnings, "line " + std::to_string(e.line_no) +
                                           ": dwarfs_data_cache_mb out of range [0, 2048]");
            }
        } else if (e.key == "dwarfs_small_file_max_kb") {
            uint64_t n = 0;
            if (parse_u64_strict(e.raw_val, &n) && n <= 32768ULL) {
                cfg->dwarfs_small_file_max_kb = static_cast<size_t>(n);
            } else {
                push_warning(warnings, "line " + std::to_string(e.line_no) +
                                           ": dwarfs_small_file_max_kb out of range [0, 32768]");
            }
        } else if (e.key == "dwarfs_workers") {
            uint64_t n = 0;
            if (parse_u64_strict(e.raw_val, &n) && n <= 16ULL) {
                cfg->dwarfs_workers = static_cast<uint32_t>(n);
            } else {
                push_warning(warnings, "line " + std::to_string(e.line_no) +
                                           ": dwarfs_workers out of range [0, 16]");
            }
        } else if (e.key == "dwarfs_alloc_mode") {
            std::string val;
            parse_toml_string(e.raw_val, &val);
            DwarfsAllocMode mode{};
            if (parse_dwarfs_alloc_mode(val, &mode)) {
                cfg->dwarfs_alloc_mode = mode;
            } else {
                push_warning(warnings, "line " + std::to_string(e.line_no) +
                                           ": invalid dwarfs_alloc_mode '" + val + "'");
            }
        } else if (e.key == "dir_cache_max_entries") {
            uint64_t n = 0;
            if (parse_u64_strict(e.raw_val, &n) && n >= 1024ULL && n <= 2000000ULL) {
                cfg->dir_cache_max_entries = static_cast<size_t>(n);
            } else {
                push_warning(warnings, "line " + std::to_string(e.line_no) +
                                           ": dir_cache_max_entries out of range [1024, 2000000]");
            }
        } else if (e.key == "neg_cache_max_entries") {
            uint64_t n = 0;
            if (parse_u64_strict(e.raw_val, &n) && n >= 256ULL && n <= 500000ULL) {
                cfg->neg_cache_max_entries = static_cast<size_t>(n);
            } else {
                push_warning(warnings, "line " + std::to_string(e.line_no) +
                                           ": neg_cache_max_entries out of range [256, 500000]");
            }
        } else if (e.key == "default_frontend") {
            std::string val;
            parse_toml_string(e.raw_val, &val);
            val = to_lower_ascii(trim(val));
            if (is_valid_frontend(val)) {
                cfg->default_frontend = val;
            } else {
                push_warning(warnings, "line " + std::to_string(e.line_no) +
                                           ": invalid default_frontend '" + val + "'");
            }
        } else if (e.key == "allow_unsigned_driver_dll") {
            const std::string val = to_lower_ascii(trim(e.raw_val));
            if (val == "true" || val == "1" || val == "yes") {
                cfg->allow_unsigned_driver_dll = true;
            } else if (val == "false" || val == "0" || val == "no") {
                cfg->allow_unsigned_driver_dll = false;
            } else {
                push_warning(warnings, "line " + std::to_string(e.line_no) +
                                           ": invalid allow_unsigned_driver_dll '" + val + "'");
            }
        } else if (e.key == "disk_cache_dir") {
            std::string val;
            parse_toml_string(e.raw_val, &val);
            cfg->disk_cache_dir = trim(val);
        } else if (e.key == "disk_cache_budget_mb") {
            uint64_t n = 0;
            if (parse_u64_strict(e.raw_val, &n) && n <= 1048576ULL) {
                cfg->has_disk_cache_budget_mb = true;
                cfg->disk_cache_budget_mb = n;
            } else {
                push_warning(warnings, "line " + std::to_string(e.line_no) +
                                           ": invalid disk_cache_budget_mb");
            }
        } else if (e.key == "update_mode") {
            std::string val;
            parse_toml_string(e.raw_val, &val);
            val = to_lower_ascii(trim(val));
            if (val == "notify" || val == "auto" || val == "off") {
                cfg->update_mode = val;
            } else {
                push_warning(warnings, "line " + std::to_string(e.line_no) +
                                           ": invalid update_mode '" + val + "'");
            }
        } else if (e.key == "update_channel") {
            std::string val;
            parse_toml_string(e.raw_val, &val);
            val = to_lower_ascii(trim(val));
            if (val == "stable" || val == "beta") {
                cfg->update_channel = val;
            } else {
                push_warning(warnings, "line " + std::to_string(e.line_no) +
                                           ": invalid update_channel '" + val + "'");
            }
        } else if (e.key == "update_check_interval_hours") {
            uint64_t n = 0;
            if (parse_u64_strict(e.raw_val, &n) && n >= 1ULL && n <= 720ULL) {
                cfg->update_check_interval_hours = static_cast<uint32_t>(n);
            } else {
                push_warning(warnings, "line " + std::to_string(e.line_no) +
                                           ": update_check_interval_hours out of range [1, 720]");
            }
        } else if (e.key == "update_auto_driver") {
            const std::string val = to_lower_ascii(trim(e.raw_val));
            if (val == "true" || val == "1" || val == "yes") {
                cfg->update_auto_driver = true;
            } else if (val == "false" || val == "0" || val == "no") {
                cfg->update_auto_driver = false;
            } else {
                push_warning(warnings, "line " + std::to_string(e.line_no) +
                                           ": invalid update_auto_driver '" + val + "'");
            }
        } else {
            push_warning(warnings, "line " + std::to_string(e.line_no) +
                                       ": unknown key '" + e.key + "'");
        }
    }
}

std::string serialize_config_toml(const PlyfsConfig &cfg) {
    std::ostringstream oss;
    oss << "# PlyFS Configuration (config.toml)\n\n"
        << "[memory]\n"
        << "profile = \"" << memory_profile_name(cfg.memory_profile) << "\"\n"
        << "idle_ttl_sec = " << cfg.idle_ttl_sec << "\n"
        << "dwarfs_block_cache_mb = " << cfg.dwarfs_block_cache_mb << "\n";
    if (cfg.has_explicit_dwarfs_data_cache_mb) {
        oss << "dwarfs_data_cache_mb = " << cfg.dwarfs_data_cache_mb << "\n";
    }
    oss << "dwarfs_small_file_max_kb = " << cfg.dwarfs_small_file_max_kb << "\n";
    if (cfg.dwarfs_workers > 0) {
        oss << "dwarfs_workers = " << cfg.dwarfs_workers << "\n";
    }
    oss << "dwarfs_alloc_mode = \"" << dwarfs_alloc_mode_name(cfg.dwarfs_alloc_mode) << "\"\n"
        << "dir_cache_max_entries = " << cfg.dir_cache_max_entries << "\n"
        << "neg_cache_max_entries = " << cfg.neg_cache_max_entries << "\n\n"
        << "[mount]\n"
        << "default_frontend = \"" << cfg.default_frontend << "\"\n\n"
        << "[cache]\n";
    if (!cfg.disk_cache_dir.empty()) {
        oss << "disk_cache_dir = '" << cfg.disk_cache_dir << "'\n";
    }
    if (cfg.has_disk_cache_budget_mb) {
        oss << "disk_cache_budget_mb = " << cfg.disk_cache_budget_mb << "\n";
    }
    oss << "\n[update]\n"
        << "mode = \"" << cfg.update_mode << "\"\n"
        << "channel = \"" << cfg.update_channel << "\"\n"
        << "check_interval_hours = " << cfg.update_check_interval_hours << "\n"
        << "auto_driver = " << (cfg.update_auto_driver ? "true" : "false") << "\n";
    if (cfg.allow_unsigned_driver_dll) {
        oss << "\n[security]\n"
            << "allow_unsigned_driver_dll = true\n";
    }
    return oss.str();
}

bool get_config_key_string(const PlyfsConfig &cfg,
                           const std::string &key,
                           std::string *out) {
    if (!out) return false;
    std::string k = to_lower_ascii(trim(key));
    const size_t dot = k.find('.');
    if (dot != std::string::npos) {
        k = normalize_key(k.substr(0, dot), k.substr(dot + 1));
    }
    if (k == "profile" || k == "memory_profile") {
        *out = memory_profile_name(cfg.memory_profile);
        return true;
    }
    if (k == "idle_ttl_sec") {
        *out = std::to_string(cfg.idle_ttl_sec);
        return true;
    }
    if (k == "dwarfs_block_cache_mb" || k == "block_cache_mb") {
        *out = std::to_string(cfg.dwarfs_block_cache_mb);
        return true;
    }
    if (k == "dwarfs_data_cache_mb" || k == "data_cache_mb") {
        *out = cfg.has_explicit_dwarfs_data_cache_mb
                   ? std::to_string(cfg.dwarfs_data_cache_mb)
                   : std::to_string(cfg.dwarfs_winfsp_default_data_cache_mb);
        return true;
    }
    if (k == "dwarfs_small_file_max_kb" || k == "small_file_max_kb") {
        *out = std::to_string(cfg.dwarfs_small_file_max_kb);
        return true;
    }
    if (k == "dwarfs_workers" || k == "workers") {
        *out = std::to_string(cfg.dwarfs_workers);
        return true;
    }
    if (k == "dwarfs_alloc_mode" || k == "alloc_mode") {
        *out = dwarfs_alloc_mode_name(cfg.dwarfs_alloc_mode);
        return true;
    }
    if (k == "dir_cache_max_entries") {
        *out = std::to_string(cfg.dir_cache_max_entries);
        return true;
    }
    if (k == "neg_cache_max_entries") {
        *out = std::to_string(cfg.neg_cache_max_entries);
        return true;
    }
    if (k == "default_frontend" || k == "frontend") {
        *out = cfg.default_frontend;
        return true;
    }
    if (k == "disk_cache_dir" || k == "dir") {
        *out = cfg.disk_cache_dir;
        return true;
    }
    if (k == "disk_cache_budget_mb" || k == "budget_mb") {
        *out = cfg.has_disk_cache_budget_mb ? std::to_string(cfg.disk_cache_budget_mb) : "";
        return true;
    }
    if (k == "allow_unsigned_driver_dll") {
        *out = cfg.allow_unsigned_driver_dll ? "true" : "false";
        return true;
    }
    if (k == "update_mode") {
        *out = cfg.update_mode;
        return true;
    }
    if (k == "update_channel") {
        *out = cfg.update_channel;
        return true;
    }
    if (k == "update_check_interval_hours") {
        *out = std::to_string(cfg.update_check_interval_hours);
        return true;
    }
    if (k == "update_auto_driver") {
        *out = cfg.update_auto_driver ? "true" : "false";
        return true;
    }
    return false;
}

bool set_config_key_value(const std::string &key,
                          const std::string &value,
                          PlyfsConfig *cfg,
                          bool allow_system_only_keys,
                          std::string *error) {
    if (!cfg) return false;
    if (error) error->clear();
    std::string k = to_lower_ascii(trim(key));
    const size_t dot = k.find('.');
    if (dot != std::string::npos) {
        k = normalize_key(k.substr(0, dot), k.substr(dot + 1));
    }
    const std::string v = trim(value);
    const std::string vlow = to_lower_ascii(v);

    if (k == "profile" || k == "memory_profile") {
        MemoryProfile prof{};
        if (!parse_memory_profile(vlow, &prof)) {
            if (error) *error = "invalid memory_profile (expected: low | balanced | performance)";
            return false;
        }
        apply_memory_profile_defaults(prof, cfg);
        return true;
    }
    if (k == "idle_ttl_sec") {
        uint64_t n = 0;
        if (!parse_u64_strict(v, &n) || n > 86400ULL) {
            if (error) *error = "idle_ttl_sec out of range [0, 86400]";
            return false;
        }
        cfg->idle_ttl_sec = n;
        return true;
    }
    if (k == "dwarfs_block_cache_mb" || k == "block_cache_mb") {
        uint64_t n = 0;
        if (!parse_u64_strict(v, &n) || n < 16ULL || n > 4096ULL) {
            if (error) *error = "dwarfs_block_cache_mb out of range [16, 4096]";
            return false;
        }
        cfg->dwarfs_block_cache_mb = static_cast<size_t>(n);
        return true;
    }
    if (k == "dwarfs_data_cache_mb" || k == "data_cache_mb") {
        uint64_t n = 0;
        if (!parse_u64_strict(v, &n) || n > 2048ULL) {
            if (error) *error = "dwarfs_data_cache_mb out of range [0, 2048]";
            return false;
        }
        cfg->has_explicit_dwarfs_data_cache_mb = true;
        cfg->dwarfs_data_cache_mb = static_cast<size_t>(n);
        return true;
    }
    if (k == "dwarfs_small_file_max_kb" || k == "small_file_max_kb") {
        uint64_t n = 0;
        if (!parse_u64_strict(v, &n) || n > 32768ULL) {
            if (error) *error = "dwarfs_small_file_max_kb out of range [0, 32768]";
            return false;
        }
        cfg->dwarfs_small_file_max_kb = static_cast<size_t>(n);
        return true;
    }
    if (k == "dwarfs_workers" || k == "workers") {
        uint64_t n = 0;
        if (!parse_u64_strict(v, &n) || n > 16ULL) {
            if (error) *error = "dwarfs_workers out of range [0, 16]";
            return false;
        }
        cfg->dwarfs_workers = static_cast<uint32_t>(n);
        return true;
    }
    if (k == "dwarfs_alloc_mode" || k == "alloc_mode") {
        DwarfsAllocMode mode{};
        if (!parse_dwarfs_alloc_mode(vlow, &mode)) {
            if (error) *error = "invalid dwarfs_alloc_mode (expected: mmap | malloc)";
            return false;
        }
        cfg->dwarfs_alloc_mode = mode;
        return true;
    }
    if (k == "dir_cache_max_entries") {
        uint64_t n = 0;
        if (!parse_u64_strict(v, &n) || n < 1024ULL || n > 2000000ULL) {
            if (error) *error = "dir_cache_max_entries out of range [1024, 2000000]";
            return false;
        }
        cfg->dir_cache_max_entries = static_cast<size_t>(n);
        return true;
    }
    if (k == "neg_cache_max_entries") {
        uint64_t n = 0;
        if (!parse_u64_strict(v, &n) || n < 256ULL || n > 500000ULL) {
            if (error) *error = "neg_cache_max_entries out of range [256, 500000]";
            return false;
        }
        cfg->neg_cache_max_entries = static_cast<size_t>(n);
        return true;
    }
    if (k == "default_frontend" || k == "frontend") {
        if (!is_valid_frontend(vlow)) {
            if (error) *error = "invalid default_frontend (expected: auto | winfsp | dokan | projfs | <plugin>)";
            return false;
        }
        cfg->default_frontend = vlow;
        return true;
    }
    if (k == "disk_cache_dir" || k == "dir") {
        cfg->disk_cache_dir = v;
        return true;
    }
    if (k == "disk_cache_budget_mb" || k == "budget_mb") {
        if (v.empty() || vlow == "default" || vlow == "unset") {
            cfg->has_disk_cache_budget_mb = false;
            return true;
        }
        uint64_t n = 0;
        if (!parse_u64_strict(v, &n) || n > 1048576ULL) {
            if (error) *error = "disk_cache_budget_mb out of range [0, 1048576]";
            return false;
        }
        cfg->has_disk_cache_budget_mb = true;
        cfg->disk_cache_budget_mb = n;
        return true;
    }
    if (k == "allow_unsigned_driver_dll") {
        if (!allow_system_only_keys) {
            if (error) {
                *error = "allow_unsigned_driver_dll is system-config only; pass --system as Administrator";
            }
            return false;
        }
        if (vlow == "true" || vlow == "1" || vlow == "yes") {
            cfg->allow_unsigned_driver_dll = true;
            return true;
        }
        if (vlow == "false" || vlow == "0" || vlow == "no") {
            cfg->allow_unsigned_driver_dll = false;
            return true;
        }
        if (error) *error = "invalid boolean for allow_unsigned_driver_dll (expected: true | false)";
        return false;
    }
    if (k == "update_mode") {
        if (vlow != "notify" && vlow != "auto" && vlow != "off") {
            if (error) *error = "invalid update_mode (expected: notify | auto | off)";
            return false;
        }
        cfg->update_mode = vlow;
        return true;
    }
    if (k == "update_channel") {
        if (vlow != "stable" && vlow != "beta") {
            if (error) *error = "invalid update_channel (expected: stable | beta)";
            return false;
        }
        cfg->update_channel = vlow;
        return true;
    }
    if (k == "update_check_interval_hours") {
        uint64_t n = 0;
        if (!parse_u64_strict(v, &n) || n < 1ULL || n > 720ULL) {
            if (error) *error = "update_check_interval_hours out of range [1, 720]";
            return false;
        }
        cfg->update_check_interval_hours = static_cast<uint32_t>(n);
        return true;
    }
    if (k == "update_auto_driver") {
        if (vlow == "true" || vlow == "1" || vlow == "yes") {
            cfg->update_auto_driver = true;
            return true;
        }
        if (vlow == "false" || vlow == "0" || vlow == "no") {
            cfg->update_auto_driver = false;
            return true;
        }
        if (error) *error = "invalid boolean for update_auto_driver (expected: true | false)";
        return false;
    }
    if (error) *error = "unknown config key '" + key + "'";
    return false;
}

bool save_config_file(const std::string &path,
                      const PlyfsConfig &cfg,
                      std::string *error) {
    if (error) error->clear();
    if (path.empty()) {
        if (error) *error = "empty config path";
        return false;
    }
    const std::string text = serialize_config_toml(cfg);
#ifdef _WIN32
    const std::wstring wpath = utf8_to_wide(path);
    if (wpath.empty()) {
        if (error) *error = "invalid utf-8 config path";
        return false;
    }
    // Create parent directories
    for (size_t pos = 0; pos < wpath.size(); ++pos) {
        if (wpath[pos] == L'\\' || wpath[pos] == L'/') {
            if (pos <= 2 && wpath.size() >= 2 && wpath[1] == L':') continue;
            std::wstring sub = wpath.substr(0, pos);
            if (!sub.empty()) {
                CreateDirectoryW(sub.c_str(), nullptr);
            }
        }
    }
    const std::wstring tmp_path =
        wpath + L".tmp." + std::to_wstring(GetCurrentProcessId());
    HANDLE h = CreateFileW(
        tmp_path.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD gle = GetLastError();
        if (error) *error = "cannot write config file (win32 error " + std::to_string(gle) + ")";
        return false;
    }
    DWORD written = 0;
    const BOOL wok = WriteFile(
        h, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
    FlushFileBuffers(h);
    CloseHandle(h);
    if (!wok || written != text.size()) {
        DeleteFileW(tmp_path.c_str());
        if (error) *error = "failed to write full config payload";
        return false;
    }
    if (!MoveFileExW(tmp_path.c_str(), wpath.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        const DWORD gle = GetLastError();
        DeleteFileW(tmp_path.c_str());
        if (error) *error = "failed to replace config file (win32 error " + std::to_string(gle) + ")";
        return false;
    }
    // 系统配置文件（如 C:\ProgramData\PlyFS\config.toml）需要确保普通用户与
    // LocalService 可只读访问（父目录仅授予非继承穿透权限，子目录 logs/service 仍受保护）。
    const std::string sys_path = resolve_system_config_path();
    if (!sys_path.empty() && to_lower_ascii(path) == to_lower_ascii(sys_path)) {
        BYTE sys_sid[SECURITY_MAX_SID_SIZE]{};
        BYTE adm_sid[SECURITY_MAX_SID_SIZE]{};
        BYTE ls_sid[SECURITY_MAX_SID_SIZE]{};
        BYTE usr_sid[SECURITY_MAX_SID_SIZE]{};
        DWORD sys_sz = sizeof(sys_sid), adm_sz = sizeof(adm_sid),
              ls_sz = sizeof(ls_sid), usr_sz = sizeof(usr_sid);
        if (CreateWellKnownSid(WinLocalSystemSid, nullptr, sys_sid, &sys_sz) &&
            CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adm_sid, &adm_sz) &&
            CreateWellKnownSid(WinLocalServiceSid, nullptr, ls_sid, &ls_sz) &&
            CreateWellKnownSid(WinBuiltinUsersSid, nullptr, usr_sid, &usr_sz)) {
            // 1) 父目录合并非继承穿透权限（保留既有 SYSTEM/Admin/Service ACE）
            const size_t slash = wpath.find_last_of(L"\\/");
            if (slash != std::wstring::npos && slash > 2) {
                std::wstring parent_dir = wpath.substr(0, slash);
                PACL old_dacl = nullptr;
                PSECURITY_DESCRIPTOR sd = nullptr;
                if (GetNamedSecurityInfoW(parent_dir.c_str(), SE_FILE_OBJECT,
                                          DACL_SECURITY_INFORMATION,
                                          nullptr, nullptr, &old_dacl, nullptr, &sd) == ERROR_SUCCESS) {
                    EXPLICIT_ACCESSW dir_ea[2]{};
                    dir_ea[0].grfAccessPermissions = FILE_TRAVERSE | FILE_READ_ATTRIBUTES;
                    dir_ea[0].grfAccessMode = GRANT_ACCESS;
                    dir_ea[0].grfInheritance = NO_INHERITANCE;
                    dir_ea[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
                    dir_ea[0].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
                    dir_ea[0].Trustee.ptstrName = reinterpret_cast<LPWSTR>(usr_sid);

                    dir_ea[1].grfAccessPermissions = FILE_TRAVERSE | FILE_READ_ATTRIBUTES;
                    dir_ea[1].grfAccessMode = GRANT_ACCESS;
                    dir_ea[1].grfInheritance = NO_INHERITANCE;
                    dir_ea[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
                    dir_ea[1].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
                    dir_ea[1].Trustee.ptstrName = reinterpret_cast<LPWSTR>(ls_sid);

                    PACL new_dir_dacl = nullptr;
                    if (SetEntriesInAclW(2, dir_ea, old_dacl, &new_dir_dacl) == ERROR_SUCCESS &&
                        new_dir_dacl != nullptr) {
                        (void)SetNamedSecurityInfoW(
                            parent_dir.data(), SE_FILE_OBJECT,
                            DACL_SECURITY_INFORMATION,
                            nullptr, nullptr, new_dir_dacl, nullptr);
                        LocalFree(new_dir_dacl);
                    }
                    if (sd) LocalFree(sd);
                }
            }
            // 2) config.toml 本体设为 SYSTEM/Admin 读写，LocalService/Users 只读
            EXPLICIT_ACCESSW file_ea[4]{};
            const struct { void *sid; DWORD perm; } specs[4] = {
                {sys_sid, GENERIC_ALL},
                {adm_sid, GENERIC_ALL},
                {ls_sid,  GENERIC_READ},
                {usr_sid, GENERIC_READ},
            };
            for (int i = 0; i < 4; ++i) {
                file_ea[i].grfAccessPermissions = specs[i].perm;
                file_ea[i].grfAccessMode = SET_ACCESS;
                file_ea[i].grfInheritance = NO_INHERITANCE;
                file_ea[i].Trustee.TrusteeForm = TRUSTEE_IS_SID;
                file_ea[i].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
                file_ea[i].Trustee.ptstrName = reinterpret_cast<LPWSTR>(specs[i].sid);
            }
            PACL file_dacl = nullptr;
            if (SetEntriesInAclW(4, file_ea, nullptr, &file_dacl) == ERROR_SUCCESS &&
                file_dacl != nullptr) {
                std::wstring mutable_wpath = wpath;
                (void)SetNamedSecurityInfoW(
                    mutable_wpath.data(), SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    nullptr, nullptr, file_dacl, nullptr);
                LocalFree(file_dacl);
            }
        }
    }
    return true;
#else
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        if (error) *error = "cannot open config file for writing";
        return false;
    }
    ofs.write(text.data(), static_cast<std::streamsize>(text.size()));
    return static_cast<bool>(ofs);
#endif
}

std::string resolve_user_config_path() {
    std::string override_path;
    bool present = false;
    if (get_env_utf8("PLYFS_CONFIG_FILE", &override_path, &present) && present) {
        return trim(override_path); // 显式设为空串表示禁用用户配置文件
    }
#ifdef _WIN32
    const std::string local_app_data = known_folder_utf8(FOLDERID_LocalAppData);
    if (!local_app_data.empty()) {
        return local_app_data + "\\PlyFS\\config.toml";
    }
    std::string env_local;
    if (get_env_utf8("LOCALAPPDATA", &env_local) && !env_local.empty()) {
        return env_local + "\\PlyFS\\config.toml";
    }
    return {};
#else
    std::string xdg;
    if (get_env_utf8("XDG_CONFIG_HOME", &xdg) && !xdg.empty()) {
        return xdg + "/plyfs/config.toml";
    }
    std::string home;
    if (get_env_utf8("HOME", &home) && !home.empty()) {
        return home + "/.config/plyfs/config.toml";
    }
    return {};
#endif
}

std::string resolve_system_config_path() {
    std::string override_path;
    bool present = false;
    if (get_env_utf8("PLYFS_SYSTEM_CONFIG_FILE", &override_path, &present) && present) {
        return trim(override_path);
    }
#ifdef _WIN32
    const std::string program_data = known_folder_utf8(FOLDERID_ProgramData);
    if (!program_data.empty()) {
        return program_data + "\\PlyFS\\config.toml";
    }
    std::string env_pd;
    if (get_env_utf8("PROGRAMDATA", &env_pd) && !env_pd.empty()) {
        return env_pd + "\\PlyFS\\config.toml";
    }
    return {};
#else
    return "/etc/plyfs/config.toml";
#endif
}

ConfigLoadResult load_effective_config(bool service_owned) {
    ConfigLoadResult res;
    apply_memory_profile_defaults(MemoryProfile::Balanced, &res.config);

    res.system_config_path = resolve_system_config_path();
    if (!res.system_config_path.empty()) {
        std::string content;
        if (read_file_utf8(res.system_config_path, &content)) {
            res.loaded_system_file = true;
            parse_config_toml_into(content, &res.config, &res.warnings);
        }
    }

    const bool system_allow_unsigned_driver_dll = res.config.allow_unsigned_driver_dll;

    if (!service_owned) {
        res.user_config_path = resolve_user_config_path();
        if (!res.user_config_path.empty()) {
            std::string content;
            if (read_file_utf8(res.user_config_path, &content)) {
                res.loaded_user_file = true;
                parse_config_toml_into(content, &res.config, &res.warnings);
                // 安全边界：用户级配置绝不允许开启 allow_unsigned_driver_dll
                res.config.allow_unsigned_driver_dll = system_allow_unsigned_driver_dll;
            }
        }
    }

    // 环境变量覆盖（优先级高于 config.toml）
    std::string env_val;
    if (get_env_utf8("PLYFS_MEMORY_PROFILE", &env_val) && !env_val.empty()) {
        MemoryProfile prof{};
        if (parse_memory_profile(env_val, &prof)) {
            apply_memory_profile_defaults(prof, &res.config);
        } else {
            res.warnings.push_back("invalid env PLYFS_MEMORY_PROFILE");
        }
    }
    if (get_env_utf8("PLYFS_CACHE_IDLE_TTL_SEC", &env_val) && !env_val.empty()) {
        uint64_t n = 0;
        if (parse_u64_strict(trim(env_val), &n) && n <= 86400ULL) {
            res.config.idle_ttl_sec = n;
        }
    }
    if (get_env_utf8("PLYFS_DWARFS_BLOCK_CACHE_MB", &env_val) && !env_val.empty()) {
        uint64_t n = 0;
        if (parse_u64_strict(trim(env_val), &n) && n >= 16ULL && n <= 4096ULL) {
            res.config.dwarfs_block_cache_mb = static_cast<size_t>(n);
        }
    }
    if (get_env_utf8("PLYFS_DWARFS_DATA_CACHE_MB", &env_val) && !env_val.empty()) {
        uint64_t n = 0;
        if (parse_u64_strict(trim(env_val), &n) && n <= 2048ULL) {
            res.config.has_explicit_dwarfs_data_cache_mb = true;
            res.config.dwarfs_data_cache_mb = static_cast<size_t>(n);
        }
    }
    if (get_env_utf8("PLYFS_DWARFS_SMALL_FILE_MAX_KB", &env_val) && !env_val.empty()) {
        uint64_t n = 0;
        if (parse_u64_strict(trim(env_val), &n) && n <= 32768ULL) {
            res.config.dwarfs_small_file_max_kb = static_cast<size_t>(n);
        }
    }
    if (get_env_utf8("PLYFS_DWARFS_WORKERS", &env_val) && !env_val.empty()) {
        uint64_t n = 0;
        if (parse_u64_strict(trim(env_val), &n) && n <= 16ULL) {
            res.config.dwarfs_workers = static_cast<uint32_t>(n);
        }
    }
    if (get_env_utf8("PLYFS_DWARFS_ALLOC_MODE", &env_val) && !env_val.empty()) {
        DwarfsAllocMode mode{};
        if (parse_dwarfs_alloc_mode(env_val, &mode)) {
            res.config.dwarfs_alloc_mode = mode;
        }
    }
    if (get_env_utf8("PLYFS_DIR_CACHE_MAX_ENTRIES", &env_val) && !env_val.empty()) {
        uint64_t n = 0;
        if (parse_u64_strict(trim(env_val), &n) && n >= 1024ULL && n <= 2000000ULL) {
            res.config.dir_cache_max_entries = static_cast<size_t>(n);
        }
    }
    if (get_env_utf8("PLYFS_NEG_CACHE_MAX_ENTRIES", &env_val) && !env_val.empty()) {
        uint64_t n = 0;
        if (parse_u64_strict(trim(env_val), &n) && n >= 256ULL && n <= 500000ULL) {
            res.config.neg_cache_max_entries = static_cast<size_t>(n);
        }
    }
    if (get_env_utf8("PLYFS_DEFAULT_FRONTEND", &env_val) && !env_val.empty()) {
        const std::string low = to_lower_ascii(trim(env_val));
        if (is_valid_frontend(low)) {
            res.config.default_frontend = low;
        }
    }
    if (get_env_utf8("PLYFS_UPDATE_MODE", &env_val) && !env_val.empty()) {
        const std::string low = to_lower_ascii(trim(env_val));
        if (low == "notify" || low == "auto" || low == "off") {
            res.config.update_mode = low;
        }
    }
    if (get_env_utf8("PLYFS_UPDATE_CHANNEL", &env_val) && !env_val.empty()) {
        const std::string low = to_lower_ascii(trim(env_val));
        if (low == "stable" || low == "beta") {
            res.config.update_channel = low;
        }
    }
    if (get_env_utf8("PLYFS_CACHE_DIR", &env_val) || get_env_utf8("UNIONFS_CACHE_DIR", &env_val)) {
        res.config.disk_cache_dir = trim(env_val);
    }
    if (get_env_utf8("PLYFS_CACHE_DISK_BUDGET_MB", &env_val) ||
        get_env_utf8("UNIONFS_CACHE_DISK_BUDGET_MB", &env_val)) {
        uint64_t n = 0;
        if (parse_u64_strict(trim(env_val), &n) && n <= 1048576ULL) {
            res.config.has_disk_cache_budget_mb = true;
            res.config.disk_cache_budget_mb = n;
        }
    }

    return res;
}

void apply_effective_config_to_env(const PlyfsConfig &cfg) {
    set_env_if_absent("PLYFS_MEMORY_PROFILE", memory_profile_name(cfg.memory_profile));
    set_env_if_absent("PLYFS_CACHE_IDLE_TTL_SEC", std::to_string(cfg.idle_ttl_sec));
    set_env_if_absent("PLYFS_DWARFS_BLOCK_CACHE_MB", std::to_string(cfg.dwarfs_block_cache_mb));
    if (cfg.has_explicit_dwarfs_data_cache_mb) {
        set_env_if_absent("PLYFS_DWARFS_DATA_CACHE_MB", std::to_string(cfg.dwarfs_data_cache_mb));
    }
    set_env_if_absent("PLYFS_DWARFS_WINFSP_DATA_CACHE_MB",
                      std::to_string(cfg.dwarfs_winfsp_default_data_cache_mb));
    set_env_if_absent("PLYFS_DWARFS_SMALL_FILE_MAX_KB",
                      std::to_string(cfg.dwarfs_small_file_max_kb));
    if (cfg.dwarfs_workers > 0) {
        set_env_if_absent("PLYFS_DWARFS_WORKERS", std::to_string(cfg.dwarfs_workers));
    }
    set_env_if_absent("PLYFS_DWARFS_ALLOC_MODE", dwarfs_alloc_mode_name(cfg.dwarfs_alloc_mode));
    set_env_if_absent("PLYFS_DIR_CACHE_MAX_ENTRIES", std::to_string(cfg.dir_cache_max_entries));
    set_env_if_absent("PLYFS_NEG_CACHE_MAX_ENTRIES", std::to_string(cfg.neg_cache_max_entries));
    set_env_if_absent("PLYFS_DEFAULT_FRONTEND", cfg.default_frontend);

    // 仅当 config.toml 显式配置了非空磁盘缓存路径且未设置任何缓存根环境变量时才注入
    if (!cfg.disk_cache_dir.empty()) {
        bool has_plyfs = false;
        bool has_legacy = false;
        get_env_utf8("PLYFS_CACHE_DIR", nullptr, &has_plyfs);
        get_env_utf8("UNIONFS_CACHE_DIR", nullptr, &has_legacy);
        if (!has_plyfs && !has_legacy) {
            set_env_if_absent("PLYFS_CACHE_DIR", cfg.disk_cache_dir);
        }
    }
    if (cfg.has_disk_cache_budget_mb) {
        bool has_plyfs = false;
        bool has_legacy = false;
        get_env_utf8("PLYFS_CACHE_DISK_BUDGET_MB", nullptr, &has_plyfs);
        get_env_utf8("UNIONFS_CACHE_DISK_BUDGET_MB", nullptr, &has_legacy);
        if (!has_plyfs && !has_legacy) {
            set_env_if_absent("UNIONFS_CACHE_DISK_BUDGET_MB",
                              std::to_string(cfg.disk_cache_budget_mb));
        }
    }
}

ConfigLoadResult load_and_apply_runtime_config(bool service_owned) {
    ConfigLoadResult res = load_effective_config(service_owned);
    apply_effective_config_to_env(res.config);
    return res;
}

} // namespace plyfs::config
