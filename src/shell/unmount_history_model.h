#pragma once

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace fastfs::shell {

struct UnmountHistoryEntry final {
    std::string ts;
    std::string kind;
    std::string type_label;   // "cow" | "cowgit" | "ramdisk"
    std::string source;
    std::string mount_point;
    std::string cow_path;
    std::string upper_mode;   // "local" | "slab" | ...
    std::string remount_cmd;
};

namespace detail {

inline std::string to_lower_ascii(std::string s) {
    for (char &c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

inline void append_utf8(std::string &out, uint32_t cp) {
    if (cp <= 0x7Fu) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0x10FFFFu) {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

inline bool parse_hex4(const std::string &s, size_t pos, uint32_t *out) {
    if (pos + 4 > s.size()) return false;
    uint32_t val = 0;
    for (size_t i = 0; i < 4; ++i) {
        const char ch = s[pos + i];
        val <<= 4;
        if (ch >= '0' && ch <= '9') val |= static_cast<uint32_t>(ch - '0');
        else if (ch >= 'a' && ch <= 'f') val |= static_cast<uint32_t>(ch - 'a' + 10);
        else if (ch >= 'A' && ch <= 'F') val |= static_cast<uint32_t>(ch - 'A' + 10);
        else return false;
    }
    *out = val;
    return true;
}

inline void skip_ws(const std::string &s, size_t &i) {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) {
        ++i;
    }
}

inline bool parse_json_string(const std::string &s, size_t &i, std::string *out) {
    if (i >= s.size() || s[i] != '"') return false;
    ++i;
    std::string res;
    while (i < s.size()) {
        const char ch = s[i++];
        if (ch == '"') {
            *out = std::move(res);
            return true;
        }
        if (ch == '\\') {
            if (i >= s.size()) return false;
            const char esc = s[i++];
            switch (esc) {
                case '"':  res.push_back('"'); break;
                case '\\': res.push_back('\\'); break;
                case '/':  res.push_back('/'); break;
                case 'b':  res.push_back('\b'); break;
                case 'f':  res.push_back('\f'); break;
                case 'n':  res.push_back('\n'); break;
                case 'r':  res.push_back('\r'); break;
                case 't':  res.push_back('\t'); break;
                case 'u': {
                    uint32_t cp = 0;
                    if (!parse_hex4(s, i, &cp)) return false;
                    i += 4;
                    append_utf8(res, cp);
                    break;
                }
                default:
                    return false;
            }
        } else {
            res.push_back(ch);
        }
    }
    return false;
}

inline bool skip_json_value(const std::string &s, size_t &i) {
    skip_ws(s, i);
    if (i >= s.size()) return false;
    if (s[i] == '"') {
        std::string ignored;
        return parse_json_string(s, i, &ignored);
    }
    if (s[i] == '{' || s[i] == '[') {
        const char open = s[i++];
        const char close = (open == '{') ? '}' : ']';
        int depth = 1;
        while (i < s.size() && depth > 0) {
            if (s[i] == '"') {
                std::string ignored;
                if (!parse_json_string(s, i, &ignored)) return false;
                continue;
            }
            if (s[i] == open) ++depth;
            else if (s[i] == close) --depth;
            ++i;
        }
        return depth == 0;
    }
    while (i < s.size() && s[i] != ',' && s[i] != '}' && s[i] != ']' &&
           !std::isspace(static_cast<unsigned char>(s[i]))) {
        ++i;
    }
    return true;
}

}  // namespace detail

inline std::string classify_history_type(const std::string &kind,
                                         const std::string &upper_mode) {
    const std::string k = detail::to_lower_ascii(kind);
    const std::string u = detail::to_lower_ascii(upper_mode);
    if (k.find("cowgit") != std::string::npos) {
        return "cowgit";
    }
    if (k.find("ram") != std::string::npos ||
        k.find("memfs") != std::string::npos ||
        k.find("tmpfs") != std::string::npos ||
        u == "ram" || u == "mem" || u == "tmpfs") {
        return "ramdisk";
    }
    return "cow";
}

inline bool parse_unmount_history_line(const std::string &line,
                                       UnmountHistoryEntry *out) {
    if (!out) return false;
    size_t i = 0;
    detail::skip_ws(line, i);
    if (i >= line.size() || line[i] != '{') return false;
    ++i;

    UnmountHistoryEntry e;
    bool has_any_field = false;
    std::string fallback_overlay;

    detail::skip_ws(line, i);
    if (i < line.size() && line[i] == '}') {
        return false;
    }

    while (i < line.size()) {
        detail::skip_ws(line, i);
        std::string key;
        if (!detail::parse_json_string(line, i, &key)) return false;
        detail::skip_ws(line, i);
        if (i >= line.size() || line[i] != ':') return false;
        ++i;
        detail::skip_ws(line, i);
        if (i >= line.size()) return false;

        if (line[i] == '"') {
            std::string val;
            if (!detail::parse_json_string(line, i, &val)) return false;
            has_any_field = true;
            if (key == "ts") e.ts = std::move(val);
            else if (key == "kind") e.kind = std::move(val);
            else if (key == "source") e.source = std::move(val);
            else if (key == "mount_point") e.mount_point = std::move(val);
            else if (key == "cow_path") e.cow_path = std::move(val);
            else if (key == "overlay_path" || key == "dump_dir" || key == "trash_path") {
                if (fallback_overlay.empty()) fallback_overlay = std::move(val);
            }
            else if (key == "upper_mode") e.upper_mode = std::move(val);
            else if (key == "remount_cmd") e.remount_cmd = std::move(val);
        } else {
            if (!detail::skip_json_value(line, i)) return false;
        }

        detail::skip_ws(line, i);
        if (i >= line.size()) return false;
        if (line[i] == ',') {
            ++i;
            continue;
        }
        if (line[i] == '}') {
            ++i;
            break;
        }
        return false;
    }

    if (!has_any_field) return false;
    if (e.cow_path.empty() && !fallback_overlay.empty()) {
        e.cow_path = std::move(fallback_overlay);
    }
    e.type_label = classify_history_type(e.kind, e.upper_mode);
    *out = std::move(e);
    return true;
}

inline std::vector<UnmountHistoryEntry> parse_unmount_history_jsonl(
    const std::string &content,
    size_t max_entries = 100) {
    struct IndexedEntry {
        size_t index;
        UnmountHistoryEntry entry;
    };
    std::vector<IndexedEntry> parsed;
    std::istringstream iss(content);
    std::string line;
    size_t idx = 0;
    while (std::getline(iss, line)) {
        UnmountHistoryEntry entry;
        if (parse_unmount_history_line(line, &entry)) {
            parsed.push_back(IndexedEntry{idx, std::move(entry)});
        }
        ++idx;
    }

    // Sort newest first by ISO-8601 timestamp; break ties by later line index.
    std::sort(parsed.begin(), parsed.end(),
              [](const IndexedEntry &a, const IndexedEntry &b) {
                  if (a.entry.ts != b.entry.ts) {
                      return a.entry.ts > b.entry.ts;
                  }
                  return a.index > b.index;
              });

    const size_t limit = (max_entries > 0 && max_entries < parsed.size())
                             ? max_entries
                             : parsed.size();
    std::vector<UnmountHistoryEntry> out;
    out.reserve(limit);
    for (size_t i = 0; i < limit; ++i) {
        out.push_back(std::move(parsed[i].entry));
    }
    return out;
}

inline std::vector<UnmountHistoryEntry> load_unmount_history_file(
    const std::filesystem::path &path,
    size_t max_entries = 100) {
    if (path.empty()) return {};
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return {};
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return parse_unmount_history_jsonl(oss.str(), max_entries);
}

inline std::string build_remount_command(const UnmountHistoryEntry &entry) {
    if (!entry.remount_cmd.empty()) {
        return entry.remount_cmd;
    }
    if (!entry.source.empty() && !entry.mount_point.empty()) {
        std::string cmd = "plyfs mount";
        if (!entry.upper_mode.empty()) {
            cmd += " --upper " + entry.upper_mode;
        }
        if (!entry.cow_path.empty()) {
            cmd += " --cow \"" + entry.cow_path + "\"";
        }
        cmd += " \"" + entry.source + "\" \"" + entry.mount_point + "\"";
        return cmd;
    }
    return {};
}

inline std::string build_salvage_command(const UnmountHistoryEntry &entry,
                                         const std::string &out_dir,
                                         bool use_rescue_fallback = false) {
    if (entry.cow_path.empty() || out_dir.empty()) {
        return {};
    }
    if (use_rescue_fallback) {
        return "plyfs-rescue salvage \"" + entry.cow_path + "\" -o \"" + out_dir + "\"";
    }
    return "plyfs cow salvage \"" + entry.cow_path + "\" -o \"" + out_dir + "\"";
}

inline std::string format_history_row_summary(const UnmountHistoryEntry &entry) {
    std::string ts = entry.ts.empty() ? "unknown-time" : entry.ts;
    std::string out = "[" + ts + "] [" + entry.type_label + "] ";
    if (!entry.source.empty()) {
        out += entry.source;
    } else if (!entry.mount_point.empty()) {
        out += entry.mount_point;
    } else {
        out += "(no source)";
    }
    if (!entry.cow_path.empty()) {
        out += "  |  " + entry.cow_path;
    }
    return out;
}

}  // namespace fastfs::shell
