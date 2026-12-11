/**
 * @file cowgit_json.h
 *
 * Minimal zero-dependency MIT JSON writer and flat-object / array parser helpers
 * for CowGit metadata (config.json, state.json, registry.json, --json output).
 */

#pragma once

#include <cctype>
#include <cstdio>
#include <cstdint>
#include <string>
#include <vector>

namespace cowgit::json {

inline std::string escape(const std::string &in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

inline std::string quote(const std::string &s) {
    return "\"" + escape(s) + "\"";
}

inline std::string string_array(const std::vector<std::string> &items) {
    std::string out = "[";
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i > 0) out += ", ";
        out += quote(items[i]);
    }
    out += "]";
    return out;
}

inline std::size_t skip_ws(const std::string &s, std::size_t pos) {
    while (pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos]))) {
        ++pos;
    }
    return pos;
}

inline bool parse_quoted(const std::string &s, std::size_t *pos, std::string *out) {
    if (!pos || !out) return false;
    std::size_t i = skip_ws(s, *pos);
    if (i >= s.size() || s[i] != '"') return false;
    ++i;
    std::string res;
    while (i < s.size()) {
        const char c = s[i++];
        if (c == '"') {
            *pos = i;
            *out = std::move(res);
            return true;
        }
        if (c == '\\' && i < s.size()) {
            const char e = s[i++];
            switch (e) {
                case '"': res.push_back('"'); break;
                case '\\': res.push_back('\\'); break;
                case '/': res.push_back('/'); break;
                case 'b': res.push_back('\b'); break;
                case 'f': res.push_back('\f'); break;
                case 'n': res.push_back('\n'); break;
                case 'r': res.push_back('\r'); break;
                case 't': res.push_back('\t'); break;
                default: res.push_back(e); break;
            }
        } else {
            res.push_back(c);
        }
    }
    return false;
}

inline bool find_key_value_pos(const std::string &obj,
                               const std::string &key,
                               std::size_t *val_pos_out) {
    const std::string needle = quote(key);
    std::size_t pos = 0;
    while ((pos = obj.find(needle, pos)) != std::string::npos) {
        std::size_t after = skip_ws(obj, pos + needle.size());
        if (after < obj.size() && obj[after] == ':') {
            *val_pos_out = skip_ws(obj, after + 1);
            return true;
        }
        pos += needle.size();
    }
    return false;
}

inline bool get_string(const std::string &obj, const std::string &key, std::string *out) {
    std::size_t vp = 0;
    if (!find_key_value_pos(obj, key, &vp)) return false;
    return parse_quoted(obj, &vp, out);
}

inline bool get_bool(const std::string &obj, const std::string &key, bool *out) {
    std::size_t vp = 0;
    if (!find_key_value_pos(obj, key, &vp)) return false;
    if (obj.compare(vp, 4, "true") == 0) {
        if (out) *out = true;
        return true;
    }
    if (obj.compare(vp, 5, "false") == 0) {
        if (out) *out = false;
        return true;
    }
    return false;
}

inline bool get_int64(const std::string &obj, const std::string &key, std::int64_t *out) {
    std::size_t vp = 0;
    if (!find_key_value_pos(obj, key, &vp)) return false;
    std::size_t end = vp;
    if (end < obj.size() && obj[end] == '-') ++end;
    const std::size_t dig = end;
    while (end < obj.size() && std::isdigit(static_cast<unsigned char>(obj[end]))) ++end;
    if (end == dig) return false;
    try {
        if (out) *out = std::stoll(obj.substr(vp, end - vp));
        return true;
    } catch (...) {
        return false;
    }
}

inline bool get_string_array(const std::string &obj,
                             const std::string &key,
                             std::vector<std::string> *out) {
    if (!out) return false;
    std::size_t vp = 0;
    if (!find_key_value_pos(obj, key, &vp)) return false;
    if (vp >= obj.size() || obj[vp] != '[') return false;
    out->clear();
    std::size_t i = skip_ws(obj, vp + 1);
    while (i < obj.size()) {
        if (obj[i] == ']') return true;
        std::string item;
        if (!parse_quoted(obj, &i, &item)) return false;
        out->push_back(std::move(item));
        i = skip_ws(obj, i);
        if (i < obj.size() && obj[i] == ',') {
            i = skip_ws(obj, i + 1);
        } else if (i < obj.size() && obj[i] == ']') {
            return true;
        } else {
            return false;
        }
    }
    return false;
}

/// Splits a top-level JSON array of flat `{ ... }` objects into object slices.
inline std::vector<std::string> split_object_array(const std::string &text,
                                                   const std::string &array_key) {
    std::vector<std::string> result;
    std::size_t vp = 0;
    if (!find_key_value_pos(text, array_key, &vp)) return result;
    if (vp >= text.size() || text[vp] != '[') return result;
    std::size_t i = vp + 1;
    bool in_str = false;
    int depth = 0;
    std::size_t obj_start = std::string::npos;
    while (i < text.size()) {
        const char c = text[i];
        if (in_str) {
            if (c == '\\' && i + 1 < text.size()) {
                i += 2;
                continue;
            }
            if (c == '"') in_str = false;
        } else {
            if (c == '"') {
                in_str = true;
            } else if (c == '{') {
                if (depth == 0) obj_start = i;
                ++depth;
            } else if (c == '}') {
                --depth;
                if (depth == 0 && obj_start != std::string::npos) {
                    result.push_back(text.substr(obj_start, i - obj_start + 1));
                    obj_start = std::string::npos;
                }
            } else if (c == ']' && depth == 0) {
                break;
            }
        }
        ++i;
    }
    return result;
}

} // namespace cowgit::json
