#include "agent_workspace.h"

#include "../../backends/ntfs_backend.h"
#include "../../unionfs/overlay_diff.h"
#include "../../vfsbridge/vfsbridge.h"
#include "../mount_plan/format_probe.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <set>
#include <sstream>
#include <utility>

namespace fastfs::workspace {

namespace {

bool wide_to_utf8(const std::wstring &ws, std::string *out) {
    if (!out) return false;
    out->clear();
    if (ws.empty()) return true;
    const int n = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, ws.data(), static_cast<int>(ws.size()),
        nullptr, 0, nullptr, nullptr);
    if (n <= 0) return false;
    out->resize(static_cast<size_t>(n));
    const int rc = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, ws.data(), static_cast<int>(ws.size()),
        out->data(), n, nullptr, nullptr);
    return rc == n;
}

bool utf8_to_wide(const std::string &s, std::wstring *out) {
    if (!out) return false;
    out->clear();
    if (s.empty()) return true;
    const int n = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()),
        nullptr, 0);
    if (n <= 0) return false;
    out->resize(static_cast<size_t>(n));
    const int rc = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()),
        out->data(), n);
    return rc == n;
}

std::string json_escape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8u);
    for (unsigned char c : s) {
        switch (c) {
        case '\"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20u) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                out += buf;
            } else {
                out.push_back(static_cast<char>(c));
            }
            break;
        }
    }
    return out;
}

uint64_t current_epoch_ms() noexcept {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    const uint64_t t = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    constexpr uint64_t kEpochDiff = 116444736000000000ULL;
    return t > kEpochDiff ? (t - kEpochDiff) / 10000ULL : 0ULL;
}

bool is_valid_identifier(const std::string &s) noexcept {
    if (s.empty() || s.size() > 64u) return false;
    if (s == "." || s == ".." || s.find("..") != std::string::npos) return false;
    const unsigned char c0 = static_cast<unsigned char>(s[0]);
    if (!std::isalnum(c0)) return false;
    for (unsigned char c : s) {
        if (!(std::isalnum(c) || c == '.' || c == '_' || c == '-')) return false;
    }
    return true;
}

std::string generate_random_session_id() {
    uint8_t bytes[8]{};
    if (BCryptGenRandom(nullptr, bytes, sizeof(bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        const uint64_t t = current_epoch_ms() ^ static_cast<uint64_t>(GetCurrentProcessId());
        std::memcpy(bytes, &t, sizeof(bytes));
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string id = "ws-";
    for (uint8_t b : bytes) {
        id.push_back(kHex[(b >> 4) & 0xFu]);
        id.push_back(kHex[b & 0xFu]);
    }
    return id;
}

std::wstring normalize_win_path_lower(const std::wstring &raw) {
    if (raw.empty()) return L"";
    wchar_t full[32768]{};
    DWORD n = GetFullPathNameW(raw.c_str(), 32768, full, nullptr);
    std::wstring s = (n > 0 && n < 32768) ? std::wstring(full, n) : raw;
    std::replace(s.begin(), s.end(), L'/', L'\\');
    while (s.size() > 3u && s.back() == L'\\') s.pop_back();
    for (wchar_t &c : s) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    }
    return s;
}

bool path_is_within(const std::wstring &norm_child, const std::wstring &norm_parent) {
    if (norm_child == norm_parent) return true;
    if (norm_child.size() <= norm_parent.size()) return false;
    if (norm_child.compare(0, norm_parent.size(), norm_parent) != 0) return false;
    return norm_child[norm_parent.size()] == L'\\';
}

bool is_forbidden_system_root(const std::wstring &path) {
    const std::wstring np = normalize_win_path_lower(path);
    if (np.empty()) return true;
    const wchar_t *roots[] = {
        L"c:\\programdata\\fastgit",
        L"c:\\programdata\\fastfs",
        L"c:\\program files\\fastfs",
    };
    for (const wchar_t *r : roots) {
        if (path_is_within(np, r)) return true;
    }
    return false;
}

bool contains_fastgit_marker(const std::wstring &path) {
    const std::wstring np = normalize_win_path_lower(path);
    if (np.find(L"\\.fastgit") != std::wstring::npos ||
        path_is_within(np, L"c:\\programdata\\fastgit")) {
        return true;
    }
    const DWORD a1 = GetFileAttributesW((path + L"\\.fastgit").c_str());
    return a1 != INVALID_FILE_ATTRIBUTES;
}

bool ensure_directory_recursive(const std::wstring &dir) {
    if (dir.empty()) return false;
    const DWORD attrs = GetFileAttributesW(dir.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        return (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    }
    const size_t sep = dir.find_last_of(L"\\/");
    if (sep != std::wstring::npos && sep > 0) {
        const std::wstring parent = dir.substr(0, sep);
        if (!(parent.size() == 2 && parent[1] == L':')) {
            if (!ensure_directory_recursive(parent)) return false;
        }
    }
    if (CreateDirectoryW(dir.c_str(), nullptr)) return true;
    const DWORD again = GetFileAttributesW(dir.c_str());
    return again != INVALID_FILE_ATTRIBUTES && (again & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool remove_fs_tree(const std::wstring &path) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return true;
    if ((attrs & FILE_ATTRIBUTE_READONLY) != 0) {
        SetFileAttributesW(path.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return DeleteFileW(path.c_str()) != FALSE;
    }
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((path + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (std::wcscmp(fd.cFileName, L".") == 0 ||
                std::wcscmp(fd.cFileName, L"..") == 0) continue;
            if (!remove_fs_tree(path + L"\\" + fd.cFileName)) {
                FindClose(h);
                return false;
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    return RemoveDirectoryW(path.c_str()) != FALSE;
}

bool read_host_text(const std::wstring &path, std::string *out) {
    if (!out) return false;
    out->clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > 64 * 1024 * 1024) {
        CloseHandle(h);
        return false;
    }
    out->resize(static_cast<size_t>(sz.QuadPart));
    size_t done = 0;
    while (done < out->size()) {
        DWORD rd = 0;
        const DWORD chunk = static_cast<DWORD>(out->size() - done);
        if (!ReadFile(h, out->data() + done, chunk, &rd, nullptr) || rd == 0) {
            CloseHandle(h);
            out->clear();
            return false;
        }
        done += rd;
    }
    CloseHandle(h);
    return true;
}

bool write_host_text(const std::wstring &path, const std::string &text) {
    const size_t sep = path.find_last_of(L"\\/");
    if (sep != std::wstring::npos) {
        if (!ensure_directory_recursive(path.substr(0, sep))) return false;
    }
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wr = 0;
    const BOOL ok = text.empty() ? TRUE : WriteFile(h, text.data(), static_cast<DWORD>(text.size()), &wr, nullptr);
    CloseHandle(h);
    return ok != FALSE && wr == text.size();
}

bool resolve_git_dir(const std::wstring &repo_path, std::wstring *out_git_dir) {
    if (!out_git_dir || repo_path.empty()) return false;
    const DWORD attrs = GetFileAttributesW(repo_path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0)
        return false;

    const std::wstring dot_git = repo_path + L"\\.git";
    if (GetFileAttributesW((dot_git + L"\\HEAD").c_str()) != INVALID_FILE_ATTRIBUTES &&
        GetFileAttributesW((dot_git + L"\\objects").c_str()) != INVALID_FILE_ATTRIBUTES) {
        *out_git_dir = dot_git;
        return true;
    }
    if (GetFileAttributesW((repo_path + L"\\HEAD").c_str()) != INVALID_FILE_ATTRIBUTES &&
        GetFileAttributesW((repo_path + L"\\objects").c_str()) != INVALID_FILE_ATTRIBUTES) {
        *out_git_dir = repo_path;
        return true;
    }
    return false;
}

std::unique_ptr<Backend> open_fastfs_lower(const WorkspaceMountSpec &ms, std::string *error_out) {
    if (ms.source_path.empty()) {
        if (error_out) *error_out = "mount source_path 为空: " + ms.name;
        return nullptr;
    }
    BackendPlan plan{};
    std::string probe_err;
    if (!vfsbridge_resolve_backend(ms.source_path, &plan, &probe_err)) {
        if (error_out) *error_out = "无法识别挂载源 [" + ms.name + "]: " + probe_err;
        return nullptr;
    }
    const std::string bk_name = !ms.backend_override.empty()
        ? ms.backend_override
        : (!plan.backend_name.empty() ? plan.backend_name
                                      : std::string(vfsbridge_backend_type_name(plan.backend)));
    const std::wstring &effective_path =
        !plan.effective_source_path.empty() ? plan.effective_source_path : ms.source_path;
    auto bk = vfsbridge_create_backend_by_name(bk_name, effective_path);
    if (!bk) {
        if (error_out) *error_out = "打开挂载后端 [" + ms.name + "/" + bk_name + "] 失败（请确认插件已加载）";
        return nullptr;
    }
    return bk;
}

// ----------------------------------------------------------------------------
// 严格 JSON 解析器（workspace.json 与 spec.json）
// ----------------------------------------------------------------------------

struct JsonVal {
    enum class Type { Null, Bool, Number, String, Array, Object } type = Type::Null;
    bool bool_val = false;
    uint64_t uint_val = 0;
    std::string str_val;
    std::vector<JsonVal> arr_val;
    std::map<std::string, JsonVal> obj_val;
};

class JsonParser {
public:
    explicit JsonParser(const std::string &src) : s_(src) {}

    bool parse(JsonVal *out) {
        skip_ws();
        if (!parse_val(out)) return false;
        skip_ws();
        return pos_ == s_.size();
    }

private:
    void skip_ws() {
        while (pos_ < s_.size() &&
               (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n')) {
            ++pos_;
        }
    }

    bool parse_val(JsonVal *out) {
        skip_ws();
        if (pos_ >= s_.size()) return false;
        const char c = s_[pos_];
        if (c == '{') return parse_obj(out);
        if (c == '[') return parse_arr(out);
        if (c == '\"') {
            out->type = JsonVal::Type::String;
            return parse_str(&out->str_val);
        }
        if (c == 't' && s_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            out->type = JsonVal::Type::Bool;
            out->bool_val = true;
            return true;
        }
        if (c == 'f' && s_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            out->type = JsonVal::Type::Bool;
            out->bool_val = false;
            return true;
        }
        if (c == 'n' && s_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            out->type = JsonVal::Type::Null;
            return true;
        }
        if (c >= '0' && c <= '9') return parse_uint(out);
        return false;
    }

    bool parse_uint(JsonVal *out) {
        uint64_t v = 0;
        const size_t start = pos_;
        while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
            const uint64_t d = static_cast<uint64_t>(s_[pos_] - '0');
            if (v > (ULLONG_MAX - d) / 10ull) return false;
            v = v * 10ull + d;
            ++pos_;
        }
        if (pos_ == start) return false;
        out->type = JsonVal::Type::Number;
        out->uint_val = v;
        return true;
    }

    bool parse_str(std::string *out) {
        if (pos_ >= s_.size() || s_[pos_] != '\"') return false;
        ++pos_;
        out->clear();
        while (pos_ < s_.size()) {
            const char c = s_[pos_++];
            if (c == '\"') return true;
            if (static_cast<unsigned char>(c) < 0x20u) return false;
            if (c != '\\') {
                out->push_back(c);
                continue;
            }
            if (pos_ >= s_.size()) return false;
            const char esc = s_[pos_++];
            switch (esc) {
            case '\"': out->push_back('\"'); break;
            case '\\': out->push_back('\\'); break;
            case '/': out->push_back('/'); break;
            case 'b': out->push_back('\b'); break;
            case 'f': out->push_back('\f'); break;
            case 'n': out->push_back('\n'); break;
            case 'r': out->push_back('\r'); break;
            case 't': out->push_back('\t'); break;
            case 'u': {
                if (pos_ + 4u > s_.size()) return false;
                uint32_t cp = 0;
                for (int i = 0; i < 4; ++i) {
                    const char h = s_[pos_++];
                    cp <<= 4;
                    if (h >= '0' && h <= '9') cp |= static_cast<uint32_t>(h - '0');
                    else if (h >= 'a' && h <= 'f') cp |= static_cast<uint32_t>(10 + h - 'a');
                    else if (h >= 'A' && h <= 'F') cp |= static_cast<uint32_t>(10 + h - 'A');
                    else return false;
                }
                if (cp < 0x80u) {
                    out->push_back(static_cast<char>(cp));
                } else if (cp < 0x800u) {
                    out->push_back(static_cast<char>(0xC0u | (cp >> 6)));
                    out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                } else {
                    out->push_back(static_cast<char>(0xE0u | (cp >> 12)));
                    out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                    out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                }
                break;
            }
            default: return false;
            }
        }
        return false;
    }

    bool parse_arr(JsonVal *out) {
        ++pos_;
        out->type = JsonVal::Type::Array;
        out->arr_val.clear();
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == ']') {
            ++pos_;
            return true;
        }
        for (;;) {
            JsonVal elem;
            if (!parse_val(&elem)) return false;
            out->arr_val.push_back(std::move(elem));
            skip_ws();
            if (pos_ >= s_.size()) return false;
            if (s_[pos_] == ']') { ++pos_; return true; }
            if (s_[pos_] != ',') return false;
            ++pos_;
        }
    }

    bool parse_obj(JsonVal *out) {
        ++pos_;
        out->type = JsonVal::Type::Object;
        out->obj_val.clear();
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == '}') {
            ++pos_;
            return true;
        }
        for (;;) {
            skip_ws();
            std::string key;
            if (!parse_str(&key)) return false;
            skip_ws();
            if (pos_ >= s_.size() || s_[pos_] != ':') return false;
            ++pos_;
            JsonVal val;
            if (!parse_val(&val)) return false;
            out->obj_val[std::move(key)] = std::move(val);
            skip_ws();
            if (pos_ >= s_.size()) return false;
            if (s_[pos_] == '}') { ++pos_; return true; }
            if (s_[pos_] != ',') return false;
            ++pos_;
        }
    }

    const std::string &s_;
    size_t pos_ = 0;
};

bool parse_mount_array(const JsonVal &arr,
                       std::vector<WorkspaceMountSpec> *out,
                       std::string *error_out) {
    if (arr.type != JsonVal::Type::Array) {
        if (error_out) *error_out = "mounts 必须是数组";
        return false;
    }
    out->clear();
    std::set<std::string> seen;
    for (const auto &el : arr.arr_val) {
        if (el.type != JsonVal::Type::Object) {
            if (error_out) *error_out = "mounts 元素必须是对象";
            return false;
        }
        auto it_name = el.obj_val.find("name");
        auto it_src = el.obj_val.find("source_path");
        if (it_name == el.obj_val.end() || it_name->second.type != JsonVal::Type::String ||
            it_src == el.obj_val.end() || it_src->second.type != JsonVal::Type::String) {
            if (error_out) *error_out = "mount 缺少 name 或 source_path";
            return false;
        }
        WorkspaceMountSpec ms{};
        ms.name = it_name->second.str_val;
        if (!is_valid_identifier(ms.name) || !seen.insert(ms.name).second) {
            if (error_out) *error_out = "mount name 非法或重复: " + ms.name;
            return false;
        }
        if (!utf8_to_wide(it_src->second.str_val, &ms.source_path) || ms.source_path.empty()) {
            if (error_out) *error_out = "mount source_path 无效: " + ms.name;
            return false;
        }
        if (auto it_ov = el.obj_val.find("backend");
            it_ov != el.obj_val.end() && it_ov->second.type == JsonVal::Type::String) {
            ms.backend_override = it_ov->second.str_val;
        }
        if (auto it_ro = el.obj_val.find("readonly");
            it_ro != el.obj_val.end() && it_ro->second.type == JsonVal::Type::Bool) {
            ms.readonly = it_ro->second.bool_val;
        }
        out->push_back(std::move(ms));
    }
    return true;
}

bool load_session_manifest(const std::wstring &session_dir,
                           WorkspaceSessionInfo *out_info,
                           std::string *error_out) {
    std::string txt;
    if (!read_host_text(session_dir + L"\\workspace.json", &txt)) {
        if (error_out) *error_out = "工作区会话缺少 workspace.json";
        return false;
    }
    JsonVal root;
    JsonParser p(txt);
    if (!p.parse(&root) || root.type != JsonVal::Type::Object) {
        if (error_out) *error_out = "workspace.json 语法非法";
        return false;
    }

    auto it_sv = root.obj_val.find("schema_version");
    auto it_id = root.obj_val.find("session_id");
    auto it_st = root.obj_val.find("state");
    if (it_sv == root.obj_val.end() || it_sv->second.type != JsonVal::Type::Number ||
        it_sv->second.uint_val != 1u ||
        it_id == root.obj_val.end() || it_id->second.type != JsonVal::Type::String ||
        it_st == root.obj_val.end() || it_st->second.type != JsonVal::Type::String) {
        if (error_out) *error_out = "workspace.json 缺少必填元数据";
        return false;
    }

    WorkspaceSessionInfo info{};
    info.schema_version = 1u;
    info.session_id = it_id->second.str_val;
    if (!is_valid_identifier(info.session_id)) {
        if (error_out) *error_out = "workspace.json session_id 非法";
        return false;
    }
    info.state = it_st->second.str_val;
    info.session_dir = session_dir;
    info.code_upper_dir = session_dir + L"\\code\\upper";

    if (auto it_lbl = root.obj_val.find("label");
        it_lbl != root.obj_val.end() && it_lbl->second.type == JsonVal::Type::String) {
        info.label = it_lbl->second.str_val;
    }
    if (auto it_ts = root.obj_val.find("created_epoch_ms");
        it_ts != root.obj_val.end() && it_ts->second.type == JsonVal::Type::Number) {
        info.created_epoch_ms = it_ts->second.uint_val;
    }
    if (auto it_repo = root.obj_val.find("git_repo_path");
        it_repo != root.obj_val.end() && it_repo->second.type == JsonVal::Type::String) {
        if (!utf8_to_wide(it_repo->second.str_val, &info.git_repo_path)) {
            if (error_out) *error_out = "git_repo_path UTF-8 解码失败";
            return false;
        }
    }
    if (auto it_mounts = root.obj_val.find("mounts"); it_mounts != root.obj_val.end()) {
        if (!parse_mount_array(it_mounts->second, &info.mounts, error_out)) return false;
    }
    if (auto it_snaps = root.obj_val.find("snapshots"); it_snaps != root.obj_val.end()) {
        if (it_snaps->second.type != JsonVal::Type::Array) {
            if (error_out) *error_out = "snapshots 字段必须是数组";
            return false;
        }
        for (const auto &s : it_snaps->second.arr_val) {
            if (s.type != JsonVal::Type::Object) continue;
            auto sn = s.obj_val.find("name");
            if (sn == s.obj_val.end() || sn->second.type != JsonVal::Type::String) continue;
            WorkspaceSnapshotRecord rec{};
            rec.name = sn->second.str_val;
            if (auto st = s.obj_val.find("created_epoch_ms");
                st != s.obj_val.end() && st->second.type == JsonVal::Type::Number) {
                rec.created_epoch_ms = st->second.uint_val;
            }
            if (auto cf = s.obj_val.find("code_files");
                cf != s.obj_val.end() && cf->second.type == JsonVal::Type::Number) {
                rec.code_files = cf->second.uint_val;
            }
            if (auto mf = s.obj_val.find("mount_files");
                mf != s.obj_val.end() && mf->second.type == JsonVal::Type::Number) {
                rec.mount_files = mf->second.uint_val;
            }
            info.snapshots.push_back(std::move(rec));
        }
    }

    *out_info = std::move(info);
    return true;
}

bool save_session_manifest(const WorkspaceSessionInfo &info, std::string *error_out) {
    std::string body = format_workspace_info_json(info) + "\n";
    if (!write_host_text(info.session_dir + L"\\workspace.json", body)) {
        if (error_out) *error_out = "写入 workspace.json 失败";
        return false;
    }
    return true;
}

} // namespace

// ----------------------------------------------------------------------------
// WorkspaceSessionHandle
// ----------------------------------------------------------------------------

WorkspaceSessionHandle::WorkspaceSessionHandle(
    WorkspaceSessionInfo info,
    std::unique_ptr<OverlayFs> code_ovl,
    std::map<std::string, std::unique_ptr<OverlayFs>> cow_mounts,
    std::map<std::string, std::unique_ptr<Backend>> ro_mounts)
    : info_(std::move(info)),
      code_overlay_(std::move(code_ovl)),
      cow_mounts_(std::move(cow_mounts)),
      ro_mounts_(std::move(ro_mounts)) {}

OverlayFs *WorkspaceSessionHandle::mount_overlay(const std::string &name) const noexcept {
    auto it = cow_mounts_.find(name);
    return it == cow_mounts_.end() ? nullptr : it->second.get();
}

Backend *WorkspaceSessionHandle::readonly_mount(const std::string &name) const noexcept {
    auto it = ro_mounts_.find(name);
    return it == ro_mounts_.end() ? nullptr : it->second.get();
}

// ----------------------------------------------------------------------------
// 公开 API
// ----------------------------------------------------------------------------

bool parse_workspace_spec_file(const std::wstring &spec_json_path,
                               WorkspaceSpec *out_spec,
                               std::string *error_out) {
    if (!out_spec || spec_json_path.empty()) {
        if (error_out) *error_out = "spec 路径为空";
        return false;
    }
    std::string txt;
    if (!read_host_text(spec_json_path, &txt)) {
        if (error_out) *error_out = "读取 workspace spec JSON 失败";
        return false;
    }
    JsonVal root;
    JsonParser p(txt);
    if (!p.parse(&root) || root.type != JsonVal::Type::Object) {
        if (error_out) *error_out = "workspace spec JSON 语法非法";
        return false;
    }

    WorkspaceSpec spec{};
    if (auto it = root.obj_val.find("session_id");
        it != root.obj_val.end() && it->second.type == JsonVal::Type::String) {
        spec.session_id = it->second.str_val;
    }
    if (auto it = root.obj_val.find("label");
        it != root.obj_val.end() && it->second.type == JsonVal::Type::String) {
        spec.label = it->second.str_val;
    }
    if (auto it = root.obj_val.find("git_repo_path");
        it != root.obj_val.end() && it->second.type == JsonVal::Type::String) {
        if (!utf8_to_wide(it->second.str_val, &spec.git_repo_path)) {
            if (error_out) *error_out = "spec git_repo_path UTF-8 解码失败";
            return false;
        }
    }
    if (auto it = root.obj_val.find("mounts"); it != root.obj_val.end()) {
        if (!parse_mount_array(it->second, &spec.mounts, error_out)) return false;
    }
    *out_spec = std::move(spec);
    return true;
}

bool create_workspace(const WorkspaceSpec &spec,
                      WorkspaceSessionInfo *out_info,
                      std::string *error_out) {
    if (spec.workspace_root.empty()) {
        if (error_out) *error_out = "workspace_root 不能为空";
        return false;
    }
    if (is_forbidden_system_root(spec.workspace_root)) {
        if (error_out) *error_out = "域边界拒绝：workspace_root 不得落入系统受控目录 (ProgramData/Program Files FastFS/FastGit)";
        return false;
    }
    if (spec.git_repo_path.empty() && spec.mounts.empty()) {
        if (error_out) *error_out = "工作区至少需要配置 git_repo_path 或一个 FastFS mount";
        return false;
    }

    std::string sid = spec.session_id.empty() ? generate_random_session_id() : spec.session_id;
    if (!is_valid_identifier(sid)) {
        if (error_out) *error_out = "非法 session_id: " + sid;
        return false;
    }

    if (!spec.git_repo_path.empty()) {
        if (contains_fastgit_marker(spec.git_repo_path)) {
            if (error_out) *error_out = "一核两域边界拒绝：不得通过沙箱接管已由 FastGit 监督部署的工作区 (.fastgit / ProgramData\\FastGit)";
            return false;
        }
        std::wstring git_dir;
        if (!resolve_git_dir(spec.git_repo_path, &git_dir)) {
            if (error_out) *error_out = "git_repo_path 不是合法的 Git 工作仓或裸仓";
            return false;
        }
    }

    std::set<std::string> seen_names;
    for (const auto &ms : spec.mounts) {
        if (!is_valid_identifier(ms.name) || !seen_names.insert(ms.name).second) {
            if (error_out) *error_out = "mount 名称非法或重复: " + ms.name;
            return false;
        }
        if (contains_fastgit_marker(ms.source_path)) {
            if (error_out) *error_out = "一核两域边界拒绝：mount 源不得指向 FastGit 受控目录: " + ms.name;
            return false;
        }
        if (GetFileAttributesW(ms.source_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
            if (error_out) *error_out = "mount 源路径不存在: " + ms.name;
            return false;
        }
    }

    if (!ensure_directory_recursive(spec.workspace_root)) {
        if (error_out) *error_out = "创建 workspace_root 失败";
        return false;
    }

    const std::wstring session_dir = spec.workspace_root + L"\\" + [&]() {
        std::wstring w;
        utf8_to_wide(sid, &w);
        return w;
    }();
    if (GetFileAttributesW(session_dir.c_str()) != INVALID_FILE_ATTRIBUTES) {
        if (error_out) *error_out = "工作区会话已存在: " + sid;
        return false;
    }

    if (!ensure_directory_recursive(session_dir) ||
        !ensure_directory_recursive(session_dir + L"\\code\\upper") ||
        !ensure_directory_recursive(session_dir + L"\\code\\snapshots")) {
        remove_fs_tree(session_dir);
        if (error_out) *error_out = "创建会话代码隔离目录失败";
        return false;
    }

    for (const auto &ms : spec.mounts) {
        std::wstring wname;
        utf8_to_wide(ms.name, &wname);
        if (!ensure_directory_recursive(session_dir + L"\\mounts\\" + wname + L"\\upper") ||
            !ensure_directory_recursive(session_dir + L"\\mounts\\" + wname + L"\\snapshots")) {
            remove_fs_tree(session_dir);
            if (error_out) *error_out = "创建挂载隔离目录失败: " + ms.name;
            return false;
        }
    }

    WorkspaceSessionInfo info{};
    info.schema_version = 1u;
    info.session_id = std::move(sid);
    info.label = spec.label;
    info.state = "CREATED";
    info.session_dir = session_dir;
    info.git_repo_path = spec.git_repo_path;
    info.code_upper_dir = session_dir + L"\\code\\upper";
    info.mounts = spec.mounts;
    info.created_epoch_ms = current_epoch_ms();

    if (!save_session_manifest(info, error_out)) {
        remove_fs_tree(session_dir);
        return false;
    }

    if (out_info) *out_info = std::move(info);
    return true;
}

bool inspect_workspace(const std::wstring &workspace_root,
                       const std::string &session_id,
                       WorkspaceSessionInfo *out_info,
                       std::string *error_out) {
    if (!out_info || workspace_root.empty() || !is_valid_identifier(session_id)) {
        if (error_out) *error_out = "inspect_workspace 参数无效";
        return false;
    }
    std::wstring wid;
    utf8_to_wide(session_id, &wid);
    return load_session_manifest(workspace_root + L"\\" + wid, out_info, error_out);
}

bool list_workspaces(const std::wstring &workspace_root,
                     std::vector<WorkspaceSessionInfo> *out_list,
                     std::string *error_out) {
    if (!out_list || workspace_root.empty()) {
        if (error_out) *error_out = "list_workspaces 参数无效";
        return false;
    }
    out_list->clear();
    const DWORD attrs = GetFileAttributesW(workspace_root.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        return true; // 根目录尚未创建视为空列表
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        if (error_out) *error_out = "workspace_root 不是目录";
        return false;
    }

    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((workspace_root + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return true;
    do {
        if (std::wcscmp(fd.cFileName, L".") == 0 ||
            std::wcscmp(fd.cFileName, L"..") == 0) continue;
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
        const std::wstring sdir = workspace_root + L"\\" + fd.cFileName;
        WorkspaceSessionInfo info{};
        std::string ignore_err;
        if (load_session_manifest(sdir, &info, &ignore_err)) {
            out_list->push_back(std::move(info));
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);

    std::sort(out_list->begin(), out_list->end(),
              [](const WorkspaceSessionInfo &a, const WorkspaceSessionInfo &b) {
                  return a.session_id < b.session_id;
              });
    return true;
}

bool open_workspace(const std::wstring &workspace_root,
                    const std::string &session_id,
                    std::unique_ptr<WorkspaceSessionHandle> *out_handle,
                    std::string *error_out) {
    if (!out_handle) return false;
    WorkspaceSessionInfo info{};
    if (!inspect_workspace(workspace_root, session_id, &info, error_out)) return false;

    std::unique_ptr<OverlayFs> code_ovl;
    if (!info.git_repo_path.empty()) {
        if (contains_fastgit_marker(info.git_repo_path)) {
            if (error_out) *error_out = "一核两域边界拒绝：git_repo_path 已变成 FastGit 受控目录";
            return false;
        }
        std::wstring git_dir;
        if (!resolve_git_dir(info.git_repo_path, &git_dir)) {
            if (error_out) *error_out = "宿主 Git 仓库不可访问或已损坏";
            return false;
        }
        auto git_lower = vfsbridge_create_backend(BackendType::GitFs, git_dir);
        if (!git_lower) {
            if (error_out) *error_out = "打开 GitBackend 失败（请确认 git-backend.dll 已加载）";
            return false;
        }
        code_ovl = std::make_unique<OverlayFs>(
            std::make_unique<NtfsBackend>(info.code_upper_dir),
            std::move(git_lower));
    }

    std::map<std::string, std::unique_ptr<OverlayFs>> cow_mounts;
    std::map<std::string, std::unique_ptr<Backend>> ro_mounts;
    for (const auto &ms : info.mounts) {
        auto lower = open_fastfs_lower(ms, error_out);
        if (!lower) return false;
        if (ms.readonly) {
            ro_mounts[ms.name] = std::move(lower);
        } else {
            std::wstring wname;
            utf8_to_wide(ms.name, &wname);
            const std::wstring mupper = info.session_dir + L"\\mounts\\" + wname + L"\\upper";
            cow_mounts[ms.name] = std::make_unique<OverlayFs>(
                std::make_unique<NtfsBackend>(mupper),
                std::move(lower));
        }
    }

    *out_handle = std::make_unique<WorkspaceSessionHandle>(
        std::move(info), std::move(code_ovl), std::move(cow_mounts), std::move(ro_mounts));
    return true;
}

bool restore_workspace(const std::wstring &workspace_root,
                       const std::string &session_id,
                       WorkspaceSessionInfo *out_info,
                       std::string *error_out) {
    std::unique_ptr<WorkspaceSessionHandle> handle;
    if (!open_workspace(workspace_root, session_id, &handle, error_out)) return false;
    WorkspaceSessionInfo info = handle->info();
    info.state = "RESTORED";
    if (!save_session_manifest(info, error_out)) return false;
    if (out_info) *out_info = std::move(info);
    return true;
}

bool snapshot_workspace(const std::wstring &workspace_root,
                        const std::string &session_id,
                        const std::string &snapshot_name,
                        WorkspaceSnapshotRecord *out_rec,
                        std::string *error_out) {
    if (!is_valid_identifier(snapshot_name)) {
        if (error_out) *error_out = "非法快照名称: " + snapshot_name;
        return false;
    }
    std::unique_ptr<WorkspaceSessionHandle> handle;
    if (!open_workspace(workspace_root, session_id, &handle, error_out)) return false;

    WorkspaceSessionInfo info = handle->info();
    std::wstring wsnap;
    utf8_to_wide(snapshot_name, &wsnap);

    WorkspaceSnapshotRecord rec{};
    rec.name = snapshot_name;
    rec.created_epoch_ms = current_epoch_ms();

    if (handle->code_overlay()) {
        fastfs::diff::ExportDiffOptions opt{};
        opt.upper_dir = info.code_upper_dir;
        opt.lowers = {handle->code_overlay()->lower_backend()};
        opt.output_path = info.session_dir + L"\\code\\snapshots\\" + wsnap;
        opt.format = fastfs::diff::DiffPackageFormat::Dir;
        fastfs::diff::DiffManifest m{};
        if (!fastfs::diff::export_overlay_diff(opt, &m, error_out)) return false;
        rec.code_files = m.files.size();
    }

    for (const auto &ms : info.mounts) {
        if (ms.readonly) continue;
        OverlayFs *movl = handle->mount_overlay(ms.name);
        if (!movl) continue;
        std::wstring wname;
        utf8_to_wide(ms.name, &wname);
        fastfs::diff::ExportDiffOptions opt{};
        opt.upper_dir = info.session_dir + L"\\mounts\\" + wname + L"\\upper";
        opt.lowers = {movl->lower_backend()};
        opt.output_path = info.session_dir + L"\\mounts\\" + wname + L"\\snapshots\\" + wsnap;
        opt.format = fastfs::diff::DiffPackageFormat::Dir;
        fastfs::diff::DiffManifest m{};
        if (!fastfs::diff::export_overlay_diff(opt, &m, error_out)) return false;
        rec.mount_files += m.files.size();
    }

    auto it = std::find_if(info.snapshots.begin(), info.snapshots.end(),
                           [&](const WorkspaceSnapshotRecord &r) { return r.name == snapshot_name; });
    if (it != info.snapshots.end()) *it = rec;
    else info.snapshots.push_back(rec);

    if (!save_session_manifest(info, error_out)) return false;
    if (out_rec) *out_rec = rec;
    return true;
}

bool rollback_workspace(const std::wstring &workspace_root,
                        const std::string &session_id,
                        const std::string &snapshot_name,
                        std::string *error_out) {
    if (!is_valid_identifier(snapshot_name)) {
        if (error_out) *error_out = "非法快照名称: " + snapshot_name;
        return false;
    }
    WorkspaceSessionInfo info{};
    if (!inspect_workspace(workspace_root, session_id, &info, error_out)) return false;

    auto snap_it = std::find_if(info.snapshots.begin(), info.snapshots.end(),
                                [&](const WorkspaceSnapshotRecord &r) { return r.name == snapshot_name; });
    if (snap_it == info.snapshots.end()) {
        if (error_out) *error_out = "快照不存在: " + snapshot_name;
        return false;
    }

    std::wstring wsnap;
    utf8_to_wide(snapshot_name, &wsnap);

    // 预校验所有快照目录存在且 manifest 合法后再原地替换（fail-closed）
    if (!info.git_repo_path.empty()) {
        fastfs::diff::DiffManifest m{};
        if (!fastfs::diff::inspect_overlay_diff(info.session_dir + L"\\code\\snapshots\\" + wsnap,
                                                &m, error_out)) {
            return false;
        }
    }
    for (const auto &ms : info.mounts) {
        if (ms.readonly) continue;
        std::wstring wname;
        utf8_to_wide(ms.name, &wname);
        fastfs::diff::DiffManifest m{};
        if (!fastfs::diff::inspect_overlay_diff(
                info.session_dir + L"\\mounts\\" + wname + L"\\snapshots\\" + wsnap,
                &m, error_out)) {
            return false;
        }
    }

    if (!info.git_repo_path.empty()) {
        const std::wstring code_snap = info.session_dir + L"\\code\\snapshots\\" + wsnap;
        if (!remove_fs_tree(info.code_upper_dir) ||
            !ensure_directory_recursive(info.code_upper_dir)) {
            if (error_out) *error_out = "清空 code upper 目录失败";
            return false;
        }
        fastfs::diff::ApplyDiffSummary sum{};
        if (!fastfs::diff::apply_overlay_diff(code_snap, info.code_upper_dir, &sum, error_out)) {
            return false;
        }
    }

    for (const auto &ms : info.mounts) {
        if (ms.readonly) continue;
        std::wstring wname;
        utf8_to_wide(ms.name, &wname);
        const std::wstring mupper = info.session_dir + L"\\mounts\\" + wname + L"\\upper";
        const std::wstring msnap = info.session_dir + L"\\mounts\\" + wname + L"\\snapshots\\" + wsnap;
        if (!remove_fs_tree(mupper) || !ensure_directory_recursive(mupper)) {
            if (error_out) *error_out = "清空 mount upper 目录失败: " + ms.name;
            return false;
        }
        fastfs::diff::ApplyDiffSummary sum{};
        if (!fastfs::diff::apply_overlay_diff(msnap, mupper, &sum, error_out)) {
            return false;
        }
    }

    return true;
}

bool export_workspace_diff(const std::wstring &workspace_root,
                           const std::string &session_id,
                           const std::wstring &output_dir,
                           bool zip_format,
                           std::string *error_out) {
    if (output_dir.empty()) {
        if (error_out) *error_out = "export_workspace_diff output_dir 不能为空";
        return false;
    }
    std::unique_ptr<WorkspaceSessionHandle> handle;
    if (!open_workspace(workspace_root, session_id, &handle, error_out)) return false;

    const WorkspaceSessionInfo &info = handle->info();
    if (!ensure_directory_recursive(output_dir)) {
        if (error_out) *error_out = "创建工作区差异输出目录失败";
        return false;
    }

    const fastfs::diff::DiffPackageFormat fmt = zip_format
        ? fastfs::diff::DiffPackageFormat::Zip
        : fastfs::diff::DiffPackageFormat::Dir;

    if (handle->code_overlay()) {
        fastfs::diff::ExportDiffOptions opt{};
        opt.upper_dir = info.code_upper_dir;
        opt.lowers = {handle->code_overlay()->lower_backend()};
        opt.output_path = output_dir + (zip_format ? L"\\code.zip" : L"\\code");
        opt.format = fmt;
        if (!fastfs::diff::export_overlay_diff(opt, nullptr, error_out)) return false;
    }

    for (const auto &ms : info.mounts) {
        if (ms.readonly) continue;
        OverlayFs *movl = handle->mount_overlay(ms.name);
        if (!movl) continue;
        std::wstring wname;
        utf8_to_wide(ms.name, &wname);
        fastfs::diff::ExportDiffOptions opt{};
        opt.upper_dir = info.session_dir + L"\\mounts\\" + wname + L"\\upper";
        opt.lowers = {movl->lower_backend()};
        opt.output_path = output_dir + L"\\mount_" + wname + (zip_format ? L".zip" : L"");
        opt.format = fmt;
        if (!fastfs::diff::export_overlay_diff(opt, nullptr, error_out)) return false;
    }
    return true;
}

bool destroy_workspace(const std::wstring &workspace_root,
                       const std::string &session_id,
                       std::string *error_out) {
    WorkspaceSessionInfo info{};
    if (!inspect_workspace(workspace_root, session_id, &info, error_out)) {
        return false;
    }
    if (info.session_id != session_id || is_forbidden_system_root(info.session_dir)) {
        if (error_out) *error_out = "destroy_workspace 归属核验失败，拒绝删除";
        return false;
    }
    if (!remove_fs_tree(info.session_dir)) {
        if (error_out) *error_out = "删除工作区会话目录失败";
        return false;
    }
    return true;
}

std::string format_workspace_info_json(const WorkspaceSessionInfo &info) {
    std::string dir_u8, repo_u8, code_u8;
    wide_to_utf8(info.session_dir, &dir_u8);
    wide_to_utf8(info.git_repo_path, &repo_u8);
    wide_to_utf8(info.code_upper_dir, &code_u8);

    std::ostringstream oss;
    oss << "{\"schema_version\":" << info.schema_version << ","
        << "\"session_id\":\"" << json_escape(info.session_id) << "\","
        << "\"label\":\"" << json_escape(info.label) << "\","
        << "\"state\":\"" << json_escape(info.state) << "\","
        << "\"created_epoch_ms\":" << info.created_epoch_ms << ","
        << "\"session_dir\":\"" << json_escape(dir_u8) << "\","
        << "\"git_repo_path\":\"" << json_escape(repo_u8) << "\","
        << "\"code_upper_dir\":\"" << json_escape(code_u8) << "\","
        << "\"mounts\":[";
    for (size_t i = 0; i < info.mounts.size(); ++i) {
        if (i > 0) oss << ",";
        std::string src_u8;
        wide_to_utf8(info.mounts[i].source_path, &src_u8);
        oss << "{\"name\":\"" << json_escape(info.mounts[i].name) << "\","
            << "\"source_path\":\"" << json_escape(src_u8) << "\","
            << "\"backend\":\"" << json_escape(info.mounts[i].backend_override) << "\","
            << "\"readonly\":" << (info.mounts[i].readonly ? "true" : "false") << "}";
    }
    oss << "],\"snapshots\":[";
    for (size_t i = 0; i < info.snapshots.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "{\"name\":\"" << json_escape(info.snapshots[i].name) << "\","
            << "\"created_epoch_ms\":" << info.snapshots[i].created_epoch_ms << ","
            << "\"code_files\":" << info.snapshots[i].code_files << ","
            << "\"mount_files\":" << info.snapshots[i].mount_files << "}";
    }
    oss << "]}";
    return oss.str();
}

std::string format_workspace_list_json(const std::vector<WorkspaceSessionInfo> &list) {
    std::ostringstream oss;
    oss << "{\"ok\":true,\"command\":\"workspace-list\",\"count\":" << list.size()
        << ",\"workspaces\":[";
    for (size_t i = 0; i < list.size(); ++i) {
        if (i > 0) oss << ",";
        oss << format_workspace_info_json(list[i]);
    }
    oss << "]}";
    return oss.str();
}

} // namespace fastfs::workspace
