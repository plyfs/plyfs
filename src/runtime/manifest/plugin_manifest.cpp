#include "plugin_manifest.h"

#include <windows.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <map>
#include <string>
#include <vector>

namespace fastfs::manifest {
namespace {

std::string to_lower_ascii(std::string value)
{
    for (char &ch : value) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return value;
}

std::wstring widen_ascii(const std::string &text)
{
    return std::wstring(text.begin(), text.end());
}

std::wstring join_path(const std::wstring &parent, const std::wstring &name)
{
    if (parent.empty() || parent.back() == L'\\' || parent.back() == L'/') {
        return parent + name;
    }
    return parent + L"\\" + name;
}

std::wstring parent_path(const std::wstring &path)
{
    const size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

bool read_file_bounded(const std::wstring &path, std::string *out, std::string *error)
{
    if (out == nullptr) return false;
    out->clear();
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        if (error) *error = "plugins.manifest not found or cannot be opened";
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    LARGE_INTEGER size{};
    bool ok = GetFileInformationByHandle(file, &info) != FALSE &&
              (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0 &&
              GetFileSizeEx(file, &size) != FALSE &&
              size.QuadPart >= 0 && size.QuadPart <= 4 * 1024 * 1024;
    if (ok) {
        out->resize(static_cast<size_t>(size.QuadPart));
        if (!out->empty()) {
            DWORD got = 0;
            ok = ReadFile(file, out->data(), static_cast<DWORD>(out->size()), &got, nullptr) != FALSE &&
                 got == out->size();
        }
    }
    CloseHandle(file);
    if (!ok && error) *error = "plugins.manifest read or size/reparse check failed";
    return ok;
}

bool is_hex64(const std::string &text)
{
    if (text.size() != 64) return false;
    for (char ch : text) {
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
              (ch >= 'A' && ch <= 'F'))) {
            return false;
        }
    }
    return true;
}

// ------------------------------------------------------------------
// 轻量零依赖 JSON 解析器（受限嵌套与长度，纯 MIT）
// ------------------------------------------------------------------
struct JsonValue {
    enum class Kind { Null, Bool, Number, String, Array, Object };
    Kind kind = Kind::Null;
    bool bool_val = false;
    int64_t int_val = 0;
    std::string str_val;
    std::vector<JsonValue> arr_val;
    std::map<std::string, JsonValue> obj_val;

    const JsonValue *get(const char *key) const
    {
        if (kind != Kind::Object) return nullptr;
        auto it = obj_val.find(key);
        return it == obj_val.end() ? nullptr : &it->second;
    }
};

class JsonParser final {
public:
    explicit JsonParser(const std::string &src) : s_(src) {}

    bool parse(JsonValue *out)
    {
        skip_ws();
        if (!parse_value(out, 0)) return false;
        skip_ws();
        return pos_ == s_.size();
    }

private:
    void skip_ws()
    {
        while (pos_ < s_.size() &&
               (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n')) {
            ++pos_;
        }
    }

    bool parse_value(JsonValue *out, int depth)
    {
        if (depth > 16) return false;
        skip_ws();
        if (pos_ >= s_.size()) return false;
        const char ch = s_[pos_];
        if (ch == '{') return parse_object(out, depth + 1);
        if (ch == '[') return parse_array(out, depth + 1);
        if (ch == '"') {
            out->kind = JsonValue::Kind::String;
            return parse_string(&out->str_val);
        }
        if (ch == 't' && s_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            out->kind = JsonValue::Kind::Bool;
            out->bool_val = true;
            return true;
        }
        if (ch == 'f' && s_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            out->kind = JsonValue::Kind::Bool;
            out->bool_val = false;
            return true;
        }
        if (ch == 'n' && s_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            out->kind = JsonValue::Kind::Null;
            return true;
        }
        if (ch == '-' || (ch >= '0' && ch <= '9')) {
            return parse_number(out);
        }
        return false;
    }

    bool parse_string(std::string *out)
    {
        if (pos_ >= s_.size() || s_[pos_] != '"') return false;
        ++pos_;
        out->clear();
        while (pos_ < s_.size()) {
            const char ch = s_[pos_++];
            if (ch == '"') return true;
            if (static_cast<unsigned char>(ch) < 0x20) return false;
            if (ch == '\\') {
                if (pos_ >= s_.size()) return false;
                const char esc = s_[pos_++];
                switch (esc) {
                case '"': out->push_back('"'); break;
                case '\\': out->push_back('\\'); break;
                case '/': out->push_back('/'); break;
                case 'b': out->push_back('\b'); break;
                case 'f': out->push_back('\f'); break;
                case 'n': out->push_back('\n'); break;
                case 'r': out->push_back('\r'); break;
                case 't': out->push_back('\t'); break;
                case 'u': {
                    if (pos_ + 4 > s_.size()) return false;
                    uint32_t cp = 0;
                    for (int i = 0; i < 4; ++i) {
                        const char h = s_[pos_++];
                        cp <<= 4;
                        if (h >= '0' && h <= '9') cp |= static_cast<uint32_t>(h - '0');
                        else if (h >= 'a' && h <= 'f') cp |= static_cast<uint32_t>(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') cp |= static_cast<uint32_t>(h - 'A' + 10);
                        else return false;
                    }
                    if (cp <= 0x7Fu) {
                        out->push_back(static_cast<char>(cp));
                    } else if (cp <= 0x7FFu) {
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
            } else {
                out->push_back(ch);
            }
        }
        return false;
    }

    bool parse_number(JsonValue *out)
    {
        const size_t start = pos_;
        if (s_[pos_] == '-') ++pos_;
        if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
            return false;
        }
        while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
            ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == '.' || s_[pos_] == 'e' || s_[pos_] == 'E')) {
            return false;
        }
        const std::string num_text = s_.substr(start, pos_ - start);
        char *endp = nullptr;
        errno = 0;
        const long long parsed = std::strtoll(num_text.c_str(), &endp, 10);
        if (errno != 0 || endp != num_text.c_str() + num_text.size()) return false;
        out->kind = JsonValue::Kind::Number;
        out->int_val = static_cast<int64_t>(parsed);
        return true;
    }

    bool parse_array(JsonValue *out, int depth)
    {
        ++pos_;
        out->kind = JsonValue::Kind::Array;
        out->arr_val.clear();
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == ']') {
            ++pos_;
            return true;
        }
        for (;;) {
            JsonValue elem;
            if (!parse_value(&elem, depth)) return false;
            out->arr_val.push_back(std::move(elem));
            if (out->arr_val.size() > 256) return false;
            skip_ws();
            if (pos_ >= s_.size()) return false;
            if (s_[pos_] == ']') {
                ++pos_;
                return true;
            }
            if (s_[pos_] != ',') return false;
            ++pos_;
        }
    }

    bool parse_object(JsonValue *out, int depth)
    {
        ++pos_;
        out->kind = JsonValue::Kind::Object;
        out->obj_val.clear();
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == '}') {
            ++pos_;
            return true;
        }
        for (;;) {
            skip_ws();
            std::string key;
            if (!parse_string(&key)) return false;
            skip_ws();
            if (pos_ >= s_.size() || s_[pos_] != ':') return false;
            ++pos_;
            JsonValue val;
            if (!parse_value(&val, depth)) return false;
            out->obj_val[key] = std::move(val);
            if (out->obj_val.size() > 128) return false;
            skip_ws();
            if (pos_ >= s_.size()) return false;
            if (s_[pos_] == '}') {
                ++pos_;
                return true;
            }
            if (s_[pos_] != ',') return false;
            ++pos_;
        }
    }

    const std::string &s_;
    size_t pos_ = 0;
};

ManifestProbeTier parse_probe_tier(const std::string &text)
{
    const std::string lower = to_lower_ascii(text);
    if (lower == "transport") return ManifestProbeTier::Transport;
    if (lower == "block" || lower == "container" || lower == "blockcontainer") {
        return ManifestProbeTier::BlockContainer;
    }
    if (lower == "volume" || lower == "partition" || lower == "volumepartition") {
        return ManifestProbeTier::VolumePartition;
    }
    return ManifestProbeTier::FileSystem;
}

bool parse_option_type(const std::string &text, ManifestOptionType *out)
{
    const std::string lower = to_lower_ascii(text);
    if (lower == "string") { *out = ManifestOptionType::String; return true; }
    if (lower == "integer" || lower == "int") { *out = ManifestOptionType::Integer; return true; }
    if (lower == "boolean" || lower == "bool") { *out = ManifestOptionType::Boolean; return true; }
    if (lower == "enum") { *out = ManifestOptionType::Enum; return true; }
    if (lower == "secret") { *out = ManifestOptionType::Secret; return true; }
    return false;
}

uint32_t parse_caps_array(const JsonValue *caps_val)
{
    if (caps_val == nullptr || caps_val->kind != JsonValue::Kind::Array) {
        return MANIFEST_CAP_READONLY;
    }
    uint32_t caps = 0;
    for (const auto &item : caps_val->arr_val) {
        if (item.kind != JsonValue::Kind::String) continue;
        const std::string s = to_lower_ascii(item.str_val);
        if (s == "ro" || s == "readonly") caps |= MANIFEST_CAP_READONLY;
        else if (s == "rw" || s == "writable") caps |= MANIFEST_CAP_WRITABLE;
        else if (s == "container" || s == "block_container") caps |= MANIFEST_CAP_BLOCK_CONTAINER;
        else if (s == "http" || s == "remote_http") caps |= MANIFEST_CAP_REMOTE_HTTP;
        else if (s == "shell" || s == "shell_visible") caps |= MANIFEST_CAP_SHELL_VISIBLE;
        else if (s == "sftp" || s == "remote_sftp") caps |= MANIFEST_CAP_REMOTE_SFTP;
    }
    if ((caps & (MANIFEST_CAP_READONLY | MANIFEST_CAP_WRITABLE)) == 0) {
        caps |= MANIFEST_CAP_READONLY;
    }
    return caps;
}

bool parse_plugin_metadata_json(const std::string &json_text,
                                ManifestPluginEntry *plugin,
                                std::string *error)
{
    JsonValue root;
    JsonParser parser(json_text);
    if (!parser.parse(&root) || root.kind != JsonValue::Kind::Object) {
        if (error) *error = "invalid plugin metadata JSON";
        return false;
    }
    plugin->has_metadata = true;
    if (const auto *v = root.get("kind"); v && v->kind == JsonValue::Kind::String) {
        plugin->kind = to_lower_ascii(v->str_val);
    }
    if (const auto *v = root.get("license"); v && v->kind == JsonValue::Kind::String) {
        plugin->license = to_lower_ascii(v->str_val);
    }
    if (const auto *v = root.get("frontend"); v && v->kind == JsonValue::Kind::String) {
        plugin->frontend = to_lower_ascii(v->str_val);
    }
    if (const auto *v = root.get("display_name"); v && v->kind == JsonValue::Kind::String) {
        plugin->display_name = v->str_val;
    }
    if (const auto *v = root.get("display_name_zh"); v && v->kind == JsonValue::Kind::String) {
        plugin->display_name_zh = v->str_val;
    }
    if (const auto *v = root.get("container_extensions"); v && v->kind == JsonValue::Kind::Array) {
        for (const auto &ext : v->arr_val) {
            if (ext.kind != JsonValue::Kind::String || ext.str_val.empty()) continue;
            std::string e = to_lower_ascii(ext.str_val);
            if (e[0] != '.') e.insert(e.begin(), '.');
            plugin->container_extensions.push_back(std::move(e));
        }
    }

    if (const auto *backends_val = root.get("backends");
        backends_val && backends_val->kind == JsonValue::Kind::Array) {
        for (const auto &bval : backends_val->arr_val) {
            if (bval.kind != JsonValue::Kind::Object) return false;
            const auto *name_val = bval.get("name");
            if (!name_val || name_val->kind != JsonValue::Kind::String || name_val->str_val.empty()) {
                return false;
            }
            ManifestBackendEntry entry;
            entry.name = to_lower_ascii(name_val->str_val);
            entry.plugin_dll = plugin->plugin_dll;
            entry.license = plugin->license;
            if (const auto *bl = bval.get("license"); bl && bl->kind == JsonValue::Kind::String) {
                entry.license = to_lower_ascii(bl->str_val);
            }
            entry.capabilities = parse_caps_array(bval.get("caps"));
            if (const auto *t = bval.get("tier"); t && t->kind == JsonValue::Kind::String) {
                entry.probe_tier = parse_probe_tier(t->str_val);
            }
            if (const auto *p = bval.get("priority"); p && p->kind == JsonValue::Kind::Number) {
                entry.probe_priority = static_cast<int32_t>(p->int_val);
            }
            if (const auto *sv = bval.get("shell_visible"); sv && sv->kind == JsonValue::Kind::Bool) {
                entry.shell_visible = sv->bool_val;
                if (sv->bool_val) entry.capabilities |= MANIFEST_CAP_SHELL_VISIBLE;
            } else {
                entry.shell_visible = (entry.capabilities & MANIFEST_CAP_SHELL_VISIBLE) != 0;
            }
            if (const auto *exts = bval.get("extensions"); exts && exts->kind == JsonValue::Kind::Array) {
                for (const auto &ext : exts->arr_val) {
                    if (ext.kind != JsonValue::Kind::String || ext.str_val.empty()) continue;
                    std::string e = to_lower_ascii(ext.str_val);
                    if (e[0] != '.') e.insert(e.begin(), '.');
                    entry.extensions.push_back(std::move(e));
                }
            }
            if (const auto *opts = bval.get("options"); opts && opts->kind == JsonValue::Kind::Array) {
                for (const auto &oval : opts->arr_val) {
                    if (oval.kind != JsonValue::Kind::Object) return false;
                    const auto *oname = oval.get("name");
                    if (!oname || oname->kind != JsonValue::Kind::String || oname->str_val.empty()) {
                        return false;
                    }
                    ManifestOptionSpec spec;
                    spec.name = to_lower_ascii(oname->str_val);
                    if (const auto *ot = oval.get("type"); ot && ot->kind == JsonValue::Kind::String) {
                        if (!parse_option_type(ot->str_val, &spec.type)) return false;
                    }
                    if (const auto *req = oval.get("required"); req && req->kind == JsonValue::Kind::Bool) {
                        spec.required = req->bool_val;
                    }
                    if (const auto *sens = oval.get("sensitive"); sens && sens->kind == JsonValue::Kind::Bool) {
                        spec.sensitive = sens->bool_val;
                    }
                    if (spec.type == ManifestOptionType::Secret) {
                        spec.sensitive = true;
                    }
                    if (const auto *defv = oval.get("default"); defv && defv->kind == JsonValue::Kind::String) {
                        spec.default_value = defv->str_val;
                    }
                    if (const auto *av = oval.get("values"); av && av->kind == JsonValue::Kind::Array) {
                        for (const auto &v : av->arr_val) {
                            if (v.kind == JsonValue::Kind::String) {
                                spec.allowed_values.push_back(v.str_val);
                            }
                        }
                    }
                    const auto *minv = oval.get("min");
                    const auto *maxv = oval.get("max");
                    if (minv && maxv &&
                        minv->kind == JsonValue::Kind::Number &&
                        maxv->kind == JsonValue::Kind::Number) {
                        spec.min_value = minv->int_val;
                        spec.max_value = maxv->int_val;
                        spec.has_range = spec.min_value <= spec.max_value;
                    }
                    if (const auto *desc = oval.get("description"); desc && desc->kind == JsonValue::Kind::String) {
                        spec.description = desc->str_val;
                    }
                    entry.options.push_back(std::move(spec));
                }
            }
            plugin->backends.push_back(std::move(entry));
        }
    }
    return true;
}

bool ends_with_ci(const std::string &path_lower, const std::string &ext_lower)
{
    return path_lower.size() >= ext_lower.size() &&
           path_lower.compare(path_lower.size() - ext_lower.size(),
                              ext_lower.size(), ext_lower) == 0;
}

bool ascii_wstring_lower(const std::wstring &input, std::string *out)
{
    out->clear();
    out->reserve(input.size());
    for (wchar_t ch : input) {
        if (ch < 0x80) {
            out->push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
        } else {
            // 非 ASCII 字符仅保留占位符用于后缀 ASCII 扩展名匹配（不影响末尾 .ext 判定）
            out->push_back('?');
        }
    }
    return true;
}

} // namespace

bool is_license_allowed_for_package(const std::string &license) noexcept
{
    const std::string lower = to_lower_ascii(license);
#if defined(UNIONFS_PACKAGE_MIT_ONLY)
    return lower == "mit" || lower == "bsd" || lower == "bsd-2-clause" ||
           lower == "bsd-3-clause" || lower == "0bsd" || lower == "zlib" ||
           lower == "isc" || lower == "apache-2.0";
#else
    return !lower.empty();
#endif
}

bool is_syntactically_safe_dll_filename(const std::wstring &name) noexcept
{
    if (name.empty() || name.size() > 64) return false;
    std::string ascii;
    ascii.reserve(name.size());
    for (wchar_t ch : name) {
        if (ch <= 0x20 || ch >= 0x7f) return false;
        const char c = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_' || c == '.')) {
            return false;
        }
        ascii.push_back(c);
    }
    if (ascii.size() <= 4 || ascii.compare(ascii.size() - 4, 4, ".dll") != 0) {
        return false;
    }
    if (!((ascii[0] >= 'a' && ascii[0] <= 'z') || (ascii[0] >= '0' && ascii[0] <= '9'))) {
        return false;
    }
    for (size_t i = 0; i < ascii.size() - 4; ++i) {
        if (ascii[i] == '.') return false;
    }
    return true;
}

bool is_safe_plugin_filename(const std::wstring &name) noexcept
{
    if (name.empty() || name.size() > 64) return false;
    std::string ascii;
    ascii.reserve(name.size());
    for (wchar_t ch : name) {
        if (ch <= 0x20 || ch >= 0x7f) return false;
        const char c = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_' || c == '.')) {
            return false;
        }
        ascii.push_back(c);
    }
    auto ends_with = [&](const char *suffix) -> bool {
        const size_t n = std::strlen(suffix);
        return ascii.size() > n &&
               ascii.compare(ascii.size() - n, n, suffix) == 0;
    };
    const bool is_backend = ends_with("-backend.dll");
    const bool is_frontend = ends_with("-frontend.dll");
    const bool is_service_ext = ends_with("-service-ext.dll");
    if (!is_backend && !is_frontend && !is_service_ext) return false;
    const size_t suffix_len = is_backend ? 12 : (is_frontend ? 13 : 16);
    const size_t stem_len = ascii.size() - suffix_len;
    if (stem_len == 0) return false;
    for (size_t i = 0; i < stem_len; ++i) {
        if (ascii[i] == '.') return false;
    }
    return true;
}

std::wstring executable_plugins_directory()
{
    std::vector<wchar_t> buffer(1024);
    for (;;) {
        const DWORD length = GetModuleFileNameW(
            nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (length == 0) return std::wstring();
        if (length < buffer.size() - 1) {
            return join_path(parent_path(std::wstring(buffer.data(), length)), L"plugins");
        }
        if (buffer.size() >= 32768) return std::wstring();
        buffer.resize(buffer.size() * 2);
    }
}

ManifestBackendEntry builtin_ntfs_backend_entry()
{
    ManifestBackendEntry entry;
    entry.name = "ntfs";
    entry.plugin_dll = L"";
    entry.license = "mit";
    entry.capabilities = MANIFEST_CAP_READONLY | MANIFEST_CAP_WRITABLE;
    entry.probe_tier = ManifestProbeTier::FileSystem;
    entry.probe_priority = 100;
    entry.shell_visible = false;
    entry.builtin = true;
    return entry;
}

bool load_plugin_manifest(const std::wstring &plugins_dir,
                          PluginManifest *out,
                          std::string *error)
{
    if (out == nullptr) return false;
    *out = {};
    out->plugins_dir = plugins_dir;
    if (error) error->clear();

    if (plugins_dir.empty()) {
        if (error) *error = "plugins directory is empty";
        return false;
    }

    std::string text;
    if (!read_file_bounded(join_path(plugins_dir, L"plugins.manifest"), &text, error)) {
        return false;
    }
    text.erase(std::remove(text.begin(), text.end(), '\r'), text.end());
    const std::string header = "unionfs-plugin-manifest-v1\n";
    if (text.rfind(header, 0) != 0) {
        if (error) *error = "invalid plugins.manifest header";
        return false;
    }

    size_t cursor = header.size();
    while (cursor < text.size()) {
        size_t end = text.find('\n', cursor);
        if (end == std::string::npos) end = text.size();
        const std::string line = text.substr(cursor, end - cursor);
        cursor = end == text.size() ? text.size() : end + 1;
        if (line.empty()) continue;

        const size_t t1 = line.find('\t');
        const size_t t2 = t1 == std::string::npos ? std::string::npos : line.find('\t', t1 + 1);
        const size_t t3 = t2 == std::string::npos ? std::string::npos : line.find('\t', t2 + 1);
        if (t1 == std::string::npos || t2 == std::string::npos) {
            if (error) *error = "malformed record in plugins.manifest";
            return false;
        }
        const std::string name_utf8 = line.substr(0, t1);
        const std::wstring dll_w = widen_ascii(name_utf8);
        const bool known_plugin_suffix = is_safe_plugin_filename(dll_w);
        if (!known_plugin_suffix && !is_syntactically_safe_dll_filename(dll_w)) {
            if (error) *error = "unsafe plugin filename in plugins.manifest";
            return false;
        }
        const std::string size_str = line.substr(t1 + 1, t2 - t1 - 1);
        const std::string sha_str = t3 == std::string::npos
            ? line.substr(t2 + 1)
            : line.substr(t2 + 1, t3 - t2 - 1);
        if (!is_hex64(sha_str)) {
            if (error) *error = "invalid SHA-256 hex in plugins.manifest";
            return false;
        }
        char *endp = nullptr;
        errno = 0;
        const unsigned long long parsed_size = std::strtoull(size_str.c_str(), &endp, 10);
        if (errno != 0 || size_str.empty() || endp != size_str.c_str() + size_str.size()) {
            if (error) *error = "invalid file size in plugins.manifest";
            return false;
        }

        ManifestPluginEntry plugin;
        plugin.plugin_dll = dll_w;
        plugin.plugin_dll_utf8 = name_utf8;
        plugin.file_size = static_cast<uint64_t>(parsed_size);
        plugin.sha256_hex = to_lower_ascii(sha_str);

        if (t3 != std::string::npos && t3 + 1 < line.size()) {
            const std::string json_part = line.substr(t3 + 1);
            if (!parse_plugin_metadata_json(json_part, &plugin, error)) {
                return false;
            }
        }
        if (!known_plugin_suffix) {
            // Forward-compatibility: skip syntactically valid future plugin categories
            // (e.g. a newer extension suffix) instead of invalidating the whole manifest.
            continue;
        }
        out->plugins.push_back(std::move(plugin));
    }
    return true;
}

const ManifestPluginEntry *find_plugin(const PluginManifest &manifest,
                                       const std::wstring &dll_name)
{
    for (const auto &plugin : manifest.plugins) {
        if (_wcsicmp(plugin.plugin_dll.c_str(), dll_name.c_str()) == 0) {
            return &plugin;
        }
    }
    return nullptr;
}

bool find_backend(const PluginManifest &manifest,
                  const std::string &backend_name,
                  ManifestBackendEntry *out,
                  bool include_disallowed)
{
    const std::string target = to_lower_ascii(backend_name);
    if (target == "ntfs") {
        // 仅当 manifest 尚未显式声明 "ntfs" 或用于内置 NTFS 目录挂载时；
        // 注意 full 模式下 ntfs-backend.dll 导出名已规范为 "ntfs-image"（与 builtin "ntfs" 区分）。
        if (out) *out = builtin_ntfs_backend_entry();
        return true;
    }
    for (const auto &plugin : manifest.plugins) {
        for (const auto &backend : plugin.backends) {
            if (backend.name == target) {
                if (!include_disallowed && !is_license_allowed_for_package(backend.license)) {
                    return false;
                }
                if (out) *out = backend;
                return true;
            }
        }
    }
    return false;
}

std::vector<ManifestBackendEntry> list_backends(const PluginManifest &manifest,
                                                bool include_builtin_ntfs,
                                                bool include_disallowed)
{
    std::vector<ManifestBackendEntry> result;
    if (include_builtin_ntfs) {
        result.push_back(builtin_ntfs_backend_entry());
    }
    for (const auto &plugin : manifest.plugins) {
        for (const auto &backend : plugin.backends) {
            if (!include_disallowed && !is_license_allowed_for_package(backend.license)) {
                continue;
            }
            result.push_back(backend);
        }
    }
    std::sort(result.begin(), result.end(),
              [](const ManifestBackendEntry &a, const ManifestBackendEntry &b) {
                  if (a.probe_tier != b.probe_tier) {
                      return static_cast<uint8_t>(a.probe_tier) <
                             static_cast<uint8_t>(b.probe_tier);
                  }
                  if (a.probe_priority != b.probe_priority) {
                      return a.probe_priority > b.probe_priority;
                  }
                  return a.name < b.name;
              });
    return result;
}

std::vector<ManifestBackendEntry> match_backends_by_extension(
    const PluginManifest &manifest,
    const std::wstring &path)
{
    std::string path_lower;
    ascii_wstring_lower(path, &path_lower);

    struct Candidate {
        ManifestBackendEntry entry;
        size_t ext_len = 0;
    };
    std::vector<Candidate> matches;
    for (const auto &plugin : manifest.plugins) {
        for (const auto &backend : plugin.backends) {
            if (!is_license_allowed_for_package(backend.license)) continue;
            size_t best_len = 0;
            for (const auto &ext : backend.extensions) {
                if (!ext.empty() && ends_with_ci(path_lower, ext) && ext.size() > best_len) {
                    best_len = ext.size();
                }
            }
            if (best_len > 0) {
                matches.push_back({backend, best_len});
            }
        }
    }
    std::sort(matches.begin(), matches.end(),
              [](const Candidate &a, const Candidate &b) {
                  if (a.ext_len != b.ext_len) return a.ext_len > b.ext_len;
                  if (a.entry.probe_priority != b.entry.probe_priority) {
                      return a.entry.probe_priority > b.entry.probe_priority;
                  }
                  return a.entry.name < b.entry.name;
              });
    std::vector<ManifestBackendEntry> out;
    out.reserve(matches.size());
    for (auto &m : matches) out.push_back(std::move(m.entry));
    return out;
}

std::vector<std::wstring> list_shell_visible_extensions(
    const PluginManifest &manifest)
{
    std::vector<std::string> raw;
    auto push_unique = [&](const std::string &ext) {
        std::string lower = to_lower_ascii(ext);
        if (lower.empty()) return;
        if (lower[0] != '.') lower.insert(lower.begin(), '.');
        if (std::find(raw.begin(), raw.end(), lower) == raw.end()) {
            raw.push_back(std::move(lower));
        }
    };

    for (const auto &plugin : manifest.plugins) {
        if (!is_license_allowed_for_package(plugin.license)) continue;
        bool plugin_has_shell_backend = false;
        for (const auto &backend : plugin.backends) {
            if (!is_license_allowed_for_package(backend.license)) continue;
            if (!backend.shell_visible) continue;
            plugin_has_shell_backend = true;
            for (const auto &ext : backend.extensions) {
                push_unique(ext);
            }
        }
        if (plugin_has_shell_backend) {
            for (const auto &cext : plugin.container_extensions) {
                push_unique(cext);
            }
        }
    }

    std::vector<std::wstring> out;
    out.reserve(raw.size());
    for (const auto &s : raw) {
        out.push_back(widen_ascii(s));
    }
    return out;
}

std::vector<ManifestPluginEntry> list_external_frontends(
    const PluginManifest &manifest)
{
    std::vector<ManifestPluginEntry> out;
    for (const auto &plugin : manifest.plugins) {
        if (plugin.kind != "frontend") continue;
        if (!is_license_allowed_for_package(plugin.license)) continue;
        if (plugin.frontend.empty()) continue;
        if (plugin.frontend == "winfsp" || plugin.frontend == "dokan" ||
            plugin.frontend == "projfs") {
            continue;
        }
        bool dup = false;
        for (const auto &existing : out) {
            if (existing.frontend == plugin.frontend) {
                dup = true;
                break;
            }
        }
        if (!dup) out.push_back(plugin);
    }
    return out;
}

bool option_is_sensitive(const ManifestBackendEntry &backend,
                         const std::string &name)
{
    const std::string key = to_lower_ascii(name);
    for (const auto &opt : backend.options) {
        if (opt.name == key) {
            return opt.sensitive || opt.type == ManifestOptionType::Secret;
        }
    }
    return false;
}

bool validate_backend_options(
    const ManifestBackendEntry &backend,
    const std::vector<std::pair<std::string, std::string>> &provided,
    std::string *error)
{
    if (error) error->clear();
    std::map<std::string, std::string> seen;
    for (const auto &kv : provided) {
        const std::string key = to_lower_ascii(kv.first);
        if (key.empty()) {
            if (error) *error = "empty option name";
            return false;
        }
        const ManifestOptionSpec *spec = nullptr;
        for (const auto &opt : backend.options) {
            if (opt.name == key) {
                spec = &opt;
                break;
            }
        }
        if (spec == nullptr) {
            if (error) *error = "unknown option '" + key + "' for backend '" + backend.name + "'";
            return false;
        }
        if (!seen.emplace(key, kv.second).second) {
            if (error) *error = "duplicate option '" + key + "'";
            return false;
        }

        const std::string &val = kv.second;
        if (val.empty() || val.find('\0') != std::string::npos) {
            if (error) *error = "empty or invalid value for option '" + key + "'";
            return false;
        }
        for (unsigned char c : val) {
            if (c < 0x20) {
                if (error) *error = "control character rejected in option '" + key + "'";
                return false;
            }
        }

        const bool redact = spec->sensitive || spec->type == ManifestOptionType::Secret;
        switch (spec->type) {
        case ManifestOptionType::Integer: {
            char *endp = nullptr;
            errno = 0;
            const long long parsed = std::strtoll(val.c_str(), &endp, 10);
            if (errno != 0 || endp != val.c_str() + val.size()) {
                if (error) {
                    *error = "option '" + key + "' requires integer" +
                             (redact ? "" : " (got '" + val + "')");
                }
                return false;
            }
            if (spec->has_range && (parsed < spec->min_value || parsed > spec->max_value)) {
                if (error) {
                    *error = "option '" + key + "' out of range [" +
                             std::to_string(spec->min_value) + ", " +
                             std::to_string(spec->max_value) + "]";
                }
                return false;
            }
            break;
        }
        case ManifestOptionType::Boolean: {
            const std::string lv = to_lower_ascii(val);
            if (lv != "true" && lv != "false" && lv != "1" && lv != "0") {
                if (error) *error = "option '" + key + "' requires boolean (true|false|1|0)";
                return false;
            }
            break;
        }
        case ManifestOptionType::Enum: {
            const bool found = std::find(spec->allowed_values.begin(),
                                         spec->allowed_values.end(),
                                         val) != spec->allowed_values.end();
            if (!found) {
                if (error) {
                    *error = "option '" + key + "' value rejected by enum schema";
                }
                return false;
            }
            break;
        }
        case ManifestOptionType::String:
        case ManifestOptionType::Secret:
            break;
        }
    }

    for (const auto &spec : backend.options) {
        if (spec.required && seen.find(spec.name) == seen.end() && spec.default_value.empty()) {
            if (error) *error = "missing required option '" + spec.name + "' for backend '" + backend.name + "'";
            return false;
        }
    }
    return true;
}

bool validate_mount_access_policy(
    const ManifestBackendEntry &backend,
    bool want_rw,
    bool is_projfs,
    bool is_http,
    bool allow_remote_http,
    bool is_service_or_shell,
    std::string *error)
{
    if (error) error->clear();
    if (!is_license_allowed_for_package(backend.license)) {
        if (error) *error = "backend '" + backend.name + "' license is excluded by current package mode";
        return false;
    }
    if (is_http) {
        if (is_service_or_shell) {
            if (error) *error = "remote http(s):// sources are forbidden in Service or Explorer shell context";
            return false;
        }
        if (!allow_remote_http) {
            if (error) *error = "remote http(s):// sources require explicit --allow-remote policy";
            return false;
        }
        if (want_rw) {
            if (error) *error = "remote http(s):// sources are strictly read-only";
            return false;
        }
        if ((backend.capabilities & MANIFEST_CAP_REMOTE_HTTP) == 0) {
            if (error) *error = "backend '" + backend.name + "' does not support remote HTTP";
            return false;
        }
    }
    if (want_rw) {
        if (is_projfs) {
            if (error) *error = "ProjFS frontend rejects single-layer writable mounts (readonly first)";
            return false;
        }
        if ((backend.capabilities & MANIFEST_CAP_WRITABLE) == 0) {
            if (error) *error = "backend '" + backend.name + "' is read-only";
            return false;
        }
    }
    return true;
}

const char *option_type_name(ManifestOptionType type) noexcept
{
    switch (type) {
    case ManifestOptionType::String: return "string";
    case ManifestOptionType::Integer: return "integer";
    case ManifestOptionType::Boolean: return "boolean";
    case ManifestOptionType::Enum: return "enum";
    case ManifestOptionType::Secret: return "secret";
    }
    return "unknown";
}

const char *probe_tier_name(ManifestProbeTier tier) noexcept
{
    switch (tier) {
    case ManifestProbeTier::Transport: return "transport";
    case ManifestProbeTier::BlockContainer: return "block_container";
    case ManifestProbeTier::VolumePartition: return "volume_partition";
    case ManifestProbeTier::FileSystem: return "filesystem";
    }
    return "unknown";
}

} // namespace fastfs::manifest
