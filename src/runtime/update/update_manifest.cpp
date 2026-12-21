#include "update_manifest.h"

#include "ed25519_verify.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#include <shlobj.h>
#endif

namespace plyfs::update {
namespace {

std::string trim(std::string_view sv) {
    size_t b = 0;
    while (b < sv.size() && std::isspace(static_cast<unsigned char>(sv[b]))) ++b;
    size_t e = sv.size();
    while (e > b && std::isspace(static_cast<unsigned char>(sv[e - 1]))) --e;
    return std::string(sv.substr(b, e - b));
}

std::string to_lower_ascii(std::string_view sv) {
    std::string out(sv);
    for (char &c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

bool is_valid_sha256_hex(std::string_view s) {
    if (s.size() != 64u) return false;
    for (char c : s) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

bool key_matches_edition(std::string_view key_scope, std::string_view edition) {
    const std::string ks = to_lower_ascii(key_scope);
    const std::string ed = to_lower_ascii(edition);
    if (ks == ed) return true;
    // Public release key covers both open-source MIT and Full-GPL editions,
    // never commercial or third-party editions.
    if (ks == "public" && (ed == "mit" || ed == "full-gpl")) return true;
    return false;
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n";  break;
        case '\r': out += "\\r";  break;
        case '\t': out += "\\t";  break;
        default:
            if (c < 0x20) out += ' ';
            else out.push_back(static_cast<char>(c));
            break;
        }
    }
    return out;
}

// ============================================================================
// Minimal Strict Recursive-Descent JSON Parser (Pure MIT, Zero Dependencies)
// ============================================================================

struct JsonValue {
    enum class Kind { Null, Bool, Int, String, Object, Array };
    Kind kind = Kind::Null;
    bool bval = false;
    int64_t ival = 0;
    std::string sval;
    std::map<std::string, JsonValue> obj;
    std::vector<JsonValue> arr;

    const JsonValue *get(const std::string &k) const {
        if (kind != Kind::Object) return nullptr;
        auto it = obj.find(k);
        return (it == obj.end()) ? nullptr : &it->second;
    }
};

class JsonParser {
public:
    explicit JsonParser(std::string_view src) : s_(src) {}

    bool parse(JsonValue *out, std::string *err) {
        skip_ws();
        if (!parse_value(out, 0, err)) return false;
        skip_ws();
        if (pos_ != s_.size()) {
            if (err) *err = "trailing bytes after JSON document";
            return false;
        }
        return true;
    }

private:
    void skip_ws() {
        while (pos_ < s_.size() &&
               (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n')) {
            ++pos_;
        }
    }

    bool parse_value(JsonValue *out, int depth, std::string *err) {
        if (depth > 32) {
            if (err) *err = "JSON nesting too deep";
            return false;
        }
        skip_ws();
        if (pos_ >= s_.size()) {
            if (err) *err = "unexpected end of JSON";
            return false;
        }
        char c = s_[pos_];
        if (c == '{') return parse_object(out, depth + 1, err);
        if (c == '[') return parse_array(out, depth + 1, err);
        if (c == '"') {
            out->kind = JsonValue::Kind::String;
            return parse_string(&out->sval, err);
        }
        if (c == 't' && s_.substr(pos_, 4) == "true") {
            pos_ += 4;
            out->kind = JsonValue::Kind::Bool;
            out->bval = true;
            return true;
        }
        if (c == 'f' && s_.substr(pos_, 5) == "false") {
            pos_ += 5;
            out->kind = JsonValue::Kind::Bool;
            out->bval = false;
            return true;
        }
        if (c == 'n' && s_.substr(pos_, 4) == "null") {
            pos_ += 4;
            out->kind = JsonValue::Kind::Null;
            return true;
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            return parse_int(out, err);
        }
        if (err) *err = "unexpected character in JSON";
        return false;
    }

    bool parse_string(std::string *out, std::string *err) {
        if (pos_ >= s_.size() || s_[pos_] != '"') {
            if (err) *err = "expected '\"'";
            return false;
        }
        ++pos_;
        out->clear();
        while (pos_ < s_.size()) {
            char c = s_[pos_++];
            if (c == '"') return true;
            if (static_cast<unsigned char>(c) < 0x20) {
                if (err) *err = "unescaped control character in JSON string";
                return false;
            }
            if (c == '\\') {
                if (pos_ >= s_.size()) {
                    if (err) *err = "unterminated escape in JSON string";
                    return false;
                }
                char e = s_[pos_++];
                switch (e) {
                case '"':  out->push_back('"');  break;
                case '\\': out->push_back('\\'); break;
                case '/':  out->push_back('/');  break;
                case 'b':  out->push_back('\b'); break;
                case 'f':  out->push_back('\f'); break;
                case 'n':  out->push_back('\n'); break;
                case 'r':  out->push_back('\r'); break;
                case 't':  out->push_back('\t'); break;
                case 'u': {
                    if (pos_ + 4 > s_.size()) {
                        if (err) *err = "incomplete \\u escape";
                        return false;
                    }
                    uint32_t cp = 0;
                    for (int i = 0; i < 4; ++i) {
                        char hc = s_[pos_++];
                        cp <<= 4;
                        if (hc >= '0' && hc <= '9') cp |= static_cast<uint32_t>(hc - '0');
                        else if (hc >= 'a' && hc <= 'f') cp |= static_cast<uint32_t>(hc - 'a' + 10);
                        else if (hc >= 'A' && hc <= 'F') cp |= static_cast<uint32_t>(hc - 'A' + 10);
                        else {
                            if (err) *err = "invalid hex in \\u escape";
                            return false;
                        }
                    }
                    if (cp < 0x80) {
                        out->push_back(static_cast<char>(cp));
                    } else if (cp < 0x800) {
                        out->push_back(static_cast<char>(0xC0 | (cp >> 6)));
                        out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    } else {
                        out->push_back(static_cast<char>(0xE0 | (cp >> 12)));
                        out->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                        out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    }
                    break;
                }
                default:
                    if (err) *err = "invalid escape in JSON string";
                    return false;
                }
            } else {
                out->push_back(c);
            }
        }
        if (err) *err = "unterminated JSON string";
        return false;
    }

    bool parse_int(JsonValue *out, std::string *err) {
        size_t start = pos_;
        if (s_[pos_] == '-') ++pos_;
        if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
            if (err) *err = "invalid JSON number";
            return false;
        }
        while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        if (pos_ < s_.size() && (s_[pos_] == '.' || s_[pos_] == 'e' || s_[pos_] == 'E')) {
            if (err) *err = "floating-point numbers not supported in update manifest";
            return false;
        }
        std::string num(s_.substr(start, pos_ - start));
        try {
            out->kind = JsonValue::Kind::Int;
            out->ival = std::stoll(num);
        } catch (...) {
            if (err) *err = "integer overflow in JSON";
            return false;
        }
        return true;
    }

    bool parse_object(JsonValue *out, int depth, std::string *err) {
        ++pos_; // '{'
        out->kind = JsonValue::Kind::Object;
        out->obj.clear();
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == '}') {
            ++pos_;
            return true;
        }
        while (true) {
            skip_ws();
            std::string key;
            if (!parse_string(&key, err)) return false;
            skip_ws();
            if (pos_ >= s_.size() || s_[pos_] != ':') {
                if (err) *err = "expected ':' in JSON object";
                return false;
            }
            ++pos_;
            JsonValue val;
            if (!parse_value(&val, depth, err)) return false;
            out->obj[std::move(key)] = std::move(val);
            skip_ws();
            if (pos_ >= s_.size()) {
                if (err) *err = "unterminated JSON object";
                return false;
            }
            if (s_[pos_] == '}') {
                ++pos_;
                return true;
            }
            if (s_[pos_] != ',') {
                if (err) *err = "expected ',' or '}' in JSON object";
                return false;
            }
            ++pos_;
        }
    }

    bool parse_array(JsonValue *out, int depth, std::string *err) {
        ++pos_; // '['
        out->kind = JsonValue::Kind::Array;
        out->arr.clear();
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == ']') {
            ++pos_;
            return true;
        }
        while (true) {
            JsonValue val;
            if (!parse_value(&val, depth, err)) return false;
            out->arr.push_back(std::move(val));
            skip_ws();
            if (pos_ >= s_.size()) {
                if (err) *err = "unterminated JSON array";
                return false;
            }
            if (s_[pos_] == ']') {
                ++pos_;
                return true;
            }
            if (s_[pos_] != ',') {
                if (err) *err = "expected ',' or ']' in JSON array";
                return false;
            }
            ++pos_;
        }
    }

    std::string_view s_;
    size_t pos_ = 0;
};

bool read_text_file(const std::string &path, std::string *out) {
    if (!out || path.empty()) return false;
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    *out = oss.str();
    return true;
}

bool write_text_file_atomic(const std::string &path,
                            const std::string &content,
                            std::string *error) {
    if (path.empty()) {
        if (error) *error = "empty file path";
        return false;
    }
#ifdef _WIN32
    auto to_wide = [](const std::string &s) -> std::wstring {
        if (s.empty()) return {};
        int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
        if (n <= 0) return {};
        std::wstring ws(static_cast<size_t>(n), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), ws.data(), n);
        return ws;
    };
    std::wstring wpath = to_wide(path);
    for (size_t pos = 0; pos < wpath.size(); ++pos) {
        if (wpath[pos] == L'\\' || wpath[pos] == L'/') {
            if (pos <= 2 && wpath.size() >= 2 && wpath[1] == L':') continue;
            std::wstring sub = wpath.substr(0, pos);
            if (!sub.empty()) CreateDirectoryW(sub.c_str(), nullptr);
        }
    }
    std::wstring tmp = wpath + L".tmp." + std::to_wstring(GetCurrentProcessId());
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        if (error) *error = "cannot create temp file for " + path;
        return false;
    }
    DWORD written = 0;
    BOOL ok = WriteFile(h, content.data(), static_cast<DWORD>(content.size()), &written, nullptr);
    FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok || written != content.size()) {
        DeleteFileW(tmp.c_str());
        if (error) *error = "short write to " + path;
        return false;
    }
    if (!MoveFileExW(tmp.c_str(), wpath.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp.c_str());
        if (error) *error = "atomic replace failed for " + path;
        return false;
    }
    return true;
#else
    std::string tmp = path + ".tmp";
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            if (error) *error = "cannot open temp file: " + tmp;
            return false;
        }
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        if (!ofs) {
            if (error) *error = "write failed: " + tmp;
            return false;
        }
    }
    if (std::rename(tmp.c_str(), path.c_str()) != 0) {
        if (error) *error = "rename failed: " + path;
        return false;
    }
    return true;
#endif
}

bool env_is_truthy(const char *name) {
    const char *v = std::getenv(name);
    if (!v || !*v) return false;
    std::string low = to_lower_ascii(v);
    return low != "0" && low != "false" && low != "no";
}

} // namespace

bool parse_semver(std::string_view text, SemVer *out) {
    if (!out) return false;
    std::string s = trim(text);
    if (!s.empty() && (s[0] == 'v' || s[0] == 'V')) s.erase(s.begin());
    if (s.empty()) return false;

    std::string core = s;
    std::string pre;
    const size_t dash = s.find('-');
    if (dash != std::string::npos) {
        core = s.substr(0, dash);
        pre = s.substr(dash + 1);
    }
    const size_t plus = core.find('+');
    if (plus != std::string::npos) core = core.substr(0, plus);

    int parts[3] = {0, 0, 0};
    size_t pos = 0;
    for (int idx = 0; idx < 3; ++idx) {
        const size_t dot = core.find('.', pos);
        std::string seg = (dot == std::string::npos) ? core.substr(pos) : core.substr(pos, dot - pos);
        if (seg.empty()) return false;
        for (char c : seg) {
            if (c < '0' || c > '9') return false;
        }
        try {
            parts[idx] = std::stoi(seg);
        } catch (...) {
            return false;
        }
        if (idx < 2) {
            if (dot == std::string::npos) return false;
            pos = dot + 1;
        } else {
            if (dot != std::string::npos) return false;
        }
    }
    out->major = parts[0];
    out->minor = parts[1];
    out->patch = parts[2];
    out->prerelease = std::move(pre);
    return true;
}

int compare_semver(std::string_view a, std::string_view b) {
    SemVer sa, sb;
    if (!parse_semver(a, &sa) || !parse_semver(b, &sb)) return 0;
    if (sa.major != sb.major) return (sa.major < sb.major) ? -1 : 1;
    if (sa.minor != sb.minor) return (sa.minor < sb.minor) ? -1 : 1;
    if (sa.patch != sb.patch) return (sa.patch < sb.patch) ? -1 : 1;
    // Release > prerelease (e.g. 0.5.5 > 0.5.5-rc1)
    if (sa.prerelease.empty() && !sb.prerelease.empty()) return 1;
    if (!sa.prerelease.empty() && sb.prerelease.empty()) return -1;
    if (sa.prerelease < sb.prerelease) return -1;
    if (sa.prerelease > sb.prerelease) return 1;
    return 0;
}

bool parse_signature_envelope(std::string_view sig_text,
                              SignatureEnvelope *out,
                              std::string *error) {
    if (!out) return false;
    *out = {};
    std::istringstream iss{std::string(sig_text)};
    std::string line;
    bool got_header = false;
    std::string sig_b64;
    while (std::getline(iss, line)) {
        std::string t = trim(line);
        if (t.empty() || t[0] == '#') continue;
        if (!got_header) {
            if (t != "plyfs-ed25519-v1") {
                if (error) *error = "unsupported signature envelope format: " + t;
                return false;
            }
            out->format = t;
            got_header = true;
            continue;
        }
        const size_t eq = t.find('=');
        if (eq == std::string::npos) continue;
        const std::string k = trim(t.substr(0, eq));
        const std::string v = trim(t.substr(eq + 1));
        if (k == "key_id") {
            out->key_id = v;
        } else if (k == "sig") {
            sig_b64 = v;
        }
    }
    if (!got_header || out->key_id.empty() || sig_b64.empty()) {
        if (error) *error = "incomplete signature envelope (need plyfs-ed25519-v1, key_id, sig)";
        return false;
    }
    std::vector<uint8_t> raw;
    if (!base64_decode(sig_b64, &raw) || raw.size() != 64u) {
        if (error) *error = "invalid base64 ed25519 signature (expected 64 bytes)";
        return false;
    }
    std::copy_n(raw.data(), 64u, out->sig.data());
    return true;
}

bool parse_update_manifest_json(std::string_view json_text,
                                UpdateManifest *out,
                                std::string *error) {
    if (!out) return false;
    *out = {};
    JsonValue root;
    JsonParser parser(json_text);
    if (!parser.parse(&root, error)) return false;
    if (root.kind != JsonValue::Kind::Object) {
        if (error) *error = "manifest root must be a JSON object";
        return false;
    }

    auto req_str = [&](const char *k, std::string *dst) -> bool {
        const JsonValue *v = root.get(k);
        if (!v || v->kind != JsonValue::Kind::String || v->sval.empty()) {
            if (error) *error = std::string("missing or invalid string field '") + k + "'";
            return false;
        }
        *dst = v->sval;
        return true;
    };

    const JsonValue *sv = root.get("schema_version");
    if (!sv || sv->kind != JsonValue::Kind::Int || sv->ival != 1) {
        if (error) *error = "unsupported or missing schema_version (expected 1)";
        return false;
    }
    out->schema_version = static_cast<int>(sv->ival);

    if (!req_str("edition", &out->edition)) return false;
    if (!req_str("channel", &out->channel)) return false;
    if (!req_str("version", &out->version)) return false;
    if (!req_str("published_at", &out->published_at)) return false;

    if (const JsonValue *v = root.get("min_upgrade_from"); v && v->kind == JsonValue::Kind::String) {
        out->min_upgrade_from = v->sval;
    }
    if (const JsonValue *v = root.get("release_notes_url"); v && v->kind == JsonValue::Kind::String) {
        out->release_notes_url = v->sval;
    }
    if (const JsonValue *v = root.get("requires_driver_upgrade"); v && v->kind == JsonValue::Kind::Bool) {
        out->requires_driver_upgrade = v->bval;
    }

    const JsonValue *assets = root.get("assets");
    if (!assets || assets->kind != JsonValue::Kind::Object || assets->obj.empty()) {
        if (error) *error = "manifest missing non-empty 'assets' object";
        return false;
    }
    for (const auto &[plat, aobj] : assets->obj) {
        if (aobj.kind != JsonValue::Kind::Object) {
            if (error) *error = "asset entry must be an object: " + plat;
            return false;
        }
        UpdateAsset a;
        a.platform = plat;
        const JsonValue *fn = aobj.get("filename");
        const JsonValue *url = aobj.get("url");
        const JsonValue *sha = aobj.get("sha256");
        const JsonValue *sz = aobj.get("size");
        if (!fn || fn->kind != JsonValue::Kind::String || fn->sval.empty() ||
            !url || url->kind != JsonValue::Kind::String || url->sval.empty() ||
            !sha || sha->kind != JsonValue::Kind::String ||
            !sz || sz->kind != JsonValue::Kind::Int || sz->ival <= 0) {
            if (error) *error = "incomplete asset metadata for platform: " + plat;
            return false;
        }
        a.filename = fn->sval;
        a.url = url->sval;
        a.sha256 = to_lower_ascii(sha->sval);
        a.size = static_cast<uint64_t>(sz->ival);
        out->assets[plat] = std::move(a);
    }
    return true;
}

std::vector<TrustedUpdateKey> builtin_trusted_keys() {
    std::vector<TrustedUpdateKey> keys;
#ifdef PLYFS_UPDATE_RELEASE_PUBKEY_HEX
    {
        std::vector<uint8_t> raw;
        if (hex_decode(PLYFS_UPDATE_RELEASE_PUBKEY_HEX, &raw) && raw.size() == 32u) {
            TrustedUpdateKey k;
            k.key_id = "release-2026";
            k.edition_scope = "public";
            k.is_backup = false;
            std::copy_n(raw.data(), 32u, k.pubkey.data());
            keys.push_back(std::move(k));
        }
    }
#endif
#ifdef PLYFS_UPDATE_BACKUP_PUBKEY_HEX
    {
        std::vector<uint8_t> raw;
        if (hex_decode(PLYFS_UPDATE_BACKUP_PUBKEY_HEX, &raw) && raw.size() == 32u) {
            TrustedUpdateKey k;
            k.key_id = "backup-offline-2026";
            k.edition_scope = "public";
            k.is_backup = true;
            std::copy_n(raw.data(), 32u, k.pubkey.data());
            keys.push_back(std::move(k));
        }
    }
#endif
    return keys;
}

std::string default_manifest_url(std::string_view edition, std::string_view channel) {
    const std::string ed = to_lower_ascii(edition);
    const std::string ch = to_lower_ascii(channel);
    const std::string safe_ed = (ed == "full-gpl") ? "full-gpl" : "mit";
    const std::string safe_ch = (ch == "beta") ? "beta" : "stable";
    return "https://plyfs.github.io/updates/" + safe_ch + "-" + safe_ed + ".json";
}

UpdateEvaluation evaluate_signed_update_manifest(
    std::string_view manifest_bytes,
    std::string_view signature_text,
    const std::vector<TrustedUpdateKey> &trusted_keys,
    const InstallMeta &local_meta,
    std::string_view current_version,
    std::string_view configured_channel,
    std::string_view platform,
    const UpdateState &prior_state) {
    UpdateEvaluation eval;
    eval.decision = UpdateDecision::Rejected;

    if (trusted_keys.empty()) {
        eval.reason = "no trusted update public keys configured";
        return eval;
    }

    SignatureEnvelope env;
    std::string err;
    if (!parse_signature_envelope(signature_text, &env, &err)) {
        eval.reason = "signature envelope error: " + err;
        return eval;
    }

    const TrustedUpdateKey *matched_key = nullptr;
    for (const auto &k : trusted_keys) {
        if (k.key_id == env.key_id) {
            matched_key = &k;
            break;
        }
    }
    if (!matched_key) {
        eval.reason = "untrusted update signing key_id: " + env.key_id;
        return eval;
    }
    if (!key_matches_edition(matched_key->edition_scope, local_meta.edition)) {
        eval.reason = "signing key scope '" + matched_key->edition_scope +
                      "' does not match local edition '" + local_meta.edition + "'";
        return eval;
    }

    if (!ed25519_verify(env.sig.data(),
                        reinterpret_cast<const uint8_t *>(manifest_bytes.data()),
                        manifest_bytes.size(),
                        matched_key->pubkey.data())) {
        eval.reason = "ed25519 signature verification failed for key_id '" + env.key_id + "'";
        return eval;
    }
    eval.verified_key_id = matched_key->key_id;
    eval.verified_by_backup_key = matched_key->is_backup;

    if (!parse_update_manifest_json(manifest_bytes, &eval.manifest, &err)) {
        eval.reason = "manifest parse error: " + err;
        return eval;
    }

    if (to_lower_ascii(eval.manifest.edition) != to_lower_ascii(local_meta.edition)) {
        eval.reason = "edition mismatch: manifest is '" + eval.manifest.edition +
                      "' but local install is '" + local_meta.edition + "'";
        return eval;
    }
    if (to_lower_ascii(eval.manifest.channel) != to_lower_ascii(configured_channel)) {
        eval.reason = "channel mismatch: manifest is '" + eval.manifest.channel +
                      "' but configured channel is '" + std::string(configured_channel) + "'";
        return eval;
    }

    SemVer cur_sv{}, man_sv{};
    if (!parse_semver(current_version, &cur_sv) || !parse_semver(eval.manifest.version, &man_sv)) {
        eval.reason = "invalid semver in current or manifest version";
        return eval;
    }

    // Anti-rollback on published_at monotonic timestamp (ISO-8601 UTC lexicographic order).
    if (!prior_state.latest_published_at.empty() &&
        eval.manifest.published_at < prior_state.latest_published_at) {
        eval.reason = "anti-rollback rejected older manifest published_at (" +
                      eval.manifest.published_at + " < " + prior_state.latest_published_at + ")";
        return eval;
    }

    const int cmp = compare_semver(eval.manifest.version, current_version);
    if (cmp < 0) {
        eval.reason = "anti-rollback rejected older manifest version (" +
                      eval.manifest.version + " < " + std::string(current_version) + ")";
        return eval;
    }
    if (cmp == 0) {
        eval.decision = UpdateDecision::UpToDate;
        eval.reason = "already up to date";
        return eval;
    }

    if (!eval.manifest.min_upgrade_from.empty() &&
        compare_semver(current_version, eval.manifest.min_upgrade_from) < 0) {
        eval.reason = "current version " + std::string(current_version) +
                      " is below min_upgrade_from " + eval.manifest.min_upgrade_from;
        return eval;
    }

    auto ait = eval.manifest.assets.find(std::string(platform));
    if (ait == eval.manifest.assets.end()) {
        eval.reason = "no asset available for platform '" + std::string(platform) + "'";
        return eval;
    }
    const UpdateAsset &asset = ait->second;
    if (asset.url.rfind("https://", 0) != 0) {
        eval.reason = "asset URL must use https://";
        return eval;
    }
    if (!is_valid_sha256_hex(asset.sha256)) {
        eval.reason = "asset sha256 must be 64 hex characters";
        return eval;
    }
    eval.selected_asset = asset;

    if (!prior_state.ignored_version.empty() &&
        compare_semver(eval.manifest.version, prior_state.ignored_version) == 0) {
        eval.decision = UpdateDecision::Ignored;
        eval.reason = "version " + eval.manifest.version + " is ignored by user";
        return eval;
    }

    eval.decision = UpdateDecision::UpdateAvailable;
    eval.reason = "update available: " + std::string(current_version) + " -> " + eval.manifest.version;
    return eval;
}

bool verify_downloaded_asset(const std::string &file_path,
                             const UpdateAsset &asset,
                             std::string *error) {
    if (!is_valid_sha256_hex(asset.sha256) || asset.size == 0) {
        if (error) *error = "invalid expected asset digest or size";
        return false;
    }
    std::array<uint8_t, 32> digest{};
    uint64_t actual_bytes = 0;
    if (!sha256_file(file_path, &digest, &actual_bytes, error)) {
        return false;
    }
    if (actual_bytes != asset.size) {
        if (error) {
            *error = "downloaded asset size mismatch: got " + std::to_string(actual_bytes) +
                     ", expected " + std::to_string(asset.size);
        }
        return false;
    }
    const std::string actual_hex = hex_encode(digest.data(), digest.size());
    if (actual_hex != to_lower_ascii(asset.sha256)) {
        if (error) {
            *error = "downloaded asset sha256 mismatch: got " + actual_hex +
                     ", expected " + to_lower_ascii(asset.sha256);
        }
        return false;
    }
    return true;
}

bool load_install_meta(const std::string &meta_path, InstallMeta *out) {
    if (!out) return false;
    std::string raw;
    if (!read_text_file(meta_path, &raw)) return false;
    JsonValue root;
    if (!JsonParser(raw).parse(&root, nullptr) || root.kind != JsonValue::Kind::Object) {
        return false;
    }
    if (const auto *v = root.get("edition"); v && v->kind == JsonValue::Kind::String && !v->sval.empty()) {
        out->edition = to_lower_ascii(v->sval);
    }
    if (const auto *v = root.get("channel"); v && v->kind == JsonValue::Kind::String && !v->sval.empty()) {
        out->channel = to_lower_ascii(v->sval);
    }
    if (const auto *v = root.get("install_mode"); v && v->kind == JsonValue::Kind::String && !v->sval.empty()) {
        out->install_mode = to_lower_ascii(v->sval);
    }
    if (const auto *v = root.get("install_dir"); v && v->kind == JsonValue::Kind::String) {
        out->install_dir = v->sval;
    }
    if (const auto *v = root.get("elevated_updater_registered"); v && v->kind == JsonValue::Kind::Bool) {
        out->elevated_updater_registered = v->bval;
    }
    return true;
}

bool save_install_meta(const std::string &meta_path,
                       const InstallMeta &meta,
                       std::string *error) {
    std::ostringstream oss;
    oss << "{\n"
        << "  \"schema_version\": 1,\n"
        << "  \"edition\": \"" << json_escape(meta.edition) << "\",\n"
        << "  \"channel\": \"" << json_escape(meta.channel) << "\",\n"
        << "  \"install_mode\": \"" << json_escape(meta.install_mode) << "\",\n"
        << "  \"install_dir\": \"" << json_escape(meta.install_dir) << "\",\n"
        << "  \"elevated_updater_registered\": " << (meta.elevated_updater_registered ? "true" : "false") << "\n"
        << "}\n";
    return write_text_file_atomic(meta_path, oss.str(), error);
}

std::string resolve_update_state_path() {
    if (const char *ov = std::getenv("PLYFS_UPDATE_STATE_FILE"); ov && *ov) {
        return std::string(ov);
    }
#ifdef _WIN32
    PWSTR known = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &known)) && known) {
        std::wstring ws(known);
        CoTaskMemFree(known);
        int n = WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
        if (n > 0) {
            std::string dir(static_cast<size_t>(n), '\0');
            WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), dir.data(), n, nullptr, nullptr);
            return dir + "\\PlyFS\\update-state.json";
        }
    }
    if (const char *la = std::getenv("LOCALAPPDATA"); la && *la) {
        return std::string(la) + "\\PlyFS\\update-state.json";
    }
    return {};
#else
    if (const char *xdg = std::getenv("XDG_CONFIG_HOME"); xdg && *xdg) {
        return std::string(xdg) + "/plyfs/update-state.json";
    }
    if (const char *home = std::getenv("HOME"); home && *home) {
        return std::string(home) + "/.config/plyfs/update-state.json";
    }
    return {};
#endif
}

bool load_update_state(const std::string &state_path, UpdateState *out) {
    if (!out) return false;
    *out = {};
    std::string raw;
    if (!read_text_file(state_path, &raw)) return false;
    JsonValue root;
    if (!JsonParser(raw).parse(&root, nullptr) || root.kind != JsonValue::Kind::Object) {
        return false;
    }
    if (const auto *v = root.get("last_checked_unix"); v && v->kind == JsonValue::Kind::Int) {
        out->last_checked_unix = v->ival;
    }
    if (const auto *v = root.get("latest_version"); v && v->kind == JsonValue::Kind::String) {
        out->latest_version = v->sval;
    }
    if (const auto *v = root.get("latest_published_at"); v && v->kind == JsonValue::Kind::String) {
        out->latest_published_at = v->sval;
    }
    if (const auto *v = root.get("release_notes_url"); v && v->kind == JsonValue::Kind::String) {
        out->release_notes_url = v->sval;
    }
    if (const auto *v = root.get("ignored_version"); v && v->kind == JsonValue::Kind::String) {
        out->ignored_version = v->sval;
    }
    if (const auto *v = root.get("staged_version"); v && v->kind == JsonValue::Kind::String) {
        out->staged_version = v->sval;
    }
    if (const auto *v = root.get("staged_installer_path"); v && v->kind == JsonValue::Kind::String) {
        out->staged_installer_path = v->sval;
    }
    if (const auto *v = root.get("requires_driver_upgrade"); v && v->kind == JsonValue::Kind::Bool) {
        out->requires_driver_upgrade = v->bval;
    }
    return true;
}

bool save_update_state(const std::string &state_path,
                       const UpdateState &state,
                       std::string *error) {
    std::ostringstream oss;
    oss << "{\n"
        << "  \"last_checked_unix\": " << state.last_checked_unix << ",\n"
        << "  \"latest_version\": \"" << json_escape(state.latest_version) << "\",\n"
        << "  \"latest_published_at\": \"" << json_escape(state.latest_published_at) << "\",\n"
        << "  \"release_notes_url\": \"" << json_escape(state.release_notes_url) << "\",\n"
        << "  \"ignored_version\": \"" << json_escape(state.ignored_version) << "\",\n"
        << "  \"staged_version\": \"" << json_escape(state.staged_version) << "\",\n"
        << "  \"staged_installer_path\": \"" << json_escape(state.staged_installer_path) << "\",\n"
        << "  \"requires_driver_upgrade\": " << (state.requires_driver_upgrade ? "true" : "false") << "\n"
        << "}\n";
    return write_text_file_atomic(state_path, oss.str(), error);
}

std::string format_cached_update_hint(const UpdateState &state,
                                      std::string_view current_version,
                                      std::string_view update_mode,
                                      bool is_tty,
                                      bool json_mode,
                                      bool zh_ui) {
    if (!is_tty || json_mode) return {};
    if (to_lower_ascii(update_mode) == "off") return {};
    if (env_is_truthy("CI") || env_is_truthy("PLYFS_NO_UPDATE_CHECK")) return {};
    if (state.latest_version.empty()) return {};
    if (compare_semver(state.latest_version, current_version) <= 0) return {};
    if (!state.ignored_version.empty() &&
        compare_semver(state.latest_version, state.ignored_version) == 0) {
        return {};
    }
    if (!state.staged_version.empty() &&
        compare_semver(state.staged_version, state.latest_version) == 0) {
        return zh_ui
            ? "提示: PlyFS v" + state.staged_version + " 已在后台就绪，下次重启挂载或运行 `plyfs update` 即可生效。\n"
            : "Note: PlyFS v" + state.staged_version + " is staged and ready; restart mounts or run `plyfs update` to apply.\n";
    }
    return zh_ui
        ? "提示: PlyFS v" + state.latest_version + " 已发布（当前 v" + std::string(current_version) +
          "），运行 `plyfs update` 升级，或 `plyfs update --ignore " + state.latest_version + "` 忽略。\n"
        : "Note: PlyFS v" + state.latest_version + " is available (current v" + std::string(current_version) +
          "). Run `plyfs update` to upgrade or `plyfs update --ignore " + state.latest_version + "` to skip.\n";
}

} // namespace plyfs::update
