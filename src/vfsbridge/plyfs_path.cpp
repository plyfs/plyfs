/**
 * @file plyfs_path.cpp
 *
 * plyfs::Path 规范实现（FA11 层规范 v1 §3.1 / V-PATH-*）。
 */

#include "plyfs_path.h"

#include <algorithm>
#include <array>

namespace plyfs {

namespace {

bool is_ascii_alpha(char ch) {
    return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z');
}

char ascii_tolower(char ch) {
    if (ch >= 'A' && ch <= 'Z') return static_cast<char>(ch + ('a' - 'A'));
    return ch;
}

bool ascii_iequal(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (ascii_tolower(a[i]) != ascii_tolower(b[i])) return false;
    }
    return true;
}

bool is_fs_sep(char ch) {
    return ch == '/' || ch == '\\';
}

bool split_segments(std::string_view rest,
                    bool allow_backslash_sep,
                    std::vector<std::string> *out) {
    out->clear();
    if (rest.empty()) return true;

    size_t pos = 0;
    while (pos <= rest.size()) {
        size_t next = pos;
        while (next < rest.size()) {
            const char ch = rest[next];
            if (ch == '/' || (allow_backslash_sep && ch == '\\')) break;
            ++next;
        }
        if (next == pos) {
            return false; // 空段（含首分隔符、双分隔符、尾分隔符）
        }
        out->emplace_back(rest.substr(pos, next - pos));
        if (next == rest.size()) break;
        pos = next + 1;
        if (pos == rest.size()) {
            return false; // 尾部悬空分隔符
        }
    }
    return true;
}

bool is_windows_reserved_name(std::string_view seg) {
    // 剥离首个 '.' 后的扩展名，按 ASCII 不区分大小写比对设备保留名。
    const size_t dot = seg.find('.');
    const std::string_view stem =
        (dot == std::string_view::npos) ? seg : seg.substr(0, dot);
    static constexpr std::array<const char *, 22> kReserved = {
        "CON",  "PRN",  "AUX",  "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };
    for (const char *name : kReserved) {
        if (ascii_iequal(stem, name)) return true;
    }
    return false;
}

bool has_windows_invalid_chars_or_format(std::string_view seg) {
    if (seg.empty()) return true;
    for (unsigned char ch : seg) {
        if (ch < 0x20u) return true;
        switch (ch) {
        case '<':
        case '>':
        case ':':
        case '"':
        case '/':
        case '\\':
        case '|':
        case '?':
        case '*':
            return true;
        default:
            break;
        }
    }
    if (seg != "." && seg != "..") {
        const char last = seg.back();
        if (last == ' ' || last == '.') return true;
    }
    return is_windows_reserved_name(seg);
}

bool has_control_or_nul(std::string_view s) noexcept {
    for (unsigned char ch : s) {
        if (ch < 0x20u) return true;
    }
    return false;
}

bool utf8_decode_strict(std::string_view bytes, std::wstring *out) {
    out->clear();
    size_t i = 0;
    while (i < bytes.size()) {
        const uint8_t b0 = static_cast<uint8_t>(bytes[i]);
        uint32_t cp = 0;
        size_t len = 0;
        if (b0 < 0x80u) {
            cp = b0;
            len = 1;
        } else if ((b0 & 0xE0u) == 0xC0u) {
            if (b0 < 0xC2u) return false; // 过长编码
            len = 2;
            cp = b0 & 0x1Fu;
        } else if ((b0 & 0xF0u) == 0xE0u) {
            len = 3;
            cp = b0 & 0x0Fu;
        } else if ((b0 & 0xF8u) == 0xF0u) {
            if (b0 > 0xF4u) return false;
            len = 4;
            cp = b0 & 0x07u;
        } else {
            return false;
        }

        if (i + len > bytes.size()) return false;
        for (size_t k = 1; k < len; ++k) {
            const uint8_t bk = static_cast<uint8_t>(bytes[i + k]);
            if ((bk & 0xC0u) != 0x80u) return false;
            cp = (cp << 6) | (bk & 0x3Fu);
        }
        if ((len == 3 && cp < 0x800u) ||
            (len == 4 && (cp < 0x10000u || cp > 0x10FFFFu)) ||
            (cp >= 0xD800u && cp <= 0xDFFFu)) {
            return false;
        }
        i += len;

        if constexpr (sizeof(wchar_t) == 2) {
            if (cp <= 0xFFFFu) {
                out->push_back(static_cast<wchar_t>(cp));
            } else {
                const uint32_t adj = cp - 0x10000u;
                out->push_back(static_cast<wchar_t>(0xD800u + (adj >> 10)));
                out->push_back(static_cast<wchar_t>(0xDC00u + (adj & 0x3FFu)));
            }
        } else {
            out->push_back(static_cast<wchar_t>(cp));
        }
    }
    return true;
}

uint64_t fnv1a_byte(uint64_t h, uint8_t b) {
    h ^= b;
    h *= 1099511628211ull;
    return h;
}

uint64_t fnv1a_u64(uint64_t h, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        h = fnv1a_byte(h, static_cast<uint8_t>((v >> (i * 8)) & 0xFFu));
    }
    return h;
}

uint64_t fnv1a_bytes(uint64_t h, std::string_view s, bool fold_ascii) {
    h = fnv1a_u64(h, static_cast<uint64_t>(s.size()));
    for (char ch : s) {
        const uint8_t b = static_cast<uint8_t>(fold_ascii ? ascii_tolower(ch) : ch);
        h = fnv1a_byte(h, b);
    }
    return h;
}

} // namespace

struct PathAccess {
    static void set_fields(Path *p,
                           PathFlavor flavor,
                           PathRootKind root_kind,
                           CasePolicy case_policy,
                           char drive_letter,
                           std::string unc_server,
                           std::string unc_share,
                           std::vector<std::string> segments) {
        p->flavor_ = flavor;
        p->root_kind_ = root_kind;
        p->case_policy_ = case_policy;
        p->drive_letter_ = drive_letter;
        p->unc_server_ = std::move(unc_server);
        p->unc_share_ = std::move(unc_share);
        p->segments_ = std::move(segments);
    }
};

HostPlatform current_host_platform() {
#if defined(_WIN32)
    return HostPlatform::Windows;
#elif defined(__APPLE__)
    return HostPlatform::MacOs;
#else
    return HostPlatform::Posix;
#endif
}

Error resolve_case_policy(CasePolicy policy,
                          HostPlatform platform,
                          CasePolicy *out) {
    if (!out) return Error::InvalidArgument;
    if (policy == CasePolicy::Sensitive || policy == CasePolicy::Insensitive) {
        *out = policy;
        return Error::Ok;
    }
    if (policy != CasePolicy::PlatformDefault) return Error::InvalidArgument;
    switch (platform) {
    case HostPlatform::Windows:
        *out = CasePolicy::Insensitive;
        return Error::Ok;
    case HostPlatform::Posix:
        *out = CasePolicy::Sensitive;
        return Error::Ok;
    case HostPlatform::MacOs:
        // V-PATH-035：macOS 禁止猜测，必须显式指定 Sensitive / Insensitive。
        return Error::InvalidArgument;
    default:
        return Error::InvalidArgument;
    }
}

bool is_safe_vfs_entry_name(std::string_view name, bool enforce_windows_rules) {
    if (name.empty() || name == "." || name == "..") {
        return false;
    }
    for (unsigned char ch : name) {
        if (ch < 0x20u || ch == '/' || ch == '\\') {
            return false;
        }
    }
    if (enforce_windows_rules && has_windows_invalid_chars_or_format(name)) {
        return false;
    }
    return true;
}

bool sanitize_relative_vfs_path(std::string_view raw,
                                std::string *normalized_out,
                                bool enforce_windows_rules) {
    if (normalized_out) {
        normalized_out->clear();
    }
    if (has_control_or_nul(raw)) {
        return false;
    }
    if (raw.empty()) {
        return true;
    }
    // 拒绝 UNC/网络路径前缀（如 \\server\share 或 //server/share）
    if (raw.size() >= 2 && is_fs_sep(raw[0]) && is_fs_sep(raw[1])) {
        return false;
    }
    std::string_view rest = raw;
    if (!rest.empty() && is_fs_sep(rest.front())) {
        rest.remove_prefix(1);
    }
    // 拒绝盘符前缀（例如 C:\foo、C:foo、/C:/foo、\C:\foo）
    if (raw.size() >= 2 && is_ascii_alpha(raw[0]) && raw[1] == ':') {
        return false;
    }
    if (rest.size() >= 2 && is_ascii_alpha(rest[0]) && rest[1] == ':') {
        return false;
    }

    std::vector<std::string_view> segs;
    size_t i = 0;
    while (i < rest.size()) {
        while (i < rest.size() && is_fs_sep(rest[i])) {
            ++i;
        }
        if (i >= rest.size()) {
            break;
        }
        size_t j = i;
        while (j < rest.size() && !is_fs_sep(rest[j])) {
            ++j;
        }
        const std::string_view seg = rest.substr(i, j - i);
        i = j;
        if (seg == ".") {
            continue;
        }
        if (seg == "..") {
            return false;
        }
        if (!is_safe_vfs_entry_name(seg, enforce_windows_rules)) {
            return false;
        }
        segs.push_back(seg);
    }

    // 折叠 "." 段之后再次拒绝首段盘符形式（防止 "./C:/foo" 绕过前导校验）
    if (!segs.empty() && segs[0].size() >= 2 &&
        is_ascii_alpha(segs[0][0]) && segs[0][1] == ':') {
        return false;
    }

    if (normalized_out) {
        size_t total = segs.empty() ? 0u : (segs.size() - 1u);
        for (std::string_view s : segs) {
            total += s.size();
        }
        normalized_out->reserve(total);
        for (size_t k = 0; k < segs.size(); ++k) {
            if (k > 0) {
                normalized_out->push_back('/');
            }
            normalized_out->append(segs[k].data(), segs[k].size());
        }
    }
    return true;
}

PathResult Path::parse(std::string_view text,
                       PathFlavor flavor,
                       CasePolicy case_policy,
                       HostPlatform platform) {
    PathResult result;
    if (text.empty() || text.find('\0') != std::string_view::npos) {
        result.error = Error::InvalidPath;
        return result;
    }

    if (flavor == PathFlavor::Content) {
        if (case_policy == CasePolicy::Insensitive) {
            result.error = Error::InvalidArgument;
            return result;
        }
        if (text.front() == '/') {
            result.error = Error::InvalidPath;
            return result;
        }
        std::vector<std::string> segs;
        if (!split_segments(text, /*allow_backslash_sep=*/false, &segs)) {
            result.error = Error::InvalidPath;
            return result;
        }
        PathAccess::set_fields(&result.value, PathFlavor::Content,
                               PathRootKind::None, CasePolicy::Sensitive, '\0',
                               {}, {}, std::move(segs));
        return result;
    }

    // Filesystem flavor
    CasePolicy resolved = CasePolicy::Sensitive;
    const Error policy_err = resolve_case_policy(case_policy, platform, &resolved);
    if (policy_err != Error::Ok) {
        result.error = policy_err;
        return result;
    }

    PathRootKind root_kind = PathRootKind::None;
    char drive_letter = '\0';
    std::string unc_server;
    std::string unc_share;
    std::string_view rest = text;

    if (text.size() >= 2 && text[0] == '\\' && text[1] == '\\') {
        // UNC: \\server\share(\...)?
        const std::string_view tail = text.substr(2);
        size_t s_end = 0;
        while (s_end < tail.size() && !is_fs_sep(tail[s_end])) ++s_end;
        if (s_end == 0 || s_end >= tail.size()) {
            result.error = Error::InvalidPath;
            return result;
        }
        unc_server.assign(tail.substr(0, s_end));

        const size_t sh_start = s_end + 1;
        size_t sh_end = sh_start;
        while (sh_end < tail.size() && !is_fs_sep(tail[sh_end])) ++sh_end;
        if (sh_end == sh_start) {
            result.error = Error::InvalidPath;
            return result;
        }
        unc_share.assign(tail.substr(sh_start, sh_end - sh_start));
        root_kind = PathRootKind::Unc;
        if (sh_end == tail.size()) {
            rest = std::string_view();
        } else {
            // sh_end 指向分隔符：允许 `\\srv\sh\` 作为 0 段根，但不允许 `\\srv\sh\\x`
            rest = tail.substr(sh_end + 1);
            if (!rest.empty() && is_fs_sep(rest.front())) {
                result.error = Error::InvalidPath;
                return result;
            }
        }
    } else if (text.size() >= 2 && is_ascii_alpha(text[0]) && text[1] == ':') {
        if (text.size() < 3 || !is_fs_sep(text[2])) {
            result.error = Error::InvalidPath; // 禁止裸 C: 或 C:foo
            return result;
        }
        root_kind = PathRootKind::Drive;
        drive_letter = text[0];
        rest = text.substr(3);
    } else if (text.front() == '/') {
        root_kind = PathRootKind::PosixRoot;
        rest = text.substr(1);
    } else if (text.front() == '\\') {
        result.error = Error::InvalidPath; // 禁止单反斜杠根 \a
        return result;
    }

    std::vector<std::string> segs;
    if (!split_segments(rest, /*allow_backslash_sep=*/true, &segs)) {
        result.error = Error::InvalidPath;
        return result;
    }

    PathAccess::set_fields(&result.value, PathFlavor::Filesystem, root_kind,
                           resolved, drive_letter, std::move(unc_server),
                           std::move(unc_share), std::move(segs));
    return result;
}

PathResult Path::normalized() const {
    PathResult result;
    std::vector<std::string> stack;
    stack.reserve(segments_.size());
    for (const std::string &seg : segments_) {
        if (seg == ".") continue;
        if (seg == "..") {
            if (stack.empty()) {
                result.error = Error::PathEscapesRoot;
                return result;
            }
            stack.pop_back();
            continue;
        }
        stack.push_back(seg);
    }
    PathAccess::set_fields(&result.value, flavor_, root_kind_, case_policy_,
                           drive_letter_, unc_server_, unc_share_,
                           std::move(stack));
    return result;
}

Error Path::require_flavor(PathFlavor expected) const {
    return (flavor_ == expected) ? Error::Ok : Error::InvalidArgument;
}

PathResult Path::to_filesystem(CasePolicy case_policy,
                               HostPlatform platform) const {
    PathResult result;
    CasePolicy resolved = CasePolicy::Sensitive;
    const Error policy_err = resolve_case_policy(case_policy, platform, &resolved);
    if (policy_err != Error::Ok) {
        result.error = policy_err;
        return result;
    }

    if (flavor_ == PathFlavor::Filesystem) {
        PathAccess::set_fields(&result.value, PathFlavor::Filesystem, root_kind_,
                               resolved, drive_letter_, unc_server_, unc_share_,
                               segments_);
        return result;
    }

    std::vector<std::string> fs_segs;
    for (const std::string &seg : segments_) {
        if (seg.find('\0') != std::string::npos) {
            result.error = Error::InvalidPath;
            return result;
        }
        std::vector<std::string> parts;
        if (!split_segments(seg, /*allow_backslash_sep=*/true, &parts) ||
            parts.empty()) {
            result.error = Error::InvalidPath;
            return result;
        }
        fs_segs.insert(fs_segs.end(),
                       std::make_move_iterator(parts.begin()),
                       std::make_move_iterator(parts.end()));
    }
    PathAccess::set_fields(&result.value, PathFlavor::Filesystem,
                           PathRootKind::None, resolved, '\0', {}, {},
                           std::move(fs_segs));
    return result;
}

PosixRenderResult Path::to_posix() const {
    PosixRenderResult result;
    if (root_kind_ == PathRootKind::Drive || root_kind_ == PathRootKind::Unc) {
        result.error = Error::PathNotRepresentable;
        return result;
    }
    if (root_kind_ == PathRootKind::PosixRoot) {
        result.value.push_back('/');
    }
    for (size_t i = 0; i < segments_.size(); ++i) {
        if (i > 0) result.value.push_back('/');
        result.value.append(segments_[i]);
    }
    return result;
}

WindowsRenderResult Path::to_windows() const {
    WindowsRenderResult result;
    if (root_kind_ == PathRootKind::PosixRoot) {
        result.error = Error::PathNotRepresentable;
        return result;
    }

    std::wstring out;
    if (root_kind_ == PathRootKind::Drive) {
        out.push_back(static_cast<wchar_t>(static_cast<unsigned char>(drive_letter_)));
        out.append(L":\\");
    } else if (root_kind_ == PathRootKind::Unc) {
        if (unc_server_ == "." || unc_server_ == ".." ||
            unc_share_ == "." || unc_share_ == ".." ||
            has_windows_invalid_chars_or_format(unc_server_) ||
            has_windows_invalid_chars_or_format(unc_share_)) {
            result.error = Error::InvalidPath;
            return result;
        }
        std::wstring wsrv;
        std::wstring wsh;
        if (!utf8_decode_strict(unc_server_, &wsrv) ||
            !utf8_decode_strict(unc_share_, &wsh)) {
            result.error = Error::PathNotRepresentable;
            return result;
        }
        out.append(L"\\\\");
        out.append(wsrv);
        out.push_back(L'\\');
        out.append(wsh);
    }

    for (size_t i = 0; i < segments_.size(); ++i) {
        if (segments_[i] == "." || segments_[i] == ".." ||
            has_windows_invalid_chars_or_format(segments_[i])) {
            result.error = Error::InvalidPath;
            return result;
        }
        std::wstring wseg;
        if (!utf8_decode_strict(segments_[i], &wseg)) {
            result.error = Error::PathNotRepresentable;
            return result;
        }
        if (root_kind_ == PathRootKind::Unc || i > 0) {
            out.push_back(L'\\');
        }
        out.append(wseg);
    }

    result.value = std::move(out);
    return result;
}

PosixRenderResult Path::to_host_posix() const {
    const Error ferr = require_flavor(PathFlavor::Filesystem);
    if (ferr != Error::Ok) {
        PosixRenderResult res;
        res.error = ferr;
        return res;
    }
    return to_posix();
}

WindowsRenderResult Path::to_host_windows() const {
    const Error ferr = require_flavor(PathFlavor::Filesystem);
    if (ferr != Error::Ok) {
        WindowsRenderResult res;
        res.error = ferr;
        return res;
    }
    return to_windows();
}

bool Path::equals(const Path &other) const {
    if (flavor_ != other.flavor_ || root_kind_ != other.root_kind_ ||
        case_policy_ != other.case_policy_ ||
        segments_.size() != other.segments_.size()) {
        return false;
    }
    const bool fold = (case_policy_ == CasePolicy::Insensitive);
    if (root_kind_ == PathRootKind::Drive) {
        const char a = fold ? ascii_tolower(drive_letter_) : drive_letter_;
        const char b = fold ? ascii_tolower(other.drive_letter_) : other.drive_letter_;
        if (a != b) return false;
    } else if (root_kind_ == PathRootKind::Unc) {
        if (fold) {
            if (!ascii_iequal(unc_server_, other.unc_server_) ||
                !ascii_iequal(unc_share_, other.unc_share_)) {
                return false;
            }
        } else {
            if (unc_server_ != other.unc_server_ ||
                unc_share_ != other.unc_share_) {
                return false;
            }
        }
    }
    for (size_t i = 0; i < segments_.size(); ++i) {
        if (fold) {
            if (!ascii_iequal(segments_[i], other.segments_[i])) return false;
        } else {
            if (segments_[i] != other.segments_[i]) return false;
        }
    }
    return true;
}

uint64_t Path::hash_value() const {
    uint64_t h = 14695981039346656037ull;
    h = fnv1a_byte(h, static_cast<uint8_t>(flavor_));
    h = fnv1a_byte(h, static_cast<uint8_t>(root_kind_));
    h = fnv1a_byte(h, static_cast<uint8_t>(case_policy_));
    const bool fold = (case_policy_ == CasePolicy::Insensitive);
    if (root_kind_ == PathRootKind::Drive) {
        const char dl = fold ? ascii_tolower(drive_letter_) : drive_letter_;
        h = fnv1a_byte(h, static_cast<uint8_t>(dl));
    } else if (root_kind_ == PathRootKind::Unc) {
        h = fnv1a_bytes(h, unc_server_, fold);
        h = fnv1a_bytes(h, unc_share_, fold);
    }
    h = fnv1a_u64(h, static_cast<uint64_t>(segments_.size()));
    for (const std::string &seg : segments_) {
        h = fnv1a_bytes(h, seg, fold);
    }
    return h;
}

} // namespace plyfs
