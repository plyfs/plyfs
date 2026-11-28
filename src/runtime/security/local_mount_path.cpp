#include "local_mount_path.h"
#include "readonly_mount_root.h"
#include <algorithm>

namespace fastfs::security {
namespace {
bool same_path(const std::wstring &a, const std::wstring &b)
{
    return CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(),
        static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}
}
bool readonly_mount_parent(const std::wstring &input, std::wstring *parent)
{
    if (!parent || input.size() < 4 || input.size() >= 32767 ||
        !((input[0] >= L'A' && input[0] <= L'Z') ||
          (input[0] >= L'a' && input[0] <= L'z')) || input[1] != L':' ||
        (input[2] != L'\\' && input[2] != L'/')) return false;
    std::wstring path = input;
    std::replace(path.begin(), path.end(), L'/', L'\\');
    while (path.size() > 3 && path.back() == L'\\') path.pop_back();
    if (path.size() <= 3) return false;
    size_t start = 3;
    while (start < path.size()) {
        const size_t end = path.find(L'\\', start);
        const std::wstring part = path.substr(start, end == std::wstring::npos ? end : end - start);
        if (part.empty() || part == L"." || part == L".." ||
            std::any_of(part.begin(), part.end(), [](wchar_t c) { return c < 32; }) ||
            part.back() == L'.' || part.back() == L' ' ||
            part.find_first_of(L":*?\"<>|") != std::wstring::npos) return false;
        if (end == std::wstring::npos) break;
        start = end + 1;
    }
    const size_t slash = path.find_last_of(L'\\');
    *parent = slash == 2 ? path.substr(0, 3) : path.substr(0, slash);
    return true;
}
bool normalize_local_mount_path(const std::wstring &input, std::wstring *out, bool allow_volume)
{
    if (!out || input.size() < 3 || input.size() > 32000) return false;
    std::wstring path = input;
    std::replace(path.begin(), path.end(), L'/', L'\\');
    while (path.size() > 3 && path.back() == L'\\') path.pop_back();
    if (allow_volume && path.size() == 3 && path[1] == L':' && path[2] == L'\\' &&
        ((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z'))) {
        *out = path; return true;
    }
    std::wstring parent;
    if (!fastfs::security::readonly_mount_parent(path, &parent) ||
        !WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(),
            static_cast<int>(path.size()), nullptr, 0, nullptr, nullptr)) return false;
    // 保守拒绝 DOS device leaf 和 8.3 文本；不让不同文本成为默认根的别名。
    for (size_t start = 3; start < path.size();) {
        auto end = path.find(L'\\', start);
        const auto part = path.substr(start, end == std::wstring::npos ? end : end - start);
        const auto stem = part.substr(0, part.find(L'.'));
        if (part.find(L'~') != std::wstring::npos || same_path(stem, L"CON") ||
            same_path(stem, L"PRN") || same_path(stem, L"AUX") || same_path(stem, L"NUL") ||
            (stem.size() == 4 && stem[3] >= L'0' && stem[3] <= L'9' &&
             (same_path(stem.substr(0, 3), L"COM") || same_path(stem.substr(0, 3), L"LPT")))) return false;
        if (end == std::wstring::npos) break;
        start = end + 1;
    }
    *out = std::move(path); return true;
}
}
