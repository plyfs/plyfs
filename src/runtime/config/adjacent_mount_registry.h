#pragma once

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shlobj.h>

#include <algorithm>
#include <cwctype>
#include <fstream>
#include <string>
#include <utility>
#include <vector>

namespace plyfs::adjacent {

inline std::wstring normalize_path_lower(std::wstring p) {
    for (wchar_t &c : p) {
        if (c == L'/') c = L'\\';
        c = static_cast<wchar_t>(std::towlower(c));
    }
    while (p.size() > 3 && p.back() == L'\\') p.pop_back();
    return p;
}

inline std::string wide_to_utf8(const std::wstring &w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(
        CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), n, nullptr, nullptr);
    return out;
}

inline std::wstring utf8_to_wide(const std::string &s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(
        CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(
        CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

inline std::wstring registry_file_path() {
    PWSTR local_app = nullptr;
    std::wstring root;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &local_app)) && local_app) {
        root = local_app;
        CoTaskMemFree(local_app);
    }
    if (root.empty()) {
        wchar_t buf[MAX_PATH + 1]{};
        const DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH);
        if (n > 0 && n < MAX_PATH) root.assign(buf, n);
    }
    if (root.empty()) return {};
    const std::wstring dir1 = root + L"\\PlyFS";
    const std::wstring dir2 = dir1 + L"\\runtime";
    CreateDirectoryW(dir1.c_str(), nullptr);
    CreateDirectoryW(dir2.c_str(), nullptr);
    return dir2 + L"\\adjacent-mounts.v1.tsv";
}

struct AdjacentEntry {
    std::wstring source;
    std::wstring mount_dir;
};

inline std::vector<AdjacentEntry> load_entries(const std::wstring &path) {
    std::vector<AdjacentEntry> out;
    if (path.empty()) return out;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return out;
    std::string content;
    char buf[4096];
    DWORD got = 0;
    while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got > 0) {
        content.append(buf, got);
    }
    CloseHandle(h);
    size_t pos = 0;
    while (pos < content.size()) {
        size_t eol = content.find('\n', pos);
        if (eol == std::string::npos) eol = content.size();
        std::string line = content.substr(pos, eol - pos);
        pos = (eol < content.size()) ? eol + 1 : content.size();
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        const size_t tab = line.find('\t');
        if (tab == std::string::npos || tab == 0 || tab + 1 >= line.size()) continue;
        AdjacentEntry e;
        e.source = utf8_to_wide(line.substr(0, tab));
        e.mount_dir = utf8_to_wide(line.substr(tab + 1));
        if (!e.mount_dir.empty()) out.push_back(std::move(e));
    }
    return out;
}

inline void save_entries(const std::wstring &path, const std::vector<AdjacentEntry> &entries) {
    if (path.empty()) return;
    if (entries.empty()) {
        DeleteFileW(path.c_str());
        return;
    }
    std::string data;
    for (const auto &e : entries) {
        data += wide_to_utf8(e.source);
        data.push_back('\t');
        data += wide_to_utf8(e.mount_dir);
        data.push_back('\n');
    }
    const std::wstring tmp = path + L".tmp";
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    const BOOL ok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr);
    CloseHandle(h);
    if (ok && written == data.size()) {
        MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    } else {
        DeleteFileW(tmp.c_str());
    }
}

inline void record_adjacent_mount(const std::wstring &source, const std::wstring &mount_dir) {
    if (mount_dir.empty()) return;
    const std::wstring reg = registry_file_path();
    if (reg.empty()) return;
    auto entries = load_entries(reg);
    const std::wstring norm_dir = normalize_path_lower(mount_dir);
    entries.erase(
        std::remove_if(entries.begin(), entries.end(), [&](const AdjacentEntry &e) {
            return normalize_path_lower(e.mount_dir) == norm_dir;
        }),
        entries.end());
    entries.push_back({source, mount_dir});
    save_entries(reg, entries);
}

// Safely remove an empty auto-created adjacent mount directory (never recursive;
// retries briefly while kernel/frontend releases mount-point reparse/handles).
inline bool try_remove_empty_dir_with_retry(const std::wstring &dir) {
    if (dir.size() <= 3) return false;
    for (int attempt = 0; attempt < 20; ++attempt) {
        const DWORD attrs = GetFileAttributesW(dir.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            const DWORD err = GetLastError();
            return (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND);
        }
        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) return false;
        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            Sleep(50);
            continue;
        }
        if (RemoveDirectoryW(dir.c_str()) != FALSE) {
            return true;
        }
        const DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return true;
        if (err == ERROR_DIR_NOT_EMPTY) {
            // Brief retry in case WinFsp/Dokan/kernel mount teardown is still flushing
            Sleep(50);
            continue;
        }
        if (err == ERROR_SHARING_VIOLATION || err == ERROR_ACCESS_DENIED) {
            Sleep(50);
            continue;
        }
        return false;
    }
    return false;
}

// Clean up any tracked adjacent mount directory matching target_path (either the
// mount directory itself or its source file path). Pass empty target_path to
// clean up all tracked adjacent mount directories (e.g. after `unmount --all`).
inline void cleanup_tracked_adjacent_mount(const std::wstring &target_path) {
    const std::wstring reg = registry_file_path();
    if (reg.empty()) return;
    auto entries = load_entries(reg);
    if (entries.empty()) return;

    const bool match_all = target_path.empty();
    const std::wstring norm_target = match_all ? std::wstring() : normalize_path_lower(target_path);
    std::vector<AdjacentEntry> remaining;
    bool changed = false;

    for (const auto &e : entries) {
        const bool hit = match_all ||
            normalize_path_lower(e.mount_dir) == norm_target ||
            (!e.source.empty() && normalize_path_lower(e.source) == norm_target);
        if (hit) {
            (void)try_remove_empty_dir_with_retry(e.mount_dir);
            changed = true;
        } else {
            remaining.push_back(e);
        }
    }
    if (changed) {
        save_entries(reg, remaining);
    }
}

}  // namespace plyfs::adjacent

#endif  // _WIN32
