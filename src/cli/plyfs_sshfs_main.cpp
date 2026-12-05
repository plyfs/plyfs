/**
 * @file plyfs_sshfs_main.cpp
 * @brief Lightweight sshfs-compatible convenience entrypoint (`plyfs-sshfs.exe`).
 *
 * Accepts familiar OpenSSH / sshfs-win syntax:
 *   plyfs-sshfs user@host:/remote/path D:\mnt\dev [-p 2222] [-i key] [-o ...]
 *   plyfs-sshfs sftp://user@host:2222/path X: [--frontend dokan|winfsp]
 *
 * Translates into `plyfs.exe mount --direct ...` so all plugin verification,
 * manifest checks, and frontend selection stay single-source-of-truth.
 */

#include "sshfs_args.h"

#ifndef PLYFS_VERSION_STRING
#define PLYFS_VERSION_STRING "0.3.0"
#endif

#include <windows.h>
#include <clocale>
#include <cstdio>
#include <string>
#include <vector>

namespace {

std::string wide_to_utf8(const std::wstring &w) {
    if (w.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                                  nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                        &out[0], len, nullptr, nullptr);
    return out;
}

std::wstring utf8_to_wide(const std::string &s) {
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0) return std::wstring(s.begin(), s.end());
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], len);
    return out;
}

std::wstring quote_win32_arg(const std::wstring &arg) {
    if (arg.empty()) return L"\"\"";
    bool need_quote = false;
    for (wchar_t c : arg) {
        if (c == L' ' || c == L'\t' || c == L'"') {
            need_quote = true;
            break;
        }
    }
    if (!need_quote) return arg;
    std::wstring out = L"\"";
    size_t backslashes = 0;
    for (wchar_t c : arg) {
        if (c == L'\\') {
            ++backslashes;
        } else if (c == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            if (backslashes > 0) {
                out.append(backslashes, L'\\');
                backslashes = 0;
            }
            out.push_back(c);
        }
    }
    if (backslashes > 0) out.append(backslashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

std::wstring locate_sibling_plyfs_exe() {
    wchar_t self_path[MAX_PATH * 4]{};
    DWORD n = GetModuleFileNameW(nullptr, self_path, static_cast<DWORD>(std::size(self_path)));
    if (n == 0 || n >= std::size(self_path)) return L"plyfs.exe";
    std::wstring dir(self_path, n);
    const size_t sep = dir.find_last_of(L"\\/");
    if (sep == std::wstring::npos) return L"plyfs.exe";
    dir.resize(sep + 1);
    return dir + L"plyfs.exe";
}

} // namespace

int wmain(int argc, wchar_t **argv) {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    std::setlocale(LC_ALL, ".UTF8");

    std::vector<std::string> args;
    args.reserve(argc > 1 ? static_cast<size_t>(argc - 1) : 0);
    for (int i = 1; i < argc; ++i) {
        args.push_back(wide_to_utf8(argv[i]));
    }

    plyfs_cli::SshfsParsedArgs parsed;
    std::string err;
    if (!plyfs_cli::parse_sshfs_args(args, &parsed, &err)) {
        std::fprintf(stderr, "plyfs-sshfs: %s\n", err.c_str());
        plyfs_cli::print_sshfs_usage(stderr, "plyfs-sshfs");
        return 2;
    }

    if (parsed.show_help) {
        plyfs_cli::print_sshfs_usage(stdout, "plyfs-sshfs");
        return 0;
    }
    if (parsed.show_version) {
        std::printf("plyfs-sshfs %s\n", PLYFS_VERSION_STRING);
        return 0;
    }

    if (parsed.dry_run) {
        plyfs_cli::print_sshfs_dry_run(stdout, parsed);
        return 0;
    }

    const std::wstring plyfs_exe = locate_sibling_plyfs_exe();
    std::vector<std::wstring> child_args;
    child_args.push_back(plyfs_exe);
    child_args.push_back(L"mount");
    child_args.push_back(L"--direct");
    if (parsed.writable) {
        child_args.push_back(L"--rw");
    }
    if (!parsed.frontend.empty()) {
        child_args.push_back(L"--frontend");
        child_args.push_back(utf8_to_wide(parsed.frontend));
    }
    if (!parsed.plugins_dir.empty()) {
        child_args.push_back(L"--plugins-dir");
        child_args.push_back(utf8_to_wide(parsed.plugins_dir));
    }
    for (const auto &kv : parsed.backend_opts) {
        child_args.push_back(L"--opt");
        child_args.push_back(utf8_to_wide(kv.first + "=" + kv.second));
    }
    child_args.push_back(utf8_to_wide(parsed.normalized_sftp_uri));
    child_args.push_back(utf8_to_wide(parsed.mount_point));

    std::wstring cmdline;
    for (size_t i = 0; i < child_args.size(); ++i) {
        if (i > 0) cmdline.push_back(L' ');
        cmdline += quote_win32_arg(child_args[i]);
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(
            plyfs_exe.c_str(),
            &cmdline[0],
            nullptr, nullptr,
            TRUE,
            0,
            nullptr, nullptr,
            &si, &pi)) {
        std::fprintf(stderr, "plyfs-sshfs: failed to launch %ls (err=%lu)\n",
                     plyfs_exe.c_str(), static_cast<unsigned long>(GetLastError()));
        return 5;
    }

    // Ignore Ctrl+C in wrapper so child plyfs.exe handles clean unmount on Ctrl+C
    SetConsoleCtrlHandler(nullptr, TRUE);
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(exit_code);
}
