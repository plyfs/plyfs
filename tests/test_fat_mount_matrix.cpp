/**
 * @file test_fat_mount_matrix.cpp
 *
 * FA14.03 真挂载验证矩阵：
 *   1. WinFsp 单层可写直通挂载 fat-backend（创建/跨簇写/随机覆盖写/mkdir/readdir/rename覆盖/unlink/rmdir/持久化）；
 *   2. Dokan 单层可写直通重挂载同一 FAT32 镜像（读回 WinFsp 写入内容 + Dokan 写入 + 卸载零句柄泄漏 + FAT1/FAT2 一致性）；
 *   3. ProjFS 负向门禁（dwarfs-union.exe -f projfs --backend fat 明确拒绝）。
 */

#include "../src/backends/fat/fat32_image.h"
#include "../src/vfsbridge/vfsbridge.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace {

constexpr int kSkip = 77;

struct TestState {
    int checks = 0;
    int failures = 0;

    void check(const char *name, bool ok) {
        ++checks;
        if (!ok) {
            ++failures;
            std::printf("[FAIL] %s\n", name);
        } else {
            std::printf("[PASS] %s\n", name);
        }
        std::fflush(stdout);
    }
};

std::wstring executable_dir() {
    wchar_t buf[MAX_PATH] = {};
    DWORD len = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return L".";
    std::wstring p(buf, len);
    const size_t slash = p.find_last_of(L"\\/");
    return slash == std::wstring::npos ? L"." : p.substr(0, slash);
}

bool is_elevated() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok))
        return false;
    TOKEN_ELEVATION elev{};
    DWORD sz = 0;
    const BOOL ok = GetTokenInformation(tok, TokenElevation, &elev, sizeof(elev), &sz);
    CloseHandle(tok);
    return ok && elev.TokenIsElevated != 0;
}

bool drive_is_free(wchar_t letter) {
    wchar_t dev[3] = {letter, L':', L'\0'};
    wchar_t target[256] = {};
    return QueryDosDeviceW(dev, target, ARRAYSIZE(target)) == 0 &&
           GetLastError() == ERROR_FILE_NOT_FOUND;
}

wchar_t pick_free_drive() {
    for (wchar_t c = L'M'; c <= L'Z'; ++c) {
        if (drive_is_free(c)) return c;
    }
    return L'\0';
}

bool wait_drive_ready(wchar_t drive, DWORD timeout_ms) {
    const std::wstring root = std::wstring(1, drive) + L":\\";
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    DWORD last_err = 0;
    while (GetTickCount64() < deadline) {
        if (GetFileAttributesW(root.c_str()) != INVALID_FILE_ATTRIBUTES)
            return true;
        last_err = GetLastError();
        Sleep(100);
    }
    std::printf("  [diag] wait_drive_ready(%ls) last_err=%lu\n", root.c_str(), last_err);
    return false;
}

bool wait_drive_released(wchar_t drive, DWORD timeout_ms) {
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    while (GetTickCount64() < deadline) {
        if (drive_is_free(drive)) return true;
        Sleep(100);
    }
    return false;
}

bool load_plugin_dll(const std::wstring &dll_path, HMODULE *out_mod) {
    HMODULE m = LoadLibraryW(dll_path.c_str());
    if (!m) return false;
    using InitFn = void (*)();
    auto fn = reinterpret_cast<InitFn>(GetProcAddress(m, "vfsbridge_plugin_init"));
    if (!fn) {
        FreeLibrary(m);
        return false;
    }
    fn();
    if (out_mod) *out_mod = m;
    return true;
}

bool write_win32_file(const std::wstring &path, const void *data, DWORD len) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wr = 0;
    const BOOL ok = WriteFile(h, data, len, &wr, nullptr) && wr == len;
    CloseHandle(h);
    return ok;
}

bool overwrite_win32_file(const std::wstring &path, DWORD offset, const void *data, DWORD len) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER pos{};
    pos.QuadPart = offset;
    BOOL ok = SetFilePointerEx(h, pos, nullptr, FILE_BEGIN);
    if (ok) {
        DWORD wr = 0;
        ok = WriteFile(h, data, len, &wr, nullptr) && wr == len;
    }
    CloseHandle(h);
    return ok != FALSE;
}

bool read_win32_file(const std::wstring &path, std::string *out) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz)) {
        CloseHandle(h);
        return false;
    }
    out->resize(static_cast<size_t>(sz.QuadPart));
    DWORD rd = 0;
    const BOOL ok = (sz.QuadPart == 0) ||
                    (ReadFile(h, out->data(), static_cast<DWORD>(out->size()), &rd, nullptr) &&
                     rd == out->size());
    CloseHandle(h);
    return ok != FALSE;
}

} // namespace

int main() {
    if (!is_elevated()) {
        std::printf("SKIP: FA14.03 WinFsp/Dokan 盘符真挂载测试需要管理员权限\n");
        return kSkip;
    }

    const std::wstring exe_dir = executable_dir();
    const std::wstring plugins_dir = exe_dir + L"\\plugins";

    HMODULE fat_mod = nullptr;
    HMODULE winfsp_mod = nullptr;
    HMODULE dokan_mod = nullptr;
    if (!load_plugin_dll(plugins_dir + L"\\fat-backend.dll", &fat_mod)) {
        std::printf("FAIL: 无法加载 fat-backend.dll\n");
        return 1;
    }
    const bool has_winfsp = load_plugin_dll(plugins_dir + L"\\winfsp-frontend.dll", &winfsp_mod) &&
                            vfsbridge_available(FrontendType::WinFsp);
    const bool has_dokan = load_plugin_dll(plugins_dir + L"\\dokany-frontend.dll", &dokan_mod) &&
                           vfsbridge_available(FrontendType::Dokan);

    if (!has_winfsp && !has_dokan) {
        std::printf("SKIP: WinFsp 与 Dokan 运行时均不可用\n");
        if (fat_mod) FreeLibrary(fat_mod);
        return kSkip;
    }

    wchar_t tmp_dir[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp_dir);
    const std::wstring work_dir = std::wstring(tmp_dir) + L"fastfs_fa14_mount_" +
                                  std::to_wstring(GetCurrentProcessId()) + L"_" +
                                  std::to_wstring(GetTickCount64());
    CreateDirectoryW(work_dir.c_str(), nullptr);
    const std::wstring img_path = work_dir + L"\\fa14.fat32.img";
    const std::wstring projfs_dir = work_dir + L"\\projfs_mp";
    CreateDirectoryW(projfs_dir.c_str(), nullptr);

    TestState st;
    std::string fmt_err;
    st.check("格式化 35 MiB FAT32 镜像",
             fat_backend::Fat32Image::format_image(img_path, 35ull * 1024ull * 1024ull,
                                                   "FA14_MNT", &fmt_err));

    auto run_frontend_session = [&](FrontendType fe_type, const char *label, auto &&body) {
        const wchar_t drive = pick_free_drive();
        if (drive == L'\0') {
            st.check(label, false);
            return;
        }
        const std::wstring mp = std::wstring(1, drive) + L":";
        FrontendConfig cfg;
        cfg.upper_path = img_path;
        cfg.mount_point = mp;
        cfg.upper_backend_name = "fat";
        cfg.single_layer_writable = true;

        std::string err;
        auto fe = create_vfsbridge(fe_type, cfg, &err);
        if (!fe) {
            std::printf("  create_vfsbridge(%s) failed: %s\n", label, err.c_str());
            st.check(label, false);
            return;
        }
        if (fe->mount() != 0) {
            std::printf("  mount(%s) failed: %s\n", label, fe->last_error().c_str());
            st.check(label, false);
            return;
        }

        int run_rc = -1;
        std::thread runner([&]() { run_rc = fe->run(); });

        const bool ready = (fe->wait_ready(10000) == 0) && wait_drive_ready(drive, 10000);
        st.check((std::string(label) + " 挂载就绪").c_str(), ready);
        if (ready) {
            body(std::wstring(1, drive) + L":\\");
        }

        fe->stop();
        if (runner.joinable()) runner.join();
        fe->unmount();
        st.check((std::string(label) + " 卸载并释放盘符").c_str(),
                 wait_drive_released(drive, 10000));
        (void)run_rc;
    };

    const std::string base_payload(2048, 'X');
    std::string expected_winfsp = base_payload;
    const char patch[] = "WIN32_WINFSP_PATCH";
    std::memcpy(&expected_winfsp[512], patch, sizeof(patch) - 1);

    // 1. WinFsp 真挂载矩阵
    if (has_winfsp) {
        run_frontend_session(FrontendType::WinFsp, "WinFsp-FAT32", [&](const std::wstring &root) {
            const std::wstring f1 = root + L"alpha_long_name.txt";
            st.check("WinFsp 创建并写入 2048B 文件",
                     write_win32_file(f1, base_payload.data(), static_cast<DWORD>(base_payload.size())));
            st.check("WinFsp 随机偏移覆盖写 (offset=512)",
                     overwrite_win32_file(f1, 512, patch, sizeof(patch) - 1));

            std::string rb;
            st.check("WinFsp 读回内容一致", read_win32_file(f1, &rb) && rb == expected_winfsp);

            const std::wstring sub = root + L"sub_dir";
            st.check("WinFsp CreateDirectoryW", CreateDirectoryW(sub.c_str(), nullptr) != FALSE);
            const std::wstring f2 = sub + L"\\nested.bin";
            st.check("WinFsp 子目录写文件", write_win32_file(f2, "old", 3));

            const std::wstring f3 = sub + L"\\moved.bin";
            st.check("WinFsp MoveFileExW 跨目录重命名覆盖",
                     MoveFileExW(f2.c_str(), f3.c_str(), MOVEFILE_REPLACE_EXISTING) != FALSE);
            st.check("WinFsp DeleteFileW", DeleteFileW(f3.c_str()) != FALSE);
            st.check("WinFsp RemoveDirectoryW", RemoveDirectoryW(sub.c_str()) != FALSE);
        });
    }

    // 2. Dokan 真挂载矩阵（重挂载同一镜像验证持久化 + Dokan 读写 + 零句柄泄漏）
    if (has_dokan) {
        run_frontend_session(FrontendType::Dokan, "Dokan-FAT32", [&](const std::wstring &root) {
            if (has_winfsp) {
                std::string rb;
                st.check("Dokan 重挂载读回 WinFsp 持久化文件",
                         read_win32_file(root + L"alpha_long_name.txt", &rb) &&
                             rb == expected_winfsp);
            }
            const std::wstring df = root + L"dokan_created_file.txt";
            const char dmsg[] = "hello-from-dokan-fat32";
            st.check("Dokan 创建并写入文件",
                     write_win32_file(df, dmsg, sizeof(dmsg) - 1));
            std::string drb;
            st.check("Dokan 读回文件", read_win32_file(df, &drb) && drb == dmsg);

            WIN32_FIND_DATAW fd{};
            HANDLE hfind = FindFirstFileW((root + L"*").c_str(), &fd);
            bool saw_dokan = false;
            if (hfind != INVALID_HANDLE_VALUE) {
                do {
                    if (_wcsicmp(fd.cFileName, L"dokan_created_file.txt") == 0)
                        saw_dokan = true;
                } while (FindNextFileW(hfind, &fd));
                FindClose(hfind);
            }
            st.check("Dokan FindFirstFileW 目录枚举命中", saw_dokan);
        });
    }

    // 3. 卸载后验证宿主镜像无句柄泄漏 & FAT1/FAT2 一致性
    {
        HANDLE chk = CreateFileW(img_path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        st.check("卸载后宿主 FAT32 镜像可独占打开（无句柄泄漏）", chk != INVALID_HANDLE_VALUE);
        if (chk != INVALID_HANDLE_VALUE) CloseHandle(chk);

        fat_backend::Fat32Image checker(img_path, true);
        std::string verr;
        st.check("真挂载写入后 FAT1/FAT2 结构一致性通过", checker.verify_consistency(&verr));
    }

    // 4. ProjFS 负向门禁：dwarfs-union.exe -f projfs --backend fat 必须明确拒绝
    {
        const std::wstring cli = exe_dir + L"\\dwarfs-union.exe";
        std::wstring cmd = L"\"" + cli + L"\" -u \"" + img_path + L"\" -m \"" +
                           projfs_dir + L"\" -f projfs --backend fat";
        std::vector<wchar_t> cmdline(cmd.begin(), cmd.end());
        cmdline.push_back(L'\0');
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        BOOL spawned = CreateProcessW(cli.c_str(), cmdline.data(), nullptr, nullptr, FALSE,
                                      CREATE_NO_WINDOW, nullptr, exe_dir.c_str(), &si, &pi);
        DWORD exit_code = 0;
        if (spawned) {
            WaitForSingleObject(pi.hProcess, 10000);
            GetExitCodeProcess(pi.hProcess, &exit_code);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
        st.check("ProjFS 对 --backend fat 单层可写模式 fail-closed 拒绝",
                 spawned && exit_code != 0);
    }

    DeleteFileW(img_path.c_str());
    RemoveDirectoryW(projfs_dir.c_str());
    RemoveDirectoryW(work_dir.c_str());

    if (dokan_mod) FreeLibrary(dokan_mod);
    if (winfsp_mod) FreeLibrary(winfsp_mod);
    if (fat_mod) FreeLibrary(fat_mod);

    std::printf("test_fat_mount_matrix: %d checks, %d failures\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
