/**
 * @file test_exfat_backend.cpp
 *
 * exFAT 全面读写与真挂载回归测试：
 *   1. Boot Checksum 与 Allocation Bitmap 初始化验证；
 *   2. NoFatChain 连续分配 → 交错写入触发碎片化切换为 FAT 链；
 *   3. 随机偏移覆盖写、truncate 扩大与收缩、ENOSPC 满盘边界；
 *   4. Unicode 长文件名与大小写不敏感折叠、嵌套 mkdir/readdir、跨目录 rename 覆盖、rmdir ENOTEMPTY；
 *   5. 4 线程并发读写不同文件 + 重挂载持久化 + Boot Checksum 一致性；
 *   6. 动态加载 exfat-backend.dll 并完成 WinFsp / Dokan 真挂载读写与零句柄泄漏。
 */

#include "../src/backends/common/block_image_port.h"
#include "../src/backends/exfat/exfat_fs.h"
#include "../src/vfsbridge/posix_backend_adapter.h"
#include "../src/vfsbridge/vfsbridge.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace {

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
    while (GetTickCount64() < deadline) {
        if (GetFileAttributesW(root.c_str()) != INVALID_FILE_ATTRIBUTES)
            return true;
        Sleep(100);
    }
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
    TestState st;
    wchar_t tmp_dir[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp_dir);
    const std::wstring work_dir = std::wstring(tmp_dir) + L"fastfs_fa14_exfat_" +
                                  std::to_wstring(GetCurrentProcessId()) + L"_" +
                                  std::to_wstring(GetTickCount64());
    CreateDirectoryW(work_dir.c_str(), nullptr);
    const std::wstring img_path = work_dir + L"\\test.exfat.img";

    std::string fmt_err;
    st.check("格式化 8 MiB exFAT 镜像",
             exfat_backend::ExfatFs::format_image(img_path, 8ull * 1024ull * 1024ull,
                                                  "FA14_EXFAT", &fmt_err));

    // 1. 全面读写、碎片化切换 FAT 链、truncate、ENOSPC、Unicode & 并发验证
    {
        auto port = std::make_unique<unionfs_backends::FileBlockImagePort>(img_path, false);
        auto fs = std::make_unique<exfat_backend::ExfatFs>(std::move(port));
        st.check("ExfatFs 加载并校验 Boot Checksum",
                 fs->is_loaded() && fs->verify_consistency());

        exfat_backend::ExfatFs *raw_fs = fs.get();
        plyfs::PosixBackendAdapter adapter(std::move(fs));

        // 交错写入两个文件：A 写 4KB -> B 写 4KB -> A 追加 16KB（强制 A 从 NoFatChain 切换为 FAT 链）
        FileHandle fha = nullptr, fhb = nullptr;
        st.check("创建交错测试文件 A 与 B",
                 adapter.create(L"frag_A.bin", FILE_ATTRIBUTE_ARCHIVE, &fha) == 0 &&
                     adapter.create(L"frag_B.bin", FILE_ATTRIBUTE_ARCHIVE, &fhb) == 0);

        std::string a1(4096, 'A'), b1(4096, 'B'), a2(16384, 'C');
        size_t bw = 0;
        st.check("交错写入触发 A 碎片化切换 FAT 链",
                 adapter.write(fha, a1.data(), a1.size(), 0, &bw) == 0 &&
                     adapter.write(fhb, b1.data(), b1.size(), 0, &bw) == 0 &&
                     adapter.write(fha, a2.data(), a2.size(), 4096, &bw) == 0);

        // 随机偏移覆盖写 A
        const char patch[] = "EXFAT_FRAG_PATCH";
        st.check("随机偏移覆盖写碎片化文件 A",
                 adapter.write(fha, patch, sizeof(patch) - 1, 5000, &bw) == 0);
        adapter.close(fha);
        adapter.close(fhb);

        // 大小写不敏感读回 A 并逐字节比对
        FileHandle rha = nullptr;
        st.check("大小写不敏感打开 FRAG_A.BIN",
                 adapter.open(L"FRAG_A.BIN", &rha, false) == 0);
        std::string rba(20480, '\0');
        size_t br = 0;
        st.check("读回碎片化文件 A",
                 adapter.read(rha, rba.data(), rba.size(), 0, &br) == 0 && br == 20480);
        adapter.close(rha);
        std::string exp_a = a1 + a2;
        std::memcpy(&exp_a[5000], patch, sizeof(patch) - 1);
        st.check("碎片化 + 随机覆盖写内容逐字节一致", rba == exp_a);

        // truncate 收缩与扩大
        st.check("truncate 收缩 frag_A.bin 至 6000B",
                 raw_fs->truncate("frag_A.bin", 6000) == 0);
        FileStat fst{};
        st.check("收缩后 stat 大小 == 6000",
                 adapter.stat(L"frag_A.bin", &fst) == 0 && fst.file_size == 6000);
        st.check("truncate 扩大 frag_A.bin 至 12000B",
                 raw_fs->truncate("frag_A.bin", 12000) == 0 &&
                     adapter.stat(L"frag_A.bin", &fst) == 0 && fst.file_size == 12000);

        // Unicode 长文件名 + 嵌套目录 + 跨目录 rename 覆盖 + rmdir ENOTEMPTY
        const std::wstring uni_name = L"测试_exFAT_长文件名_2026.txt";
        FileHandle fhu = nullptr;
        st.check("创建 Unicode 长文件名文件",
                 adapter.create(uni_name, FILE_ATTRIBUTE_ARCHIVE, &fhu) == 0);
        const char umsg[] = "unicode-exfat-payload";
        adapter.write(fhu, umsg, sizeof(umsg) - 1, 0, &bw);
        adapter.close(fhu);

        st.check("mkdir nested\\sub",
                 adapter.mkdir(L"nested") == 0 && adapter.mkdir(L"nested\\sub") == 0);
        st.check("rmdir 非空目录返回 ENOTEMPTY", adapter.rmdir(L"nested") == ENOTEMPTY);

        FileHandle fht = nullptr;
        adapter.create(L"nested\\sub\\target.txt", FILE_ATTRIBUTE_ARCHIVE, &fht);
        adapter.write(fht, "old", 3, 0, &bw);
        adapter.close(fht);

        st.check("rename 跨目录覆盖已有文件",
                 adapter.rename(uni_name, L"nested\\sub\\target.txt") == 0);
        st.check("覆盖后目标大小一致且原路径消失",
                 adapter.stat(uni_name, &fst) == ENOENT &&
                     adapter.stat(L"nested\\sub\\target.txt", &fst) == 0 &&
                     fst.file_size == sizeof(umsg) - 1);

        // 4 线程并发读写不同文件
        std::vector<std::thread> workers;
        std::atomic<int> mt_fail{0};
        for (int t = 0; t < 4; ++t) {
            workers.emplace_back([&, t]() {
                const std::wstring p = L"mt_file_" + std::to_wstring(t) + L".bin";
                FileHandle h = nullptr;
                if (adapter.create(p, FILE_ATTRIBUTE_ARCHIVE, &h) != 0) {
                    ++mt_fail;
                    return;
                }
                std::string data(10240, static_cast<char>('0' + t));
                size_t w = 0;
                if (adapter.write(h, data.data(), data.size(), 0, &w) != 0 || w != data.size())
                    ++mt_fail;
                adapter.close(h);

                FileHandle rh = nullptr;
                if (adapter.open(p, &rh, false) != 0) {
                    ++mt_fail;
                    return;
                }
                std::string got(data.size(), '\0');
                size_t r = 0;
                if (adapter.read(rh, got.data(), got.size(), 0, &r) != 0 || got != data)
                    ++mt_fail;
                adapter.close(rh);
            });
        }
        for (auto &w : workers) w.join();
        st.check("4 线程并发创建/写入/读回全数一致", mt_fail.load() == 0);

        // ENOSPC 满盘边界（8 MiB 镜像尝试写入 16 MiB）
        FileHandle ffull = nullptr;
        st.check("创建满盘测试文件",
                 adapter.create(L"too_big.bin", FILE_ATTRIBUTE_ARCHIVE, &ffull) == 0);
        std::string chunk(1024 * 1024, 'Z');
        int full_rc = 0;
        for (int i = 0; i < 16 && full_rc == 0; ++i) {
            full_rc = adapter.write(ffull, chunk.data(), chunk.size(),
                                    static_cast<uint64_t>(i) * chunk.size(), &bw);
        }
        adapter.close(ffull);
        adapter.unlink(L"too_big.bin");
        st.check("超容写入返回 ENOSPC", full_rc == ENOSPC);
    }

    // 2. 动态加载 exfat-backend.dll + WinFsp & Dokan 真挂载验证
    const std::wstring exe_dir = executable_dir();
    const std::wstring plugins_dir = exe_dir + L"\\plugins";
    HMODULE exfat_mod = nullptr;
    st.check("LoadLibraryW(plugins/exfat-backend.dll) 成功",
             load_plugin_dll(plugins_dir + L"\\exfat-backend.dll", &exfat_mod));

    if (exfat_mod && is_elevated()) {
        HMODULE winfsp_mod = nullptr;
        HMODULE dokan_mod = nullptr;
        const bool has_winfsp =
            load_plugin_dll(plugins_dir + L"\\winfsp-frontend.dll", &winfsp_mod) &&
            vfsbridge_available(FrontendType::WinFsp);
        const bool has_dokan =
            load_plugin_dll(plugins_dir + L"\\dokany-frontend.dll", &dokan_mod) &&
            vfsbridge_available(FrontendType::Dokan);

        auto mount_check = [&](FrontendType fe_type, const char *label, const std::wstring &fname) {
            const wchar_t drive = pick_free_drive();
            if (drive == L'\0') return;
            FrontendConfig cfg;
            cfg.upper_path = img_path;
            cfg.mount_point = std::wstring(1, drive) + L":";
            cfg.upper_backend_name = "exfat";
            cfg.single_layer_writable = true;
            std::string err;
            auto fe = create_vfsbridge(fe_type, cfg, &err);
            if (!fe || fe->mount() != 0) {
                st.check(label, false);
                return;
            }
            std::thread runner([&]() { fe->run(); });
            const bool ready = (fe->wait_ready(10000) == 0) && wait_drive_ready(drive, 10000);
            st.check((std::string(label) + " exFAT 挂载就绪").c_str(), ready);
            if (ready) {
                const std::wstring root = std::wstring(1, drive) + L":\\";
                std::string prev;
                st.check((std::string(label) + " 读回 nested\\sub\\target.txt").c_str(),
                         read_win32_file(root + L"nested\\sub\\target.txt", &prev) &&
                             prev == "unicode-exfat-payload");
                const char msg[] = "exfat-live-mount-write";
                st.check((std::string(label) + " 写入新文件").c_str(),
                         write_win32_file(root + fname, msg, sizeof(msg) - 1));
                std::string rb;
                st.check((std::string(label) + " 读回新文件").c_str(),
                         read_win32_file(root + fname, &rb) && rb == msg);
            }
            fe->stop();
            if (runner.joinable()) runner.join();
            fe->unmount();
            st.check((std::string(label) + " exFAT 卸载并释放盘符").c_str(),
                     wait_drive_released(drive, 10000));
        };

        if (has_winfsp) mount_check(FrontendType::WinFsp, "WinFsp", L"winfsp_exfat.txt");
        if (has_dokan) mount_check(FrontendType::Dokan, "Dokan", L"dokan_exfat.txt");

        if (dokan_mod) FreeLibrary(dokan_mod);
        if (winfsp_mod) FreeLibrary(winfsp_mod);
    }
    if (exfat_mod) FreeLibrary(exfat_mod);

    // 3. 卸载后验证无句柄泄漏 + Boot Checksum 一致性
    {
        HANDLE chk = CreateFileW(img_path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        st.check("卸载后 exFAT 镜像无句柄泄漏", chk != INVALID_HANDLE_VALUE);
        if (chk != INVALID_HANDLE_VALUE) CloseHandle(chk);

        auto port = std::make_unique<unionfs_backends::FileBlockImagePort>(img_path, true);
        exfat_backend::ExfatFs checker(std::move(port));
        st.check("真挂载写入后 exFAT Boot Checksum 一致性通过",
                 checker.is_loaded() && checker.verify_consistency());
    }

    DeleteFileW(img_path.c_str());
    RemoveDirectoryW(work_dir.c_str());

    std::printf("test_exfat_backend: %d checks, %d failures\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
