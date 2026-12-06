/**
 * @file test_fa15_08_overlay_diff.cpp
 * @brief FA15.08 只读镜像 + COW 变更差异导出（export-diff/apply-diff）与基线重打包（repack）端到端测试
 */

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "backends/ntfs_backend.h"
#include "unionfs/overlay_diff.h"
#include "unionfs/overlayfs.h"
#include "vfsbridge/vfsbridge.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <set>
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

void wr16_le(uint8_t *p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

void wr32_le(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void wr16_both(uint8_t *p, uint16_t v) noexcept {
    wr16_le(p, v);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

void wr32_both(uint8_t *p, uint32_t v) noexcept {
    wr32_le(p, v);
    p[4] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[5] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[6] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[7] = static_cast<uint8_t>(v & 0xFFu);
}

std::wstring exe_dir() {
    wchar_t buf[MAX_PATH]{};
    const DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return L".";
    std::wstring s(buf, n);
    const size_t pos = s.find_last_of(L"\\/");
    return pos == std::wstring::npos ? L"." : s.substr(0, pos);
}

void remove_tree(const std::wstring &dir) {
    const DWORD attrs = GetFileAttributesW(dir.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return;
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        SetFileAttributesW(dir.c_str(), FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(dir.c_str());
        return;
    }
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (std::wcscmp(fd.cFileName, L".") == 0 ||
                std::wcscmp(fd.cFileName, L"..") == 0) continue;
            remove_tree(dir + L"\\" + fd.cFileName);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir.c_str());
}

bool write_bytes(const std::wstring &path, const void *data, size_t len) {
    FILE *fp = _wfopen(path.c_str(), L"wb");
    if (!fp) return false;
    const size_t wr = len == 0 ? 0 : std::fwrite(data, 1, len, fp);
    std::fclose(fp);
    return wr == len;
}

bool write_text(const std::wstring &path, const std::string &s) {
    return write_bytes(path, s.data(), s.size());
}

bool load_plugin_dll(const std::wstring &path, HMODULE *out_mod) {
    HMODULE m = LoadLibraryW(path.c_str());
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

struct CliRunResult {
    int exit_code = -1;
    std::string stdout_text;
    std::string stderr_text;
};

bool run_cli(const std::wstring &exe_path, const std::wstring &args, CliRunResult *out) {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE out_r = nullptr, out_w = nullptr;
    HANDLE err_r = nullptr, err_w = nullptr;
    if (!CreatePipe(&out_r, &out_w, &sa, 0) || !CreatePipe(&err_r, &err_w, &sa, 0)) {
        if (out_r) CloseHandle(out_r);
        if (out_w) CloseHandle(out_w);
        if (err_r) CloseHandle(err_r);
        if (err_w) CloseHandle(err_w);
        return false;
    }
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = out_w;
    si.hStdError = err_w;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    std::wstring cmdline = L"\"" + exe_path + L"\" " + args;
    PROCESS_INFORMATION pi{};
    const BOOL ok = CreateProcessW(
        exe_path.c_str(), cmdline.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(out_w);
    CloseHandle(err_w);
    if (!ok) {
        CloseHandle(out_r);
        CloseHandle(err_r);
        return false;
    }

    auto drain = [](HANDLE h, std::string *dst) {
        char buf[4096];
        DWORD rd = 0;
        while (ReadFile(h, buf, sizeof(buf), &rd, nullptr) && rd > 0) {
            dst->append(buf, rd);
        }
    };
    out->stdout_text.clear();
    out->stderr_text.clear();
    std::thread t_err([&]() { drain(err_r, &out->stderr_text); });
    drain(out_r, &out->stdout_text);
    t_err.join();
    CloseHandle(out_r);
    CloseHandle(err_r);

    WaitForSingleObject(pi.hProcess, 60000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    out->exit_code = static_cast<int>(code);
    return true;
}

class NonOwningLowerProxy final : public Backend {
public:
    explicit NonOwningLowerProxy(Backend *b) : b_(b) {}
    int stat(const std::wstring &p, FileStat *o) override { return b_->stat(p, o); }
    int open(const std::wstring &p, FileHandle *o, bool w) override { return b_->open(p, o, w); }
    int create(const std::wstring &p, uint32_t a, FileHandle *o) override { return b_->create(p, a, o); }
    int read(FileHandle fh, void *buf, size_t sz, uint64_t off, size_t *br) override {
        return b_->read(fh, buf, sz, off, br);
    }
    int write(FileHandle fh, const void *buf, size_t sz, uint64_t off, size_t *bw) override {
        return b_->write(fh, buf, sz, off, bw);
    }
    int close(FileHandle fh) override { return b_->close(fh); }
    int readdir(const std::wstring &p, std::vector<DirEntry> *o) override { return b_->readdir(p, o); }
    int mkdir(const std::wstring &p) override { return b_->mkdir(p); }
    int unlink(const std::wstring &p) override { return b_->unlink(p); }
    int rmdir(const std::wstring &p) override { return b_->rmdir(p); }
    int rename(const std::wstring &f, const std::wstring &t) override { return b_->rename(f, t); }
    bool is_readonly() const override { return b_->is_readonly(); }
    std::wstring base_path() const override { return b_->base_path(); }
    int snapshot_evidence(BackendSnapshotEvidence *o) override { return b_->snapshot_evidence(o); }
    int create_sparse(const std::wstring &p, uint64_t s, uint32_t a, FileHandle *o) override {
        return b_->create_sparse(p, s, a, o);
    }
    int query_block(const std::wstring &p, uint64_t idx, bool *w) override {
        return b_->query_block(p, idx, w);
    }
    int mark_block(const std::wstring &p, uint64_t idx) override {
        return b_->mark_block(p, idx);
    }
    int snapshot(const std::wstring &p, const std::wstring &n) override { return b_->snapshot(p, n); }
    int rollback(const std::wstring &p, const std::wstring &n) override { return b_->rollback(p, n); }
private:
    Backend *b_;
};

// 构造测试用 ISO 9660 只读基线镜像：
//   /HELLO.TXT, /CONFIG.INI, /OBSOLETE.TXT, /RENAME_SRC.TXT, /SUB/KEEP.TXT, /REPLACED/STALE.TXT
std::vector<uint8_t> build_test_iso() {
    constexpr uint32_t kSec = 2048u;
    constexpr uint32_t kTotalSecs = 64u;
    std::vector<uint8_t> img(kTotalSecs * kSec, 0);

    // PVD @ LBA 16
    uint8_t *pvd = img.data() + 16u * kSec;
    pvd[0] = 0x01;
    std::memcpy(pvd + 1, "CD001", 5);
    pvd[6] = 0x01;
    std::memcpy(pvd + 40, "FA1508_BASE                     ", 32);
    wr32_both(pvd + 80, kTotalSecs);
    wr16_both(pvd + 128, kSec);

    // Root dir record inside PVD -> LBA 18
    uint8_t *root = pvd + 156;
    root[0] = 34;
    wr32_both(root + 2, 18u);
    wr32_both(root + 10, kSec);
    root[25] = 0x02;
    wr16_both(root + 28, 1u);
    root[32] = 1;
    root[33] = 0;

    // Terminator @ LBA 17
    uint8_t *term = img.data() + 17u * kSec;
    term[0] = 0xFF;
    std::memcpy(term + 1, "CD001", 5);
    term[6] = 0x01;

    auto append_rec = [&](uint32_t dir_lba, size_t *pos, const char *fid, uint8_t fid_len,
                          uint32_t lba, uint32_t sz, uint8_t flags) {
        const uint8_t rec_len = static_cast<uint8_t>(33u + fid_len + ((fid_len % 2 == 0) ? 1u : 0u));
        uint8_t *r = img.data() + dir_lba * kSec + *pos;
        r[0] = rec_len;
        wr32_both(r + 2, lba);
        wr32_both(r + 10, sz);
        r[25] = flags;
        wr16_both(r + 28, 1u);
        r[32] = fid_len;
        std::memcpy(r + 33, fid, fid_len);
        *pos += rec_len;
    };

    const std::string c_hello = "hello from iso lower v1\n";
    const std::string c_cfg = "[cfg]\nmode=readonly\n";
    const std::string c_obs = "remove me\n";
    const std::string c_ren = "move me payload 123\n";
    const std::string c_keep = "keep inside sub\n";
    const std::string c_stale = "stale inside replaced\n";

    std::memcpy(img.data() + 25u * kSec, c_hello.data(), c_hello.size());
    std::memcpy(img.data() + 26u * kSec, c_cfg.data(), c_cfg.size());
    std::memcpy(img.data() + 27u * kSec, c_obs.data(), c_obs.size());
    std::memcpy(img.data() + 28u * kSec, c_ren.data(), c_ren.size());
    std::memcpy(img.data() + 29u * kSec, c_keep.data(), c_keep.size());
    std::memcpy(img.data() + 30u * kSec, c_stale.data(), c_stale.size());

    const char dot = 0x00, dotdot = 0x01;
    // Root directory @ LBA 18
    size_t pos18 = 0;
    append_rec(18u, &pos18, &dot, 1, 18u, kSec, 0x02);
    append_rec(18u, &pos18, &dotdot, 1, 18u, kSec, 0x02);
    append_rec(18u, &pos18, "CONFIG.INI;1", 12, 26u, static_cast<uint32_t>(c_cfg.size()), 0x00);
    append_rec(18u, &pos18, "HELLO.TXT;1", 11, 25u, static_cast<uint32_t>(c_hello.size()), 0x00);
    append_rec(18u, &pos18, "OBSOLETE.TXT;1", 14, 27u, static_cast<uint32_t>(c_obs.size()), 0x00);
    append_rec(18u, &pos18, "RENAME_SRC.TXT;1", 16, 28u, static_cast<uint32_t>(c_ren.size()), 0x00);
    append_rec(18u, &pos18, "REPLACED", 8, 20u, kSec, 0x02);
    append_rec(18u, &pos18, "SUB", 3, 19u, kSec, 0x02);

    // /SUB @ LBA 19
    size_t pos19 = 0;
    append_rec(19u, &pos19, &dot, 1, 19u, kSec, 0x02);
    append_rec(19u, &pos19, &dotdot, 1, 18u, kSec, 0x02);
    append_rec(19u, &pos19, "KEEP.TXT;1", 10, 29u, static_cast<uint32_t>(c_keep.size()), 0x00);

    // /REPLACED @ LBA 20
    size_t pos20 = 0;
    append_rec(20u, &pos20, &dot, 1, 20u, kSec, 0x02);
    append_rec(20u, &pos20, &dotdot, 1, 18u, kSec, 0x02);
    append_rec(20u, &pos20, "STALE.TXT;1", 11, 30u, static_cast<uint32_t>(c_stale.size()), 0x00);

    return img;
}

struct TreeSnapshot {
    std::set<std::wstring> dirs;
    std::map<std::wstring, std::string> files;

    bool operator==(const TreeSnapshot &o) const {
        return dirs == o.dirs && files == o.files;
    }
};

std::wstring normalize_upper_key(std::wstring s) {
    std::replace(s.begin(), s.end(), L'/', L'\\');
    for (auto &c : s) c = towupper(c);
    return s;
}

void collect_backend_tree(Backend *bk, const std::wstring &rel_dir, TreeSnapshot *out) {
    std::vector<DirEntry> entries;
    if (bk->readdir(rel_dir, &entries) != 0) return;
    for (const auto &e : entries) {
        if (e.name == L"." || e.name == L"..") continue;
        const std::wstring child = rel_dir.empty() ? e.name : (rel_dir + L"\\" + e.name);
        if ((e.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            out->dirs.insert(normalize_upper_key(child));
            collect_backend_tree(bk, child, out);
        } else {
            FileHandle fh = nullptr;
            if (bk->open(child, &fh, false) != 0) continue;
            FileStat st{};
            bk->stat(child, &st);
            std::string data(static_cast<size_t>(st.file_size), '\0');
            size_t off = 0;
            while (off < data.size()) {
                size_t got = 0;
                if (bk->read(fh, data.data() + off, data.size() - off, off, &got) != 0 || got == 0)
                    break;
                off += got;
            }
            bk->close(fh);
            out->files[normalize_upper_key(child)] = std::move(data);
        }
    }
}

void collect_overlay_tree(OverlayFs *ovl, const std::wstring &rel_dir, TreeSnapshot *out) {
    std::vector<DirEntry> entries;
    if (ovl->readdir(rel_dir, &entries) != 0) return;
    for (const auto &e : entries) {
        if (e.name == L"." || e.name == L"..") continue;
        const std::wstring child = rel_dir.empty() ? e.name : (rel_dir + L"\\" + e.name);
        if ((e.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            out->dirs.insert(normalize_upper_key(child));
            collect_overlay_tree(ovl, child, out);
        } else {
            FileHandle fh = nullptr;
            Layer layer = Layer::NotFound;
            int li = -1;
            if (ovl->open_ex(child, false, &fh, &layer, &li) != 0) continue;
            Backend *bk = ovl->backend_of(layer, li);
            LookupResult lk = ovl->lookup(child);
            std::string data(static_cast<size_t>(lk.stat.file_size), '\0');
            size_t off = 0;
            while (off < data.size() && bk) {
                size_t got = 0;
                if (bk->read(fh, data.data() + off, data.size() - off, off, &got) != 0 || got == 0)
                    break;
                off += got;
            }
            ovl->close_at(fh, layer, li);
            if (off == data.size()) {
                out->files[normalize_upper_key(child)] = std::move(data);
            }
        }
    }
}

} // namespace

int main() {
    TestState st;
    const std::wstring dir = exe_dir();
    const std::wstring plugins_dir = dir + L"\\plugins";

    HMODULE iso_mod = nullptr;
    HMODULE arc_mod = nullptr;
    st.check("加载 iso-backend.dll 与 archive-backend.dll 插件",
             load_plugin_dll(plugins_dir + L"\\iso-backend.dll", &iso_mod) &&
             load_plugin_dll(plugins_dir + L"\\archive-backend.dll", &arc_mod));

    wchar_t tmp[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmp);
    const std::wstring work = std::wstring(tmp) + L"fastfs_fa15_08_" +
                              std::to_wstring(GetCurrentProcessId());
    remove_tree(work);
    CreateDirectoryW(work.c_str(), nullptr);

    const std::wstring iso_path = work + L"\\base.iso";
    const std::wstring upper1 = work + L"\\upper1";
    const std::wstring upper2 = work + L"\\upper2";
    const std::wstring diff_dir = work + L"\\diff_out";
    const std::wstring diff_zip = work + L"\\diff_out.zip";
    const std::wstring repacked_zip = work + L"\\repacked.zip";
    const std::wstring repacked_dir = work + L"\\repacked_dir";
    CreateDirectoryW(upper1.c_str(), nullptr);
    CreateDirectoryW(upper2.c_str(), nullptr);

    const std::vector<uint8_t> iso_bytes = build_test_iso();
    st.check("写入测试 ISO 9660 只读基线镜像",
             write_bytes(iso_path, iso_bytes.data(), iso_bytes.size()));

    auto lower_iso = vfsbridge_create_backend_by_name("iso", iso_path);
    st.check("通过 iso-backend 打开基线 ISO", lower_iso != nullptr);

    // ----------------------------------------------------------------
    // 1. Live OverlayFs COW 变更（新增 / 空目录 / 覆写 / 删除 / opaque 替换 / 重命名 / .cowtmp 干扰）
    // ----------------------------------------------------------------
    TreeSnapshot expected_tree;
    if (lower_iso) {
        OverlayFs ovl(std::make_unique<NtfsBackend>(upper1),
                      std::make_unique<NonOwningLowerProxy>(lower_iso.get()));

        // 新增文件 + 目录
        st.check("Overlay 创建 ADDED\\NEW.TXT",
                 ovl.mkdir(L"ADDED") == 0);
        {
            FileHandle fh = nullptr;
            size_t bw = 0;
            const std::string p = "brand new cow payload\n";
            const bool ok = (ovl.create(L"ADDED\\NEW.TXT", 0x80u, &fh) == 0 &&
                             ovl.write(fh, p.data(), p.size(), 0, &bw) == 0 &&
                             bw == p.size() &&
                             ovl.close(fh, Layer::Upper) == 0);
            st.check("Overlay 写入 ADDED\\NEW.TXT 内容", ok);
        }
        st.check("Overlay 创建空目录 EMPTY_NEW", ovl.mkdir(L"EMPTY_NEW") == 0);

        // 覆写 lower 中的 CONFIG.INI
        {
            FileHandle fh = nullptr;
            Layer layer = Layer::NotFound;
            int li = -1;
            const std::string p = "[cfg]\nmode=cow_overwritten_long_value\n";
            size_t bw = 0;
            const bool ok = (ovl.open_ex(L"CONFIG.INI", true, &fh, &layer, &li) == 0 &&
                             ovl.write(fh, p.data(), p.size(), 0, &bw) == 0 &&
                             bw == p.size() &&
                             ovl.close_at(fh, layer, li) == 0);
            st.check("Overlay Copy-Up 覆写 CONFIG.INI", ok);
        }

        // 删除 OBSOLETE.TXT（生成 .wh）
        st.check("Overlay 删除 OBSOLETE.TXT", ovl.delete_path(L"OBSOLETE.TXT") == 0);

        // 删除原 REPLACED 并 mkdir 同名目录，触发 .opaque 遮蔽旧 lower 目录项
        st.check("Overlay 删除原 REPLACED 并 mkdir 重建 opaque 目录",
                 ovl.delete_path(L"REPLACED") == 0 && ovl.mkdir(L"REPLACED") == 0);
        {
            FileHandle fh = nullptr;
            size_t bw = 0;
            const std::string p = "fresh file after opaque replace\n";
            const bool ok = (ovl.create(L"REPLACED\\FRESH.TXT", 0x80u, &fh) == 0 &&
                             ovl.write(fh, p.data(), p.size(), 0, &bw) == 0 &&
                             bw == p.size() &&
                             ovl.close(fh, Layer::Upper) == 0);
            st.check("Overlay 在 opaque REPLACED 目录中写入 FRESH.TXT", ok);
        }

        // 跨层 Rename RENAME_SRC.TXT -> RENAMED.TXT
        st.check("Overlay 跨层 Rename RENAME_SRC.TXT -> RENAMED.TXT",
                 ovl.rename(L"RENAME_SRC.TXT", L"RENAMED.TXT") == 0);

        // 放入 .cowtmp 残留文件，验证差异导出会自动跳过
        write_text(upper1 + L"\\decoy.cowtmp.999", "transient tmp");

        collect_overlay_tree(&ovl, L"", &expected_tree);
        st.check("Live Overlay 视图合并状态与真实载荷符合预期",
                 expected_tree.files.count(L"HELLO.TXT") == 1 &&
                 expected_tree.files[L"HELLO.TXT"] == "hello from iso lower v1\n" &&
                 expected_tree.files.count(L"ADDED\\NEW.TXT") == 1 &&
                 expected_tree.files[L"ADDED\\NEW.TXT"] == "brand new cow payload\n" &&
                 expected_tree.files.count(L"CONFIG.INI") == 1 &&
                 expected_tree.files[L"CONFIG.INI"] == "[cfg]\nmode=cow_overwritten_long_value\n" &&
                 expected_tree.files.count(L"RENAMED.TXT") == 1 &&
                 expected_tree.files[L"RENAMED.TXT"] == "move me payload 123\n" &&
                 expected_tree.files.count(L"REPLACED\\FRESH.TXT") == 1 &&
                 expected_tree.files[L"REPLACED\\FRESH.TXT"] == "fresh file after opaque replace\n" &&
                 expected_tree.files.count(L"SUB\\KEEP.TXT") == 1 &&
                 expected_tree.files[L"SUB\\KEEP.TXT"] == "keep inside sub\n" &&
                 expected_tree.files.count(L"OBSOLETE.TXT") == 0 &&
                 expected_tree.files.count(L"RENAME_SRC.TXT") == 0 &&
                 expected_tree.files.count(L"REPLACED\\STALE.TXT") == 0 &&
                 expected_tree.dirs.count(L"EMPTY_NEW") == 1);
    }

    // ----------------------------------------------------------------
    // 2. CLI dwarfs-union export-diff (zip & dir) 与 manifest 检视
    // ----------------------------------------------------------------
    const std::wstring dwarfs_exe = dir + L"\\dwarfs-union.exe";
    {
        CliRunResult r_zip, r_dir;
        const bool ok1 = run_cli(
            dwarfs_exe,
            L"export-diff -u \"" + upper1 + L"\" -l \"" + iso_path +
            L"\" -o \"" + diff_zip + L"\" --format zip --json",
            &r_zip);
        const bool ok2 = run_cli(
            dwarfs_exe,
            L"export-diff -u \"" + upper1 + L"\" -l \"" + iso_path +
            L"\" -o \"" + diff_dir + L"\" --format dir --json",
            &r_dir);
        st.check("dwarfs-union export-diff (--format zip 与 dir) 成功",
                 ok1 && ok2 && r_zip.exit_code == 0 && r_dir.exit_code == 0 &&
                 r_zip.stdout_text.find("\"ok\":true") != std::string::npos &&
                 r_zip.stdout_text.find("cowtmp") == std::string::npos);

        fastfs::diff::DiffManifest mz, md;
        std::string err1, err2;
        st.check("inspect_overlay_diff 解析 zip 与 dir 清单且分类精确",
                 fastfs::diff::inspect_overlay_diff(diff_zip, &mz, &err1) &&
                 fastfs::diff::inspect_overlay_diff(diff_dir, &md, &err2) &&
                 mz.has_lower_baseline &&
                 std::find(mz.opaque_dirs.begin(), mz.opaque_dirs.end(), "REPLACED") != mz.opaque_dirs.end() &&
                 std::find(mz.deleted.begin(), mz.deleted.end(), "OBSOLETE.TXT") != mz.deleted.end() &&
                 std::find(mz.deleted.begin(), mz.deleted.end(), "RENAME_SRC.TXT") != mz.deleted.end() &&
                 std::find(mz.created_dirs.begin(), mz.created_dirs.end(), "EMPTY_NEW") != mz.created_dirs.end() &&
                 mz.files.size() == 4u && md.files.size() == 4u);

        bool saw_add_new = false, saw_mod_cfg = false;
        for (const auto &f : mz.files) {
            if (f.path == "ADDED/NEW.TXT" && f.op == "add") saw_add_new = true;
            if (f.path == "CONFIG.INI" && f.op == "modify") saw_mod_cfg = true;
        }
        st.check("DiffManifest 正确区分 add 与 modify 操作", saw_add_new && saw_mod_cfg);
    }

    // ----------------------------------------------------------------
    // 3. CLI dwarfs-union apply-diff -> 新 upper 二次挂载一致
    // ----------------------------------------------------------------
    {
        CliRunResult r_app;
        const bool ok = run_cli(
            dwarfs_exe,
            L"apply-diff --diff \"" + diff_zip + L"\" -u \"" + upper2 + L"\" --json",
            &r_app);
        st.check("dwarfs-union apply-diff 执行成功",
                 ok && r_app.exit_code == 0 &&
                 r_app.stdout_text.find("\"files_written\":4") != std::string::npos);

        OverlayFs ovl2(std::make_unique<NtfsBackend>(upper2),
                       std::make_unique<NonOwningLowerProxy>(lower_iso.get()));
        TreeSnapshot applied_tree;
        collect_overlay_tree(&ovl2, L"", &applied_tree);
        st.check("apply-diff 后重新挂载视图与原始 COW 视图 100% 一致",
                 applied_tree == expected_tree);
    }

    // ----------------------------------------------------------------
    // 4. CLI dwarfs-union repack (--format zip & dir) -> 新基线重挂载一致
    // ----------------------------------------------------------------
    {
        CliRunResult r_rep_zip, r_rep_dir, r_bad_dwarfs;
        const bool ok1 = run_cli(
            dwarfs_exe,
            L"repack -l \"" + iso_path + L"\" --diff \"" + diff_zip +
            L"\" -o \"" + repacked_zip + L"\" --format zip --json",
            &r_rep_zip);
        const bool ok2 = run_cli(
            dwarfs_exe,
            L"repack -l \"" + iso_path + L"\" -u \"" + upper1 +
            L"\" -o \"" + repacked_dir + L"\" --format dir --json",
            &r_rep_dir);
        const bool ok3 = run_cli(
            dwarfs_exe,
            L"repack -l \"" + iso_path + L"\" --diff \"" + diff_zip +
            L"\" -o \"" + work + L"\\out.dwarfs\" --format dwarfs --mkdwarfs \"" +
            work + L"\\nonexistent_mkdwarfs.exe\" --json",
            &r_bad_dwarfs);

        st.check("dwarfs-union repack (zip 与 dir) 成功，缺失 mkdwarfs 时 fail-closed",
                 ok1 && ok2 && ok3 &&
                 r_rep_zip.exit_code == 0 && r_rep_dir.exit_code == 0 &&
                 r_bad_dwarfs.exit_code != 0 &&
                 r_bad_dwarfs.stdout_text.find("\"ok\":false") != std::string::npos);

        auto rep_arc = vfsbridge_create_backend_by_name("archive", repacked_zip);
        st.check("repacked.zip 可直接被 archive-backend.dll 打开重挂载", rep_arc != nullptr);
        if (rep_arc) {
            TreeSnapshot zip_tree;
            collect_backend_tree(rep_arc.get(), L"", &zip_tree);
            st.check("repacked.zip 文件树与内容和原始 COW 视图 100% 一致",
                     zip_tree.files == expected_tree.files);
        }

        NtfsBackend rep_ntfs(repacked_dir);
        TreeSnapshot dir_tree;
        collect_backend_tree(&rep_ntfs, L"", &dir_tree);
        st.check("repacked_dir 完整目录树与文件字节和原始 COW 视图 100% 一致",
                 dir_tree == expected_tree);
    }

    // ----------------------------------------------------------------
    // 5. Block-level Sparse COW (>4 MiB, .cowmap) 物化导出与重打包校验
    // ----------------------------------------------------------------
    {
        const std::wstring sc_lower = work + L"\\sc_lower";
        const std::wstring sc_upper = work + L"\\sc_upper";
        const std::wstring sc_diff = work + L"\\sc_diff";
        const std::wstring sc_repack = work + L"\\sc_repack";
        CreateDirectoryW(sc_lower.c_str(), nullptr);
        CreateDirectoryW(sc_upper.c_str(), nullptr);

        constexpr size_t kFiveMb = 5u * 1024u * 1024u;
        std::vector<uint8_t> big_orig(kFiveMb);
        for (size_t i = 0; i < kFiveMb; ++i) {
            big_orig[i] = static_cast<uint8_t>((i * 13u + 7u) & 0xFFu);
        }
        st.check("构造 5 MiB 基线大文件 (超出 SPARSE_COW_THRESHOLD)",
                 write_bytes(sc_lower + L"\\big.bin", big_orig.data(), big_orig.size()));

        std::vector<uint8_t> expected_big = big_orig;
        NtfsBackend lower_ntfs(sc_lower);
        {
            OverlayFs sc_ovl(std::make_unique<NtfsBackend>(sc_upper),
                             std::make_unique<NonOwningLowerProxy>(&lower_ntfs));
            FileHandle fh = nullptr;
            Layer layer = Layer::NotFound;
            int li = -1;
            const std::vector<uint8_t> patch(OverlayFs::COW_BLOCK_SIZE, 0xCCu);
            constexpr size_t kPatchOff = 2u * 1024u * 1024u;
            size_t bw = 0;
            const bool ok = (sc_ovl.open_ex(L"big.bin", true, &fh, &layer, &li) == 0 &&
                             sc_ovl.write(fh, patch.data(), patch.size(), kPatchOff, &bw) == 0 &&
                             bw == patch.size() &&
                             sc_ovl.close_at(fh, layer, li) == 0);
            std::memcpy(expected_big.data() + kPatchOff, patch.data(), patch.size());
            st.check("Sparse COW 修改 5 MiB 文件中段块并生成 .cowmap",
                     ok && GetFileAttributesW((sc_upper + L"\\big.bin.cowmap").c_str()) != INVALID_FILE_ATTRIBUTES);
        }

        // 无 lower 时导出 sparse COW 必须 fail-closed
        {
            fastfs::diff::ExportDiffOptions bad_opt;
            bad_opt.upper_dir = sc_upper;
            bad_opt.output_path = sc_diff;
            fastfs::diff::DiffManifest m;
            std::string err;
            st.check("无 lower 基线时导出带 .cowmap 的稀疏 COW 必须拒绝",
                     !fastfs::diff::export_overlay_diff(bad_opt, &m, &err));
        }

        // 带 lower 导出物化完整 5 MiB + repack 验证逐字节一致
        {
            fastfs::diff::ExportDiffOptions ok_opt;
            ok_opt.upper_dir = sc_upper;
            ok_opt.lowers = {&lower_ntfs};
            ok_opt.output_path = sc_diff;
            ok_opt.format = fastfs::diff::DiffPackageFormat::Dir;
            fastfs::diff::DiffManifest m;
            std::string err1, err2;
            const bool ex_ok = fastfs::diff::export_overlay_diff(ok_opt, &m, &err1);

            fastfs::diff::RepackOptions ropt;
            ropt.lowers = {&lower_ntfs};
            ropt.diff_path = sc_diff;
            ropt.output_path = sc_repack;
            ropt.format = fastfs::diff::RepackFormat::Dir;
            fastfs::diff::RepackSummary rsum;
            const bool rp_ok = fastfs::diff::repack_overlay_baseline(ropt, &rsum, &err2);

            std::vector<uint8_t> got_big(kFiveMb, 0);
            FILE *fp = _wfopen((sc_repack + L"\\big.bin").c_str(), L"rb");
            const size_t rd = fp ? std::fread(got_big.data(), 1, got_big.size(), fp) : 0u;
            if (fp) std::fclose(fp);

            st.check("带 lower 物化 Sparse COW 并重打包 5 MiB 逐字节精确",
                     ex_ok && rp_ok && m.sparse_cow_materialized == 1ull &&
                     m.files.size() == 1u && m.files[0].path == "big.bin" &&
                     rd == kFiveMb && got_big == expected_big);
        }
    }

    // ----------------------------------------------------------------
    // 6. 安全边界 fail-closed：载荷篡改 SHA-256 拒绝 + 路径穿越拒绝
    // ----------------------------------------------------------------
    {
        const std::wstring bad_sha_diff = work + L"\\bad_sha_diff";
        fastfs::diff::ExportDiffOptions opt;
        opt.upper_dir = upper1;
        opt.output_path = bad_sha_diff;
        opt.format = fastfs::diff::DiffPackageFormat::Dir;
        fastfs::diff::DiffManifest m;
        std::string err;
        st.check("准备独立 dir diff 用于篡改测试",
                 fastfs::diff::export_overlay_diff(opt, &m, &err));

        // 篡改 1 字节
        const std::wstring victim = bad_sha_diff + L"\\files\\ADDED\\NEW.TXT";
        write_text(victim, "TAMPERED_DATA_1234567");
        const std::wstring upper_bad = work + L"\\upper_bad";
        fastfs::diff::ApplyDiffSummary sum;
        st.check("载荷篡改触发 SHA-256 拒绝 (fail-closed)",
                 !fastfs::diff::apply_overlay_diff(bad_sha_diff, upper_bad, &sum, &err));

        // 路径穿越 manifest
        const std::wstring trav_diff = work + L"\\trav_diff";
        CreateDirectoryW(trav_diff.c_str(), nullptr);
        const std::string bad_manifest =
            "{\"schema_version\":1,\"format\":\"fastfs-overlay-diff\","
            "\"has_lower_baseline\":false,\"opaque_dirs\":[\"../evil_dir\"],"
            "\"deleted\":[],\"created_dirs\":[],\"files\":[]}\n";
        write_text(trav_diff + L"\\manifest.json", bad_manifest);
        st.check("manifest 包含 '..' 路径穿越被安全拒绝",
                 !fastfs::diff::apply_overlay_diff(trav_diff, upper_bad, &sum, &err));
        st.check("被拒绝的路径穿越未在工作目录外创建文件",
                 GetFileAttributesW((work + L"\\evil_dir").c_str()) == INVALID_FILE_ATTRIBUTES);
    }

    lower_iso.reset();
    if (arc_mod) FreeLibrary(arc_mod);
    if (iso_mod) FreeLibrary(iso_mod);
    remove_tree(work);

    std::printf("\nTotal checks: %d, failures: %d\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
