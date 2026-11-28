/**
 * @file test_fa15_09_agent_workspace.cpp
 * @brief FA15.09 FastFS + FastGit 统一 AI Agent / 开发者即时隔离工作区端到端测试
 */

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>

#include <zlib.h>

#include "runtime/workspace/agent_workspace.h"
#include "unionfs/overlay_diff.h"
#include "vfsbridge/vfsbridge.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <map>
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

void ensure_dir(const std::wstring &dir) {
    const size_t sep = dir.find_last_of(L"\\/");
    if (sep != std::wstring::npos && sep > 0) {
        const std::wstring parent = dir.substr(0, sep);
        if (!(parent.size() == 2 && parent[1] == L':')) {
            if (GetFileAttributesW(parent.c_str()) == INVALID_FILE_ATTRIBUTES) ensure_dir(parent);
        }
    }
    CreateDirectoryW(dir.c_str(), nullptr);
}

bool write_bytes(const std::wstring &path, const void *data, size_t len) {
    const size_t sep = path.find_last_of(L"\\/");
    if (sep != std::wstring::npos) ensure_dir(path.substr(0, sep));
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
    HANDLE out_r = nullptr, out_w = nullptr, err_r = nullptr, err_w = nullptr;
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
        while (ReadFile(h, buf, sizeof(buf), &rd, nullptr) && rd > 0) dst->append(buf, rd);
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

bool compute_hash(LPCWSTR alg_id, const uint8_t *data, size_t len, std::vector<uint8_t> *out) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE h = nullptr;
    DWORD obj_len = 0, hash_len = 0, cb = 0;
    if (BCryptOpenAlgorithmProvider(&alg, alg_id, nullptr, 0) != 0) return false;
    bool ok = false;
    if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb, 0) == 0 &&
        BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hash_len), sizeof(hash_len), &cb, 0) == 0) {
        std::vector<uint8_t> obj(obj_len);
        out->resize(hash_len);
        if (BCryptCreateHash(alg, &h, obj.data(), obj_len, nullptr, 0, 0) == 0) {
            if ((len == 0 || BCryptHashData(h, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0) == 0) &&
                BCryptFinishHash(h, out->data(), hash_len, 0) == 0) {
                ok = true;
            }
            BCryptDestroyHash(h);
        }
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

std::string to_hex(const std::vector<uint8_t> &v) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string s;
    s.reserve(v.size() * 2u);
    for (uint8_t b : v) {
        s.push_back(kHex[(b >> 4) & 0xFu]);
        s.push_back(kHex[b & 0xFu]);
    }
    return s;
}

bool write_git_object(const std::wstring &git_dir,
                      const char *type_name,
                      const std::string &body,
                      std::array<uint8_t, 20> *out_raw_sha1,
                      std::string *out_hex) {
    const std::string store = std::string(type_name) + " " + std::to_string(body.size()) + '\0' + body;
    std::vector<uint8_t> digest;
    if (!compute_hash(BCRYPT_SHA1_ALGORITHM, reinterpret_cast<const uint8_t *>(store.data()),
                      store.size(), &digest) || digest.size() != 20u) {
        return false;
    }
    std::memcpy(out_raw_sha1->data(), digest.data(), 20u);
    *out_hex = to_hex(digest);

    uLongf comp_len = compressBound(static_cast<uLong>(store.size()));
    std::vector<uint8_t> comp(comp_len);
    if (compress2(comp.data(), &comp_len, reinterpret_cast<const Bytef *>(store.data()),
                  static_cast<uLong>(store.size()), Z_DEFAULT_COMPRESSION) != Z_OK) {
        return false;
    }
    comp.resize(comp_len);

    std::wstring wsub;
    wsub.push_back(static_cast<wchar_t>((*out_hex)[0]));
    wsub.push_back(static_cast<wchar_t>((*out_hex)[1]));
    std::wstring wtail;
    for (size_t i = 2; i < out_hex->size(); ++i) wtail.push_back(static_cast<wchar_t>((*out_hex)[i]));
    return write_bytes(git_dir + L"\\objects\\" + wsub + L"\\" + wtail, comp.data(), comp.size());
}

bool build_synthetic_git_repo(const std::wstring &repo_dir) {
    const std::wstring git_dir = repo_dir + L"\\.git";
    ensure_dir(git_dir + L"\\objects");
    ensure_dir(git_dir + L"\\refs\\heads");

    std::array<uint8_t, 20> b_readme{}, b_app{}, b_obs{}, t_src{}, t_root{}, c_init{};
    std::string h_readme, h_app, h_obs, h_src, h_root, h_init;

    if (!write_git_object(git_dir, "blob", "# Demo Repo\n", &b_readme, &h_readme) ||
        !write_git_object(git_dir, "blob", "int main() { return 1; }\n", &b_app, &h_app) ||
        !write_git_object(git_dir, "blob", "legacy code\n", &b_obs, &h_obs)) {
        return false;
    }

    auto append_tree_entry = [](std::string *tree, const char *mode, const char *name,
                                const std::array<uint8_t, 20> &sha) {
        *tree += mode;
        tree->push_back(' ');
        *tree += name;
        tree->push_back('\0');
        tree->append(reinterpret_cast<const char *>(sha.data()), 20u);
    };

    // src/ subtree: app.cpp < obsolete.cpp
    std::string src_tree;
    append_tree_entry(&src_tree, "100644", "app.cpp", b_app);
    append_tree_entry(&src_tree, "100644", "obsolete.cpp", b_obs);
    if (!write_git_object(git_dir, "tree", src_tree, &t_src, &h_src)) return false;

    // root tree: README.md ('R') < src ('s')
    std::string root_tree;
    append_tree_entry(&root_tree, "100644", "README.md", b_readme);
    append_tree_entry(&root_tree, "40000", "src", t_src);
    if (!write_git_object(git_dir, "tree", root_tree, &t_root, &h_root)) return false;

    const std::string commit_body =
        "tree " + h_root + "\n"
        "author Tester <test@example.com> 1700000000 +0800\n"
        "committer Tester <test@example.com> 1700000000 +0800\n\n"
        "initial commit\n";
    if (!write_git_object(git_dir, "commit", commit_body, &c_init, &h_init)) return false;

    return write_text(git_dir + L"\\HEAD", "ref: refs/heads/main\n") &&
           write_text(git_dir + L"\\refs\\heads\\main", h_init + "\n");
}

std::vector<uint8_t> build_model_iso() {
    constexpr uint32_t kSec = 2048u;
    constexpr uint32_t kTotalSecs = 48u;
    std::vector<uint8_t> img(kTotalSecs * kSec, 0);

    uint8_t *pvd = img.data() + 16u * kSec;
    pvd[0] = 0x01;
    std::memcpy(pvd + 1, "CD001", 5);
    pvd[6] = 0x01;
    std::memcpy(pvd + 40, "FA1509_MODELS                   ", 32);
    wr32_both(pvd + 80, kTotalSecs);
    wr16_both(pvd + 128, kSec);

    uint8_t *root = pvd + 156;
    root[0] = 34;
    wr32_both(root + 2, 18u);
    wr32_both(root + 10, kSec);
    root[25] = 0x02;
    wr16_both(root + 28, 1u);
    root[32] = 1;
    root[33] = 0;

    uint8_t *term = img.data() + 17u * kSec;
    term[0] = 0xFF;
    std::memcpy(term + 1, "CD001", 5);
    term[6] = 0x01;

    const std::string c_cfg = "quant=int8\n";
    const std::string c_weights(4096u, 'W');
    std::memcpy(img.data() + 24u * kSec, c_cfg.data(), c_cfg.size());
    std::memcpy(img.data() + 25u * kSec, c_weights.data(), c_weights.size());

    size_t pos = 0;
    auto push_rec = [&](const char *fid, uint8_t fid_len, uint32_t lba, uint32_t sz, uint8_t flags) {
        const uint8_t rec_len = static_cast<uint8_t>(33u + fid_len + ((fid_len % 2 == 0) ? 1u : 0u));
        uint8_t *r = img.data() + 18u * kSec + pos;
        r[0] = rec_len;
        wr32_both(r + 2, lba);
        wr32_both(r + 10, sz);
        r[25] = flags;
        wr16_both(r + 28, 1u);
        r[32] = fid_len;
        std::memcpy(r + 33, fid, fid_len);
        pos += rec_len;
    };
    const char dot = 0x00, dotdot = 0x01;
    push_rec(&dot, 1, 18u, kSec, 0x02);
    push_rec(&dotdot, 1, 18u, kSec, 0x02);
    push_rec("MODEL.CFG;1", 11, 24u, static_cast<uint32_t>(c_cfg.size()), 0x00);
    push_rec("WEIGHTS.BIN;1", 13, 25u, static_cast<uint32_t>(c_weights.size()), 0x00);
    return img;
}

void snapshot_host_tree_hashes(const std::wstring &root,
                               const std::wstring &rel,
                               std::map<std::wstring, std::string> *out) {
    const std::wstring full = rel.empty() ? root : (root + L"\\" + rel);
    const DWORD attrs = GetFileAttributesW(full.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return;
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        FILE *fp = _wfopen(full.c_str(), L"rb");
        if (!fp) return;
        _fseeki64(fp, 0, SEEK_END);
        const long long sz = _ftelli64(fp);
        _fseeki64(fp, 0, SEEK_SET);
        std::vector<uint8_t> buf(static_cast<size_t>(sz));
        if (sz > 0) std::fread(buf.data(), 1, buf.size(), fp);
        std::fclose(fp);
        std::vector<uint8_t> dig;
        if (compute_hash(BCRYPT_SHA256_ALGORITHM, buf.data(), buf.size(), &dig)) {
            (*out)[rel] = to_hex(dig);
        }
        return;
    }
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((full + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (std::wcscmp(fd.cFileName, L".") == 0 ||
                std::wcscmp(fd.cFileName, L"..") == 0) continue;
            const std::wstring sub = rel.empty() ? fd.cFileName : (rel + L"\\" + fd.cFileName);
            snapshot_host_tree_hashes(root, sub, out);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
}

bool read_overlay_text(OverlayFs *ovl, const std::wstring &path, std::string *out) {
    out->clear();
    LookupResult lk = ovl->lookup(path);
    if (lk.layer == Layer::NotFound || lk.layer == Layer::Whiteouted || lk.stat.is_directory)
        return false;
    FileHandle fh = nullptr;
    Layer layer = Layer::NotFound;
    int li = -1;
    if (ovl->open_ex(path, false, &fh, &layer, &li) != 0) return false;
    Backend *bk = ovl->backend_of(layer, li);
    out->resize(static_cast<size_t>(lk.stat.file_size));
    size_t off = 0;
    bool ok = true;
    while (off < out->size()) {
        size_t got = 0;
        if (!bk || bk->read(fh, out->data() + off, out->size() - off, off, &got) != 0 || got == 0) {
            ok = false;
            break;
        }
        off += got;
    }
    ovl->close_at(fh, layer, li);
    return ok;
}

bool write_overlay_new(OverlayFs *ovl, const std::wstring &path, const std::string &content) {
    FileHandle fh = nullptr;
    size_t bw = 0;
    if (ovl->create(path, 0x80u, &fh) != 0) return false;
    const bool ok = (ovl->write(fh, content.data(), content.size(), 0, &bw) == 0 &&
                     bw == content.size());
    ovl->close(fh, Layer::Upper);
    return ok;
}

bool overwrite_overlay_existing(OverlayFs *ovl, const std::wstring &path, const std::string &content) {
    // 截断干净覆写（unlink + create，避免保留旧长尾字节）
    if (ovl->lookup(path).layer != Layer::NotFound) {
        if (ovl->delete_path(path) != 0) return false;
    }
    return write_overlay_new(ovl, path, content);
}

std::string json_escape_w(const std::wstring &ws) {
    int n = WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n > 0 ? n : 0), '\0');
    if (n > 0) WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), s.data(), n, nullptr, nullptr);
    std::string out;
    for (unsigned char c : s) {
        if (c == '\\') out += "\\\\";
        else if (c == '\"') out += "\\\"";
        else out.push_back(static_cast<char>(c));
    }
    return out;
}

} // namespace

int main() {
    TestState st;
    const std::wstring dir = exe_dir();
    const std::wstring plugins_dir = dir + L"\\plugins";

    HMODULE git_mod = nullptr, iso_mod = nullptr, arc_mod = nullptr;
    st.check("加载 git-backend / iso-backend / archive-backend 插件",
             load_plugin_dll(plugins_dir + L"\\git-backend.dll", &git_mod) &&
             load_plugin_dll(plugins_dir + L"\\iso-backend.dll", &iso_mod) &&
             load_plugin_dll(plugins_dir + L"\\archive-backend.dll", &arc_mod));

    wchar_t tmp[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmp);
    const std::wstring work = std::wstring(tmp) + L"fastfs_fa15_09_" +
                              std::to_wstring(GetCurrentProcessId());
    remove_tree(work);
    ensure_dir(work);

    const std::wstring host_repo = work + L"\\host_repo";
    const std::wstring model_iso = work + L"\\base_model.iso";
    const std::wstring ws_root = work + L"\\workspaces";
    const std::wstring spec_path = work + L"\\workspace_spec.json";
    const std::wstring export_dir = work + L"\\exported_diff";

    st.check("构造真实松散对象 Git 仓库与只读模型 ISO",
             build_synthetic_git_repo(host_repo) &&
             write_bytes(model_iso, build_model_iso().data(), build_model_iso().size()));

    // 记录操作前宿主仓库与镜像全文件哈希，验证全程零污染
    std::map<std::wstring, std::string> pre_repo_hashes, pre_iso_hashes;
    snapshot_host_tree_hashes(host_repo, L"", &pre_repo_hashes);
    snapshot_host_tree_hashes(model_iso, L"", &pre_iso_hashes);
    st.check("记录操作前宿主仓库与基线镜像 SHA-256 快照",
             !pre_repo_hashes.empty() && pre_iso_hashes.size() == 1u);

    // ----------------------------------------------------------------
    // 1. 一核两域边界与路径/标识符 fail-closed 拦截
    // ----------------------------------------------------------------
    {
        std::string err;
        fastfs::workspace::WorkspaceSessionInfo info{};

        fastfs::workspace::WorkspaceSpec bad_sys{};
        bad_sys.workspace_root = L"C:\\ProgramData\\FastGit\\forbidden_ws";
        bad_sys.git_repo_path = host_repo;
        st.check("拒绝将 workspace_root 置于 C:\\ProgramData\\FastGit 系统目录",
                 !fastfs::workspace::create_workspace(bad_sys, &info, &err));

        const std::wstring fastgit_marked = work + L"\\supervised_repo";
        build_synthetic_git_repo(fastgit_marked);
        write_text(fastgit_marked + L"\\.fastgit", "supervised\n");
        fastfs::workspace::WorkspaceSpec bad_fg{};
        bad_fg.workspace_root = ws_root;
        bad_fg.git_repo_path = fastgit_marked;
        st.check("一核两域强拒含 .fastgit 监督标记的 FastGit 工作区",
                 !fastfs::workspace::create_workspace(bad_fg, &info, &err));

        fastfs::workspace::WorkspaceSpec bad_id{};
        bad_id.workspace_root = ws_root;
        bad_id.session_id = "../escape";
        bad_id.git_repo_path = host_repo;
        st.check("拒绝包含 '..' 的非法 session_id",
                 !fastfs::workspace::create_workspace(bad_id, &info, &err));

        const std::wstring arbitrary_dir = work + L"\\not_a_workspace";
        ensure_dir(arbitrary_dir);
        st.check("destroy_workspace 拒绝删除无 workspace.json 的任意目录",
                 !fastfs::workspace::destroy_workspace(work, "not_a_workspace", &err) &&
                 GetFileAttributesW(arbitrary_dir.c_str()) != INVALID_FILE_ATTRIBUTES);
    }

    // ----------------------------------------------------------------
    // 2. CLI create --spec / list / status / restore 与严格 :ro 语义
    // ----------------------------------------------------------------
    const std::wstring dwarfs_exe = dir + L"\\dwarfs-union.exe";
    const std::string spec_json =
        "{\n"
        "  \"session_id\": \"agent-alpha\",\n"
        "  \"label\": \"trial-run-1\",\n"
        "  \"git_repo_path\": \"" + json_escape_w(host_repo) + "\",\n"
        "  \"mounts\": [\n"
        "    {\"name\": \"models\", \"source_path\": \"" + json_escape_w(model_iso) + "\", \"readonly\": false},\n"
        "    {\"name\": \"ro_assets\", \"source_path\": \"" + json_escape_w(model_iso) + "\", \"readonly\": true}\n"
        "  ]\n"
        "}\n";
    st.check("写入工作区描述清单 JSON", write_text(spec_path, spec_json));

    {
        CliRunResult r_create, r_list, r_status, r_restore;
        const bool ok1 = run_cli(dwarfs_exe,
            L"workspace create --root \"" + ws_root + L"\" --spec \"" + spec_path + L"\" --json", &r_create);
        const bool ok2 = run_cli(dwarfs_exe,
            L"workspace list --root \"" + ws_root + L"\" --json", &r_list);
        const bool ok3 = run_cli(dwarfs_exe,
            L"workspace status --root \"" + ws_root + L"\" --id agent-alpha --json", &r_status);
        const bool ok4 = run_cli(dwarfs_exe,
            L"workspace restore --root \"" + ws_root + L"\" --id agent-alpha --json", &r_restore);
        st.check("dwarfs-union workspace create/list/status/restore CLI 全通",
                 ok1 && ok2 && ok3 && ok4 &&
                 r_create.exit_code == 0 && r_list.exit_code == 0 &&
                 r_status.exit_code == 0 && r_restore.exit_code == 0 &&
                 r_list.stdout_text.find("\"agent-alpha\"") != std::string::npos &&
                 r_restore.stdout_text.find("\"RESTORED\"") != std::string::npos);
    }

    // ----------------------------------------------------------------
    // 3. Agent 试错修改 -> 快照 -> 破坏性写入 -> 联合原子回滚 -> diff 导出
    // ----------------------------------------------------------------
    {
        std::unique_ptr<fastfs::workspace::WorkspaceSessionHandle> h;
        std::string err, readme_txt, app_txt, cfg_txt;
        st.check("open_workspace 打开联合代码与镜像挂载会话",
                 fastfs::workspace::open_workspace(ws_root, "agent-alpha", &h, &err) &&
                 h->code_overlay() != nullptr &&
                 h->mount_overlay("models") != nullptr &&
                 h->readonly_mount("ro_assets") != nullptr);

        st.check("初始代码树与模型镜像视图一致且 :ro 挂载强制只读",
                 read_overlay_text(h->code_overlay(), L"README.md", &readme_txt) &&
                 readme_txt == "# Demo Repo\n" &&
                 read_overlay_text(h->code_overlay(), L"src\\app.cpp", &app_txt) &&
                 app_txt == "int main() { return 1; }\n" &&
                 h->readonly_mount("ro_assets")->is_readonly());

        // 验证 strict :ro 拒绝创建
        FileHandle ro_fh = nullptr;
        st.check("strict :ro 挂载写入返回 EROFS 拒绝",
                 h->readonly_mount("ro_assets")->create(L"NOPE.TXT", 0x80u, &ro_fh) == EROFS);

        // Agent 阶段 1 修改（良好状态 ckpt-good）
        st.check("Agent 阶段 1 修改代码与模型配置并生成 whiteout",
                 overwrite_overlay_existing(h->code_overlay(), L"src\\app.cpp", "int main() { return 42; }\n") &&
                 write_overlay_new(h->code_overlay(), L"src\\agent_patch.cpp", "int helper() { return 7; }\n") &&
                 h->code_overlay()->delete_path(L"src\\obsolete.cpp") == 0 &&
                 overwrite_overlay_existing(h->mount_overlay("models"), L"MODEL.CFG", "quant=fp16\n"));
        h.reset();

        CliRunResult r_snap;
        const bool snap_ok = run_cli(dwarfs_exe,
            L"workspace snapshot --root \"" + ws_root + L"\" --id agent-alpha --name ckpt-good --json", &r_snap);
        st.check("CLI workspace snapshot ckpt-good 成功",
                 snap_ok && r_snap.exit_code == 0 &&
                 r_snap.stdout_text.find("\"ckpt-good\"") != std::string::npos);

        // Agent 阶段 2（破坏性实验）
        st.check("再次打开会话执行破坏性实验",
                 fastfs::workspace::open_workspace(ws_root, "agent-alpha", &h, &err) &&
                 overwrite_overlay_existing(h->code_overlay(), L"src\\app.cpp", "CORRUPTED!!!\n") &&
                 h->code_overlay()->delete_path(L"README.md") == 0 &&
                 write_overlay_new(h->code_overlay(), L"BAD_TEMP.TXT", "garbage") &&
                 overwrite_overlay_existing(h->mount_overlay("models"), L"MODEL.CFG", "quant=broken\n"));
        h.reset();

        // 回滚到 ckpt-good
        CliRunResult r_rb;
        const bool rb_ok = run_cli(dwarfs_exe,
            L"workspace rollback --root \"" + ws_root + L"\" --id agent-alpha --name ckpt-good --json", &r_rb);
        st.check("CLI workspace rollback 回到 ckpt-good 成功",
                 rb_ok && r_rb.exit_code == 0);

        std::string patch_txt, bad_txt;
        st.check("回滚后代码仓与 FastFS 模型镜像联合视图精确恢复至 ckpt-good",
                 fastfs::workspace::open_workspace(ws_root, "agent-alpha", &h, &err) &&
                 read_overlay_text(h->code_overlay(), L"README.md", &readme_txt) && readme_txt == "# Demo Repo\n" &&
                 read_overlay_text(h->code_overlay(), L"src\\app.cpp", &app_txt) && app_txt == "int main() { return 42; }\n" &&
                 read_overlay_text(h->code_overlay(), L"src\\agent_patch.cpp", &patch_txt) && patch_txt == "int helper() { return 7; }\n" &&
                 !read_overlay_text(h->code_overlay(), L"BAD_TEMP.TXT", &bad_txt) &&
                 h->code_overlay()->lookup(L"src\\obsolete.cpp").layer == Layer::Whiteouted &&
                 read_overlay_text(h->mount_overlay("models"), L"MODEL.CFG", &cfg_txt) && cfg_txt == "quant=fp16\n");
        h.reset();

        // 导出统一 workspace 差异包
        CliRunResult r_ex;
        const bool ex_ok = run_cli(dwarfs_exe,
            L"workspace export-diff --root \"" + ws_root + L"\" --id agent-alpha -o \"" +
            export_dir + L"\" --format zip --json", &r_ex);
        fastfs::diff::DiffManifest cm{}, mm{};
        std::string e1, e2;
        st.check("CLI workspace export-diff 导出 code.zip 与 mount_models.zip 并通过检视",
                 ex_ok && r_ex.exit_code == 0 &&
                 fastfs::diff::inspect_overlay_diff(export_dir + L"\\code.zip", &cm, &e1) &&
                 fastfs::diff::inspect_overlay_diff(export_dir + L"\\mount_models.zip", &mm, &e2) &&
                 cm.files.size() == 2u && mm.files.size() == 1u);
    }

    // ----------------------------------------------------------------
    // 4. 多 Agent（4 并发线程）同时试错、独立快照与回滚、销毁清理
    // ----------------------------------------------------------------
    {
        constexpr int kAgents = 4;
        std::vector<std::atomic_bool> agent_ok(kAgents);
        std::vector<std::thread> threads;
        for (int a = 0; a < kAgents; ++a) {
            agent_ok[a].store(false);
            threads.emplace_back([&, a]() {
                const std::string sid = "concurrent-agent-" + std::to_string(a);
                fastfs::workspace::WorkspaceSpec sp{};
                sp.workspace_root = ws_root;
                sp.session_id = sid;
                sp.git_repo_path = host_repo;
                sp.mounts.push_back({"models", model_iso, "", false});
                std::string err;
                if (!fastfs::workspace::create_workspace(sp, nullptr, &err)) return;

                std::unique_ptr<fastfs::workspace::WorkspaceSessionHandle> h;
                if (!fastfs::workspace::open_workspace(ws_root, sid, &h, &err)) return;
                const std::string my_val = "agent=" + std::to_string(a) + "\n";
                if (!overwrite_overlay_existing(h->code_overlay(), L"src\\app.cpp", my_val) ||
                    !write_overlay_new(h->code_overlay(), L"AGENT_ID.TXT", my_val) ||
                    !overwrite_overlay_existing(h->mount_overlay("models"), L"MODEL.CFG", my_val)) {
                    return;
                }
                h.reset();

                if (!fastfs::workspace::snapshot_workspace(ws_root, sid, "s1", nullptr, &err)) return;
                if (!fastfs::workspace::open_workspace(ws_root, sid, &h, &err)) return;
                if (!overwrite_overlay_existing(h->code_overlay(), L"src\\app.cpp", "BROKEN")) return;
                h.reset();

                if (!fastfs::workspace::rollback_workspace(ws_root, sid, "s1", &err)) return;
                if (!fastfs::workspace::open_workspace(ws_root, sid, &h, &err)) return;
                std::string g_app, g_tag, g_cfg;
                if (!read_overlay_text(h->code_overlay(), L"src\\app.cpp", &g_app) || g_app != my_val ||
                    !read_overlay_text(h->code_overlay(), L"AGENT_ID.TXT", &g_tag) || g_tag != my_val ||
                    !read_overlay_text(h->mount_overlay("models"), L"MODEL.CFG", &g_cfg) || g_cfg != my_val) {
                    return;
                }
                h.reset();
                agent_ok[a].store(fastfs::workspace::destroy_workspace(ws_root, sid, &err));
            });
        }
        for (auto &t : threads) t.join();
        bool all_ok = true;
        for (int a = 0; a < kAgents; ++a) all_ok = all_ok && agent_ok[a].load();
        st.check("4 并发 Agent 沙箱试错、快照回滚与销毁互不串扰", all_ok);
    }

    // 验证宿主零污染 + destroy CLI 销毁清理
    {
        CliRunResult r_destroy;
        const bool ok_d = run_cli(dwarfs_exe,
            L"workspace destroy --root \"" + ws_root + L"\" --id agent-alpha --json", &r_destroy);
        std::map<std::wstring, std::string> post_repo_hashes, post_iso_hashes;
        snapshot_host_tree_hashes(host_repo, L"", &post_repo_hashes);
        snapshot_host_tree_hashes(model_iso, L"", &post_iso_hashes);
        st.check("destroy 清理干净且宿主 Git 仓库与基线 ISO 全程零污染",
                 ok_d && r_destroy.exit_code == 0 &&
                 GetFileAttributesW((ws_root + L"\\agent-alpha").c_str()) == INVALID_FILE_ATTRIBUTES &&
                 post_repo_hashes == pre_repo_hashes &&
                 post_iso_hashes == pre_iso_hashes);
    }

    if (arc_mod) FreeLibrary(arc_mod);
    if (iso_mod) FreeLibrary(iso_mod);
    if (git_mod) FreeLibrary(git_mod);
    remove_tree(work);

    std::printf("\nTotal checks: %d, failures: %d\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
