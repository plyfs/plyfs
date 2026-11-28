// FG-N1 1A：纯 C++ 二进制标准 DIRC v2/v3 读写与纯 C++ HEAD/refs 解析 Oracle 专项。
#include "gitfs/view_mutation_coordination.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

using namespace gitfs;
namespace fs = std::filesystem;

namespace {

unsigned total = 0;
unsigned failed = 0;

void check(bool condition, const char *label) {
    ++total;
    if (!condition) {
        ++failed;
        std::printf("FAIL: %s\n", label);
        throw std::runtime_error(label);
    }
    std::printf("PASS: %s\n", label);
}

std::string read_bytes(const fs::path &p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) throw std::runtime_error("read_bytes failed");
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void write_bytes(const fs::path &p, const std::string &bytes) {
    fs::create_directories(p.parent_path());
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    if (!out || !out.write(bytes.data(), static_cast<std::streamsize>(bytes.size())))
        throw std::runtime_error("write_bytes failed");
    out.close();
    if (!out) throw std::runtime_error("close failed");
}

uint32_t read_be32(const std::string &b, size_t at) {
    return (static_cast<uint32_t>(static_cast<unsigned char>(b.at(at))) << 24) |
           (static_cast<uint32_t>(static_cast<unsigned char>(b.at(at + 1))) << 16) |
           (static_cast<uint32_t>(static_cast<unsigned char>(b.at(at + 2))) << 8) |
           static_cast<uint32_t>(static_cast<unsigned char>(b.at(at + 3)));
}

uint16_t read_be16(const std::string &b, size_t at) {
    return static_cast<uint16_t>(
        (static_cast<unsigned char>(b.at(at)) << 8) |
        static_cast<unsigned char>(b.at(at + 1)));
}

void push_be16(std::string &out, uint16_t v) {
    out.push_back(static_cast<char>((v >> 8) & 0xFFu));
    out.push_back(static_cast<char>(v & 0xFFu));
}

void push_be32(std::string &out, uint32_t v) {
    out.push_back(static_cast<char>((v >> 24) & 0xFFu));
    out.push_back(static_cast<char>((v >> 16) & 0xFFu));
    out.push_back(static_cast<char>((v >> 8) & 0xFFu));
    out.push_back(static_cast<char>(v & 0xFFu));
}

std::array<unsigned char, 20> compute_sha1(const std::string &data, size_t len) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, nullptr, 0) < 0)
        throw std::runtime_error("BCryptOpenAlgorithmProvider");
    BCRYPT_HASH_HANDLE h = nullptr;
    DWORD obj_len = 0, got = 0;
    if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &got, 0) < 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        throw std::runtime_error("BCryptGetProperty");
    }
    std::vector<unsigned char> obj(obj_len);
    std::array<unsigned char, 20> digest{};
    if (BCryptCreateHash(alg, &h, obj.data(), obj_len, nullptr, 0, 0) < 0 ||
        BCryptHashData(h, reinterpret_cast<PUCHAR>(const_cast<char *>(data.data())), static_cast<ULONG>(len), 0) < 0 ||
        BCryptFinishHash(h, digest.data(), static_cast<ULONG>(digest.size()), 0) < 0) {
        if (h) BCryptDestroyHash(h);
        BCryptCloseAlgorithmProvider(alg, 0);
        throw std::runtime_error("SHA1 hash failed");
    }
    BCryptDestroyHash(h);
    BCryptCloseAlgorithmProvider(alg, 0);
    return digest;
}

std::string append_extension_and_rehash(const std::string &index_bytes, const std::string &sig, const std::string &payload) {
    if (index_bytes.size() < 32 || sig.size() != 4) throw std::runtime_error("bad index for extension");
    std::string out = index_bytes.substr(0, index_bytes.size() - 20);
    out.append(sig);
    push_be32(out, static_cast<uint32_t>(payload.size()));
    out.append(payload);
    const auto sha = compute_sha1(out, out.size());
    out.append(reinterpret_cast<const char *>(sha.data()), sha.size());
    return out;
}

struct ParsedHeaderSummary {
    uint32_t version = 0;
    uint32_t count = 0;
    std::vector<std::string> ext_sigs;
    bool any_extended_flag = false;
    std::map<std::string, uint16_t> ext_flags_by_path;
    std::map<std::string, uint16_t> flags_by_path;
};

ParsedHeaderSummary inspect_index(const std::string &bytes) {
    ParsedHeaderSummary s;
    s.version = read_be32(bytes, 4);
    s.count = read_be32(bytes, 8);
    const size_t end = bytes.size() - 20;
    size_t at = 12;
    for (uint32_t i = 0; i < s.count; ++i) {
        const size_t start = at;
        const uint16_t flags = read_be16(bytes, at + 60);
        uint16_t ext_flags = 0;
        at += 62;
        if (flags & 0x4000u) {
            s.any_extended_flag = true;
            ext_flags = read_be16(bytes, at);
            at += 2;
        }
        const size_t nul = bytes.find('\0', at);
        const std::string path = bytes.substr(at, nul - at);
        s.flags_by_path[path] = flags;
        s.ext_flags_by_path[path] = ext_flags;
        at = start + ((nul - start + 1 + 7) & ~size_t(7));
    }
    while (at < end) {
        s.ext_sigs.push_back(bytes.substr(at, 4));
        const uint32_t len = read_be32(bytes, at + 4);
        at += 8 + len;
    }
    return s;
}

std::string build_clean_v3_with_long_path_skip(const std::string &base_index, const std::string &oid_hex, const std::string &long_path) {
    // 基于现有 DIRC v2/v3 尾部插入一条规范的 DIRC v3 长路径条目（假定排序在全部既有路径之后，以 'z' 开头）。
    const ParsedHeaderSummary prev = inspect_index(base_index);
    const size_t prev_end = base_index.size() - 20;
    std::string out;
    out.append("DIRC", 4);
    push_be32(out, 3u);
    push_be32(out, prev.count + 1u);

    // 拷贝旧条目字节直到扩展区之前
    size_t at = 12;
    for (uint32_t i = 0; i < prev.count; ++i) {
        const size_t start = at;
        const uint16_t flags = read_be16(base_index, at + 60);
        at += 62;
        if (flags & 0x4000u) at += 2;
        const size_t nul = base_index.find('\0', at);
        at = start + ((nul - start + 1 + 7) & ~size_t(7));
    }
    out.append(base_index, 12, at - 12);

    // 构造长路径条目（mode=0100644, flags=0x4000|0x0fff, extended=0x4000 CE_SKIP_WORKTREE）
    std::string entry;
    entry.append(24, '\0');
    push_be32(entry, 0100644u);
    entry.append(12, '\0');
    auto nib = [](char c) -> unsigned char {
        return static_cast<unsigned char>(c >= '0' && c <= '9' ? c - '0' : (c - 'a' + 10));
    };
    for (size_t i = 0; i < 20; ++i) {
        entry.push_back(static_cast<char>((nib(oid_hex[i * 2]) << 4) | nib(oid_hex[i * 2 + 1])));
    }
    const uint16_t path_len_field = static_cast<uint16_t>(std::min<size_t>(long_path.size(), 0x0FFFu));
    push_be16(entry, static_cast<uint16_t>(0x4000u | path_len_field));
    push_be16(entry, 0x4000u); // CE_SKIP_WORKTREE
    entry.append(long_path);
    const size_t pad = 8u - (entry.size() & 7u);
    entry.append(pad, '\0');
    out.append(entry);

    if (at < prev_end) out.append(base_index, at, prev_end - at);
    const auto sha = compute_sha1(out, out.size());
    out.append(reinterpret_cast<const char *>(sha.data()), sha.size());
    return out;
}

ProcessResult run_git_isolated(const std::wstring &git_exe, const fs::path &root, const fs::path &empty_cfg,
                               const std::vector<std::wstring> &args, bool check_ok = true) {
    ProcessRequest req;
    req.executable = git_exe;
    req.cwd = root.wstring();
    req.timeout_ms = 15000;
    req.arguments = {
        L"-c", L"core.fsmonitor=false",
        L"-c", L"index.threads=1",
        L"-c", L"safe.directory=" + root.wstring(),
    };
    req.arguments.insert(req.arguments.end(), args.begin(), args.end());

    LPWCH block = GetEnvironmentStringsW();
    if (!block) throw std::runtime_error("GetEnvironmentStringsW");
    for (const wchar_t *p = block; *p; ) {
        const std::wstring entry(p);
        p += entry.size() + 1;
        const auto eq = entry.find(L'=');
        const auto key = entry.substr(0, eq);
        if (key.size() >= 4 && CompareStringOrdinal(key.c_str(), 4, L"GIT_", 4, TRUE) == CSTR_EQUAL)
            req.environment.push_back({key, std::nullopt});
    }
    FreeEnvironmentStringsW(block);
    auto set_env = [&](const std::wstring &k, const std::wstring &v) {
        for (auto &ed : req.environment) {
            if (CompareStringOrdinal(ed.key.c_str(), -1, k.c_str(), -1, TRUE) == CSTR_EQUAL) {
                ed.value = v;
                return;
            }
        }
        req.environment.push_back({k, v});
    };
    set_env(L"GIT_CONFIG_NOSYSTEM", L"1");
    set_env(L"GIT_CONFIG_SYSTEM", empty_cfg.wstring());
    set_env(L"GIT_CONFIG_GLOBAL", empty_cfg.wstring());
    set_env(L"GIT_TERMINAL_PROMPT", L"0");
    set_env(L"GIT_NO_LAZY_FETCH", L"1");

    const auto res = run_process(req);
    if (check_ok && !res.success()) {
        throw std::runtime_error("git command failed: " + res.err);
    }
    return res;
}

fs::path create_repo(const std::wstring &git_exe, const fs::path &dir, const fs::path &empty_tpl, const fs::path &empty_cfg,
                     const std::map<std::string, std::string> &files, bool init_skip = true) {
    fs::create_directories(dir);
    run_git_isolated(git_exe, dir, empty_cfg, {L"init", L"--template=" + empty_tpl.wstring(), L"--initial-branch=main", L"."});
    run_git_isolated(git_exe, dir, empty_cfg, {L"config", L"core.autocrlf", L"false"});
    run_git_isolated(git_exe, dir, empty_cfg, {L"config", L"index.version", L"2"});
    for (const auto &[rel, content] : files) {
        std::wstring rel_w(rel.begin(), rel.end());
        write_bytes(dir / fs::path(rel_w), content);
    }
    run_git_isolated(git_exe, dir, empty_cfg, {L"add", L"--all"});
    run_git_isolated(git_exe, dir, empty_cfg,
                     {L"-c", L"user.name=NativeTest", L"-c", L"user.email=native@example.invalid", L"commit", L"-m", L"init"});
    if (init_skip && !files.empty()) {
        std::vector<std::wstring> args = {L"update-index", L"--skip-worktree", L"--"};
        for (const auto &[rel, _] : files) args.emplace_back(rel.begin(), rel.end());
        run_git_isolated(git_exe, dir, empty_cfg, args);
    }
    return dir;
}

bool has_txn_dirs(const fs::path &git_dir) {
    for (const auto &entry : fs::directory_iterator(git_dir)) {
        const auto name = entry.path().filename().wstring();
        if (name.rfind(L"fastgit-index-txn-", 0) == 0) return true;
    }
    return false;
}

MutationGitRequest make_native_req(const fs::path &repo) {
    MutationGitRequest req;
    req.executable = L"C:\\nonexistent\\must-not-run-git.exe";
    req.work_tree = repo.wstring();
    req.git_dir = (repo / L".git").wstring();
    req.index = (repo / L".git" / L"index").wstring();
    req.binding.control_paths = {L".fastgit"};
    req.native_index_io = true;
    return req;
}

} // namespace

int wmain(int argc, wchar_t **argv) {
    try {
        check(argc == 3, "require <git.exe> <new_fixture_root>");
        const std::wstring git_exe = argv[1];
        const fs::path root = fs::path(argv[2]);
        check(root == fs::current_path() / L"fixture" && !fs::exists(root) && fs::create_directory(root),
              "exclusive new fixture root created");

        const fs::path empty_tpl = root / L"empty-tpl";
        const fs::path empty_cfg = root / L"empty-cfg";
        fs::create_directories(empty_tpl);
        write_bytes(empty_cfg, "");

        // ------------------------------------------------------------
        // 1. 真 .git/config 透明放行 + 零子进程 + 官方 git.exe Oracle 对照
        // ------------------------------------------------------------
        {
            const fs::path r_native = create_repo(git_exe, root / L"c1_native", empty_tpl, empty_cfg,
                {{"a.txt", "A\n"}, {"dir/b.txt", "B\n"}, {"keep.txt", "K\n"}});
            const std::string orig_cfg = read_bytes(r_native / L".git/config");
            const std::string orig_idx = read_bytes(r_native / L".git/index");
            const std::string rich_cfg = orig_cfg +
                "\n[user]\n\tname = User Name\n\temail = user@example.com\n"
                "[pull]\n\trebase = false\n"
                "[push]\n\tautoSetupRemote = true\n"
                "[merge]\n\tconflictStyle = diff3\n"
                "[alias]\n\tst = status\n"
                "[diff]\n\texternal = must-not-run-diff\n"
                "[lfs]\n\tlocksverify = true\n"
                "[includeIf \"gitdir:C:/nonexistent/\"]\n\tpath = missing.inc\n";
            write_bytes(r_native / L".git/config", rich_cfg);

            auto req = make_native_req(r_native);
            req.events = {
                {ViewMutationKind::Changed, ViewMutationScope::Path, L"a.txt", ViewMutationScope::Path, {}},
                {ViewMutationKind::Changed, ViewMutationScope::Subtree, L"dir", ViewMutationScope::Path, {}},
            };
            const auto res = apply_view_mutations_git(req);
            check(res.success() && res.publication == IndexPublication::Published && res.commands.empty(),
                  "1.1 真.git/config透明放行且零git.exe进程发布");
            check(!has_txn_dirs(r_native / L".git"), "1.2 .git/下零fastgit-index-txn-*残留");
            check(run_git_isolated(git_exe, r_native, empty_cfg, {L"fsck", L"--full"}).success(), "1.3 git fsck --full 通过");
            const std::string native_v = run_git_isolated(git_exe, r_native, empty_cfg, {L"ls-files", L"-v", L"-z"}).out;
            const std::string native_dbg = run_git_isolated(git_exe, r_native, empty_cfg, {L"ls-files", L"--stage", L"--debug"}).out;

            // 同仓库同初始 index_before 恢复后运行官方 git.exe Oracle
            write_bytes(r_native / L".git/index", orig_idx);
            write_bytes(r_native / L".git/config", orig_cfg);
            run_git_isolated(git_exe, r_native, empty_cfg, {L"update-index", L"--no-skip-worktree", L"--", L"a.txt", L"dir/b.txt"});
            check(native_v == run_git_isolated(git_exe, r_native, empty_cfg, {L"ls-files", L"-v", L"-z"}).out,
                  "1.4 ls-files -v 与官方 git.exe Oracle 逐字节一致");
            check(native_dbg == run_git_isolated(git_exe, r_native, empty_cfg, {L"ls-files", L"--stage", L"--debug"}).out,
                  "1.5 ls-files --stage --debug 与官方 git.exe Oracle 逐字节一致");
        }

        // ------------------------------------------------------------
        // 2. mod 8 全对齐边界 + v3->v3 部分清位 + v3->v2 自动降级
        // ------------------------------------------------------------
        {
            std::map<std::string, std::string> mod_files;
            std::vector<std::string> names;
            for (int len = 1; len <= 8; ++len) {
                std::string name(static_cast<size_t>(len), static_cast<char>('a' + len - 1));
                mod_files[name] = "v\n";
                names.push_back(name);
            }
            const fs::path r = create_repo(git_exe, root / L"c2_mod8", empty_tpl, empty_cfg, mod_files);
            check(inspect_index(read_bytes(r / L".git/index")).version == 3u, "2.1 全置skip初始为DIRC v3");

            auto req = make_native_req(r);
            for (size_t i = 0; i < 4; ++i) {
                req.events.push_back({ViewMutationKind::Changed, ViewMutationScope::Path,
                    std::wstring(names[i].begin(), names[i].end()), ViewMutationScope::Path, {}});
            }
            const auto res1 = apply_view_mutations_git(req);
            const auto sum1 = inspect_index(read_bytes(r / L".git/index"));
            check(res1.success() && sum1.version == 3u && run_git_isolated(git_exe, r, empty_cfg, {L"fsck", L"--full"}).success(),
                  "2.2 部分清位保持v3且git fsck通过");

            req.events.clear();
            for (size_t i = 4; i < 8; ++i) {
                req.events.push_back({ViewMutationKind::Changed, ViewMutationScope::Path,
                    std::wstring(names[i].begin(), names[i].end()), ViewMutationScope::Path, {}});
            }
            const auto res2 = apply_view_mutations_git(req);
            const auto sum2 = inspect_index(read_bytes(r / L".git/index"));
            check(res2.success() && sum2.version == 2u && !sum2.any_extended_flag &&
                  run_git_isolated(git_exe, r, empty_cfg, {L"fsck", L"--full"}).success(),
                  "2.3 全部清位后自动规范降级DIRC v2（零CE_EXTENDED）且git fsck通过");
        }

        // ------------------------------------------------------------
        // 3. assume-unchanged (0x8000) 与 intent-to-add (0x2000) 守恒
        // ------------------------------------------------------------
        {
            const fs::path r = create_repo(git_exe, root / L"c3_flags", empty_tpl, empty_cfg, {{"a.txt", "1\n"}, {"k.txt", "2\n"}});
            run_git_isolated(git_exe, r, empty_cfg, {L"update-index", L"--assume-unchanged", L"--", L"a.txt", L"k.txt"});
            write_bytes(r / L"ita.txt", "new\n");
            run_git_isolated(git_exe, r, empty_cfg, {L"add", L"-N", L"ita.txt"});
            // 人为同时给 ita.txt 附加 0x4000 skip + 0x2000 intent-to-add，验证只清 0x4000 保留 0x2000
            const auto set_res = apply_set_all_skip_worktree_native(make_native_req(r));
            check(set_res.success(), "3.1 set_all_native 可将 ita.txt 等 stage-0 条目置入 skip");
            auto req = make_native_req(r);
            req.events = {
                {ViewMutationKind::Changed, ViewMutationScope::Path, L"a.txt", ViewMutationScope::Path, {}},
                {ViewMutationKind::Changed, ViewMutationScope::Path, L"ita.txt", ViewMutationScope::Path, {}},
            };
            const auto res = apply_view_mutations_git(req);
            const auto sum = inspect_index(read_bytes(r / L".git/index"));
            check(res.success() && sum.version == 3u && sum.ext_flags_by_path.at("ita.txt") == 0x2000u &&
                  (sum.flags_by_path.at("a.txt") & 0x8000u) != 0 && sum.ext_flags_by_path.at("a.txt") == 0u &&
                  sum.ext_flags_by_path.at("k.txt") == 0x4000u,
                  "3.2 清skip保留assume-unchanged(0x8000)与intent-to-add(0x2000)");
            check(run_git_isolated(git_exe, r, empty_cfg, {L"fsck", L"--full"}).success(), "3.3 git fsck 通过");
        }

        // ------------------------------------------------------------
        // 4. 长路径 >= 0xfff (4100 字节) 往返解析与清位 Oracle 验证
        // ------------------------------------------------------------
        {
            const fs::path r = create_repo(git_exe, root / L"c4_longpath", empty_tpl, empty_cfg, {{"a.txt", "1\n"}});
            std::string long_path = "z/";
            for (int i = 0; i < 42; ++i) long_path += std::string(100, static_cast<char>('a' + (i % 26))) + "/";
            long_path += "tail.txt";
            check(long_path.size() >= 0xFFFu + 20u, "4.0 构造 >= 0xfff 字节长路径");

            const std::string blob_oid = run_git_isolated(git_exe, r, empty_cfg, {L"rev-parse", L"HEAD:a.txt"}).out.substr(0, 40);
            const std::string patched = build_clean_v3_with_long_path_skip(read_bytes(r / L".git/index"), blob_oid, long_path);
            write_bytes(r / L".git/index", patched);
            check(run_git_isolated(git_exe, r, empty_cfg, {L"fsck", L"--full"}).success(), "4.1 含>=0xfff长路径index初态git fsck通过");

            auto req = make_native_req(r);
            req.events = {{ViewMutationKind::Changed, ViewMutationScope::Path,
                           std::wstring(long_path.begin(), long_path.end()), ViewMutationScope::Path, {}}};
            const auto res = apply_view_mutations_git(req);
            const auto sum = inspect_index(read_bytes(r / L".git/index"));
            check(res.success() && (sum.flags_by_path.at(long_path) & 0x0FFFu) == 0x0FFFu &&
                  sum.ext_flags_by_path.at(long_path) == 0u &&
                  run_git_isolated(git_exe, r, empty_cfg, {L"fsck", L"--full"}).success(),
                  "4.2 >=0xfff长路径清skip并保留0x0fff标志与git fsck通过");
        }

        // ------------------------------------------------------------
        // 5. 多 stage 合并冲突 + submodule 160000 共存仓
        // ------------------------------------------------------------
        {
            const fs::path r = create_repo(git_exe, root / L"c5_merge_subm", empty_tpl, empty_cfg,
                {{"common.txt", "base\n"}, {"norm.txt", "ok\n"}}, false);
            run_git_isolated(git_exe, r, empty_cfg, {L"checkout", L"-b", L"side"});
            write_bytes(r / L"common.txt", "side\n");
            run_git_isolated(git_exe, r, empty_cfg,
                             {L"-c", L"user.name=NativeTest", L"-c", L"user.email=native@example.invalid", L"commit", L"-am", L"side"});
            run_git_isolated(git_exe, r, empty_cfg, {L"checkout", L"main"});
            write_bytes(r / L"common.txt", "main\n");
            run_git_isolated(git_exe, r, empty_cfg,
                             {L"-c", L"user.name=NativeTest", L"-c", L"user.email=native@example.invalid", L"commit", L"-am", L"main"});
            const auto mres = run_git_isolated(git_exe, r, empty_cfg, {L"merge", L"side"}, false);
            check(!mres.success(), "5.0 制造真实多stage合并冲突");

            const std::string head_oid = run_git_isolated(git_exe, r, empty_cfg, {L"rev-parse", L"HEAD"}).out.substr(0, 40);
            run_git_isolated(git_exe, r, empty_cfg,
                             {L"update-index", L"--add", L"--cacheinfo", L"160000," + std::wstring(head_oid.begin(), head_oid.end()) + L",subm"});
            run_git_isolated(git_exe, r, empty_cfg, {L"update-index", L"--skip-worktree", L"--", L"norm.txt"});

            const std::string before_stage = run_git_isolated(git_exe, r, empty_cfg, {L"ls-files", L"--stage", L"-z"}).out;
            auto req = make_native_req(r);
            req.events = {{ViewMutationKind::Changed, ViewMutationScope::Path, L"norm.txt", ViewMutationScope::Path, {}}};
            const auto res = apply_view_mutations_git(req);
            check(res.success() && run_git_isolated(git_exe, r, empty_cfg, {L"ls-files", L"--stage", L"-z"}).out == before_stage &&
                  run_git_isolated(git_exe, r, empty_cfg, {L"ls-files", L"-v", L"--", L"norm.txt"}).out == "H norm.txt\n",
                  "5.1 冲突多stage与submodule(160000)保留且普通文件skip清除");
        }

        // ------------------------------------------------------------
        // 6. 扩展区大小写铁律（TREE/REUC保留，EOIE/IEOT/UNTR/FSMN丢弃，小写link/sdir fail-closed）
        // ------------------------------------------------------------
        {
            const fs::path r = create_repo(git_exe, root / L"c6_ext", empty_tpl, empty_cfg,
                {{"common.txt", "base\n"}, {"norm.txt", "ok\n"}}, false);
            run_git_isolated(git_exe, r, empty_cfg, {L"checkout", L"-b", L"side"});
            write_bytes(r / L"common.txt", "side\n");
            run_git_isolated(git_exe, r, empty_cfg,
                             {L"-c", L"user.name=NativeTest", L"-c", L"user.email=native@example.invalid", L"commit", L"-am", L"side"});
            run_git_isolated(git_exe, r, empty_cfg, {L"checkout", L"main"});
            write_bytes(r / L"common.txt", "main\n");
            run_git_isolated(git_exe, r, empty_cfg,
                             {L"-c", L"user.name=NativeTest", L"-c", L"user.email=native@example.invalid", L"commit", L"-am", L"main"});
            run_git_isolated(git_exe, r, empty_cfg, {L"merge", L"side"}, false);
            write_bytes(r / L"common.txt", "resolved\n");
            run_git_isolated(git_exe, r, empty_cfg, {L"add", L"common.txt"}); // 生成 REUC
            run_git_isolated(git_exe, r, empty_cfg, {L"status"});           // 确保写 TREE 缓存
            run_git_isolated(git_exe, r, empty_cfg, {L"update-index", L"--skip-worktree", L"--", L"norm.txt"});

            std::string idx = read_bytes(r / L".git/index");
            idx = append_extension_and_rehash(idx, "EOIE", std::string(4, '\x11'));
            idx = append_extension_and_rehash(idx, "IEOT", std::string(8, '\x22'));
            idx = append_extension_and_rehash(idx, "UNTR", std::string(4, '\x33'));
            idx = append_extension_and_rehash(idx, "FSMN", std::string(4, '\x44'));
            write_bytes(r / L".git/index", idx);

            const auto before_sum = inspect_index(idx);
            std::printf("INFO 6.1 before ext_sigs=");
            for (const auto &s : before_sum.ext_sigs) std::printf("%s,", s.c_str());
            std::printf("\n");

            auto req = make_native_req(r);
            req.events = {{ViewMutationKind::Changed, ViewMutationScope::Path, L"norm.txt", ViewMutationScope::Path, {}}};
            const auto res = apply_view_mutations_git(req);
            if (!res.success()) std::printf("INFO 6.1 res err=%u detail=%s\n", static_cast<unsigned>(res.error), res.detail.c_str());
            check(res.success(), "6.1a native publish succeeded");
            const auto sum = inspect_index(read_bytes(r / L".git/index"));
            std::printf("INFO 6.1 after ext_sigs=");
            for (const auto &s : sum.ext_sigs) std::printf("%s,", s.c_str());
            std::printf("\n");
            auto has_sig = [&](const std::string &s) {
                return std::find(sum.ext_sigs.begin(), sum.ext_sigs.end(), s) != sum.ext_sigs.end();
            };
            check(!has_sig("EOIE") && !has_sig("IEOT") && !has_sig("UNTR") && !has_sig("FSMN"),
                  "6.1b EOIE/IEOT/UNTR/FSMN已丢弃");
            check(has_sig("REUC") || has_sig("TREE"), "6.1c REUC/TREE保留");
            check(run_git_isolated(git_exe, r, empty_cfg, {L"fsck", L"--full"}).success(),
                  "6.1d git fsck --full 全绿");

            // 验证小写强制语义扩展 link / sdir fail-closed
            run_git_isolated(git_exe, r, empty_cfg, {L"update-index", L"--skip-worktree", L"--", L"norm.txt"});
            const std::string base_for_lower = read_bytes(r / L".git/index");
            for (const std::string &lower_sig : {"link", "sdir"}) {
                const std::string bad_idx = append_extension_and_rehash(base_for_lower, lower_sig, "bad");
                write_bytes(r / L".git/index", bad_idx);
                const auto r_fail = apply_view_mutations_git(req);
                check(r_fail.publication == IndexPublication::NotPublished &&
                      r_fail.error == MutationGitError::IndexFormat &&
                      read_bytes(r / L".git/index") == bad_idx &&
                      !fs::exists(r / L".git/index.lock"),
                      "6.2 小写强制语义扩展 fail-closed 且原index/无锁残留");
            }
        }

        // ------------------------------------------------------------
        // 7. index.version = 4 fail-closed
        // ------------------------------------------------------------
        {
            const fs::path r = create_repo(git_exe, root / L"c7_v4", empty_tpl, empty_cfg, {{"a.txt", "1\n"}, {"b.txt", "2\n"}});
            run_git_isolated(git_exe, r, empty_cfg, {L"update-index", L"--index-version", L"4"});
            const std::string v4_bytes = read_bytes(r / L".git/index");
            auto req = make_native_req(r);
            req.events = {{ViewMutationKind::Changed, ViewMutationScope::Path, L"a.txt", ViewMutationScope::Path, {}}};
            const auto res = apply_view_mutations_git(req);
            check(res.publication == IndexPublication::NotPublished && res.error == MutationGitError::IndexFormat &&
                  read_bytes(r / L".git/index") == v4_bytes,
                  "7.1 DIRC v4 明确 fail-closed 并保留原 bytes");
        }

        // ------------------------------------------------------------
        // 8. 破坏索引/定位格式的配置负例（建锁前 Config 拒收）
        // ------------------------------------------------------------
        {
            const fs::path r = create_repo(git_exe, root / L"c8_badcfg", empty_tpl, empty_cfg, {{"a.txt", "1\n"}});
            const std::string orig_cfg = read_bytes(r / L".git/config");
            auto req = make_native_req(r);
            req.events = {{ViewMutationKind::Changed, ViewMutationScope::Path, L"a.txt", ViewMutationScope::Path, {}}};
            const std::vector<std::string> bad_cfgs = {
                "[core]\n\trepositoryformatversion = 0\n\tbare = true\n",
                "[core]\n\trepositoryformatversion = 1\n\tbare = false\n",
                orig_cfg + "\n[core]\n\tsplitIndex = true\n",
                orig_cfg + "\n[core]\n\tsparseCheckout = true\n",
                orig_cfg + "\n[core]\n\tworktree = C:/other-wt\n",
            };
            for (const auto &cfg : bad_cfgs) {
                write_bytes(r / L".git/config", cfg);
                const auto res = apply_view_mutations_git(req);
                check(res.error == MutationGitError::Config && res.publication == IndexPublication::NotPublished &&
                      !fs::exists(r / L".git/index.lock"),
                      "8.1 破坏索引格式配置在建锁前拒绝 Config");
            }
            write_bytes(r / L".git/config", orig_cfg);
        }

        // ------------------------------------------------------------
        // 9. 纯 C++ HEAD/refs 与 ViewMutationCoordination 零子进程端到端
        //    （覆盖 loose / packed-refs / detached HEAD）
        // ------------------------------------------------------------
        {
            const fs::path r = create_repo(git_exe, root / L"c9_coord", empty_tpl, empty_cfg,
                {{"alpha.txt", "A\n"}, {"keep.txt", "K\n"}});
            run_git_isolated(git_exe, r, empty_cfg,
                             {L"-c", L"user.name=NativeTest", L"-c", L"user.email=native@example.invalid",
                              L"tag", L"-a", L"v1.0", L"-m", L"tag1"});
            auto run_coord_round = [&](const char *label) {
                CoordinationOptions opts;
                opts.git = make_native_req(r);
                opts.input_domain = CoordinationInputDomain::ControlledNoCallbacks;
                ViewMutationCoordination owner(opts);
                check(owner.start(false), label);
                const uint64_t seq = owner.accept({ViewMutationKind::Changed, ViewMutationScope::Path, L"alpha.txt", ViewMutationScope::Path, {}});
                check(seq == 1 && owner.wait_for_completion(seq, std::chrono::milliseconds(5000)),
                      "9.x 零git.exe完成PL-5事务");
                const auto st = owner.close();
                check(st.phase == CoordinationPhase::Closed && st.failure == CoordinationCode::Ok,
                      "9.x coordination 关闭 Clean");
                for (const auto &g : st.git) {
                    check(g.transaction.commands.empty() && g.extra_commands.empty(), "9.x 全程零外部进程调用");
                }
                check(run_git_isolated(git_exe, r, empty_cfg, {L"ls-files", L"-v", L"--", L"alpha.txt"}).out == "H alpha.txt\n",
                      "9.x git ls-files 验证 H alpha.txt");
                const auto set_res = coordination_set_all(opts.git);
                check(set_res.success && set_res.commands.empty() &&
                      run_git_isolated(git_exe, r, empty_cfg, {L"ls-files", L"-v", L"--", L"alpha.txt"}).out == "S alpha.txt\n",
                      "9.x native coordination_set_all 零进程置回 S");
            };

            // 9a: loose refs/heads/main
            run_coord_round("9a loose ref coordination start");
            // 9b: packed-refs (pack-refs --all 会删掉 loose refs 并写 packed-refs)
            run_git_isolated(git_exe, r, empty_cfg, {L"pack-refs", L"--all"});
            check(!fs::exists(r / L".git/refs/heads/main") && fs::exists(r / L".git/packed-refs"),
                  "9b 已切换为纯 packed-refs 无松散 refs/heads/main");
            run_coord_round("9b packed-refs coordination start");
            // 9c: detached HEAD
            run_git_isolated(git_exe, r, empty_cfg, {L"checkout", L"--detach", L"HEAD"});
            run_coord_round("9c detached HEAD coordination start");
        }

        // ------------------------------------------------------------
        // 10. SHA-1 损坏与外锁冲突保护
        // ------------------------------------------------------------
        {
            const fs::path r = create_repo(git_exe, root / L"c10_protect", empty_tpl, empty_cfg, {{"a.txt", "1\n"}});
            const std::string orig = read_bytes(r / L".git/index");
            auto bad_sha = orig;
            bad_sha.back() ^= 0x01;
            write_bytes(r / L".git/index", bad_sha);
            auto req = make_native_req(r);
            req.events = {{ViewMutationKind::Changed, ViewMutationScope::Path, L"a.txt", ViewMutationScope::Path, {}}};
            const auto r1 = apply_view_mutations_git(req);
            check(r1.error == MutationGitError::IndexFormat && read_bytes(r / L".git/index") == bad_sha,
                  "10.1 尾SHA-1篡改在写前拒绝");
            write_bytes(r / L".git/index", orig);
        }

    } catch (const std::exception &e) {
        std::printf("STOP: %s\n", e.what());
    }
    std::printf("FG-N1 NativeIndex: %u/%u PASS\n", total - failed, total);
    return failed ? 1 : 0;
}
