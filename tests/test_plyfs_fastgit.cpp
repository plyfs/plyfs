/**
 * @file test_plyfs_fastgit.cpp
 *
 * FA12 LNX-5 单元测试（纳入 CTest #4）：
 *   1) GitLowerSource：虚拟 /.git gitfile、loose + pack/OFS_DELTA 读取、0755 可执行位、symlink 逃逸拦截、HEAD 完整性校验
 *   2) OverlayStore + GitLowerSource：/.git 受保护写/删/改名返回 -EROFS、普通文件 copy-up 正常
 *   3) plyfs-fastgit 离线生命周期状态机：NormalRepo -> convert -> Enabled -> repair -> Partial fail-closed -> restore
 */

#include "fastgit/fastgit_linux.h"
#include "git_fgoc_posix.h"
#include "git_lower.h"
#include "overlay_store.h"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

int g_failures = 0;

#define REQUIRE(cond)                                                      \
    do {                                                                   \
        if (!(cond)) {                                                     \
            std::fprintf(stderr, "[FATAL] %s:%d: %s\n", __FILE__,          \
                         __LINE__, #cond);                                 \
            std::exit(1);                                                  \
        }                                                                  \
    } while (0)

#define CHECK(cond, msg)                                                   \
    do {                                                                   \
        if (!(cond)) {                                                     \
            std::fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, \
                         (msg));                                           \
            ++g_failures;                                                  \
        } else {                                                           \
            std::printf("[PASS] %s\n", (msg));                             \
        }                                                                  \
    } while (0)

int run_cmd_sh(const std::string &cmd) {
    const int rc = std::system(cmd.c_str());
    if (rc == -1) return -1;
    if (WIFEXITED(rc)) return WEXITSTATUS(rc);
    return 128;
}

void write_file_str(const std::string &path,
                    const std::string &data,
                    mode_t mode = 0644) {
    const int fd =
        ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    REQUIRE(fd >= 0);
    std::size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        REQUIRE(n > 0);
        off += static_cast<std::size_t>(n);
    }
    ::fchmod(fd, mode);
    ::close(fd);
}

std::string read_file_str(const std::string &path) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    REQUIRE(fd >= 0);
    std::string out;
    char buf[4096];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        out.append(buf, static_cast<std::size_t>(n));
    }
    ::close(fd);
    return out;
}

} // namespace

int main() {
    using namespace plyfs_fuse;
    using namespace plyfs_fuse::fastgit;

    const std::string base =
        "/tmp/test_plyfs_fastgit_" + std::to_string(::getpid());
    run_cmd_sh("rm -rf '" + base + "' && mkdir -p '" + base + "/repo'");
    const std::string repo = base + "/repo";

    // 构造多提交仓库，并在第一次提交后执行 git gc 生成 pack/OFS_DELTA，再追加松散对象
    std::string big_v1(32768, 'A');
    for (std::size_t i = 0; i < big_v1.size(); i += 97) big_v1[i] = 'X';
    std::string big_v2 = big_v1;
    big_v2[100] = 'Z';
    big_v2 += "\ntail-line\n";

    REQUIRE(run_cmd_sh("git -C '" + repo + "' init -b main >/dev/null") == 0);
    REQUIRE(run_cmd_sh("git -C '" + repo + "' config user.name 'FA12 Test'") == 0);
    REQUIRE(run_cmd_sh("git -C '" + repo + "' config user.email 'fa12@example.invalid'") == 0);
    ::mkdir((repo + "/sub").c_str(), 0755);
    write_file_str(repo + "/sub/a.txt", "alpha-v1\n", 0644);
    write_file_str(repo + "/big.txt", big_v1, 0644);
    write_file_str(repo + "/run.sh", "#!/bin/sh\necho ok\n", 0755);
    REQUIRE(::symlink("sub/a.txt", (repo + "/link_ok").c_str()) == 0);
    REQUIRE(::symlink("../outside.txt", (repo + "/link_bad").c_str()) == 0);

    REQUIRE(run_cmd_sh("git -C '" + repo + "' add -A && git -C '" + repo +
                       "' commit -m 'c1' >/dev/null") == 0);
    REQUIRE(run_cmd_sh("git -C '" + repo + "' gc --aggressive >/dev/null 2>&1") == 0);

    // c2 修改 big.txt（触发新松散对象与后续 gc delta），并保留 loose 对象测试混合读
    write_file_str(repo + "/big.txt", big_v2, 0644);
    write_file_str(repo + "/loose.txt", "loose-payload\n", 0644);
    REQUIRE(run_cmd_sh("git -C '" + repo + "' add -A && git -C '" + repo +
                       "' commit -m 'c2' >/dev/null") == 0);

    // 1) GitLowerSource 单元测试
    {
        GitLowerSource gl;
        std::string gerr;
        CHECK(gl.open(repo + "/.git", &gerr), "GitLowerSource::open succeeds");
        CHECK(gl.verify_head_tree(&gerr), "verify_head_tree succeeds on valid repo");
        CHECK(gl.is_protected_path("/.git"), "/.git is protected");
        CHECK(!gl.is_protected_path("/loose.txt"), "/loose.txt is not protected");

        struct stat gst{};
        CHECK(gl.stat_path("/.git", &gst) == 0 && S_ISREG(gst.st_mode),
              "stat_path(/.git) returns synthesized regular gitfile");

        uint64_t gh = 0;
        uint64_t gsz = 0;
        CHECK(gl.open_readonly_file("/.git", &gh, &gsz) == 0 && gsz > 8,
              "open_readonly_file(/.git) succeeds");
        std::string gf_buf(static_cast<std::size_t>(gsz), '\0');
        CHECK(gl.pread_handle(gh, gf_buf.data(), gf_buf.size(), 0) ==
                  static_cast<ssize_t>(gsz) &&
                  gf_buf.rfind("gitdir: ", 0) == 0,
              "read /.git returns gitdir pointer");
        gl.close_handle(gh);

        std::vector<plyfs::ViewEntry> root_ents;
        CHECK(gl.list_dir("/", &root_ents) == 0, "list_dir(/) succeeds");
        bool saw_dotgit = false;
        bool saw_runsh = false;
        for (const auto &e : root_ents) {
            if (e.name == ".git") saw_dotgit = true;
            if (e.name == "run.sh") saw_runsh = true;
        }
        CHECK(saw_dotgit && saw_runsh, "list_dir(/) includes /.git and tracked entries");

        struct stat sh_st{};
        CHECK(gl.stat_path("/run.sh", &sh_st) == 0 &&
                  (sh_st.st_mode & S_IXUSR) != 0,
              "run.sh preserves 0755 execute bit in GitLowerSource");

        std::string target;
        CHECK(gl.read_symlink("/link_ok", &target) == 0 && target == "sub/a.txt",
              "in-tree symlink readable under RejectEscape");
        CHECK(gl.read_symlink("/link_bad", &target) == -EACCES,
              "escape symlink blocked with -EACCES");

        mode_t bm = 0;
        std::vector<uint8_t> bbytes;
        CHECK(gl.read_blob_for_path("sub/a.txt", &bm, &bbytes) == 0 &&
                  std::string(bbytes.begin(), bbytes.end()) == "alpha-v1\n",
              "packed blob sub/a.txt readable");
        CHECK(gl.read_blob_for_path("loose.txt", &bm, &bbytes) == 0 &&
                  std::string(bbytes.begin(), bbytes.end()) == "loose-payload\n",
              "loose blob loose.txt readable");

        // 触发二次 gc（产生 OFS_DELTA）再读取
        REQUIRE(run_cmd_sh("git -C '" + repo + "' gc --aggressive >/dev/null 2>&1") == 0);
        CHECK(gl.read_blob_for_path("big.txt", &bm, &bbytes) == 0 &&
                  std::string(bbytes.begin(), bbytes.end()) == big_v2,
              "post-gc OFS_DELTA packed blob big.txt readable after rescan");
    }

    // 2) OverlayStore 对 /.git 的 -EROFS 保护
    {
        auto gl = std::make_shared<GitLowerSource>();
        REQUIRE(gl->open(repo + "/.git"));
        const std::string ovl_up = base + "/ovl_up";
        ::mkdir(ovl_up.c_str(), 0755);
        OverlayStore store;
        REQUIRE(store.open(gl, ovl_up, SymlinkPolicy::RejectEscape));

        uint64_t h = 0;
        CHECK(store.open_file("/.git", O_WRONLY, &h) == -EROFS,
              "OverlayStore open_file(/.git, O_WRONLY) returns -EROFS");
        CHECK(store.create_file("/.git", 0644, O_WRONLY | O_CREAT, &h) == -EROFS,
              "OverlayStore create_file(/.git) returns -EROFS");
        CHECK(store.truncate_path("/.git", 0) == -EROFS,
              "OverlayStore truncate(/.git) returns -EROFS");
        CHECK(store.unlink_path("/.git") == -EROFS,
              "OverlayStore unlink(/.git) returns -EROFS");
        CHECK(store.rename_path("/.git", "/git.bak", 0) == -EROFS,
              "OverlayStore rename(/.git -> ...) returns -EROFS");
        CHECK(store.rename_path("/loose.txt", "/.git", 0) == -EROFS,
              "OverlayStore rename(... -> /.git) returns -EROFS");
        CHECK(store.access_path("/.git", W_OK) == -EROFS,
              "OverlayStore access(/.git, W_OK) returns -EROFS");

        CHECK(store.open_file("/loose.txt", O_RDWR, &h) == 0,
              "OverlayStore copy-up write on tracked file succeeds");
        CHECK(store.pwrite_handle(h, "MOD!", 4, 0) == 4,
              "OverlayStore pwrite on copy-up file succeeds");
        store.release_handle(h);
        store.close();
    }

    // 3) plyfs-fastgit 离线生命周期状态机（含脏文件/删除白名单/损坏 fail-closed/restore）
    {
        StatusInfo st;
        std::string err;
        CHECK(inspect_status(repo, &st, &err) == 0 &&
                  st.state == FastgitRepoState::NormalRepo,
              "initial status == NormalRepo");

        // 制造脏修改 + 未跟踪文件 + 删除 tracked 文件
        write_file_str(repo + "/loose.txt", "dirty-before-convert\n", 0644);
        write_file_str(repo + "/untracked.txt", "untracked-before-convert\n", 0644);
        REQUIRE(::unlink((repo + "/sub/a.txt").c_str()) == 0);

        ConvertSummary sum;
        CHECK(convert_repo(repo, &sum, &err) == 0 &&
                  sum.removed_clean_files >= 2 && sum.moved_cow_files >= 2 &&
                  sum.whiteout_files == 1,
              "convert_repo isolates dirty/untracked/whiteout to cow and deletes clean files");

        CHECK(inspect_status(repo, &st, &err) == 0 &&
                  st.state == FastgitRepoState::Enabled,
              "post-convert status == Enabled");

        // 写入模拟崩溃 temp 并 repair
        const std::string orphan_tmp =
            st.data_root + "/cow/orphan.copyup.tmp.77";
        write_file_str(orphan_tmp, "junk", 0644);
        CHECK(repair_repo(repo, &st, &err) == 0 &&
                  st.state == FastgitRepoState::Enabled &&
                  ::access(orphan_tmp.c_str(), F_OK) != 0,
              "repair_repo cleans *.copyup.tmp.* and returns Enabled");

        // 破坏 HEAD -> fail-closed
        const std::string head_path = st.data_root + "/.git/HEAD";
        const std::string orig_head = read_file_str(head_path);
        write_file_str(head_path, "CORRUPT_HEAD\n", 0644);

        CHECK(inspect_status(repo, &st, &err) != 0 &&
                  st.state == FastgitRepoState::Partial,
              "corrupt HEAD triggers Partial state");
        CHECK(repair_repo(repo, &st, &err) != 0,
              "repair_repo fails closed on corrupt HEAD");
        CHECK(restore_repo(repo, &err) != 0 &&
                  ::access((st.data_root + "/cow/untracked.txt").c_str(), F_OK) == 0,
              "restore_repo fails closed without destroying .fastgit/cow");

        // 恢复 HEAD -> restore 成功
        write_file_str(head_path, orig_head, 0644);
        CHECK(repair_repo(repo, &st, &err) == 0 &&
                  st.state == FastgitRepoState::Enabled,
              "repair succeeds once HEAD restored");
        CHECK(restore_repo(repo, &err) == 0, "restore_repo succeeds");
        CHECK(inspect_status(repo, &st, &err) == 0 &&
                  st.state == FastgitRepoState::NormalRepo,
              "post-restore status == NormalRepo");
        CHECK(read_file_str(repo + "/loose.txt") == "dirty-before-convert\n" &&
                  read_file_str(repo + "/untracked.txt") == "untracked-before-convert\n" &&
                  ::access((repo + "/sub/a.txt").c_str(), F_OK) != 0,
              "restore preserves dirty/untracked/deleted worktree fidelity");
        CHECK(run_cmd_sh("git -C '" + repo + "' fsck --full >/dev/null") == 0,
              "git fsck --full passes after restore");
    }

    // 4) LNX-6：递归 alternates（深度-2 packed + 双引号路径 + 环路防死循环）
    {
        const std::string alt_base = base + "/alt_root";
        const std::string alt_mid = base + "/alt mid";
        const std::string alt_leaf = base + "/alt_leaf";
        run_cmd_sh("mkdir -p '" + alt_base + "' '" + alt_mid + "/objects/info' '" + alt_leaf + "'");

        REQUIRE(run_cmd_sh("git -C '" + alt_base + "' init -b main >/dev/null") == 0);
        REQUIRE(run_cmd_sh("git -C '" + alt_base + "' config user.name 'Alt Base'") == 0);
        REQUIRE(run_cmd_sh("git -C '" + alt_base + "' config user.email 'alt@example.invalid'") == 0);
        write_file_str(alt_base + "/shared_a.txt", "alt-depth2-payload\n", 0644);
        REQUIRE(run_cmd_sh("git -C '" + alt_base + "' add -A && git -C '" + alt_base +
                           "' commit -m 'base' >/dev/null && git -C '" + alt_base +
                           "' gc --quiet") == 0);

        // 在 alt_mid 中追加一条 alternates 指向 alt_base，同时令 alt_base 指向 alt_mid 构造 A<->B 环路
        write_file_str(alt_base + "/.git/objects/info/alternates",
                       "# comment\n\"" + alt_mid + "/objects\"\n", 0644);
        write_file_str(alt_mid + "/objects/info/alternates",
                       alt_base + "/.git/objects\n", 0644);

        // alt_leaf 基于 alt_base（含 commit tree），但剥离本地 objects 仅通过深度 alternates 查找
        REQUIRE(run_cmd_sh("cp -a '" + alt_base + "/.git' '" + alt_leaf + "/.git'") == 0);
        REQUIRE(run_cmd_sh("rm -rf '" + alt_leaf + "/.git/objects/pack' '" + alt_leaf +
                           "/.git/objects/'[0-9a-f][0-9a-f] && mkdir -p '" + alt_leaf +
                           "/.git/objects/info'") == 0);
        write_file_str(alt_leaf + "/.git/objects/info/alternates",
                       "\"../../../alt mid/objects\"\n", 0644);

        GitLowerSource alt_gl;
        std::string aerr;
        CHECK(alt_gl.open(alt_leaf + "/.git", &aerr) && alt_gl.alternates_count() == 2,
              "GitLowerSource resolves depth-2 quoted alternates with cycle guard");
        mode_t m = 0;
        std::vector<uint8_t> bytes;
        CHECK(alt_gl.read_blob_for_path("shared_a.txt", &m, &bytes) == 0 &&
                  std::string(bytes.begin(), bytes.end()) == "alt-depth2-payload\n",
              "GitLowerSource reads packed blob through recursive alternates");
    }

    // 5) LNX-6：FGOC v1 PosixSharedObjectCacheStore + UDS Server/Client + GitLowerSource L2 联动
    {
        using namespace plyfs_fuse::fgoc;
        const std::string cdir = base + "/fgoc_disk";
        PosixSharedObjectCacheStore store;
        std::string cerr;
        REQUIRE(store.open(cdir, 150u * 1024u, &cerr));

        const std::string rk = fgoc_compute_repo_key(base + "/shared_objs");
        const std::string good_payload = "hello-fgoc-posix-blob\n";
        const std::string good_sha = fgoc_git_blob_sha1_hex(
            reinterpret_cast<const uint8_t *>(good_payload.data()), good_payload.size());
        const std::string bad_sha(40, 'a');

        CHECK(store.put(rk, bad_sha,
                        reinterpret_cast<const uint8_t *>(good_payload.data()),
                        good_payload.size()) == FgocStatus::BadRequest,
              "FGOC store rejects poisoned SHA-1 Put");
        CHECK(store.put(rk, good_sha,
                        reinterpret_cast<const uint8_t *>(good_payload.data()),
                        good_payload.size()) == FgocStatus::Ok,
              "FGOC store accepts valid blob Put");

        // 篡改落盘对象触发 read-time SHA-1 校验失败与自动清理
        const std::string disk_obj =
            cdir + "/objects/" + rk.substr(0, 2) + "/" + rk + "/" +
            good_sha.substr(0, 2) + "/" + good_sha.substr(2);
        write_file_str(disk_obj, "TAMPERED_DATA", 0600);
        std::vector<uint8_t> got_bytes;
        CHECK(store.get(rk, good_sha, &got_bytes) == FgocStatus::NotFound &&
                  store.stat(rk).corrupt_evictions == 1 &&
                  ::access(disk_obj.c_str(), F_OK) != 0,
              "FGOC store detects tampered blob and deletes corrupt entry");

        // 小配额 LRU 淘汰测试（3 个 70 KiB blob > 150 KiB 配额 -> 触发淘汰）
        for (int idx = 0; idx < 3; ++idx) {
            std::string big(70u * 1024u, static_cast<char>('A' + idx));
            const std::string bsha = fgoc_git_blob_sha1_hex(
                reinterpret_cast<const uint8_t *>(big.data()), big.size());
            REQUIRE(store.put(rk, bsha,
                              reinterpret_cast<const uint8_t *>(big.data()),
                              big.size()) == FgocStatus::Ok);
        }
        const FgocStatReply st_lru = store.stat(rk);
        CHECK(st_lru.total_bytes <= 150u * 1024u && st_lru.lru_evictions >= 1,
              "FGOC store enforces global budget via LRU eviction");

        // UDS 服务端 + 跨 GitLowerSource 沙盒实例 L2 命中验证
        const std::string l2_dir = base + "/fgoc_uds_dir";
        const std::string l2_sock = "/tmp/test_plyfs_fgoc_" + std::to_string(::getpid()) + ".sock";
        ::unlink(l2_sock.c_str());
        std::atomic<bool> stop_srv{false};
        int srv_rc = -1;
        std::thread srv_thr([&]() {
            std::string serr;
            srv_rc = PosixSharedObjectCacheServer::run(
                l2_dir, l2_sock, 64ull * 1024ull * 1024ull, &serr, &stop_srv);
        });
        uint32_t ping_ver = 0;
        for (int i = 0; i < 100; ++i) {
            if (fgoc_posix_ping(l2_sock, &ping_ver)) break;
            ::usleep(20000);
        }
        CHECK(ping_ver == kFgocVersion, "FGOC UDS server answers Ping with v1");

        const std::string l2_base = base + "/l2_base";
        run_cmd_sh("mkdir -p '" + l2_base + "'");
        REQUIRE(run_cmd_sh("git -C '" + l2_base + "' init -b main >/dev/null") == 0);
        REQUIRE(run_cmd_sh("git -C '" + l2_base + "' config user.name 'L2 Test'") == 0);
        REQUIRE(run_cmd_sh("git -C '" + l2_base + "' config user.email 'l2@example.invalid'") == 0);
        write_file_str(l2_base + "/shared.bin", std::string(16384, 'S'), 0644);
        REQUIRE(run_cmd_sh("git -C '" + l2_base + "' add -A && git -C '" + l2_base +
                           "' commit -m 'seed' >/dev/null && git -C '" + l2_base +
                           "' gc --quiet") == 0);

        ::setenv("FASTGIT_OBJECT_CACHE_SOCK", l2_sock.c_str(), 1);
        std::string err;
        const std::string sb1 = base + "/l2_sb1";
        const std::string sb2 = base + "/l2_sb2";
        SandboxCreateOptions sopts;
        sopts.branch = "agent/s1";
        REQUIRE(sandbox_create(sb1, l2_base, sopts, nullptr, &err) == 0);
        sopts.branch = "agent/s2";
        REQUIRE(sandbox_create(sb2, l2_base, sopts, nullptr, &err) == 0);

        {
            GitLowerSource g1, g2;
            REQUIRE(g1.open(data_root_for(sb1) + "/.git"));
            REQUIRE(g2.open(data_root_for(sb2) + "/.git"));
            mode_t bm = 0;
            std::vector<uint8_t> b1, b2;
            CHECK(g1.l2_enabled() && g1.read_blob_for_path("shared.bin", &bm, &b1) == 0 &&
                      g1.l2_puts() == 1 && g1.l0_blob_decompresses() == 1,
                  "first sandbox populates shared L2 FGOC on L0 blob decode");
            CHECK(g2.l2_enabled() && g2.read_blob_for_path("shared.bin", &bm, &b2) == 0 &&
                      b1 == b2 && g2.l2_hits() >= 1 && g2.l0_blob_decompresses() == 0,
                  "second sandbox hits shared L2 FGOC with zero L0 decompression");
        }
        ::unsetenv("FASTGIT_OBJECT_CACHE_SOCK");

        CHECK(fgoc_posix_shutdown(l2_sock), "FGOC UDS server Shutdown succeeds");
        srv_thr.join();
        CHECK(srv_rc == 0 && ::access((l2_dir + "/usage.json").c_str(), F_OK) == 0 &&
                  !fgoc_is_socket_present(l2_sock),
              "FGOC UDS server persists usage.json and unlinks socket on exit");
        REQUIRE(sandbox_destroy(sb1, true, "", &err) == 0);
        REQUIRE(sandbox_destroy(sb2, true, "", &err) == 0);
    }

    // 6) LNX-6：离线 sandbox 全生命周期（自定义 --data-dir 指针 + snapshot + fork + list + reset + destroy）
    {
        std::string err;
        const std::string sb_pool = base + "/sb_pool";
        const std::string sb_a = base + "/sb_a";
        const std::string sb_b = base + "/sb_b";
        const std::string data_a = sb_pool + "/data_a";
        const std::string data_b = sb_pool + "/data_b";
        run_cmd_sh("mkdir -p '" + sb_pool + "'");

        SandboxCreateOptions o1;
        o1.branch = "agent/alpha";
        o1.data_dir = data_a;
        SandboxInfo info_a;
        CHECK(sandbox_create(sb_a, repo, o1, &info_a, &err) == 0 &&
                  info_a.branch == "agent/alpha" && info_a.data_root == data_a,
              "sandbox_create with custom --data-dir succeeds");

        write_file_str(data_a + "/cow/wip.txt", "snap1-cow\n", 0644);
        CHECK(sandbox_snapshot(sb_a, "snap1", "", &err) == 0,
              "sandbox_snapshot creates snap1 via pointer file");

        SandboxCreateOptions o2;
        o2.branch = "agent/beta";
        o2.data_dir = data_b;
        SandboxInfo info_b;
        CHECK(sandbox_fork(sb_b, sb_a, o2, &info_b, &err) == 0 &&
                  read_file_str(data_b + "/cow/wip.txt") == "snap1-cow\n",
              "sandbox_fork clones cow and isolates data_root");

        std::vector<SandboxInfo> listed;
        CHECK(sandbox_list(sb_pool, &listed, &err) == 0 && listed.size() == 2,
              "sandbox_list enumerates custom data-dir sandboxes");

        write_file_str(data_a + "/cow/wip.txt", "dirty-later\n", 0644);
        write_file_str(data_a + "/cow/extra.txt", "remove-me\n", 0644);
        CHECK(sandbox_reset(sb_a, "snap1", false, "", &err) == 0 &&
                  read_file_str(data_a + "/cow/wip.txt") == "snap1-cow\n" &&
                  ::access((data_a + "/cow/extra.txt").c_str(), F_OK) != 0,
              "sandbox_reset --to snap1 restores snapshot state");
        CHECK(sandbox_reset(sb_b, "", true, "", &err) == 0 &&
                  ::access((data_b + "/cow/wip.txt").c_str(), F_OK) != 0,
              "sandbox_reset --base cleans cow back to base commit");

        const std::string non_sb = base + "/not_a_sandbox";
        run_cmd_sh("mkdir -p '" + non_sb + "'");
        CHECK(sandbox_destroy(non_sb, true, "", &err) != 0 && ::access(non_sb.c_str(), F_OK) == 0,
              "sandbox_destroy fails closed on non-sandbox directory");

        CHECK(sandbox_destroy(sb_a, true, "", &err) == 0 &&
                  sandbox_destroy(sb_b, true, "", &err) == 0 &&
                  ::access(sb_a.c_str(), F_OK) != 0 &&
                  ::access((sb_a + ".fastgit").c_str(), F_OK) != 0 &&
                  ::access(data_a.c_str(), F_OK) != 0,
              "sandbox_destroy cleans worktree, pointer file, and data_root");
    }

    run_cmd_sh("rm -rf '" + base + "'");
    std::printf("test_plyfs_fastgit failures: %d\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}
