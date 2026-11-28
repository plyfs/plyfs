/**
 * @file test_fuse3_fastgit_matrix.cpp
 *
 * FA12 LNX-5：真实 FUSE3 FastGit vs Linux 原生 Git 全场景行为对照矩阵（12 大场景）。
 *
 * 用法：
 *   test_fuse3_fastgit_matrix <work_dir> <plyfs-fastgit_bin> <plyfs-fuse-overlay_bin>
 */

#include "fastgit/fastgit_linux.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <map>
#include <signal.h>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

void record(bool ok, const std::string &msg, const std::string &detail = "") {
    if (ok) {
        std::printf("[PASS] %s\n", msg.c_str());
        ++g_pass;
    } else {
        std::fprintf(stderr, "[FAIL] %s", msg.c_str());
        if (!detail.empty()) std::fprintf(stderr, " (%s)", detail.c_str());
        std::fprintf(stderr, "\n");
        ++g_fail;
    }
}

struct CmdResult {
    int exit_code = -1;
    std::string output;
};

CmdResult run_shell(const std::string &cmd) {
    CmdResult res;
    FILE *fp = ::popen((cmd + " 2>&1").c_str(), "r");
    if (!fp) return res;
    char buf[4096];
    while (std::fgets(buf, sizeof(buf), fp)) {
        res.output += buf;
    }
    const int st = ::pclose(fp);
    if (WIFEXITED(st)) res.exit_code = WEXITSTATUS(st);
    else if (WIFSIGNALED(st)) res.exit_code = 128 + WTERMSIG(st);
    return res;
}

std::string sh_quote(const std::string &s) {
    std::string out = "'";
    for (char c : s) {
        if (c == '\'') out += "'\\''";
        else out.push_back(c);
    }
    out.push_back('\'');
    return out;
}

CmdResult run_git(const std::string &repo, const std::string &args) {
    return run_shell(
        "GIT_AUTHOR_DATE='1700000000 +0000' "
        "GIT_COMMITTER_DATE='1700000000 +0000' git -C " +
        sh_quote(repo) + " " + args);
}

void write_file(const std::string &path,
                const std::string &content,
                mode_t mode = 0644) {
    const int fd =
        ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd >= 0) {
        std::size_t off = 0;
        while (off < content.size()) {
            const ssize_t n =
                ::write(fd, content.data() + off, content.size() - off);
            if (n <= 0) break;
            off += static_cast<std::size_t>(n);
        }
        ::fchmod(fd, mode);
        ::close(fd);
    }
}

bool read_file(const std::string &path, std::string *out) {
    out->clear();
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[8192];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            ::close(fd);
            return false;
        }
        if (n == 0) break;
        out->append(buf, static_cast<std::size_t>(n));
    }
    ::close(fd);
    return true;
}

struct TreeEntrySnap {
    char kind = '?'; // 'f', 'd', 'l'
    bool exec = false;
    std::string payload;
    bool operator==(const TreeEntrySnap &o) const {
        return kind == o.kind && exec == o.exec && payload == o.payload;
    }
};

void snapshot_dir_rec(const std::string &root,
                      const std::string &rel,
                      std::map<std::string, TreeEntrySnap> *out) {
    const std::string dir = rel.empty() ? root : root + "/" + rel;
    DIR *dp = ::opendir(dir.c_str());
    if (!dp) return;
    std::vector<std::string> names;
    while (true) {
        struct dirent *de = ::readdir(dp);
        if (!de) break;
        const std::string n = de->d_name;
        if (n == "." || n == "..") continue;
        if (rel.empty() && n == ".git") continue;
        names.push_back(n);
    }
    ::closedir(dp);
    std::sort(names.begin(), names.end());

    for (const auto &n : names) {
        const std::string sub_rel = rel.empty() ? n : rel + "/" + n;
        const std::string full = root + "/" + sub_rel;
        struct stat st{};
        if (::lstat(full.c_str(), &st) != 0) continue;
        TreeEntrySnap es;
        if (S_ISDIR(st.st_mode)) {
            es.kind = 'd';
            (*out)[sub_rel] = es;
            snapshot_dir_rec(root, sub_rel, out);
        } else if (S_ISLNK(st.st_mode)) {
            es.kind = 'l';
            char lbuf[4096];
            const ssize_t l = ::readlink(full.c_str(), lbuf, sizeof(lbuf));
            if (l >= 0) es.payload.assign(lbuf, static_cast<std::size_t>(l));
            (*out)[sub_rel] = es;
        } else if (S_ISREG(st.st_mode)) {
            es.kind = 'f';
            es.exec = (st.st_mode & 0100) != 0;
            read_file(full, &es.payload);
            (*out)[sub_rel] = es;
        }
    }
}

bool compare_oracle_and_fg(const std::string &oracle,
                           const std::string &fg,
                           const std::string &label) {
    const auto o_head = run_git(oracle, "rev-parse HEAD");
    const auto f_head = run_git(fg, "rev-parse HEAD");
    if (o_head.exit_code != 0 || f_head.exit_code != 0 ||
        o_head.output != f_head.output) {
        record(false, label + ": HEAD mismatch",
               "oracle=" + o_head.output + " fg=" + f_head.output);
        return false;
    }

    const auto o_refs = run_git(oracle, "show-ref --heads");
    const auto f_refs = run_git(fg, "show-ref --heads");
    if (o_refs.output != f_refs.output) {
        record(false, label + ": refs mismatch");
        return false;
    }

    const auto o_st = run_git(oracle, "status --porcelain=v1");
    const auto f_st = run_git(fg, "status --porcelain=v1");
    if (o_st.exit_code != f_st.exit_code || o_st.output != f_st.output) {
        record(false, label + ": git status mismatch",
               "oracle=[" + o_st.output + "] fg=[" + f_st.output + "]");
        return false;
    }

    const auto o_idx = run_git(oracle, "ls-files -s");
    const auto f_idx = run_git(fg, "ls-files -s");
    if (o_idx.output != f_idx.output) {
        record(false, label + ": index ls-files mismatch");
        return false;
    }

    std::map<std::string, TreeEntrySnap> o_tree, f_tree;
    snapshot_dir_rec(oracle, "", &o_tree);
    snapshot_dir_rec(fg, "", &f_tree);
    if (o_tree != f_tree) {
        record(false, label + ": worktree bytes/mode/entries mismatch",
               "o_count=" + std::to_string(o_tree.size()) +
                   " f_count=" + std::to_string(f_tree.size()));
        return false;
    }

    record(true, label + ": oracle vs fastgit exact match");
    return true;
}

void init_paired_repo(const std::string &seed_dir) {
    run_shell("rm -rf " + sh_quote(seed_dir) + " && mkdir -p " + sh_quote(seed_dir));
    run_git(seed_dir, "init -b main");
    run_git(seed_dir, "config user.name 'FA12 Matrix'");
    run_git(seed_dir, "config user.email 'fa12@example.invalid'");
    ::mkdir((seed_dir + "/src").c_str(), 0755);
    write_file(seed_dir + "/README.md", "line-1\nline-2\nline-3\n", 0644);
    write_file(seed_dir + "/src/app.txt", "app-main\n", 0644);
    write_file(seed_dir + "/src/del_target.txt", "delete-me\n", 0644);
    write_file(seed_dir + "/src/mv_src.txt", "move-me\n", 0644);
    write_file(seed_dir + "/script.sh", "#!/bin/sh\necho fastgit\n", 0755);
    ::symlink("src/app.txt", (seed_dir + "/app_link").c_str());
    run_git(seed_dir, "add -A");
    run_git(seed_dir, "commit -m 'initial commit'");

    // 添加 feature 分支（与 main 在 conflict.txt 上稍后分歧）
    run_git(seed_dir, "checkout -b feature");
    write_file(seed_dir + "/feature_only.txt", "only-in-feature\n", 0644);
    write_file(seed_dir + "/README.md", "feature-head\nline-2\nline-3\n", 0644);
    run_git(seed_dir, "add -A");
    run_git(seed_dir, "commit -m 'feature base'");
    run_git(seed_dir, "checkout main");
}

} // namespace

int main(int argc, char **argv) {
    if (argc < 4) {
        std::fprintf(stderr,
                     "Usage: %s <work_dir> <fastgit_bin> <overlay_bin>\n",
                     argv[0]);
        return 2;
    }
    const std::string work = argv[1];
    const std::string fg_bin = argv[2];
    const std::string ovl_bin = argv[3];

    run_shell("rm -rf " + sh_quote(work) + " && mkdir -p " + sh_quote(work));

    const std::string seed = work + "/seed";
    const std::string oracle = work + "/oracle_repo";
    const std::string fg = work + "/fg_repo";
    init_paired_repo(seed);
    run_shell("cp -a " + sh_quote(seed) + " " + sh_quote(oracle));
    run_shell("cp -a " + sh_quote(seed) + " " + sh_quote(fg));

    auto apply_pre_convert_dirty = [](const std::string &r) {
        write_file(r + "/src/app.txt", "app-dirty-preconvert\n", 0644);
        write_file(r + "/untracked_pre.txt", "untracked-pre\n", 0644);
    };
    apply_pre_convert_dirty(oracle);
    apply_pre_convert_dirty(fg);

    // 1) convert -> verify clean unmaterialized & dirty in cow -> mount -> status
    const auto conv_res = run_shell(sh_quote(fg_bin) + " convert " + sh_quote(fg));
    record(conv_res.exit_code == 0, "1. plyfs-fastgit convert succeeds",
           conv_res.output);

    const std::string fg_data = fg + ".fastgit";
    const bool cow_ok =
        (::access((fg_data + "/cow/README.md").c_str(), F_OK) != 0) &&
        (::access((fg_data + "/cow/src/app.txt").c_str(), F_OK) == 0) &&
        (::access((fg_data + "/cow/untracked_pre.txt").c_str(), F_OK) == 0) &&
        (::access((fg + "/README.md").c_str(), F_OK) != 0);
    record(cow_ok, "1b. clean tracked files not copied to cow, dirty/untracked moved to cow");

    const auto mnt_res = run_shell(
        sh_quote(fg_bin) + " mount " + sh_quote(fg) + " --overlay-bin " +
        sh_quote(ovl_bin));
    record(mnt_res.exit_code == 0, "1c. plyfs-fastgit mount succeeds",
           mnt_res.output);

    const auto st_res = run_shell(sh_quote(fg_bin) + " status " + sh_quote(fg));
    record(st_res.exit_code == 0 &&
               st_res.output.find("state=Mounted") != std::string::npos,
           "1d. status reports Mounted");
    compare_oracle_and_fg(oracle, fg, "1e. post-mount initial");

    // 2) 读取受管文件、0755、symlink、/.git 写删保护、git status & diff
    {
        struct stat st_sh{};
        const bool exec_ok =
            (::stat((fg + "/script.sh").c_str(), &st_sh) == 0) &&
            ((st_sh.st_mode & 0100) != 0);
        char lbuf[256]{};
        const ssize_t ll = ::readlink((fg + "/app_link").c_str(), lbuf, sizeof(lbuf));
        std::string app_via_link;
        const bool link_ok = (ll > 0 && read_file(fg + "/app_link", &app_via_link) &&
                              app_via_link == "app-dirty-preconvert\n");

        const int wfd = ::open((fg + "/.git").c_str(), O_WRONLY);
        const int werr = errno;
        const int u_rc = ::unlink((fg + "/.git").c_str());
        const int uerr = errno;
        const bool dotgit_prot = (wfd < 0 && (werr == EROFS || werr == EACCES)) &&
                                 (u_rc != 0 && (uerr == EROFS || uerr == EACCES));

        const auto o_diff = run_git(oracle, "diff");
        const auto f_diff = run_git(fg, "diff");
        record(exec_ok && link_ok && dotgit_prot &&
                   o_diff.output == f_diff.output,
               "2. 0755 exec + symlink + /.git EROFS protection + git diff match");
    }

    // 3) 修改文件 + git diff + git restore <path>
    {
        write_file(oracle + "/README.md", "temp-edit\n", 0644);
        write_file(fg + "/README.md", "temp-edit\n", 0644);
        const auto o_d = run_git(oracle, "diff README.md");
        const auto f_d = run_git(fg, "diff README.md");
        const auto o_r = run_git(oracle, "restore README.md");
        const auto f_r = run_git(fg, "restore README.md");
        record(o_d.output == f_d.output && o_r.exit_code == 0 && f_r.exit_code == 0,
               "3a. git diff & git restore <path> match");
        compare_oracle_and_fg(oracle, fg, "3b. post git restore");
    }

    // 4) git add + git commit + git log
    {
        write_file(oracle + "/added.txt", "new-committed\n", 0644);
        write_file(fg + "/added.txt", "new-committed\n", 0644);
        run_git(oracle, "add src/app.txt added.txt");
        run_git(fg, "add src/app.txt added.txt");
        const auto o_c = run_git(oracle, "commit -m 'commit app and added'");
        const auto f_c = run_git(fg, "commit -m 'commit app and added'");
        const auto o_l = run_git(oracle, "log -n 1 --format=%s");
        const auto f_l = run_git(fg, "log -n 1 --format=%s");
        record(o_c.exit_code == 0 && f_c.exit_code == 0 &&
                   o_l.output == f_l.output,
               "4a. git add + commit + log match");
        compare_oracle_and_fg(oracle, fg, "4b. post commit");
    }

    // 5) git rm + git mv + git commit
    {
        run_git(oracle, "rm src/del_target.txt");
        run_git(fg, "rm src/del_target.txt");
        run_git(oracle, "mv src/mv_src.txt src/mv_dst.txt");
        run_git(fg, "mv src/mv_src.txt src/mv_dst.txt");
        const auto o_c = run_git(oracle, "commit -m 'rm and mv'");
        const auto f_c = run_git(fg, "commit -m 'rm and mv'");
        record(o_c.exit_code == 0 && f_c.exit_code == 0, "5a. git rm & mv commit");
        compare_oracle_and_fg(oracle, fg, "5b. post rm/mv");
    }

    // 6) checkout 分支切换与 cow 裁剪
    {
        const auto o_sw1 = run_git(oracle, "checkout feature");
        const auto f_sw1 = run_shell(
            sh_quote(fg_bin) + " checkout " + sh_quote(fg) + " feature");
        record(o_sw1.exit_code == 0 && f_sw1.exit_code == 0,
               "6a. plyfs-fastgit checkout feature succeeds", f_sw1.output);
        const bool pruned =
            (::access((fg_data + "/cow/feature_only.txt").c_str(), F_OK) != 0) &&
            (::access((fg_data + "/cow/untracked_pre.txt").c_str(), F_OK) == 0);
        record(pruned, "6b. post-checkout prunes clean feature_only.txt and keeps untracked");
        compare_oracle_and_fg(oracle, fg, "6c. on feature branch");

        const auto o_sw2 = run_git(oracle, "checkout main");
        const auto f_sw2 = run_shell(
            sh_quote(fg_bin) + " checkout " + sh_quote(fg) + " main");
        record(o_sw2.exit_code == 0 && f_sw2.exit_code == 0,
               "6d. plyfs-fastgit checkout main restores main");
        compare_oracle_and_fg(oracle, fg, "6e. back on main branch");
    }

    // 7) Merge 与冲突解决
    {
        write_file(oracle + "/README.md", "main-conflict\nline-2\nline-3\n", 0644);
        write_file(fg + "/README.md", "main-conflict\nline-2\nline-3\n", 0644);
        run_git(oracle, "add README.md");
        run_git(oracle, "commit -m 'main conflict'");
        run_git(fg, "add README.md");
        run_git(fg, "commit -m 'main conflict'");

        const auto o_m = run_git(oracle, "merge feature");
        const auto f_m = run_git(fg, "merge feature");
        std::string o_conf, f_conf;
        read_file(oracle + "/README.md", &o_conf);
        read_file(fg + "/README.md", &f_conf);
        const auto o_uu = run_git(oracle, "status --porcelain=v1");
        const auto f_uu = run_git(fg, "status --porcelain=v1");
        record(o_m.exit_code != 0 && f_m.exit_code != 0 &&
                   o_uu.output == f_uu.output && o_conf == f_conf,
               "7a. merge conflict state & markers match oracle");

        write_file(oracle + "/README.md", "resolved-line\nline-2\nline-3\n", 0644);
        write_file(fg + "/README.md", "resolved-line\nline-2\nline-3\n", 0644);
        run_git(oracle, "add README.md");
        run_git(fg, "add README.md");
        const auto o_mc = run_git(oracle, "commit --no-edit");
        const auto f_mc = run_git(fg, "commit --no-edit");
        record(o_mc.exit_code == 0 && f_mc.exit_code == 0,
               "7b. conflict resolution commit succeeds");
        compare_oracle_and_fg(oracle, fg, "7c. post merge resolve");
    }

    // 8) 挂载期 git gc --aggressive 后读取与 fsck
    {
        const auto o_gc = run_git(oracle, "gc --aggressive --prune=now");
        const auto f_gc = run_git(fg, "gc --aggressive --prune=now");
        const auto f_fsck = run_git(fg, "fsck --full");
        record(o_gc.exit_code == 0 && f_gc.exit_code == 0 &&
                   f_fsck.exit_code == 0,
               "8a. git gc --aggressive & fsck during mount pass");
        compare_oracle_and_fg(oracle, fg, "8b. post mounted git gc");
    }

    // 9) .git/index.lock fail-closed
    {
        const std::string lock_p = fg_data + "/.git/index.lock";
        write_file(lock_p, "locked\n", 0600);
        const auto c_blk = run_shell(
            sh_quote(fg_bin) + " checkout " + sh_quote(fg) + " feature");
        const auto r_blk = run_shell(
            sh_quote(fg_bin) + " restore " + sh_quote(fg));
        ::unlink(lock_p.c_str());
        const auto st_after = run_shell(
            sh_quote(fg_bin) + " status " + sh_quote(fg));
        record(c_blk.exit_code != 0 && r_blk.exit_code != 0 &&
                   st_after.output.find("state=Mounted") != std::string::npos,
               "9. .git/index.lock blocks checkout & restore safely");
    }

    // 10) Worker SIGKILL 崩溃 -> MountedStale -> orphan.copyup.tmp.99 -> repair -> re-mount
    {
        plyfs_fuse::fastgit::StatusInfo st;
        plyfs_fuse::fastgit::inspect_status(fg, &st, nullptr);
        const pid_t wpid = st.worker_pid;
        record(wpid > 0, "10a. obtained worker pid for crash test");
        if (wpid > 0) {
            ::kill(wpid, SIGKILL);
            for (int i = 0; i < 100; ++i) {
                if (::kill(wpid, 0) != 0) break;
                ::usleep(20000);
            }
        }
        const auto stale_st =
            run_shell(sh_quote(fg_bin) + " status " + sh_quote(fg));
        record(stale_st.output.find("state=MountedStale") != std::string::npos,
               "10b. status detects MountedStale after SIGKILL");

        const std::string orphan = fg_data + "/cow/orphan.copyup.tmp.99";
        write_file(orphan, "partial-temp", 0600);
        const auto rep = run_shell(sh_quote(fg_bin) + " repair " + sh_quote(fg));
        const auto post_rep =
            run_shell(sh_quote(fg_bin) + " status " + sh_quote(fg));
        record(rep.exit_code == 0 &&
                   post_rep.output.find("state=Enabled") != std::string::npos &&
                   ::access(orphan.c_str(), F_OK) != 0,
               "10c. repair cleans stale mount + orphan temp -> Enabled",
               rep.output);

        const auto remnt = run_shell(
            sh_quote(fg_bin) + " mount " + sh_quote(fg) + " --overlay-bin " +
            sh_quote(ovl_bin));
        record(remnt.exit_code == 0, "10d. re-mount succeeds after repair");
        compare_oracle_and_fg(oracle, fg, "10e. post crash recovery");
    }

    // 11) 独立损坏克隆 fail-closed
    {
        const std::string bad_repo = work + "/corrupt_clone";
        run_shell("cp -a " + sh_quote(seed) + " " + sh_quote(bad_repo));
        write_file(bad_repo + "/keep_user_file.txt", "must-not-lose\n", 0644);
        const auto bc = run_shell(sh_quote(fg_bin) + " convert " + sh_quote(bad_repo));
        write_file(bad_repo + ".fastgit/.git/HEAD", "BROKEN_REF_BYTES\n", 0644);
        const auto bs = run_shell(sh_quote(fg_bin) + " status " + sh_quote(bad_repo));
        const auto br = run_shell(sh_quote(fg_bin) + " repair " + sh_quote(bad_repo));
        const auto bm = run_shell(sh_quote(fg_bin) + " mount " + sh_quote(bad_repo) +
                                  " --overlay-bin " + sh_quote(ovl_bin));
        const auto bre = run_shell(sh_quote(fg_bin) + " restore " + sh_quote(bad_repo));
        const bool preserved =
            (::access((bad_repo + ".fastgit/cow/keep_user_file.txt").c_str(),
                      F_OK) == 0);
        record(bc.exit_code == 0 && bs.exit_code != 0 &&
                   bs.output.find("state=Partial") != std::string::npos &&
                   br.exit_code != 0 && bm.exit_code != 0 && bre.exit_code != 0 &&
                   preserved,
               "11. corrupt clone fails closed across status/repair/mount/restore and preserves cow");
    }

    // 12) unmount -> restore 传统布局恢复 + 全量比对 + git fsck
    {
        const auto u_res =
            run_shell(sh_quote(fg_bin) + " unmount " + sh_quote(fg));
        const bool data_kept = (::access(fg_data.c_str(), F_OK) == 0);
        record(u_res.exit_code == 0 && data_kept,
               "12a. unmount leaves .fastgit intact");

        const auto r_res =
            run_shell(sh_quote(fg_bin) + " restore " + sh_quote(fg));
        const bool data_gone = (::access(fg_data.c_str(), F_OK) != 0);
        const auto fsck_res = run_git(fg, "fsck --full");
        record(r_res.exit_code == 0 && data_gone && fsck_res.exit_code == 0,
               "12b. restore cleans .fastgit & git fsck --full passes",
               r_res.output);
        compare_oracle_and_fg(oracle, fg, "12c. final restored worktree");
    }

    // 13) LNX-6：多沙盒并发真挂载 + FGOC UDS 共享缓存 + sandbox 生命周期 + --json / 退出码对齐
    {
        const std::string lnx6_dir = work + "/lnx6_e2e";
        const std::string cache_dir = lnx6_dir + "/fgoc_cache";
        const std::string cache_sock = "/tmp/fg_matrix_fgoc_" + std::to_string(::getpid()) + ".sock";
        const std::string pool_dir = lnx6_dir + "/pool";
        const std::string sb1 = lnx6_dir + "/sb1";
        const std::string sb2 = lnx6_dir + "/sb2";
        const std::string sb3 = lnx6_dir + "/sb3";
        const std::string d1 = pool_dir + "/d1";
        const std::string d2 = pool_dir + "/d2";
        const std::string d3 = pool_dir + "/d3";
        ::unlink(cache_sock.c_str());
        run_shell("mkdir -p " + sh_quote(pool_dir));

        const pid_t cpid = ::fork();
        if (cpid == 0) {
            std::string b = fg_bin;
            std::string c0 = "cache-run";
            std::string a1 = "--cache-dir";
            std::string v1 = cache_dir;
            std::string a2 = "--cache-sock";
            std::string v2 = cache_sock;
            std::string a3 = "--budget-mb";
            std::string v3 = "64";
            char *const cargv[] = {
                b.data(), c0.data(), a1.data(), v1.data(),
                a2.data(), v2.data(), a3.data(), v3.data(), nullptr};
            ::execvp(b.c_str(), cargv);
            ::_exit(127);
        }
        bool daemon_ready = false;
        for (int i = 0; i < 150; ++i) {
            const auto st = run_shell(
                sh_quote(fg_bin) + " cache-status --cache-sock " + sh_quote(cache_sock) + " --json");
            if (st.exit_code == 0 && st.output.find("\"running\":true") != std::string::npos) {
                daemon_ready = true;
                break;
            }
            ::usleep(20000);
        }
        record(cpid > 0 && daemon_ready, "13a. cache-run ready and cache-status --json running=true");

        ::setenv("FASTGIT_OBJECT_CACHE_SOCK", cache_sock.c_str(), 1);
        const auto c1 = run_shell(
            sh_quote(fg_bin) + " sandbox create " + sh_quote(sb1) + " " + sh_quote(seed) +
            " --branch agent/one --data-dir " + sh_quote(d1) +
            " --mount --overlay-bin " + sh_quote(ovl_bin) + " --json");
        const auto c2 = run_shell(
            sh_quote(fg_bin) + " sandbox create " + sh_quote(sb2) + " " + sh_quote(seed) +
            " --branch agent/two --data-dir " + sh_quote(d2) +
            " --mount --overlay-bin " + sh_quote(ovl_bin) + " --json");
        record(c1.exit_code == 0 && c1.output.find("\"ok\":true") != std::string::npos &&
                   c1.output.find("\"mounted\":true") != std::string::npos &&
                   c2.exit_code == 0 && c2.output.find("\"mounted\":true") != std::string::npos,
               "13b. two concurrent mounted sandboxes created via sandbox create --mount --json",
               c1.output + "\n" + c2.output);

        std::string b1_alpha, b2_alpha, b1_big, b2_big;
        const bool read_ok =
            read_file(sb1 + "/src/app.txt", &b1_alpha) &&
            read_file(sb2 + "/src/app.txt", &b2_alpha) &&
            b1_alpha == b2_alpha &&
            read_file(sb1 + "/README.md", &b1_big) &&
            read_file(sb2 + "/README.md", &b2_big) &&
            b1_big == b2_big && !b1_big.empty();

        write_file(sb1 + "/agent1_note.txt", "from-sb1\n", 0644);
        write_file(sb2 + "/agent2_note.txt", "from-sb2\n", 0644);
        const auto g1 = run_git(
            sb1, "-c user.name=A1 -c user.email=a1@test add agent1_note.txt && git -C " +
                     sh_quote(sb1) + " -c user.name=A1 -c user.email=a1@test commit -m 'a1' >/dev/null");
        const auto g2 = run_git(
            sb2, "-c user.name=A2 -c user.email=a2@test add agent2_note.txt && git -C " +
                     sh_quote(sb2) + " -c user.name=A2 -c user.email=a2@test commit -m 'a2' >/dev/null");
        const bool isolated =
            read_ok && g1.exit_code == 0 && g2.exit_code == 0 &&
            ::access((sb1 + "/agent2_note.txt").c_str(), F_OK) != 0 &&
            ::access((sb2 + "/agent1_note.txt").c_str(), F_OK) != 0;
        record(isolated, "13c. mounted sandboxes read shared L2 objects and commit in strict COW isolation");

        const auto cs_after = run_shell(
            sh_quote(fg_bin) + " cache-status --cache-sock " + sh_quote(cache_sock) + " --json");
        const bool l2_hit_ok =
            cs_after.exit_code == 0 &&
            cs_after.output.find("\"files\":0") == std::string::npos &&
            cs_after.output.find("\"hits\":0") == std::string::npos &&
            cs_after.output.find("\"corrupt_evictions\":0") != std::string::npos;
        record(l2_hit_ok, "13d. cache-status --json proves L2 puts and cross-sandbox hits with 0 corrupt",
               cs_after.output);

        const auto destroy_blk = run_shell(
            sh_quote(fg_bin) + " sandbox destroy " + sh_quote(sb1) + " --force --json");
        record(destroy_blk.exit_code == 1 && destroy_blk.output.find("\"ok\":false") != std::string::npos,
               "13e. mounted sandbox destroy --force fails closed with exit_code=1");

        const auto u1 = run_shell(sh_quote(fg_bin) + " unmount " + sh_quote(sb1) + " --json");
        const auto u2 = run_shell(sh_quote(fg_bin) + " unmount " + sh_quote(sb2) + " --json");
        const auto sn1 = run_shell(sh_quote(fg_bin) + " sandbox snapshot " + sh_quote(sb1) + " snap1 --json");
        const auto fk3 = run_shell(sh_quote(fg_bin) + " sandbox fork " + sh_quote(sb3) + " " +
                                   sh_quote(sb1) + " --branch agent/three --data-dir " + sh_quote(d3) + " --json");
        const auto ls_res = run_shell(sh_quote(fg_bin) + " sandbox list " + sh_quote(pool_dir) + " --json");
        const auto rs1 = run_shell(sh_quote(fg_bin) + " sandbox reset " + sh_quote(sb1) + " --to snap1 --json");
        const auto rs3 = run_shell(sh_quote(fg_bin) + " sandbox reset " + sh_quote(sb3) + " --base --json");
        const auto ds1 = run_shell(sh_quote(fg_bin) + " sandbox destroy " + sh_quote(sb1) + " --json");
        const auto ds2 = run_shell(sh_quote(fg_bin) + " sandbox destroy " + sh_quote(sb2) + " --json");
        const auto ds3 = run_shell(sh_quote(fg_bin) + " sandbox destroy " + sh_quote(sb3) + " --json");
        record(u1.exit_code == 0 && u2.exit_code == 0 && sn1.exit_code == 0 && fk3.exit_code == 0 &&
                   ls_res.exit_code == 0 && ls_res.output.find("\"total\":3") != std::string::npos &&
                   rs1.exit_code == 0 && rs3.exit_code == 0 &&
                   ds1.exit_code == 0 && ds2.exit_code == 0 && ds3.exit_code == 0,
               "13f. unmount -> snapshot -> fork -> list -> reset -> destroy full --json lifecycle");

        const auto bad_cmd = run_shell(sh_quote(fg_bin) + " no-such-cmd --json");
        record(bad_cmd.exit_code == 2 &&
                   bad_cmd.output.find("\"ok\":false") != std::string::npos &&
                   bad_cmd.output.find("\"exit_code\":2") != std::string::npos,
               "13g. usage/CLI error with --json returns exit_code=2");

        ::unsetenv("FASTGIT_OBJECT_CACHE_SOCK");
        const auto stop_res = run_shell(
            sh_quote(fg_bin) + " cache-stop --cache-sock " + sh_quote(cache_sock) + " --json");
        int wst = -1;
        if (cpid > 0) ::waitpid(cpid, &wst, 0);
        record(stop_res.exit_code == 0 && stop_res.output.find("\"ok\":true") != std::string::npos &&
                   WIFEXITED(wst) && WEXITSTATUS(wst) == 0 &&
                   ::access((cache_dir + "/usage.json").c_str(), F_OK) == 0,
               "13h. cache-stop --json gracefully shuts down daemon and persists usage.json");
    }

    std::printf("test_fuse3_fastgit_matrix summary: %d/%d passed, %d failed\n",
                g_pass, g_pass + g_fail, g_fail);
    return g_fail == 0 ? 0 : 1;
}
