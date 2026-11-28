/**
 * @file test_fuse3_control_plane.cpp
 *
 * FA12 LNX-3：Linux 控制面真挂载端到端验收矩阵。
 * 覆盖：0700/0600 权限与跨 UID DAC 拒绝、flock 单实例锁、默认 reject-escape symlink 拦截、
 *       mount namespace 隔离/跨 ns 拒绝与可见性矩阵、daemon SIGKILL 崩溃接管卸载、
 *       worker SIGKILL 崩溃自动清理失效挂载点与重挂、优雅 SHUTDOWN 零残留。
 *
 * 用法：
 *   test_fuse3_control_plane <daemon_bin> <worker_bin> <work_dir>
 */

#include "daemon_client.h"
#include "mount_state_store.h"
#include "uds_auth.h"

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sched.h>
#include <string>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace {

struct TestState {
    int tests = 0;
    int failures = 0;

    void check(const char *name, bool cond) {
        ++tests;
        if (!cond) ++failures;
        std::printf("[%s] %s\n", cond ? "PASS" : "FAIL", name);
    }
};

bool write_text(const std::string &path, const std::string &content) {
    const int fd =
        ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    const ssize_t n = ::write(fd, content.data(), content.size());
    ::close(fd);
    return n == static_cast<ssize_t>(content.size());
}

bool read_text(const std::string &path, std::string *out) {
    out->clear();
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[4096];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            return false;
        }
        if (n == 0) break;
        out->append(buf, static_cast<std::size_t>(n));
    }
    ::close(fd);
    return true;
}

pid_t spawn_daemon(const std::string &daemon_bin,
                   const std::string &runtime_dir,
                   const std::string &worker_bin,
                   const std::string &ready_file,
                   const std::string &log_file) {
    ::unlink(ready_file.c_str());
    const pid_t pid = ::fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        const int log_fd = ::open(
            log_file.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        if (log_fd >= 0) {
            ::dup2(log_fd, STDOUT_FILENO);
            ::dup2(log_fd, STDERR_FILENO);
            if (log_fd > 2) ::close(log_fd);
        }
        const char *const argv[] = {
            daemon_bin.c_str(),
            "--runtime-dir",
            runtime_dir.c_str(),
            "--worker",
            worker_bin.c_str(),
            "--ready-file",
            ready_file.c_str(),
            nullptr,
        };
        ::execv(daemon_bin.c_str(), const_cast<char *const *>(argv));
        ::_exit(127);
    }
    return pid;
}

bool wait_for_ready_file(pid_t pid, const std::string &ready_file) {
    for (int i = 0; i < 100; ++i) {
        int st = 0;
        if (::waitpid(pid, &st, WNOHANG) == pid) {
            return false;
        }
        struct stat s{};
        if (::lstat(ready_file.c_str(), &s) == 0) {
            return true;
        }
        ::usleep(50 * 1000);
    }
    return false;
}

} // namespace

int main(int argc, char **argv) {
    if (argc != 4) {
        std::fprintf(stderr,
                     "Usage: %s <daemon_bin> <worker_bin> <work_dir>\n",
                     argv[0]);
        return 2;
    }

    const std::string daemon_bin = argv[1];
    const std::string worker_bin = argv[2];
    const std::string work = argv[3];

    const std::string run_dir = work + "/run";
    const std::string lower = work + "/lower";
    const std::string mnt1 = work + "/mnt1";
    const std::string mnt2 = work + "/mnt2";
    const std::string mnt3 = work + "/mnt3";
    const std::string sentinel = work + "/outside_sentinel.txt";
    const std::string ready_file = run_dir + "/daemon.ready";
    const std::string log_file = work + "/daemon.log";

    ::mkdir(lower.c_str(), 0755);
    ::mkdir((lower + "/nested").c_str(), 0755);
    ::mkdir((lower + "/nested/sub").c_str(), 0755);
    ::mkdir(mnt1.c_str(), 0755);
    ::mkdir(mnt2.c_str(), 0755);
    ::mkdir(mnt3.c_str(), 0755);

    TestState st;
    bool prep = write_text(sentinel, "OUTSIDE-SENTINEL\n") &&
                write_text(lower + "/hello.txt", "hello-lnx3\n") &&
                write_text(lower + "/nested/sub/deep.txt", "deep-lnx3\n") &&
                (::symlink("hello.txt", (lower + "/link_rel.txt").c_str()) == 0) &&
                (::symlink("missing.txt", (lower + "/link_dangling").c_str()) == 0) &&
                (::symlink(sentinel.c_str(), (lower + "/link_abs").c_str()) == 0) &&
                (::symlink("../outside_sentinel.txt", (lower + "/link_dotdot").c_str()) == 0);
    st.check("构造控制面测试夹具成功", prep);
    if (!prep) return 1;

    // 1) 启动 plyfs-daemon，验证目录权限 0700、socket 权限 0600、单实例锁、跨 UID DAC 拒绝
    pid_t daemon_pid =
        spawn_daemon(daemon_bin, run_dir, worker_bin, ready_file, log_file);
    st.check("首个 plyfs-daemon 启动并写入 daemon.ready",
             daemon_pid > 0 && wait_for_ready_file(daemon_pid, ready_file));

    struct stat run_st{}, sock_st{};
    st.check("运行目录权限为 0700 且非 symlink",
             ::lstat(run_dir.c_str(), &run_st) == 0 &&
                 S_ISDIR(run_st.st_mode) &&
                 (run_st.st_mode & 0777) == 0700);
    st.check("control.sock 为 S_ISSOCK 且权限为 0600",
             ::lstat((run_dir + "/control.sock").c_str(), &sock_st) == 0 &&
                 S_ISSOCK(sock_st.st_mode) &&
                 (sock_st.st_mode & 0777) == 0600);

    if (::geteuid() == 0) {
        const pid_t c_nobody = ::fork();
        if (c_nobody == 0) {
            if (::setresgid(65534, 65534, 65534) != 0 ||
                ::setresuid(65534, 65534, 65534) != 0) {
                ::_exit(2);
            }
            plyfs_fuse::control::DaemonClient cli(run_dir);
            plyfs_fuse::control::ControlResponse r;
            int eno = 0;
            std::string err;
            const bool ok = cli.ping(&r, &eno, &err);
            ::_exit((!ok && eno == EACCES) ? 0 : 3);
        }
        int nst = 0;
        ::waitpid(c_nobody, &nst, 0);
        st.check("非同 UID (nobody=65534) 连接被内核 0700/0600 DAC 拒绝 (EACCES)",
                 WIFEXITED(nst) && WEXITSTATUS(nst) == 0);
    }

    // 第二个 daemon 实例必须因 flock 冲突立即失败退出
    const pid_t dup_pid =
        spawn_daemon(daemon_bin, run_dir, worker_bin, work + "/dup.ready", log_file);
    int dup_st = 0;
    ::waitpid(dup_pid, &dup_st, 0);
    st.check("重复启动第二个 plyfs-daemon 因 flock 冲突退出非 0",
             WIFEXITED(dup_st) && WEXITSTATUS(dup_st) != 0);

    plyfs_fuse::control::DaemonClient client(run_dir);
    plyfs_fuse::control::ControlResponse ping1;
    st.check("同 UID PING 成功且 same_mnt_ns=1",
             client.ping(&ping1) && ping1.ok &&
                 ping1.fields["same_mnt_ns"] == "1" &&
                 ping1.fields["session_scope"] == "same-uid-single-ns");

    // 2) 托管挂载 mnt1，验证默认 reject-escape 拦截绝对/越界符号链接
    plyfs_fuse::control::ControlResponse m1_resp;
    st.check("控制面 MOUNT mnt1（默认 reject-escape）成功",
             client.mount(lower, mnt1, "", false, &m1_resp) && m1_resp.ok &&
                 m1_resp.fields["symlink_policy"] == "reject-escape" &&
                 plyfs_fuse::control::is_fuse_mount_healthy(mnt1));

    std::string body_hello, body_rel;
    st.check("mnt1 普通文件与站内相对链接可读且一致",
             read_text(mnt1 + "/hello.txt", &body_hello) &&
                 body_hello == "hello-lnx3\n" &&
                 read_text(mnt1 + "/link_rel.txt", &body_rel) &&
                 body_rel == "hello-lnx3\n");

    char rl_buf[256];
    errno = 0;
    const ssize_t rl_abs = ::readlink((mnt1 + "/link_abs").c_str(), rl_buf, sizeof(rl_buf));
    const int rl_abs_err = errno;
    errno = 0;
    const int open_abs = ::open((mnt1 + "/link_abs").c_str(), O_RDONLY);
    const int open_abs_err = errno;
    if (open_abs >= 0) ::close(open_abs);
    st.check("reject-escape 下 readlink/open(link_abs) 均返回 EACCES",
             rl_abs < 0 && rl_abs_err == EACCES &&
                 open_abs < 0 && open_abs_err == EACCES);

    errno = 0;
    const ssize_t rl_dd = ::readlink((mnt1 + "/link_dotdot").c_str(), rl_buf, sizeof(rl_buf));
    const int rl_dd_err = errno;
    errno = 0;
    const int open_dd = ::open((mnt1 + "/link_dotdot").c_str(), O_RDONLY);
    const int open_dd_err = errno;
    if (open_dd >= 0) ::close(open_dd);
    st.check("reject-escape 下 readlink/open(link_dotdot) 均返回 EACCES",
             rl_dd < 0 && rl_dd_err == EACCES &&
                 open_dd < 0 && open_dd_err == EACCES);

    // 3) Mount Namespace 隔离、跨 ns MOUNT 拒绝(EXDEV) 与可见性验证
    {
        int p2c[2]{-1, -1}, c2p[2]{-1, -1};
        const bool pipes_ok = (::pipe(p2c) == 0 && ::pipe(c2p) == 0);
        const pid_t ns_child = pipes_ok ? ::fork() : -1;
        if (ns_child == 0) {
            ::close(p2c[1]);
            ::close(c2p[0]);
            auto send_step = [&](char ch) {
                const ssize_t ignored = ::write(c2p[1], &ch, 1);
                (void)ignored;
            };

            if (::unshare(CLONE_NEWNS) != 0 ||
                ::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) {
                send_step('F');
                ::_exit(10);
            }

            plyfs_fuse::control::DaemonClient ns_cli(run_dir);
            plyfs_fuse::control::ControlResponse ns_ping;
            if (!ns_cli.ping(&ns_ping) || !ns_ping.ok ||
                ns_ping.fields["same_mnt_ns"] != "0") {
                send_step('F');
                ::_exit(11);
            }

            plyfs_fuse::control::ControlResponse ns_mount;
            int m_err = 0;
            if (!ns_cli.mount(lower, mnt2, "reject-escape", false, &ns_mount, &m_err) ||
                ns_mount.ok || ns_mount.error_errno != EXDEV ||
                ns_mount.error_code != "EXDEV") {
                send_step('F');
                ::_exit(12);
            }

            send_step('1');
            char go = 0;
            if (::read(p2c[0], &go, 1) != 1 || go != '2') {
                ::_exit(13);
            }

            // 宿主 daemon 在宿主 ns 挂载的 mnt2，在本私有 mount ns 中必须不可见
            const bool vis_in_proc =
                plyfs_fuse::control::is_path_mounted_in_proc_mounts(mnt2);
            struct stat m2_st{};
            const int lrc = ::lstat((mnt2 + "/hello.txt").c_str(), &m2_st);
            const int lerr = errno;
            ::_exit((!vis_in_proc && lrc < 0 && lerr == ENOENT) ? 0 : 14);
        }

        if (pipes_ok) {
            ::close(p2c[0]);
            ::close(c2p[1]);
            char step = 0;
            const ssize_t r1 = ::read(c2p[0], &step, 1);
            st.check("私有 mount namespace 中 PING same_mnt_ns=0 且跨 ns MOUNT 返回 EXDEV",
                     r1 == 1 && step == '1');

            plyfs_fuse::control::ControlResponse m2_resp;
            st.check("宿主命名空间 MOUNT mnt2 成功且宿主可读",
                     client.mount(lower, mnt2, "reject-escape", false, &m2_resp) &&
                         m2_resp.ok &&
                         plyfs_fuse::control::is_fuse_mount_healthy(mnt2));

            const char go = '2';
            const ssize_t ignored = ::write(p2c[1], &go, 1);
            (void)ignored;
            int ns_st = 0;
            ::waitpid(ns_child, &ns_st, 0);
            st.check("宿主 ns 挂载 mnt2 对私有 mount namespace 不可见",
                     WIFEXITED(ns_st) && WEXITSTATUS(ns_st) == 0);
            ::close(p2c[1]);
            ::close(c2p[0]);
        } else {
            st.check("创建 mount namespace 测试管道", false);
        }
    }

    // 4) Daemon SIGKILL 崩溃 -> 重启重连 -> 接管已有挂载 -> UNMOUNT
    {
        ::kill(daemon_pid, SIGKILL);
        int kst = 0;
        ::waitpid(daemon_pid, &kst, 0);

        std::string b1, b2;
        const bool ok_b1 = read_text(mnt1 + "/hello.txt", &b1);
        const int err_b1 = ok_b1 ? 0 : errno;
        const bool ok_b2 = read_text(mnt2 + "/hello.txt", &b2);
        const int err_b2 = ok_b2 ? 0 : errno;
        if (!ok_b1 || !ok_b2) {
            std::fprintf(stderr,
                         "[DIAG] post-SIGKILL read mnt1 ok=%d(err=%d) mnt2 ok=%d(err=%d)\n",
                         ok_b1 ? 1 : 0, err_b1, ok_b2 ? 1 : 0, err_b2);
        }
        st.check("daemon SIGKILL 崩溃后已有 mnt1/mnt2 仍可正常读取",
                 ok_b1 && b1 == "hello-lnx3\n" &&
                     ok_b2 && b2 == "hello-lnx3\n");

        daemon_pid =
            spawn_daemon(daemon_bin, run_dir, worker_bin, ready_file, log_file);
        st.check("重启 plyfs-daemon 自动清理过期 control.sock 并恢复就绪",
                 daemon_pid > 0 && wait_for_ready_file(daemon_pid, ready_file));

        plyfs_fuse::control::ControlResponse ping_rec;
        const bool ping_ok = client.ping(&ping_rec);
        if (!ping_ok || !ping_rec.ok ||
            ping_rec.fields["recovered_adopted_count"] != "2") {
            std::fprintf(stderr,
                         "[DIAG] post-restart ping ok=%d resp_ok=%d adopted=%s cleaned=%s msg=%s\n",
                         ping_ok ? 1 : 0, ping_rec.ok ? 1 : 0,
                         ping_rec.fields["recovered_adopted_count"].c_str(),
                         ping_rec.fields["recovered_cleaned_count"].c_str(),
                         ping_rec.message.c_str());
        }
        st.check("重启后 PING 报告 recovered_adopted_count=2",
                 ping_ok && ping_rec.ok &&
                     ping_rec.fields["recovered_adopted_count"] == "2");

        plyfs_fuse::control::ControlResponse list_rec;
        st.check("重启后 LIST 含 2 个 adopted=1 托管挂载",
                 client.list(&list_rec) && list_rec.ok &&
                     list_rec.mounts.size() == 2 &&
                     list_rec.mounts[0].adopted &&
                     list_rec.mounts[1].adopted);

        plyfs_fuse::control::ControlResponse u1, u2;
        st.check("控制面卸载被接管的 mnt1 与 mnt2 成功且退出 worker",
                 client.unmount_by_path(mnt1, &u1) && u1.ok &&
                     client.unmount_by_path(mnt2, &u2) && u2.ok &&
                     !plyfs_fuse::control::is_path_mounted_in_proc_mounts(mnt1) &&
                     !plyfs_fuse::control::is_path_mounted_in_proc_mounts(mnt2));
    }

    // 5) Worker SIGKILL 崩溃 -> 自动清理失效 FUSE 挂载点 -> 原路径重新挂载
    {
        plyfs_fuse::control::ControlResponse m3_resp;
        const bool m3_ok =
            client.mount(lower, mnt3, "reject-escape", false, &m3_resp) &&
            m3_resp.ok;
        pid_t w3_pid = m3_ok ? static_cast<pid_t>(std::atoi(m3_resp.fields["worker_pid"].c_str())) : -1;
        st.check("MOUNT mnt3 成功", m3_ok && w3_pid > 0);

        if (w3_pid > 0) {
            ::kill(w3_pid, SIGKILL);
            ::usleep(100 * 1000);
            plyfs_fuse::control::ControlResponse list_after;
            st.check("worker SIGKILL 后 LIST 自动清理失效端点并移除状态记录",
                     client.list(&list_after) && list_after.ok &&
                         list_after.mounts.empty() &&
                         !plyfs_fuse::control::is_path_mounted_in_proc_mounts(mnt3));

            plyfs_fuse::control::ControlResponse remount;
            std::string b3;
            st.check("原路径 mnt3 清理后可立即重新 MOUNT 并可读",
                     client.mount(lower, mnt3, "reject-escape", false, &remount) &&
                         remount.ok &&
                         read_text(mnt3 + "/hello.txt", &b3) &&
                         b3 == "hello-lnx3\n");
        }
    }

    // 6) 优雅 SHUTDOWN 与运行文件零残留
    {
        plyfs_fuse::control::ControlResponse sd_resp;
        st.check("控制面 SHUTDOWN 返回成功",
                 client.shutdown(&sd_resp) && sd_resp.ok);

        int dst = 0;
        ::waitpid(daemon_pid, &dst, 0);
        st.check("plyfs-daemon 退出码为 0",
                 WIFEXITED(dst) && WEXITSTATUS(dst) == 0);

        struct stat tmp{};
        st.check("SHUTDOWN 后无残留挂载点与控制文件",
                 !plyfs_fuse::control::is_path_mounted_in_proc_mounts(mnt1) &&
                     !plyfs_fuse::control::is_path_mounted_in_proc_mounts(mnt2) &&
                     !plyfs_fuse::control::is_path_mounted_in_proc_mounts(mnt3) &&
                     ::lstat((run_dir + "/control.sock").c_str(), &tmp) != 0 &&
                     ::lstat((run_dir + "/state.db").c_str(), &tmp) != 0 &&
                     ::lstat((run_dir + "/daemon.lock").c_str(), &tmp) != 0);
    }

    std::printf("test_fuse3_control_plane summary: %d/%d passed, %d failed\n",
                st.tests - st.failures, st.tests, st.failures);
    return st.failures == 0 ? 0 : 1;
}
