/**
 * @file test_plyfs_daemon_control.cpp
 *
 * FA12 LNX-3：控制面无挂载单元测试（协议、运行目录权限、flock 锁、SO_PEERCRED 跨 UID 拒绝、state.db）。
 */

#include "control_protocol.h"
#include "daemon_client.h"
#include "daemon_server.h"
#include "mount_state_store.h"
#include "uds_auth.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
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

void rm_dir_tree_under_tmp(const std::string &dir) {
    if (dir.rfind("/tmp/test_plyfs_daemon_", 0) != 0) return;
    ::unlink((dir + "/control.sock").c_str());
    ::unlink((dir + "/daemon.lock").c_str());
    ::unlink((dir + "/daemon.ready").c_str());
    ::unlink((dir + "/state.db").c_str());
    ::unlink((dir + "/sym_dir").c_str());
    ::rmdir((dir + "/bad_perm").c_str());
    ::rmdir((dir + "/good_run").c_str());
    ::rmdir((dir + "/peer_run").c_str());
    ::rmdir(dir.c_str());
}

} // namespace

int main() {
    TestState st;
    const std::string base =
        "/tmp/test_plyfs_daemon_" + std::to_string(::getpid());
    rm_dir_tree_under_tmp(base);
    if (::mkdir(base.c_str(), 0755) != 0) {
        std::perror("mkdir test base");
        return 1;
    }

    // 1) 协议编解码与畸形输入拒绝
    {
        plyfs_fuse::control::ControlRequest req;
        req.cmd = "MOUNT";
        req.fields["lower"] = "/tmp/a=b\\c\nd";
        req.fields["mount"] = "/tmp/mnt 1";
        std::string enc;
        plyfs_fuse::control::ControlRequest dec;
        st.check("ControlRequest 编解码含特殊字符往返一致",
                 plyfs_fuse::control::encode_request(req, &enc) &&
                     plyfs_fuse::control::decode_request(enc, &dec) &&
                     dec.cmd == "MOUNT" &&
                     dec.fields["lower"] == req.fields["lower"] &&
                     dec.fields["mount"] == req.fields["mount"]);

        plyfs_fuse::control::ControlResponse resp;
        resp.ok = true;
        resp.error_code = "OK";
        resp.message = "ok=yes\\no";
        resp.fields["mount_count"] = "1";
        plyfs_fuse::control::MountInfoView mv;
        mv.mount_id = "mnt-1";
        mv.lower_path = "/tmp/lower";
        mv.mount_path = "/tmp/mnt";
        mv.worker_pid = 12345;
        mv.symlink_policy = "reject-escape";
        mv.mount_ns = "mnt:[4026532309]";
        mv.owner_uid = 0;
        mv.adopted = true;
        resp.mounts.push_back(mv);

        std::string renc;
        plyfs_fuse::control::ControlResponse rdec;
        st.check("ControlResponse 编解码与 MountInfoView 往返一致",
                 plyfs_fuse::control::encode_response(resp, &renc) &&
                     plyfs_fuse::control::decode_response(renc, &rdec) &&
                     rdec.ok && rdec.mounts.size() == 1 &&
                     rdec.mounts[0].mount_id == "mnt-1" &&
                     rdec.mounts[0].worker_pid == 12345 &&
                     rdec.mounts[0].adopted);

        plyfs_fuse::control::ControlRequest bad_req;
        st.check("拒绝缺 version 或非法转义的请求帧",
                 !plyfs_fuse::control::decode_request("cmd=PING\n", &bad_req) &&
                     !plyfs_fuse::control::decode_request(
                         "version=1\ncmd=PING\nx=bad\\q\n", &bad_req));
    }

    // 2) 运行目录安全校验（拒绝相对路径、symlink、宽松权限；接受 0700）
    {
        std::string err;
        st.check("拒绝相对路径 runtime_dir",
                 !plyfs_fuse::control::ensure_secure_runtime_dir("rel/dir", &err));

        const std::string bad_perm = base + "/bad_perm";
        ::mkdir(bad_perm.c_str(), 0755);
        ::chmod(bad_perm.c_str(), 0755);
        st.check("拒绝 group/other 可读的 0755 目录",
                 !plyfs_fuse::control::ensure_secure_runtime_dir(bad_perm, &err));

        const std::string good_run = base + "/good_run";
        st.check("自动创建并校验 0700 运行目录成功",
                 plyfs_fuse::control::ensure_secure_runtime_dir(good_run, &err));

        const std::string sym_dir = base + "/sym_dir";
        ::symlink(good_run.c_str(), sym_dir.c_str());
        st.check("拒绝符号链接 runtime_dir",
                 !plyfs_fuse::control::ensure_secure_runtime_dir(sym_dir, &err));
        ::unlink(sym_dir.c_str());
        ::rmdir(bad_perm.c_str());
    }

    // 3) flock 单实例锁冲突
    {
        const std::string lock_path = base + "/good_run/daemon.lock";
        int lock_fd = -1;
        int lerr = 0;
        std::string err;
        st.check("首个进程获取排他锁成功",
                 plyfs_fuse::control::acquire_daemon_lock(
                     lock_path, &lock_fd, &lerr, &err) &&
                     lock_fd >= 0);

        const pid_t child = ::fork();
        if (child == 0) {
            int cfd = -1;
            int cerr = 0;
            const bool got = plyfs_fuse::control::acquire_daemon_lock(
                lock_path, &cfd, &cerr);
            if (cfd >= 0) ::close(cfd);
            ::_exit((!got && cerr == EAGAIN) ? 0 : 1);
        }
        int cst = 0;
        ::waitpid(child, &cst, 0);
        st.check("第二进程抢锁冲突返回 EAGAIN",
                 WIFEXITED(cst) && WEXITSTATUS(cst) == 0);
        if (lock_fd >= 0) ::close(lock_fd);
        ::unlink(lock_path.c_str());
    }

    // 4) state.db 原子保存与恢复读取
    {
        const std::string state_path = base + "/good_run/state.db";
        std::vector<plyfs_fuse::control::ManagedMountRecord> recs(1);
        recs[0].mount_id = "mnt-7";
        recs[0].lower_path = "/tmp/lower";
        recs[0].mount_path = "/tmp/mnt";
        recs[0].worker_pid = 4321;
        recs[0].worker_starttime = 987654321ULL;
        recs[0].symlink_policy = "reject-escape";
        recs[0].mount_ns = "mnt:[123]";
        recs[0].owner_uid = ::geteuid();
        recs[0].adopted = false;

        std::vector<plyfs_fuse::control::ManagedMountRecord> loaded;
        std::string err;
        st.check("state.db 原子写入与读取往返一致",
                 plyfs_fuse::control::save_mount_state_atomic(
                     state_path, recs, &err) &&
                     plyfs_fuse::control::load_mount_state(
                         state_path, &loaded, &err) &&
                     loaded.size() == 1 &&
                     loaded[0].mount_id == "mnt-7" &&
                     loaded[0].worker_starttime == 987654321ULL);
        ::unlink(state_path.c_str());
    }

    // 5) SO_PEERCRED 跨 UID 纵深防御（宽松 socket 放行 DAC 后仍由 SO_PEERCRED 返回 EACCES）
    if (::geteuid() == 0) {
        const std::string peer_run = base + "/peer_run";
        plyfs_fuse::control::DaemonConfig cfg;
        cfg.runtime_dir = peer_run;
        cfg.test_allow_relaxed_socket_mode = true;

        plyfs_fuse::control::PlyfsDaemonServer server(cfg);
        std::string err;
        int eno = 0;
        const bool started = server.start(&err, &eno);
        st.check("启动宽松 socket 测试模式 PlyfsDaemonServer 成功", started);

        if (started) {
            {
                plyfs_fuse::control::PlyfsDaemonServer contender(cfg);
                st.check("第二实例不能接管活动 daemon", !contender.start(&err, &eno) && eno == EAGAIN);
            }
            st.check("竞争实例退出后原 daemon 的就绪标记仍在",
                     ::access((peer_run + "/daemon.ready").c_str(), F_OK) == 0);
            std::thread srv_thread([&]() { server.run(); });

            // 临时开放目录执行位仅用于让 nobody(65534) 穿越到 0666 socket，验证应用层 SO_PEERCRED 拦截
            ::chmod(peer_run.c_str(), 0711);

            const pid_t child = ::fork();
            if (child == 0) {
                if (::setresgid(65534, 65534, 65534) != 0 ||
                    ::setresuid(65534, 65534, 65534) != 0) {
                    ::_exit(2);
                }
                plyfs_fuse::control::DaemonClient cli(peer_run);
                plyfs_fuse::control::ControlResponse resp;
                int c_err = 0;
                std::string io_err;
                const bool ipc_ok = cli.ping(&resp, &c_err, &io_err);
                ::_exit((ipc_ok && !resp.ok && resp.error_errno == EACCES &&
                         resp.error_code == "EACCES")
                            ? 0
                            : 3);
            }
            int cst = 0;
            ::waitpid(child, &cst, 0);
            ::chmod(peer_run.c_str(), 0700);
            st.check("跨 UID (nobody=65534) 绕过 DAC 后被 SO_PEERCRED 拒绝并返回 EACCES",
                     WIFEXITED(cst) && WEXITSTATUS(cst) == 0);

            plyfs_fuse::control::DaemonClient self_cli(peer_run);
            plyfs_fuse::control::ControlResponse ping_resp;
            st.check("同 UID 客户端 PING 成功且 same_mnt_ns=1",
                     self_cli.ping(&ping_resp) && ping_resp.ok &&
                         ping_resp.fields["same_mnt_ns"] == "1");

            plyfs_fuse::control::ControlResponse sd_resp;
            self_cli.shutdown(&sd_resp);
            server.request_stop();
            srv_thread.join();
        }
    } else {
        std::printf("[SKIP] 非 root 运行环境跳过 setresuid(65534) SO_PEERCRED 跨 UID 测试\n");
    }

    rm_dir_tree_under_tmp(base);
    std::printf("test_plyfs_daemon_control summary: %d/%d passed, %d failed\n",
                st.tests - st.failures, st.tests, st.failures);
    return st.failures == 0 ? 0 : 1;
}
