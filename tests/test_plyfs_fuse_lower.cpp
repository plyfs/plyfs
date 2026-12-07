/**
 * @file test_plyfs_fuse_lower.cpp
 *
 * FA12 LNX-2：无挂载依赖单元测试（覆盖 plyfs C ABI 注册与 ReadonlyLower）。
 */

#include "fuse3_readonly_ops.h"
#include "readonly_lower.h"
#include "stacked_lower.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {

struct TestState {
    int tests = 0;
    int failures = 0;

    void check(const char *name, bool cond) {
        ++tests;
        if (!cond) {
            ++failures;
        }
        std::printf("[%s] %s\n", cond ? "PASS" : "FAIL", name);
    }
};

bool write_file_exact(const std::string &path,
                      const void *data,
                      size_t size,
                      mode_t mode = 0644) {
    const int fd =
        ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return false;
    const uint8_t *p = static_cast<const uint8_t *>(data);
    size_t done = 0;
    while (done < size) {
        const ssize_t n = ::write(fd, p + done, size - done);
        if (n <= 0) {
            ::close(fd);
            return false;
        }
        done += static_cast<size_t>(n);
    }
    ::close(fd);
    return true;
}

void cleanup_fixture(const std::string &root) {
    ::unlink((root + "/hello.txt").c_str());
    ::unlink((root + "/sparse.bin").c_str());
    ::unlink((root + "/Case.txt").c_str());
    ::unlink((root + "/case.txt").c_str());
    ::unlink((root + "/sub/nested.txt").c_str());
    ::unlink((root + "/sub/link_sub_ok").c_str());
    ::unlink((root + "/sub/link_sub_escape").c_str());
    ::rmdir((root + "/sub").c_str());
    ::unlink((root + "/link_rel").c_str());
    ::unlink((root + "/link_dangling").c_str());
    ::unlink((root + "/link_abs").c_str());
    ::unlink((root + "/link_dotdot").c_str());
    ::unlink((root + "/pipe.fifo").c_str());
    ::unlink((root + "/bad\\name.txt").c_str());
    ::rmdir(root.c_str());
}

} // namespace

int main() {
    TestState st;

    // 1) plyfs C ABI 注册 / 打开 / 协商 / 注销
    {
        st.check("register_plyfs_fuse_readonly_impl 成功",
                 plyfs_fuse::register_plyfs_fuse_readonly_impl() == PLYFS_OK);

        plyfs_implementation_info_t info{};
        info.struct_size = sizeof(info);
        info.version = 1u;
        st.check("plyfs_query_implementation 找到 plyfs-fuse-ro",
                 plyfs_query_implementation(
                     plyfs_fuse::kPlyfsFuseReadonlyImplName, &info) ==
                         PLYFS_OK &&
                     info.registered == 1u &&
                     (info.known_capabilities & PLYFS_IMPL_CAP_READONLY) != 0);

        plyfs_open_request_t req{};
        req.struct_size = sizeof(req);
        req.version = 1u;
        req.explicit_name = plyfs_fuse::kPlyfsFuseReadonlyImplName;
        req.required_capabilities = PLYFS_IMPL_CAP_READONLY;
        req.optional_capabilities = PLYFS_IMPL_CAP_SYMLINK;

        plyfs_instance_t *inst = nullptr;
        st.check("plyfs_open_instance 成功",
                 plyfs_open_instance(&req, &inst) == PLYFS_OK &&
                     inst != nullptr);

        uint64_t caps = 0;
        st.check("plyfs_instance_negotiated_capabilities 包含 READONLY+SYMLINK",
                 plyfs_instance_negotiated_capabilities(inst, &caps) ==
                         PLYFS_OK &&
                     (caps & PLYFS_IMPL_CAP_READONLY) != 0 &&
                     (caps & PLYFS_IMPL_CAP_SYMLINK) != 0);

        uint64_t cap_res = 0;
        st.check("invoke_capability(READONLY) 成功",
                 plyfs_instance_invoke_capability(
                     inst, PLYFS_IMPL_CAP_READONLY, &cap_res) == PLYFS_OK &&
                     cap_res == 1u);
        st.check("invoke_capability(WRITABLE) 返回 UNSUPPORTED",
                 plyfs_instance_invoke_capability(
                     inst, PLYFS_IMPL_CAP_WRITABLE, &cap_res) ==
                     PLYFS_ERR_UNSUPPORTED);

        st.check("plyfs_instance_close 成功",
                 plyfs_instance_close(inst) == PLYFS_OK);
        plyfs_instance_release(inst);
        st.check("unregister_plyfs_fuse_readonly_impl 成功",
                 plyfs_fuse::unregister_plyfs_fuse_readonly_impl() == PLYFS_OK);
    }

    // 2) ReadonlyLower 测试夹具
    const std::string root =
        "/tmp/test_plyfs_fuse_lower_" + std::to_string(::getpid());
    cleanup_fixture(root);
    if (::mkdir(root.c_str(), 0755) != 0 ||
        ::mkdir((root + "/sub").c_str(), 0755) != 0) {
        std::perror("mkdir fixture");
        return 1;
    }

    const std::string hello = "hello plyfs-fuse\n";
    bool prep_ok =
        write_file_exact(root + "/hello.txt", hello.data(), hello.size(), 0644);
    prep_ok = prep_ok &&
              write_file_exact(root + "/Case.txt", "UPPER", 5, 0644) &&
              write_file_exact(root + "/case.txt", "lower-val", 9, 0644) &&
              write_file_exact(root + "/sub/nested.txt", "deep", 4, 0755) &&
              write_file_exact(root + "/bad\\name.txt", "bs", 2, 0644);

    // 1 MiB 稀疏文件
    const int sfd = ::open((root + "/sparse.bin").c_str(),
                           O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (sfd < 0 || ::ftruncate(sfd, 1024 * 1024) != 0 ||
        ::pwrite(sfd, "HEAD", 4, 0) != 4 ||
        ::pwrite(sfd, "TAIL", 4, 1024 * 1024 - 4) != 4) {
        prep_ok = false;
    }
    if (sfd >= 0) ::close(sfd);

    prep_ok = prep_ok &&
              (::symlink("hello.txt", (root + "/link_rel").c_str()) == 0) &&
              (::symlink("missing.txt", (root + "/link_dangling").c_str()) == 0) &&
              (::symlink("/etc/hosts", (root + "/link_abs").c_str()) == 0) &&
              (::symlink("../outside", (root + "/link_dotdot").c_str()) == 0) &&
              (::symlink("../hello.txt", (root + "/sub/link_sub_ok").c_str()) == 0) &&
              (::symlink("../../outside", (root + "/sub/link_sub_escape").c_str()) == 0) &&
              (::mkfifo((root + "/pipe.fifo").c_str(), 0644) == 0);
    st.check("构造 ReadonlyLower 临时夹具成功", prep_ok);

    plyfs_fuse::ReadonlyLower lower;
    std::string open_err;
    st.check("ReadonlyLower::open_root 成功",
             lower.open_root(root, &open_err));

    // 路径解析
    {
        std::vector<std::string> segs;
        st.check("resolve('/') -> 空段",
                 lower.resolve_segments("/", &segs) == 0 && segs.empty());
        st.check("resolve('/sub/nested.txt') -> 2 段",
                 lower.resolve_segments("/sub/nested.txt", &segs) == 0 &&
                     segs.size() == 2 && segs[0] == "sub" &&
                     segs[1] == "nested.txt");
        st.check("resolve('/../escape') -> -EACCES",
                 lower.resolve_segments("/../escape", &segs) == -EACCES);
        st.check("resolve('/a//b') -> -EINVAL",
                 lower.resolve_segments("/a//b", &segs) == -EINVAL);
        st.check("resolve('/bad\\\\name.txt') -> -ENOENT",
                 lower.resolve_segments("/bad\\name.txt", &segs) == -ENOENT);
        st.check("resolve('relative') -> -EINVAL",
                 lower.resolve_segments("relative", &segs) == -EINVAL);
    }

    // stat 与权限位剥离 / 过滤 / 大小写敏感
    {
        struct stat s_hello{};
        st.check("stat_path('/hello.txt') 剥离写位",
                 lower.stat_path("/hello.txt", &s_hello) == 0 &&
                     S_ISREG(s_hello.st_mode) &&
                     (s_hello.st_mode & 0222) == 0 &&
                     static_cast<size_t>(s_hello.st_size) == hello.size());

        struct stat s_nested{};
        st.check("stat_path('/sub/nested.txt') 保留执行位且剥离写位",
                 lower.stat_path("/sub/nested.txt", &s_nested) == 0 &&
                     (s_nested.st_mode & S_IXUSR) != 0 &&
                     (s_nested.st_mode & 0222) == 0);

        struct stat s_case_u{};
        struct stat s_case_l{};
        struct stat s_case_missing{};
        st.check("大小写敏感区分 Case.txt / case.txt / CASE.TXT",
                 lower.stat_path("/Case.txt", &s_case_u) == 0 &&
                     s_case_u.st_size == 5 &&
                     lower.stat_path("/case.txt", &s_case_l) == 0 &&
                     s_case_l.st_size == 9 &&
                     lower.stat_path("/CASE.TXT", &s_case_missing) == -ENOENT);

        struct stat s_fifo{};
        struct stat s_bs{};
        st.check("FIFO 与含反斜杠文件名 stat 返回 -ENOENT",
                 lower.stat_path("/pipe.fifo", &s_fifo) == -ENOENT &&
                     lower.stat_path("/bad\\name.txt", &s_bs) == -ENOENT);
    }

    // list_dir 过滤统计与排序
    {
        std::vector<plyfs::ViewEntry> entries;
        plyfs_fuse::ListDirStats stats;
        const int rc = lower.list_dir("/", &entries, &stats);
        bool has_fifo = false;
        bool has_bs = false;
        bool has_case_u = false;
        bool has_case_l = false;
        for (const auto &e : entries) {
            if (e.name == "pipe.fifo") has_fifo = true;
            if (e.name == "bad\\name.txt") has_bs = true;
            if (e.name == "Case.txt") has_case_u = true;
            if (e.name == "case.txt") has_case_l = true;
        }
        st.check("list_dir('/') 过滤 FIFO 与反斜杠文件且保留大小写项",
                 rc == 0 && !has_fifo && !has_bs && has_case_u && has_case_l &&
                     stats.filtered_other_count == 1 &&
                     stats.filtered_invalid_name_count == 1);
    }

    // read_symlink 默认 RejectEscape 策略与显式 Raw 切换
    {
        std::string target;
        st.check("默认 Policy 值为 RejectEscape",
                 lower.symlink_policy() == plyfs_fuse::SymlinkPolicy::RejectEscape);
        st.check("默认 RejectEscape 放行站内相对链接 /link_rel",
                 lower.read_symlink("/link_rel", &target) == 0 &&
                     target == "hello.txt");
        st.check("默认 RejectEscape 放行站内悬空链接 /link_dangling",
                 lower.read_symlink("/link_dangling", &target) == 0 &&
                     target == "missing.txt");
        st.check("默认 RejectEscape 放行站内跨目录相对链接 /sub/link_sub_ok",
                 lower.read_symlink("/sub/link_sub_ok", &target) == 0 &&
                     target == "../hello.txt");
        st.check("默认 RejectEscape 拒绝绝对链接 /link_abs -> -EACCES",
                 lower.read_symlink("/link_abs", &target) == -EACCES);
        st.check("默认 RejectEscape 拒绝根逃逸链接 /link_dotdot -> -EACCES",
                 lower.read_symlink("/link_dotdot", &target) == -EACCES);
        st.check("默认 RejectEscape 拒绝子目录越界链接 /sub/link_sub_escape -> -EACCES",
                 lower.read_symlink("/sub/link_sub_escape", &target) == -EACCES);
        st.check("read_symlink('/hello.txt') -> -EINVAL",
                 lower.read_symlink("/hello.txt", &target) == -EINVAL);

        lower.set_symlink_policy(plyfs_fuse::SymlinkPolicy::Raw);
        st.check("切换 Raw 后允许 read_symlink('/link_abs') == '/etc/hosts'",
                 lower.read_symlink("/link_abs", &target) == 0 &&
                     target == "/etc/hosts");
        lower.set_symlink_policy(plyfs_fuse::SymlinkPolicy::RejectEscape);
    }

    // 只读打开与 pread
    {
        int fd = -1;
        st.check("open_readonly_file(O_WRONLY) -> -EROFS",
                 lower.open_readonly_file("/hello.txt", O_WRONLY, &fd) ==
                     -EROFS);
        st.check("open_readonly_file(O_RDWR) -> -EROFS",
                 lower.open_readonly_file("/hello.txt", O_RDWR, &fd) == -EROFS);
        st.check("open_readonly_file(O_CREAT) -> -EROFS",
                 lower.open_readonly_file("/hello.txt", O_RDONLY | O_CREAT,
                                          &fd) == -EROFS);
        st.check("open_readonly_file(O_TRUNC) -> -EROFS",
                 lower.open_readonly_file("/hello.txt", O_RDONLY | O_TRUNC,
                                          &fd) == -EROFS);
        st.check("open_readonly_file('/sub') -> -EISDIR",
                 lower.open_readonly_file("/sub", O_RDONLY, &fd) == -EISDIR);
        st.check("open_readonly_file('/link_rel') -> -ELOOP",
                 lower.open_readonly_file("/link_rel", O_RDONLY, &fd) ==
                     -ELOOP);

        uint64_t fsize = 0;
        st.check("open_readonly_file('/sparse.bin', O_RDONLY) 成功",
                 lower.open_readonly_file("/sparse.bin", O_RDONLY, &fd,
                                          &fsize) == 0 &&
                     fd >= 0 && fsize == 1024 * 1024);

        char hole[16];
        std::memset(hole, 0x5A, sizeof(hole));
        const ssize_t n_hole = lower.pread_file(fd, hole, sizeof(hole), 4096);
        bool all_zero = (n_hole == 16);
        for (char c : hole) {
            if (c != 0) all_zero = false;
        }
        st.check("sparse.bin 稀疏洞读取全为 0", all_zero);

        char tail[8]{};
        const ssize_t n_tail =
            lower.pread_file(fd, tail, sizeof(tail), 1024 * 1024 - 4);
        st.check("sparse.bin 尾部与越界 EOF 短读正确",
                 n_tail == 4 && std::memcmp(tail, "TAIL", 4) == 0);

        char eof_buf[8];
        std::memset(eof_buf, 0x7E, sizeof(eof_buf));
        const ssize_t n_eof =
            lower.pread_file(fd, eof_buf, sizeof(eof_buf), 2 * 1024 * 1024);
        st.check("sparse.bin 越界读取返回 0 且不破坏缓冲",
                 n_eof == 0 && static_cast<uint8_t>(eof_buf[0]) == 0x7E);
        ::close(fd);
    }

    // stat_fs
    {
        struct statvfs vfs{};
        st.check("stat_fs 返回 ST_RDONLY 且空闲块为 0",
                 lower.stat_fs(&vfs) == 0 && (vfs.f_flag & ST_RDONLY) != 0 &&
                     vfs.f_bfree == 0 && vfs.f_bavail == 0);
    }

    // SubmountLowerSource + ExcludePrefixLowerSource + StackedLowerSource
    {
        auto base_dir = std::make_shared<plyfs_fuse::ReadonlyLower>();
        auto sub_dir = std::make_shared<plyfs_fuse::ReadonlyLower>();
        std::string sm_err;
        if (base_dir->open_root(root, &sm_err) && sub_dir->open_root(root + "/sub", &sm_err)) {
            std::shared_ptr<plyfs_fuse::LowerSource> base_src =
                std::make_shared<plyfs_fuse::DirLowerSource>(base_dir);
            base_src = std::make_shared<plyfs_fuse::ExcludePrefixLowerSource>(
                std::move(base_src), std::vector<std::string>{"sub"});
            std::shared_ptr<plyfs_fuse::LowerSource> sm_src =
                std::make_shared<plyfs_fuse::SubmountLowerSource>(
                    std::make_shared<plyfs_fuse::DirLowerSource>(sub_dir),
                    "deps/node_modules");
            std::vector<std::shared_ptr<plyfs_fuse::LowerSource>> layers;
            layers.push_back(std::move(sm_src));
            layers.push_back(std::move(base_src));
            plyfs_fuse::StackedLowerSource stacked(std::move(layers));

            struct stat st_excl{};
            struct stat st_anc{};
            struct stat st_sub_file{};
            std::vector<plyfs::ViewEntry> root_entries;
            bool has_deps = false;
            bool has_excluded_sub = false;
            if (stacked.list_dir("/", &root_entries) == 0) {
                for (const auto &e : root_entries) {
                    if (e.name == "deps") has_deps = true;
                    if (e.name == "sub") has_excluded_sub = true;
                }
            }
            st.check("SubmountLowerSource + ExcludePrefixLowerSource 合成祖先目录并遮蔽旧前缀",
                     stacked.stat_path("/sub", &st_excl) == -ENOENT &&
                         stacked.stat_path("/deps", &st_anc) == 0 && S_ISDIR(st_anc.st_mode) &&
                         stacked.stat_path("/deps/node_modules/nested.txt", &st_sub_file) == 0 &&
                         S_ISREG(st_sub_file.st_mode) && has_deps && !has_excluded_sub);
        } else {
            st.check("SubmountLowerSource fixture open", false);
        }
    }

    lower.close();
    cleanup_fixture(root);

    std::printf("test_plyfs_fuse_lower summary: %d/%d passed, %d failed\n",
                st.tests - st.failures, st.tests, st.failures);
    return st.failures == 0 ? 0 : 1;
}
