/**
 * @file test_fuse3_mount_matrix.cpp
 *
 * FA12 LNX-2：真实 FUSE3 只读挂载系统调用验收矩阵。
 *
 * 用法：
 *   test_fuse3_mount_matrix <lower_dir> <mount_dir> <outside_sentinel>
 */

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <thread>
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

    void check_errno(const char *name, int rc, int expected_errno) {
        const int actual = (rc == 0) ? 0 : errno;
        const bool ok = (rc < 0 && actual == expected_errno);
        ++tests;
        if (!ok) {
            ++failures;
        }
        std::printf("[%s] %s (rc=%d errno=%d[%s] expected=%d[%s])\n",
                    ok ? "PASS" : "FAIL",
                    name,
                    rc,
                    actual,
                    std::strerror(actual),
                    expected_errno,
                    std::strerror(expected_errno));
    }
};

bool read_all_fd(int fd, std::vector<uint8_t> *out) {
    out->clear();
    uint8_t buf[65536];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) break;
        out->insert(out->end(), buf, buf + n);
    }
    return true;
}

bool read_all_path(const std::string &path, std::vector<uint8_t> *out) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    const bool ok = read_all_fd(fd, out);
    ::close(fd);
    return ok;
}

bool read_exact_pread(int fd, uint64_t off, size_t len, std::vector<uint8_t> *out) {
    out->assign(len, 0u);
    size_t done = 0;
    while (done < len) {
        const ssize_t n = ::pread(
            fd, out->data() + done, len - done, static_cast<off_t>(off + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

bool readlink_exact(const std::string &path, std::string *target_out) {
    char buf[4096];
    const ssize_t n = ::readlink(path.c_str(), buf, sizeof(buf) - 1);
    if (n < 0) return false;
    buf[n] = '\0';
    target_out->assign(buf, static_cast<size_t>(n));
    return true;
}

} // namespace

int main(int argc, char **argv) {
    if (argc != 4) {
        std::fprintf(
            stderr,
            "Usage: %s <lower_dir> <mount_dir> <outside_sentinel>\n",
            argv[0]);
        return 2;
    }

    const std::string lower = argv[1];
    const std::string mnt = argv[2];
    const std::string outside_sentinel = argv[3];
    TestState st;

    // 1) 内容逐字节比对（普通文件、空文件、256 KiB 二进制、1 MiB 稀疏、嵌套、UTF-8）
    const std::vector<std::string> rel_files = {
        "hello.txt",
        "empty.bin",
        "binary.dat",
        "sparse.bin",
        "nested/sub/deep.txt",
        "utf8-\xE4\xB8\xAD\xE6\x96\x87-\xE6\xB5\x8B\xE8\xAF\x95.txt",
        "exec.sh",
    };

    std::vector<uint8_t> lower_binary;
    std::vector<uint8_t> lower_sparse;
    for (const auto &rel : rel_files) {
        std::vector<uint8_t> lb, mb;
        const bool ok_l = read_all_path(lower + "/" + rel, &lb);
        const bool ok_m = read_all_path(mnt + "/" + rel, &mb);
        if (rel == "binary.dat") lower_binary = lb;
        if (rel == "sparse.bin") lower_sparse = lb;
        const std::string label = "内容字节一致: " + rel;
        st.check(label.c_str(), ok_l && ok_m && lb == mb);
    }

    // 大文件偏移 pread 与越界 EOF
    {
        const int fd = ::open((mnt + "/binary.dat").c_str(), O_RDONLY | O_CLOEXEC);
        st.check("open(binary.dat) 成功", fd >= 0 && lower_binary.size() == 262144);
        if (fd >= 0 && lower_binary.size() == 262144) {
            std::vector<uint8_t> slice1, slice2, slice3;
            const bool r1 = read_exact_pread(fd, 4093, 8197, &slice1);
            const bool m1 =
                r1 && std::memcmp(slice1.data(), lower_binary.data() + 4093, 8197) == 0;
            const bool r2 = read_exact_pread(fd, 131071, 32771, &slice2);
            const bool m2 =
                r2 && std::memcmp(slice2.data(), lower_binary.data() + 131071, 32771) == 0;
            const bool r3 = read_exact_pread(fd, 262140, 4, &slice3);
            const bool m3 =
                r3 && std::memcmp(slice3.data(), lower_binary.data() + 262140, 4) == 0;
            uint8_t eof_b[16]{};
            const ssize_t n_eof = ::pread(fd, eof_b, sizeof(eof_b), 300000);
            st.check("binary.dat 多偏移 pread 与越界 EOF 返回 0",
                     m1 && m2 && m3 && n_eof == 0);
            ::close(fd);
        }
    }

    // 2) 属性对比与写权限剥离 + statvfs ST_RDONLY
    {
        for (const auto &rel : rel_files) {
            struct stat ls{}, ms{};
            const bool ok_ls = ::lstat((lower + "/" + rel).c_str(), &ls) == 0;
            const bool ok_ms = ::lstat((mnt + "/" + rel).c_str(), &ms) == 0;
            const bool match =
                ok_ls && ok_ms &&
                ((ls.st_mode & S_IFMT) == (ms.st_mode & S_IFMT)) &&
                ls.st_size == ms.st_size &&
                ls.st_mtim.tv_sec == ms.st_mtim.tv_sec &&
                ((ms.st_mode & 0222) == 0);
            const std::string label = "属性一致且写位已剥离: " + rel;
            st.check(label.c_str(), match);
        }

        struct stat exec_st{};
        st.check("exec.sh 保留用户可执行位且无写位",
                 ::lstat((mnt + "/exec.sh").c_str(), &exec_st) == 0 &&
                     (exec_st.st_mode & S_IXUSR) != 0 &&
                     (exec_st.st_mode & 0222) == 0);

        struct statvfs vfs{};
        st.check("statvfs 报告 ST_RDONLY 且空闲块为 0",
                 ::statvfs(mnt.c_str(), &vfs) == 0 &&
                     (vfs.f_flag & ST_RDONLY) != 0 &&
                     vfs.f_bfree == 0 && vfs.f_bavail == 0);
    }

    // 3) readdir 枚举与 Other/反斜杠节点过滤
    {
        DIR *dp = ::opendir(mnt.c_str());
        st.check("opendir(mount_dir) 成功", dp != nullptr);
        bool saw_hello = false;
        bool saw_utf8 = false;
        bool saw_fifo = false;
        bool saw_backslash = false;
        if (dp) {
            struct dirent *de = nullptr;
            while ((de = ::readdir(dp)) != nullptr) {
                const std::string name = de->d_name;
                if (name == "hello.txt") saw_hello = true;
                if (name == "utf8-\xE4\xB8\xAD\xE6\x96\x87-\xE6\xB5\x8B\xE8\xAF\x95.txt") {
                    saw_utf8 = true;
                }
                if (name == "pipe.fifo") saw_fifo = true;
                if (name == "bad\\backslash.txt") saw_backslash = true;
            }
            ::closedir(dp);
        }
        st.check("readdir 包含 hello.txt 与 UTF-8 文件并过滤 pipe.fifo 与 bad\\backslash.txt",
                 saw_hello && saw_utf8 && !saw_fifo && !saw_backslash);

        struct stat st_tmp{};
        errno = 0;
        st.check_errno("lstat(pipe.fifo) 被过滤返回 ENOENT",
                       ::lstat((mnt + "/pipe.fifo").c_str(), &st_tmp), ENOENT);
        errno = 0;
        st.check_errno("lstat(bad\\backslash.txt) 被过滤返回 ENOENT",
                       ::lstat((mnt + "/bad\\backslash.txt").c_str(), &st_tmp),
                       ENOENT);
    }

    // 4) 大小写敏感验证
    {
        std::vector<uint8_t> upper_b, lower_b;
        const bool ok_u = read_all_path(mnt + "/CaseFile.txt", &upper_b);
        const bool ok_l = read_all_path(mnt + "/casefile.txt", &lower_b);
        st.check("大小写敏感共存且内容独立: CaseFile.txt vs casefile.txt",
                 ok_u && ok_l &&
                     std::string(upper_b.begin(), upper_b.end()) ==
                         "UPPER-CASE-CONTENT\n" &&
                     std::string(lower_b.begin(), lower_b.end()) ==
                         "lower-case-content\n");
        struct stat st_miss{};
        errno = 0;
        st.check_errno("lstat(CASEFILE.TXT) 返回 ENOENT",
                       ::lstat((mnt + "/CASEFILE.TXT").c_str(), &st_miss),
                       ENOENT);
    }

    // 5) 符号链接语义与行为差异探测
    {
        struct stat st_rel{};
        std::string t_rel;
        std::vector<uint8_t> via_link, direct;
        st.check("link_rel.txt lstat=S_IFLNK, readlink='hello.txt', open 读取与原文件一致",
                 ::lstat((mnt + "/link_rel.txt").c_str(), &st_rel) == 0 &&
                     S_ISLNK(st_rel.st_mode) &&
                     readlink_exact(mnt + "/link_rel.txt", &t_rel) &&
                     t_rel == "hello.txt" &&
                     read_all_path(mnt + "/link_rel.txt", &via_link) &&
                     read_all_path(mnt + "/hello.txt", &direct) &&
                     via_link == direct);

        struct stat st_dang{};
        std::string t_dang;
        st.check("link_dangling lstat=S_IFLNK 且 readlink='does_not_exist.txt'",
                 ::lstat((mnt + "/link_dangling").c_str(), &st_dang) == 0 &&
                     S_ISLNK(st_dang.st_mode) &&
                     readlink_exact(mnt + "/link_dangling", &t_dang) &&
                     t_dang == "does_not_exist.txt");
        errno = 0;
        st.check_errno("open(link_dangling) 返回 ENOENT",
                       ::open((mnt + "/link_dangling").c_str(), O_RDONLY),
                       ENOENT);

        struct stat st_dir{};
        std::string t_dir;
        std::vector<uint8_t> via_dir, direct_deep;
        st.check("link_dir lstat=S_IFLNK, readlink='nested', 可读取 link_dir/sub/deep.txt",
                 ::lstat((mnt + "/link_dir").c_str(), &st_dir) == 0 &&
                     S_ISLNK(st_dir.st_mode) &&
                     readlink_exact(mnt + "/link_dir", &t_dir) &&
                     t_dir == "nested" &&
                     read_all_path(mnt + "/link_dir/sub/deep.txt", &via_dir) &&
                     read_all_path(mnt + "/nested/sub/deep.txt", &direct_deep) &&
                     via_dir == direct_deep);

        // 越界/绝对符号链接：验证 lstat + readlink 原样透传，并实测记录内核 VFS 跟随行为
        struct stat st_abs{}, st_dotdot{};
        std::string t_abs, t_dotdot;
        st.check("link_abs lstat=S_IFLNK 且 readlink 返回绝对目标",
                 ::lstat((mnt + "/link_abs").c_str(), &st_abs) == 0 &&
                     S_ISLNK(st_abs.st_mode) &&
                     readlink_exact(mnt + "/link_abs", &t_abs) &&
                     t_abs == outside_sentinel);
        st.check("link_dotdot lstat=S_IFLNK 且 readlink 返回 '../outside_sentinel.txt'",
                 ::lstat((mnt + "/link_dotdot").c_str(), &st_dotdot) == 0 &&
                     S_ISLNK(st_dotdot.st_mode) &&
                     readlink_exact(mnt + "/link_dotdot", &t_dotdot) &&
                     t_dotdot == "../outside_sentinel.txt");

        std::vector<uint8_t> obs_abs, obs_dd;
        const bool abs_followed = read_all_path(mnt + "/link_abs", &obs_abs);
        const int abs_err = abs_followed ? 0 : errno;
        const bool dd_followed = read_all_path(mnt + "/link_dotdot", &obs_dd);
        const int dd_err = dd_followed ? 0 : errno;
        std::printf(
            "[INFO] symlink_probe link_abs: open=%s errno=%d content_len=%zu\n",
            abs_followed ? "FOLLOWED_HOST_TARGET" : "BLOCKED",
            abs_err,
            obs_abs.size());
        std::printf(
            "[INFO] symlink_probe link_dotdot: open=%s errno=%d content_len=%zu\n",
            dd_followed ? "FOLLOWED_HOST_TARGET" : "BLOCKED",
            dd_err,
            obs_dd.size());
    }

    // 6) 只读拒绝矩阵（全部断言精确 errno）
    {
        errno = 0;
        st.check_errno("open(O_WRONLY) -> EROFS",
                       ::open((mnt + "/hello.txt").c_str(), O_WRONLY), EROFS);
        errno = 0;
        st.check_errno("open(O_RDWR) -> EROFS",
                       ::open((mnt + "/hello.txt").c_str(), O_RDWR), EROFS);
        errno = 0;
        st.check_errno("open(O_RDONLY|O_TRUNC) -> EROFS",
                       ::open((mnt + "/hello.txt").c_str(), O_RDONLY | O_TRUNC),
                       EROFS);
        errno = 0;
        st.check_errno("open(new, O_CREAT|O_WRONLY) -> EROFS",
                       ::open((mnt + "/new_file.txt").c_str(),
                              O_CREAT | O_WRONLY, 0644),
                       EROFS);
        errno = 0;
        st.check_errno("mkdir(new_dir) -> EROFS",
                       ::mkdir((mnt + "/new_dir").c_str(), 0755), EROFS);
        errno = 0;
        st.check_errno("unlink(hello.txt) -> EROFS",
                       ::unlink((mnt + "/hello.txt").c_str()), EROFS);
        errno = 0;
        st.check_errno("rmdir(nested) -> EROFS",
                       ::rmdir((mnt + "/nested").c_str()), EROFS);
        errno = 0;
        st.check_errno("rename(hello.txt, hello2.txt) -> EROFS",
                       ::rename((mnt + "/hello.txt").c_str(),
                                (mnt + "/hello2.txt").c_str()),
                       EROFS);
        errno = 0;
        st.check_errno("chmod(hello.txt, 0644) -> EROFS",
                       ::chmod((mnt + "/hello.txt").c_str(), 0644), EROFS);
        errno = 0;
        st.check_errno("truncate(hello.txt, 0) -> EROFS",
                       ::truncate((mnt + "/hello.txt").c_str(), 0), EROFS);

        struct timespec times[2]{};
        times[0].tv_nsec = UTIME_NOW;
        times[1].tv_nsec = UTIME_NOW;
        errno = 0;
        st.check_errno("utimensat(hello.txt) -> EROFS",
                       ::utimensat(AT_FDCWD, (mnt + "/hello.txt").c_str(),
                                   times, AT_SYMLINK_NOFOLLOW),
                       EROFS);
        errno = 0;
        st.check_errno("symlink(new_symlink) -> EROFS",
                       ::symlink("hello.txt", (mnt + "/new_symlink").c_str()),
                       EROFS);
        errno = 0;
        st.check_errno("link(new_hardlink) -> EROFS",
                       ::link((mnt + "/hello.txt").c_str(),
                              (mnt + "/new_hardlink").c_str()),
                       EROFS);
        errno = 0;
        st.check_errno("mknod(new_fifo) -> EROFS",
                       ::mknod((mnt + "/new_fifo").c_str(), S_IFIFO | 0644, 0),
                       EROFS);
        errno = 0;
        st.check_errno("access(hello.txt, W_OK) -> EROFS",
                       ::access((mnt + "/hello.txt").c_str(), W_OK), EROFS);

        const int dfd = ::open((mnt + "/nested").c_str(), O_RDONLY | O_CLOEXEC);
        char dir_byte = 0;
        errno = 0;
        const ssize_t dr = (dfd >= 0) ? ::read(dfd, &dir_byte, 1) : -1;
        st.check_errno("open(nested)+read -> EISDIR",
                       static_cast<int>(dr), EISDIR);
        if (dfd >= 0) ::close(dfd);

        errno = 0;
        DIR *bad_dp = ::opendir((mnt + "/hello.txt").c_str());
        st.check_errno("opendir(hello.txt) -> ENOTDIR",
                       bad_dp ? 0 : -1, ENOTDIR);
        if (bad_dp) ::closedir(bad_dp);

        struct stat st_no{};
        errno = 0;
        st.check_errno("lstat(nonexistent.txt) -> ENOENT",
                       ::lstat((mnt + "/nonexistent.txt").c_str(), &st_no),
                       ENOENT);
    }

    // 7) 4 线程并发读校验
    {
        bool all_threads_ok = true;
        std::vector<std::thread> threads;
        std::vector<uint8_t> thread_ok(4, 0);
        for (size_t tid = 0; tid < 4; ++tid) {
            threads.emplace_back([&, tid]() {
                const int bfd =
                    ::open((mnt + "/binary.dat").c_str(), O_RDONLY | O_CLOEXEC);
                const int sfd =
                    ::open((mnt + "/sparse.bin").c_str(), O_RDONLY | O_CLOEXEC);
                if (bfd < 0 || sfd < 0) {
                    if (bfd >= 0) ::close(bfd);
                    if (sfd >= 0) ::close(sfd);
                    return;
                }
                bool ok = true;
                for (size_t round = 0; round < 16; ++round) {
                    const size_t off_b = ((tid * 17 + round * 31) % 32) * 8192;
                    std::vector<uint8_t> got_b;
                    if (!read_exact_pread(bfd, off_b, 4096, &got_b) ||
                        std::memcmp(got_b.data(), lower_binary.data() + off_b,
                                    4096) != 0) {
                        ok = false;
                        break;
                    }
                    const size_t off_s = ((tid * 13 + round * 29) % 64) * 16384;
                    std::vector<uint8_t> got_s;
                    if (!read_exact_pread(sfd, off_s, 4096, &got_s) ||
                        std::memcmp(got_s.data(), lower_sparse.data() + off_s,
                                    4096) != 0) {
                        ok = false;
                        break;
                    }
                }
                ::close(bfd);
                ::close(sfd);
                thread_ok[tid] = ok ? 1 : 0;
            });
        }
        for (auto &t : threads) t.join();
        for (uint8_t v : thread_ok) {
            if (v == 0) all_threads_ok = false;
        }
        st.check("4 线程并发随机偏移 pread(binary.dat + sparse.bin) 逐字节一致",
                 all_threads_ok);
    }

    std::printf("test_fuse3_mount_matrix summary: %d/%d passed, %d failed\n",
                st.tests - st.failures, st.tests, st.failures);
    return st.failures == 0 ? 0 : 1;
}
