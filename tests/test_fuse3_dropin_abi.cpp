/**
 * @file test_fuse3_dropin_abi.cpp
 * @brief C++17 verification for PlyFS Drop-in FUSE3 headers, `statvfs()`,
 *        `fuse_buf_copy` (mem<->mem, mem<->fd, fd<->fd), Win32 POSIX shim
 *        (`fstatat`, `open` flag disambiguation), and Low-Level bridge APIs.
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <thread>

#ifdef _WIN32
#include <io.h>
#else
#include <signal.h>
#include <unistd.h>
#endif

#define FUSE_USE_VERSION 31
#include <fuse3/fuse.h>
#include <fuse3/fuse_lowlevel.h>
#include <fuse3/fuse_common.h>
#include <fuse3/fuse_opt.h>

#ifdef _WIN32
#include <sys/xattr.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <sys/statfs.h>
#include <pwd.h>
#include <grp.h>
#include <endian.h>
#endif

namespace {

int g_fail = 0;

void expect(bool cond, const char *msg) {
    if (cond) {
        std::printf("[PASS] %s\n", msg);
    } else {
        std::fprintf(stderr, "[FAIL] %s\n", msg);
        ++g_fail;
    }
}

void test_cpp_statvfs_and_buf_copy() {
    namespace fs = std::filesystem;
    const fs::path tmp_dir = fs::temp_directory_path() / "plyfs_dropin_abi_test";
    std::error_code ec;
    fs::remove_all(tmp_dir, ec);
    fs::create_directories(tmp_dir, ec);

    // 1. Verify C++ `struct statvfs` + `statvfs(path, &sv)` coexist cleanly!
    struct statvfs sv{};
    const std::string dir_s = tmp_dir.string();
    expect(statvfs(dir_s.c_str(), &sv) == 0 && sv.f_bsize > 0,
           "C++ statvfs() compiles and succeeds with drop-in <fuse3/fuse.h>");

    // 2. Verify `fuse_buf_copy` across mem<->mem, mem<->fd, fd<->mem, and fd<->fd
    const std::string f1_path = (tmp_dir / "src.bin").string();
    const std::string f2_path = (tmp_dir / "dst.bin").string();
    const char *payload = "PlyFS-DropIn-FuseBufVec-Payload-0123456789";
    const size_t plen = std::strlen(payload);

    // mem -> mem
    char mem_out[128]{};
    struct fuse_bufvec src_m = FUSE_BUFVEC_INIT(plen);
    src_m.buf[0].mem = const_cast<char *>(payload);
    struct fuse_bufvec dst_m = FUSE_BUFVEC_INIT(plen);
    dst_m.buf[0].mem = mem_out;
    expect(fuse_buf_copy(&dst_m, &src_m, (enum fuse_buf_copy_flags)0) == static_cast<int64_t>(plen) &&
               std::memcmp(mem_out, payload, plen) == 0,
           "fuse_buf_copy mem->mem copies exact payload");

    // open() with O_CREAT | O_EXCL | O_RDWR
    int fd1 = open(f1_path.c_str(), O_RDWR | O_CREAT | O_EXCL, 0644);
    expect(fd1 >= 0, "open(O_RDWR|O_CREAT|O_EXCL) creates new file");
    // Second O_CREAT | O_EXCL on existing file MUST fail with EEXIST!
    int fd_dup = open(f1_path.c_str(), O_RDWR | O_CREAT | O_EXCL, 0644);
    expect(fd_dup < 0 && errno == EEXIST, "open(O_CREAT|O_EXCL) fails with EEXIST on existing file");

    // mem -> fd (seek)
    src_m = FUSE_BUFVEC_INIT(plen);
    src_m.buf[0].mem = const_cast<char *>(payload);
    struct fuse_bufvec dst_fd = FUSE_BUFVEC_INIT(plen);
    dst_fd.buf[0].flags = static_cast<enum fuse_buf_flags>(FUSE_BUF_IS_FD | FUSE_BUF_FD_SEEK);
    dst_fd.buf[0].fd = fd1;
    dst_fd.buf[0].pos = 0;
    expect(fuse_buf_copy(&dst_fd, &src_m, (enum fuse_buf_copy_flags)0) == static_cast<int64_t>(plen),
           "fuse_buf_copy mem->fd writes exact bytes");

    // fd -> fd (seek)
    int fd2 = open(f2_path.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0644);
    expect(fd2 >= 0, "open(O_RDWR|O_CREAT|O_TRUNC) creates dst.bin");
    struct fuse_bufvec src_fd = FUSE_BUFVEC_INIT(plen);
    src_fd.buf[0].flags = static_cast<enum fuse_buf_flags>(FUSE_BUF_IS_FD | FUSE_BUF_FD_SEEK);
    src_fd.buf[0].fd = fd1;
    src_fd.buf[0].pos = 0;
    struct fuse_bufvec dst_fd2 = FUSE_BUFVEC_INIT(plen);
    dst_fd2.buf[0].flags = static_cast<enum fuse_buf_flags>(FUSE_BUF_IS_FD | FUSE_BUF_FD_SEEK);
    dst_fd2.buf[0].fd = fd2;
    dst_fd2.buf[0].pos = 0;
    expect(fuse_buf_copy(&dst_fd2, &src_fd, (enum fuse_buf_copy_flags)0) == static_cast<int64_t>(plen),
           "fuse_buf_copy fd->fd copies exact bytes");

    // fd -> mem (seek with non-zero offset)
    char slice[32]{};
    struct fuse_bufvec src_fd2 = FUSE_BUFVEC_INIT(10);
    src_fd2.buf[0].flags = static_cast<enum fuse_buf_flags>(FUSE_BUF_IS_FD | FUSE_BUF_FD_SEEK);
    src_fd2.buf[0].fd = fd2;
    src_fd2.buf[0].pos = 6;
    struct fuse_bufvec dst_slice = FUSE_BUFVEC_INIT(10);
    dst_slice.buf[0].mem = slice;
    expect(fuse_buf_copy(&dst_slice, &src_fd2, (enum fuse_buf_copy_flags)0) == 10 &&
               std::memcmp(slice, payload + 6, 10) == 0,
           "fuse_buf_copy fd->mem with offset reads exact slice");

    close(fd1);
    close(fd2);

    // 3. Verify fstatat() with AT_FDCWD (both 0 and AT_SYMLINK_NOFOLLOW)
    struct stat st{};
    expect(fstatat(AT_FDCWD, f1_path.c_str(), &st, 0) == 0 &&
               st.st_size == static_cast<off_t>(plen),
           "fstatat(AT_FDCWD, flags=0) reports exact size");
    expect(fstatat(AT_FDCWD, f1_path.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 &&
               st.st_size == static_cast<off_t>(plen),
           "fstatat(AT_FDCWD, AT_SYMLINK_NOFOLLOW) reports exact size");

    fs::remove_all(tmp_dir, ec);
}

void test_ll_session_and_opt_symbols() {
    char arg0[] = "test_ll";
    char arg1[] = "-o";
    char arg2[] = "ro";
    char *argv[] = { arg0, arg1, arg2, nullptr };
    struct fuse_args args = FUSE_ARGS_INIT(3, argv);

    struct fuse_lowlevel_ops ops{};
    struct fuse_session *se = fuse_session_new(&args, &ops, sizeof(ops), nullptr);
    expect(se != nullptr, "fuse_session_new succeeds");
    // Unmounted notify calls must return negative error (-ENOTCONN) cleanly without crashing
    expect(fuse_lowlevel_notify_inval_inode(se, FUSE_ROOT_ID, 0, 0) < 0,
           "fuse_lowlevel_notify_inval_inode returns error when unmounted");
    expect(fuse_lowlevel_notify_inval_entry(se, FUSE_ROOT_ID, "a", 1) < 0,
           "fuse_lowlevel_notify_inval_entry returns error when unmounted");
    expect(fuse_lowlevel_notify_delete(se, FUSE_ROOT_ID, 2, "a", 1) < 0,
           "fuse_lowlevel_notify_delete returns error when unmounted");
    fuse_session_destroy(se);
    fuse_opt_free_args(&args);
}

void test_hl_manual_lifecycle_and_signals() {
    // 1. Verify POSIX signal shim does not crash Windows CRT on SIGPIPE/SIGUSR1
    expect(signal(SIGPIPE, SIG_IGN) != SIG_ERR, "signal(SIGPIPE, SIG_IGN) succeeds safely");
    struct sigaction sa{};
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = SIG_IGN;
    expect(sigaction(SIGPIPE, &sa, nullptr) == 0, "sigaction(SIGPIPE, SIG_IGN) returns 0");
    expect(sigaction(SIGUSR1, &sa, nullptr) == 0, "sigaction(SIGUSR1, SIG_IGN) returns 0");

    // 2. Verify shared FUSE3 version & loop_cfg helpers
    expect(fuse_version() >= 310, "fuse_version() reports FUSE 3.x");
    expect(fuse_pkgversion() != nullptr && std::strlen(fuse_pkgversion()) > 0,
           "fuse_pkgversion() returns non-empty version");
    struct fuse_loop_config *lcfg = fuse_loop_cfg_create();
    expect(lcfg != nullptr, "fuse_loop_cfg_create() succeeds");
    fuse_loop_cfg_set_idle_threads(lcfg, 4);
    fuse_loop_cfg_set_max_threads(lcfg, 8);
    fuse_loop_cfg_set_clone_fd(lcfg, 1);
    expect(lcfg->max_idle_threads == 4 && lcfg->max_threads == 8 && lcfg->clone_fd == 1,
           "fuse_loop_cfg_set_* updates fields");
    fuse_loop_cfg_destroy(lcfg);

    // 3. Verify two concurrent High-level struct fuse instances + session proxy exit + invalidate_path
    char arg0[] = "test_hl";
    char arg1[] = "-o";
    char arg2[] = "ro";
    char *argv[] = { arg0, arg1, arg2, nullptr };
    struct fuse_args args1 = FUSE_ARGS_INIT(3, argv);
    struct fuse_args args2 = FUSE_ARGS_INIT(3, argv);

    struct fuse_operations ops1{};
    struct fuse_operations ops2{};
    struct fuse *f1 = fuse_new(&args1, &ops1, sizeof(ops1), nullptr);
    struct fuse *f2 = fuse_new(&args2, &ops2, sizeof(ops2), nullptr);
    expect(f1 != nullptr && f2 != nullptr && f1 != f2,
           "two independent fuse_new() instances coexist cleanly");

    // Unmounted invalidate_path returns -ENOTCONN cleanly
    expect(fuse_invalidate_path(f1, "/hello") < 0,
           "fuse_invalidate_path returns negative error when unmounted");

    struct fuse_session *se1 = fuse_get_session(f1);
    expect(se1 != nullptr, "fuse_get_session(f1) returns non-null proxy session");
    expect(fuse_set_signal_handlers(se1) == 0, "fuse_set_signal_handlers(fuse_get_session) succeeds");

    // Triggering fuse_session_exit(se1) from another thread must wake fuse_loop(f1)!
    std::thread stopper([se1]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(60));
        fuse_session_exit(se1);
    });
    const int loop_rc = fuse_loop(f1);
    stopper.join();
    expect(loop_rc == 0 && fuse_session_exited(se1) == 1,
           "fuse_session_exit(fuse_get_session(f)) cleanly wakes fuse_loop(f)");

    fuse_remove_signal_handlers(se1);
    fuse_destroy(f1);
    fuse_destroy(f2);
    fuse_opt_free_args(&args1);
    fuse_opt_free_args(&args2);
}

#ifdef _WIN32
void test_linux_posix_compat_layer() {
    namespace fs = std::filesystem;
    const fs::path tmp_dir = fs::temp_directory_path() / "plyfs_linux_compat_test";
    std::error_code ec;
    fs::remove_all(tmp_dir, ec);
    fs::create_directories(tmp_dir, ec);

    const std::string dir_s = tmp_dir.string();
    // 1. O_PATH directory handle + openat + fstatat(AT_EMPTY_PATH) + /proc/self/fd/<n>
    int dir_fd = open(dir_s.c_str(), O_PATH | O_DIRECTORY);
    expect(dir_fd >= 0, "open(dir, O_PATH | O_DIRECTORY) succeeds");

    int file_fd = openat(dir_fd, "alpha.txt", O_RDWR | O_CREAT | O_EXCL, 0644);
    expect(file_fd >= 0, "openat(O_PATH dir_fd, 'alpha.txt', O_CREAT|O_EXCL) succeeds");

    const char part1[] = "Hello-";
    const char part2[] = "Linux-Compat!";
    struct iovec iov[2] = {
        { const_cast<char *>(part1), sizeof(part1) - 1 },
        { const_cast<char *>(part2), sizeof(part2) - 1 }
    };
    expect(pwritev(file_fd, iov, 2, 0) == static_cast<ssize_t>(sizeof(part1) + sizeof(part2) - 2),
           "pwritev writes scatter-gather payload");

    int path_fd = openat(dir_fd, "alpha.txt", O_PATH | O_NOFOLLOW);
    expect(path_fd >= 0, "openat(dir_fd, 'alpha.txt', O_PATH | O_NOFOLLOW) succeeds");

    struct stat st{};
    expect(fstatat(path_fd, "", &st, AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) == 0 &&
               st.st_size == static_cast<off_t>(sizeof(part1) + sizeof(part2) - 2),
           "fstatat(O_PATH fd, \"\", AT_EMPTY_PATH) reports exact size");

    char proc_path[64]{};
    std::snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", path_fd);
    int reopened = open(proc_path, O_RDONLY);
    expect(reopened >= 0, "open('/proc/self/fd/<n>', O_RDONLY) resolves O_PATH fd");
    char rbuf[64]{};
    expect(pread(reopened, rbuf, sizeof(rbuf) - 1, 0) == static_cast<int64_t>(sizeof(part1) + sizeof(part2) - 2) &&
               std::strcmp(rbuf, "Hello-Linux-Compat!") == 0,
           "pread via /proc/self/fd/<n> reads exact written content");

    // 2. mmap / munmap (anonymous & file-backed)
    void *anon = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    expect(anon != MAP_FAILED, "mmap(MAP_ANONYMOUS) succeeds");
    std::strcpy(static_cast<char *>(anon), "mapped-ok");
    expect(munmap(anon, 4096) == 0, "munmap(MAP_ANONYMOUS) succeeds");

    void *fmap = mmap(nullptr, 19, PROT_READ, MAP_PRIVATE, reopened, 0);
    expect(fmap != MAP_FAILED && std::memcmp(fmap, "Hello-Linux-Compat!", 19) == 0,
           "mmap(file fd, PROT_READ) maps exact file bytes");
    expect(munmap(fmap, 19) == 0, "munmap(file fd) succeeds");

    // 3. fdopendir + readdir + closedir (takes ownership of dup'd dir fd)
    int dir_ro = openat(dir_fd, ".", O_RDONLY);
    expect(dir_ro >= 0, "openat(O_PATH dir_fd, '.', O_RDONLY) succeeds");
    DIR *dp = fdopendir(dir_ro);
    expect(dp != nullptr && dirfd(dp) == dir_ro, "fdopendir() and dirfd() succeed");
    bool saw_alpha = false;
    for (struct dirent *de = readdir(dp); de != nullptr; de = readdir(dp)) {
        if (std::strcmp(de->d_name, "alpha.txt") == 0) saw_alpha = true;
    }
    expect(saw_alpha, "readdir(fdopendir()) sees alpha.txt");
    expect(closedir(dp) == 0, "closedir() closes owned fd cleanly");

    // 4. fstatvfs / statfs / xattr / pwd / grp / endian
    struct statvfs sv{};
    expect(fstatvfs(dir_fd, &sv) == 0 && sv.f_bsize > 0, "fstatvfs(O_PATH dir_fd) succeeds");
    struct statfs sf{};
    expect(fstatfs(dir_fd, &sf) == 0 && sf.f_bsize > 0, "fstatfs(O_PATH dir_fd) succeeds");
    expect(listxattr(proc_path, nullptr, 0) == 0, "listxattr('/proc/self/fd/<n>') returns 0");
    expect(getxattr(proc_path, "user.none", nullptr, 0) == -1 && errno == ENODATA,
           "getxattr('/proc/self/fd/<n>') returns ENODATA cleanly");
    expect(getpwuid(0) != nullptr && getgrgid(0) != nullptr, "getpwuid/getgrgid shims work");
    expect(be16toh(htobe16(0x1234)) == 0x1234 && be32toh(htobe32(0x12345678u)) == 0x12345678u,
           "endian.h helpers round-trip cleanly");

    close(reopened);
    close(path_fd);
    close(file_fd);
    close(dir_fd);
    fs::remove_all(tmp_dir, ec);
}
#endif

} // namespace

int main() {
    test_cpp_statvfs_and_buf_copy();
    test_ll_session_and_opt_symbols();
    test_hl_manual_lifecycle_and_signals();
#ifdef _WIN32
    test_linux_posix_compat_layer();
#endif
    if (g_fail > 0) {
        std::fprintf(stderr, "TOTAL FAILURES: %d\n", g_fail);
        return 1;
    }
    std::printf("ALL FUSE3 DROP-IN ABI TESTS PASSED\n");
    return 0;
}
