/**
 * @file test_fuse3_dropin_abi.cpp
 * @brief C++17 verification for PlyFS Drop-in FUSE3 headers, `statvfs()`,
 *        `fuse_buf_copy` (mem<->mem, mem<->fd, fd<->fd), Win32 POSIX shim
 *        (`fstatat`, `open` flag disambiguation), and Low-Level bridge APIs.
 */

#define FUSE_USE_VERSION 31
#include <fuse3/fuse.h>
#include <fuse3/fuse_lowlevel.h>
#include <fuse3/fuse_common.h>
#include <fuse3/fuse_opt.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>

#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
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

} // namespace

int main() {
    test_cpp_statvfs_and_buf_copy();
    test_ll_session_and_opt_symbols();
    if (g_fail > 0) {
        std::fprintf(stderr, "TOTAL FAILURES: %d\n", g_fail);
        return 1;
    }
    std::printf("ALL FUSE3 DROP-IN ABI TESTS PASSED\n");
    return 0;
}
