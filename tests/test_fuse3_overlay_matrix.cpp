/**
 * @file test_fuse3_overlay_matrix.cpp
 *
 * FA12 LNX-4：真实 FUSE3 Overlay + Snapshot/Rollback + Arcfmt 归档下层集成矩阵。
 *
 * 模式：
 *   --gen-archives <out_dir>
 *   --verify-dir <lower_dir> <upper_dir> <mnt_dir> <control_sock> <snapshots_dir>
 *   --verify-archive <expected_kind> <expected_big_file> <mnt_dir> <control_sock> <expect_sidecar_loaded>
 */

#include "control_protocol.h"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>
#include <zlib.h>

namespace {

struct TestState {
    int tests = 0;
    int failures = 0;

    void check(const char *name, bool cond) {
        ++tests;
        if (!cond) ++failures;
        std::printf("[%s] %s\n", cond ? "PASS" : "FAIL", name);
    }

    void check_errno(const char *name, int rc, int expected) {
        const int actual = (rc == 0) ? 0 : errno;
        const bool ok = (rc < 0 && actual == expected);
        ++tests;
        if (!ok) ++failures;
        std::printf("[%s] %s (rc=%d errno=%d expected=%d)\n",
                    ok ? "PASS" : "FAIL", name, rc, actual, expected);
    }
};

bool write_all(const std::string &path, const void *data, size_t len) {
    const int fd =
        ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    const uint8_t *p = static_cast<const uint8_t *>(data);
    size_t done = 0;
    while (done < len) {
        const ssize_t n = ::write(fd, p + done, len - done);
        if (n <= 0) {
            ::close(fd);
            return false;
        }
        done += static_cast<size_t>(n);
    }
    ::close(fd);
    return true;
}

bool read_all(const std::string &path, std::vector<uint8_t> *out) {
    out->clear();
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    uint8_t buf[16384];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            return false;
        }
        if (n == 0) break;
        out->insert(out->end(), buf, buf + n);
    }
    ::close(fd);
    return true;
}

bool read_all_str(const std::string &path, std::string *out) {
    std::vector<uint8_t> bytes;
    if (!read_all(path, &bytes)) return false;
    out->assign(bytes.begin(), bytes.end());
    return true;
}

bool call_overlay_ctl(const std::string &sock_path,
                      const plyfs_fuse::control::ControlRequest &req,
                      plyfs_fuse::control::ControlResponse *resp) {
    struct sockaddr_un addr{};
    if (sock_path.size() >= sizeof(addr.sun_path)) return false;
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    plyfs_fuse::control::set_socket_timeouts(fd, 5000);
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, sock_path.data(), sock_path.size());
    if (::connect(fd, reinterpret_cast<const struct sockaddr *>(&addr),
                  sizeof(addr)) != 0) {
        ::close(fd);
        return false;
    }
    const bool ok = plyfs_fuse::control::send_request(fd, req) &&
                    plyfs_fuse::control::recv_response(fd, resp);
    ::close(fd);
    return ok;
}

std::vector<uint8_t> build_tar_bytes(
    const std::vector<std::pair<std::string, std::vector<uint8_t>>> &files) {
    std::vector<uint8_t> tar;
    auto push_octal = [](uint8_t *dst, size_t width, uint64_t val) {
        std::memset(dst, '0', width - 1);
        dst[width - 1] = '\0';
        for (size_t i = width - 1; i > 0; --i) {
            dst[i - 1] = static_cast<uint8_t>('0' + (val & 7u));
            val >>= 3;
        }
    };
    for (const auto &f : files) {
        uint8_t hdr[512]{};
        const size_t nlen =
            f.first.size() < 99 ? f.first.size() : size_t(99);
        std::memcpy(hdr, f.first.data(), nlen);
        push_octal(hdr + 100, 8, 0644);
        push_octal(hdr + 108, 8, 0);
        push_octal(hdr + 116, 8, 0);
        push_octal(hdr + 124, 12, f.second.size());
        push_octal(hdr + 136, 12, 1700000000ULL);
        std::memset(hdr + 148, ' ', 8);
        hdr[156] = '0';
        std::memcpy(hdr + 257, "ustar", 5);
        hdr[262] = '\0';
        std::memcpy(hdr + 263, "00", 2);
        uint32_t sum = 0;
        for (uint8_t b : hdr) sum += b;
        push_octal(hdr + 148, 7, sum);
        hdr[155] = ' ';
        tar.insert(tar.end(), hdr, hdr + 512);
        tar.insert(tar.end(), f.second.begin(), f.second.end());
        const size_t rem = f.second.size() % 512;
        if (rem != 0) tar.insert(tar.end(), 512 - rem, 0);
    }
    tar.insert(tar.end(), 1024, 0);
    return tar;
}

bool compress_deflate_zlib(const std::vector<uint8_t> &in,
                           int window_bits,
                           std::vector<uint8_t> *out) {
    out->clear();
    z_stream zs{};
    if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, window_bits, 8,
                     Z_DEFAULT_STRATEGY) != Z_OK) {
        return false;
    }
    zs.next_in = const_cast<Bytef *>(in.data());
    zs.avail_in = static_cast<uInt>(in.size());
    uint8_t chunk[16384];
    int rc = Z_OK;
    do {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = deflate(&zs, Z_FINISH);
        if (rc == Z_STREAM_ERROR) {
            deflateEnd(&zs);
            return false;
        }
        const size_t have = sizeof(chunk) - zs.avail_out;
        out->insert(out->end(), chunk, chunk + have);
    } while (zs.avail_out == 0);
    deflateEnd(&zs);
    return rc == Z_STREAM_END;
}

std::vector<uint8_t> build_zstd_raw_frame(const std::vector<uint8_t> &in) {
    std::vector<uint8_t> out;
    out.push_back(0x28);
    out.push_back(0xB5);
    out.push_back(0x2F);
    out.push_back(0xFD);
    out.push_back(0xA0);
    const uint32_t fcs = static_cast<uint32_t>(in.size());
    out.push_back(static_cast<uint8_t>(fcs & 0xFFu));
    out.push_back(static_cast<uint8_t>((fcs >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>((fcs >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((fcs >> 24) & 0xFFu));

    size_t off = 0;
    const size_t kMaxBlk = 128u * 1024u;
    do {
        const size_t avail = in.size() - off;
        const size_t blk = avail > kMaxBlk ? kMaxBlk : avail;
        const uint32_t last = (off + blk >= in.size()) ? 1u : 0u;
        const uint32_t bh = last | (0u << 1) | (static_cast<uint32_t>(blk) << 3);
        out.push_back(static_cast<uint8_t>(bh & 0xFFu));
        out.push_back(static_cast<uint8_t>((bh >> 8) & 0xFFu));
        out.push_back(static_cast<uint8_t>((bh >> 16) & 0xFFu));
        out.insert(out.end(), in.begin() + static_cast<std::ptrdiff_t>(off),
                   in.begin() + static_cast<std::ptrdiff_t>(off + blk));
        off += blk;
    } while (off < in.size());
    return out;
}

void push_u16(std::vector<uint8_t> &v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFu));
}

void push_u32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xFFu));
}

bool build_zip_bytes(
    const std::vector<std::pair<std::string, std::vector<uint8_t>>> &files,
    std::vector<uint8_t> *zip_out) {
    zip_out->clear();
    struct CdRec {
        std::string name;
        uint32_t crc = 0;
        uint32_t comp_sz = 0;
        uint32_t uncomp_sz = 0;
        uint32_t local_off = 0;
        uint16_t method = 0;
    };
    std::vector<CdRec> cds;
    for (const auto &f : files) {
        CdRec rec;
        rec.name = f.first;
        rec.uncomp_sz = static_cast<uint32_t>(f.second.size());
        rec.crc = static_cast<uint32_t>(
            crc32(0L, f.second.data(), static_cast<uInt>(f.second.size())));
        rec.local_off = static_cast<uint32_t>(zip_out->size());
        std::vector<uint8_t> comp;
        if (f.second.size() >= 1024) {
            if (!compress_deflate_zlib(f.second, -MAX_WBITS, &comp)) return false;
            rec.method = 8;
            rec.comp_sz = static_cast<uint32_t>(comp.size());
        } else {
            rec.method = 0;
            comp = f.second;
            rec.comp_sz = rec.uncomp_sz;
        }
        push_u32(*zip_out, 0x04034b50u);
        push_u16(*zip_out, 20);
        push_u16(*zip_out, 0x0800);
        push_u16(*zip_out, rec.method);
        push_u16(*zip_out, 0);
        push_u16(*zip_out, 0x5421);
        push_u32(*zip_out, rec.crc);
        push_u32(*zip_out, rec.comp_sz);
        push_u32(*zip_out, rec.uncomp_sz);
        push_u16(*zip_out, static_cast<uint16_t>(rec.name.size()));
        push_u16(*zip_out, 0);
        zip_out->insert(zip_out->end(), rec.name.begin(), rec.name.end());
        zip_out->insert(zip_out->end(), comp.begin(), comp.end());
        cds.push_back(std::move(rec));
    }
    const uint32_t cd_off = static_cast<uint32_t>(zip_out->size());
    for (const auto &rec : cds) {
        push_u32(*zip_out, 0x02014b50u);
        push_u16(*zip_out, 20);
        push_u16(*zip_out, 20);
        push_u16(*zip_out, 0x0800);
        push_u16(*zip_out, rec.method);
        push_u16(*zip_out, 0);
        push_u16(*zip_out, 0x5421);
        push_u32(*zip_out, rec.crc);
        push_u32(*zip_out, rec.comp_sz);
        push_u32(*zip_out, rec.uncomp_sz);
        push_u16(*zip_out, static_cast<uint16_t>(rec.name.size()));
        push_u16(*zip_out, 0);
        push_u16(*zip_out, 0);
        push_u16(*zip_out, 0);
        push_u16(*zip_out, 0);
        push_u32(*zip_out, 0);
        push_u32(*zip_out, rec.local_off);
        zip_out->insert(zip_out->end(), rec.name.begin(), rec.name.end());
    }
    const uint32_t cd_sz = static_cast<uint32_t>(zip_out->size()) - cd_off;
    push_u32(*zip_out, 0x06054b50u);
    push_u16(*zip_out, 0);
    push_u16(*zip_out, 0);
    push_u16(*zip_out, static_cast<uint16_t>(cds.size()));
    push_u16(*zip_out, static_cast<uint16_t>(cds.size()));
    push_u32(*zip_out, cd_sz);
    push_u32(*zip_out, cd_off);
    push_u16(*zip_out, 0);
    return true;
}

int cmd_gen_archives(const std::string &out_dir) {
    ::mkdir(out_dir.c_str(), 0755);
    std::vector<uint8_t> big(300u * 1024u);
    for (size_t i = 0; i < big.size(); ++i) {
        big[i] = static_cast<uint8_t>('A' + (i / 64) % 26);
    }
    const std::string hello = "archive-hello-lnx4\n";
    const std::string deep = "archive-deep-lnx4\n";
    std::vector<std::pair<std::string, std::vector<uint8_t>>> files = {
        {"hello.txt", std::vector<uint8_t>(hello.begin(), hello.end())},
        {"nested/sub/deep.txt", std::vector<uint8_t>(deep.begin(), deep.end())},
        {"big.bin", big},
    };
    const std::vector<uint8_t> tar_bytes = build_tar_bytes(files);
    std::vector<uint8_t> gz_bytes, zip_bytes;
    const std::vector<uint8_t> zst_bytes = build_zstd_raw_frame(tar_bytes);
    if (!compress_deflate_zlib(tar_bytes, MAX_WBITS + 16, &gz_bytes) ||
        !build_zip_bytes(files, &zip_bytes)) {
        return 1;
    }
    if (!write_all(out_dir + "/expected_big.bin", big.data(), big.size()) ||
        !write_all(out_dir + "/test.tar", tar_bytes.data(), tar_bytes.size()) ||
        !write_all(out_dir + "/test.tar.gz", gz_bytes.data(), gz_bytes.size()) ||
        !write_all(out_dir + "/test.tar.zst", zst_bytes.data(), zst_bytes.size()) ||
        !write_all(out_dir + "/test.zip", zip_bytes.data(), zip_bytes.size())) {
        return 1;
    }
    return 0;
}

int cmd_verify_dir(const std::string &lower,
                   const std::string &upper,
                   const std::string &mnt,
                   const std::string &ctl_sock) {
    TestState st;
    plyfs_fuse::control::ControlRequest req;
    req.cmd = "PING";
    plyfs_fuse::control::ControlResponse ping;
    st.check("控制面 PING 成功且 lower_kind=dir",
             call_overlay_ctl(ctl_sock, req, &ping) && ping.ok &&
                 ping.fields["lower_kind"] == "dir");

    // 1) 只读打开不触发 copy-up
    std::string ro_body;
    struct stat tmp{};
    st.check("只读读取 lower_only.txt 一致且不触发 copy-up",
             read_all_str(mnt + "/lower_only.txt", &ro_body) &&
                 ro_body == "lower-only-content\n" &&
                 ::lstat((upper + "/lower_only.txt").c_str(), &tmp) != 0);

    // 2) 只读权限下层文件写入/truncate/chmod 触发 COW，且 lower 保持不变
    {
        const int fd =
            ::open((mnt + "/ro_file.txt").c_str(), O_WRONLY | O_APPEND);
        st.check("在 0444 lower 文件上写打开触发 copy-up 成功", fd >= 0);
        if (fd >= 0) {
            const ssize_t wn = ::write(fd, "-APPENDED", 9);
            ::close(fd);
            st.check("写入 copy-up 文件成功", wn == 9);
        }
        std::string m_after, l_after;
        st.check("挂载点读取包含追加内容且 lower 原文未变",
                 read_all_str(mnt + "/ro_file.txt", &m_after) &&
                     m_after == "RO-ORIG-APPENDED" &&
                     read_all_str(lower + "/ro_file.txt", &l_after) &&
                     l_after == "RO-ORIG" &&
                     ::lstat((upper + "/ro_file.txt").c_str(), &tmp) == 0);
    }

    // 3) whiteout 删除与同名重建
    {
        st.check("unlink(del_me.txt) 成功并生成 .wh 隐藏节点",
                 ::unlink((mnt + "/del_me.txt").c_str()) == 0 &&
                     ::lstat((upper + "/del_me.txt.wh").c_str(), &tmp) == 0);
        errno = 0;
        st.check_errno("lstat(del_me.txt) 删除后返回 ENOENT",
                       ::lstat((mnt + "/del_me.txt").c_str(), &tmp), ENOENT);

        bool saw_wh = false, saw_del = false;
        DIR *dp = ::opendir(mnt.c_str());
        if (dp) {
            struct dirent *de = nullptr;
            while ((de = ::readdir(dp)) != nullptr) {
                if (std::strcmp(de->d_name, "del_me.txt.wh") == 0) saw_wh = true;
                if (std::strcmp(de->d_name, "del_me.txt") == 0) saw_del = true;
            }
            ::closedir(dp);
        }
        st.check("readdir 隐藏 del_me.txt 与 del_me.txt.wh",
                 dp != nullptr && !saw_wh && !saw_del);

        st.check("同名重建 del_me.txt 清除 .wh 并可读新内容",
                 write_all(mnt + "/del_me.txt", "REBORN\n", 7) &&
                     ::lstat((upper + "/del_me.txt.wh").c_str(), &tmp) != 0 &&
                     read_all_str(mnt + "/del_me.txt", &ro_body) &&
                     ro_body == "REBORN\n");
    }

    // 4) rmdir 非空拒绝与 opaque 目录防旧项复活
    {
        errno = 0;
        st.check_errno("rmdir 非空目录 dir_with_child 返回 ENOTEMPTY",
                       ::rmdir((mnt + "/dir_with_child").c_str()), ENOTEMPTY);
        st.check("清空后 rmdir + mkdir dir_with_child 生成 .wh..opq 且旧子项不复活",
                 ::unlink((mnt + "/dir_with_child/child.txt").c_str()) == 0 &&
                     ::rmdir((mnt + "/dir_with_child").c_str()) == 0 &&
                     ::mkdir((mnt + "/dir_with_child").c_str(), 0755) == 0 &&
                     ::lstat((upper + "/dir_with_child/.wh..opq").c_str(), &tmp) == 0);
        errno = 0;
        st.check_errno("opaque 后旧 child.txt 仍为 ENOENT",
                       ::lstat((mnt + "/dir_with_child/child.txt").c_str(), &tmp),
                       ENOENT);
    }

    // 5) rename 目录（lower-only 目录物化 + whiteout）
    {
        std::string moved_inner, low_inner;
        st.check("rename(lower_dir, moved_dir) 物化并迁移，lower 原目录不动",
                 ::rename((mnt + "/lower_dir").c_str(),
                          (mnt + "/moved_dir").c_str()) == 0 &&
                     read_all_str(mnt + "/moved_dir/inner.txt", &moved_inner) &&
                     moved_inner == "inner-data\n" &&
                     ::lstat((mnt + "/lower_dir").c_str(), &tmp) != 0 &&
                     read_all_str(lower + "/lower_dir/inner.txt", &low_inner) &&
                     low_inner == "inner-data\n");
    }

    // 6) 保留名与 symlink 越界拦截（lower 与 upper 均生效）
    {
        errno = 0;
        st.check_errno("拒绝访问保留名 .wh..opq (EACCES)",
                       ::lstat((mnt + "/.wh..opq").c_str(), &tmp), EACCES);
        errno = 0;
        char lbuf[128];
        st.check_errno("拦截 lower 绝对 symlink readlink -> EACCES",
                       static_cast<int>(::readlink((mnt + "/link_abs").c_str(),
                                                   lbuf, sizeof(lbuf))),
                       EACCES);
        st.check("创建 upper 越界 symlink 并被拦截返回 EACCES",
                 ::symlink("../outside.txt", (mnt + "/up_escape").c_str()) == 0);
        errno = 0;
        st.check_errno("拦截 upper 越界 symlink open -> EACCES",
                       ::open((mnt + "/up_escape").c_str(), O_RDONLY), EACCES);
    }

    // 7) 在线 Snapshot / Rollback
    {
        plyfs_fuse::control::ControlRequest sc;
        sc.cmd = "SNAP_CREATE";
        sc.fields["name"] = "snap-1";
        plyfs_fuse::control::ControlResponse sc_r;
        st.check("在线 SNAP_CREATE(snap-1) 成功",
                 call_overlay_ctl(ctl_sock, sc, &sc_r) && sc_r.ok);

        st.check("快照后篡改/删除/新建生效",
                 write_all(mnt + "/after_snap.txt", "NEW", 3) &&
                     ::unlink((mnt + "/lower_only.txt").c_str()) == 0 &&
                     write_all(mnt + "/ro_file.txt", "MODIFIED", 8));

        plyfs_fuse::control::ControlRequest sl;
        sl.cmd = "SNAP_LIST";
        plyfs_fuse::control::ControlResponse sl_r;
        st.check("在线 SNAP_LIST 返回 snap-1",
                 call_overlay_ctl(ctl_sock, sl, &sl_r) && sl_r.ok &&
                     sl_r.fields["count"] == "1" &&
                     sl_r.fields["s.0"] == "snap-1");

        plyfs_fuse::control::ControlRequest sr;
        sr.cmd = "SNAP_ROLLBACK";
        sr.fields["name"] = "snap-1";
        plyfs_fuse::control::ControlResponse sr_r;
        st.check("在线 SNAP_ROLLBACK(snap-1) 成功",
                 call_overlay_ctl(ctl_sock, sr, &sr_r) && sr_r.ok);

        std::string rb_ro, rb_lo;
        st.check("在线回滚后状态立即还原",
                 read_all_str(mnt + "/ro_file.txt", &rb_ro) &&
                     rb_ro == "RO-ORIG-APPENDED" &&
                     read_all_str(mnt + "/lower_only.txt", &rb_lo) &&
                     rb_lo == "lower-only-content\n" &&
                     ::lstat((mnt + "/after_snap.txt").c_str(), &tmp) != 0);
    }

    std::printf("test_fuse3_overlay_matrix(dir) summary: %d/%d passed, %d failed\n",
                st.tests - st.failures, st.tests, st.failures);
    return st.failures == 0 ? 0 : 1;
}

int cmd_verify_archive(const std::string &expected_kind,
                       const std::string &expected_big_path,
                       const std::string &mnt,
                       const std::string &ctl_sock,
                       bool expect_sidecar_loaded) {
    TestState st;
    plyfs_fuse::control::ControlRequest req;
    req.cmd = "PING";
    plyfs_fuse::control::ControlResponse ping;
    const bool p_ok = call_overlay_ctl(ctl_sock, req, &ping) && ping.ok;
    st.check("控制面 PING 匹配归档 lower_kind 与 sidecar 状态",
             p_ok && ping.fields["lower_kind"] == expected_kind &&
                 (!expect_sidecar_loaded || ping.fields["sidecar_loaded"] == "1"));

    std::vector<uint8_t> exp_big, got_big;
    std::string hello, deep;
    st.check("归档 lower hello.txt / nested/sub/deep.txt / big.bin 逐字节一致",
             read_all(expected_big_path, &exp_big) &&
                 read_all_str(mnt + "/hello.txt", &hello) &&
                 hello == "archive-hello-lnx4\n" &&
                 read_all_str(mnt + "/nested/sub/deep.txt", &deep) &&
                 deep == "archive-deep-lnx4\n" &&
                 read_all(mnt + "/big.bin", &got_big) && got_big == exp_big);

    // 随机偏移 pread
    const int bfd = ::open((mnt + "/big.bin").c_str(), O_RDONLY);
    uint8_t slice[4096]{};
    const ssize_t rn =
        (bfd >= 0) ? ::pread(bfd, slice, sizeof(slice), 131071) : -1;
    if (bfd >= 0) ::close(bfd);
    st.check("归档 big.bin 随机偏移 pread(131071, 4096) 一致",
             rn == 4096 &&
                 std::memcmp(slice, exp_big.data() + 131071, 4096) == 0);

    // 归档上的 COW 写入/删除/重命名
    std::string cow_hello;
    struct stat tmp{};
    st.check("归档视图 COW 写入 + 新建 + whiteout 删除 + rename 成功",
             write_all(mnt + "/hello.txt", "COW-OVER-ARCHIVE\n", 17) &&
                 read_all_str(mnt + "/hello.txt", &cow_hello) &&
                 cow_hello == "COW-OVER-ARCHIVE\n" &&
                 write_all(mnt + "/new_on_arc.txt", "NEW\n", 4) &&
                 ::unlink((mnt + "/nested/sub/deep.txt").c_str()) == 0 &&
                 ::lstat((mnt + "/nested/sub/deep.txt").c_str(), &tmp) != 0 &&
                 ::rename((mnt + "/big.bin").c_str(),
                          (mnt + "/big_moved.bin").c_str()) == 0 &&
                 ::lstat((mnt + "/big_moved.bin").c_str(), &tmp) == 0);

    std::printf(
        "test_fuse3_overlay_matrix(archive=%s) summary: %d/%d passed, %d failed\n",
        expected_kind.c_str(), st.tests - st.failures, st.tests, st.failures);
    return st.failures == 0 ? 0 : 1;
}

} // namespace

int main(int argc, char **argv) {
    if (argc >= 3 && std::strcmp(argv[1], "--gen-archives") == 0) {
        return cmd_gen_archives(argv[2]);
    }
    if (argc == 6 && std::strcmp(argv[1], "--verify-dir") == 0) {
        return cmd_verify_dir(argv[2], argv[3], argv[4], argv[5]);
    }
    if (argc == 7 && std::strcmp(argv[1], "--verify-archive") == 0) {
        return cmd_verify_archive(argv[2], argv[3], argv[4], argv[5],
                                  std::strcmp(argv[6], "1") == 0);
    }
    std::fprintf(stderr, "Invalid arguments\n");
    return 2;
}
