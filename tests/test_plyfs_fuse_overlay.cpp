/**
 * @file test_plyfs_fuse_overlay.cpp
 *
 * FA12 LNX-4：无挂载单元测试（OverlayStore 语义/快照回滚/崩溃恢复 + ArcfmtLowerSource 多格式随机读与 sidecar）。
 */

#ifdef PLYFS_FUSE_HAS_ARCFMT
#include "arcfmt_lower.h"
#endif
#include "fuse3_overlay_ops.h"
#include "lower_source.h"
#include "overlay_store.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <memory>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>
#ifdef PLYFS_FUSE_HAS_ARCFMT
#include <zlib.h>
#endif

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

void rm_rf_tmp(const std::string &path) {
    if (path.rfind("/tmp/test_plyfs_overlay_", 0) != 0) return;
    struct stat st{};
    if (::lstat(path.c_str(), &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) {
        ::unlink(path.c_str());
        return;
    }
    DIR *dp = ::opendir(path.c_str());
    if (dp) {
        struct dirent *de = nullptr;
        while ((de = ::readdir(dp)) != nullptr) {
            const std::string name = de->d_name;
            if (name == "." || name == "..") continue;
            rm_rf_tmp(path + "/" + name);
        }
        ::closedir(dp);
    }
    ::rmdir(path.c_str());
}

bool write_bytes(const std::string &path,
                 const void *data,
                 size_t len,
                 mode_t mode = 0644) {
    const int fd =
        ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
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

bool read_bytes(const std::string &path, std::string *out) {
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
        out->append(buf, static_cast<size_t>(n));
    }
    ::close(fd);
    return true;
}

#ifdef PLYFS_FUSE_HAS_ARCFMT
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
    // RFC 8878 Magic (0xFD2FB528 LE)
    out.push_back(0x28);
    out.push_back(0xB5);
    out.push_back(0x2F);
    out.push_back(0xFD);
    // FHD: FCS_flag=2 (4B), Single_Segment=1, no checksum, no dict -> 0xA0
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
#endif // PLYFS_FUSE_HAS_ARCFMT

} // namespace

int main() {
    TestState st;
    const std::string base =
        "/tmp/test_plyfs_overlay_" + std::to_string(::getpid());
    rm_rf_tmp(base);

    const std::string lower_dir = base + "/lower";
    const std::string upper_dir = base + "/upper";
    const std::string snaps_dir = base + "/snaps";
    const std::string arcs_dir = base + "/arcs";
    const std::string cache_dir = base + "/cache";

    ::mkdir(base.c_str(), 0755);
    ::mkdir(lower_dir.c_str(), 0755);
    ::mkdir((lower_dir + "/ldir").c_str(), 0755);
    ::mkdir(upper_dir.c_str(), 0755);
    ::mkdir((upper_dir + "/nested").c_str(), 0755);
    ::mkdir(snaps_dir.c_str(), 0755);
    ::mkdir(arcs_dir.c_str(), 0755);

    // 1) plyfs C ABI 注册测试
    {
        st.check("register_plyfs_fuse_overlay_impl 成功",
                 plyfs_fuse::register_plyfs_fuse_overlay_impl() == PLYFS_OK);
        plyfs_open_request_t req{};
        req.struct_size = sizeof(req);
        req.version = 1u;
        req.explicit_name = plyfs_fuse::kPlyfsFuseOverlayImplName;
        req.required_capabilities =
            PLYFS_IMPL_CAP_READONLY | PLYFS_IMPL_CAP_WRITABLE;
        plyfs_instance_t *inst = nullptr;
        st.check("plyfs_open_instance(plyfs-fuse-overlay) 成功",
                 plyfs_open_instance(&req, &inst) == PLYFS_OK && inst != nullptr);
        plyfs_instance_close(inst);
        plyfs_instance_release(inst);
        st.check("unregister_plyfs_fuse_overlay_impl 成功",
                 plyfs_fuse::unregister_plyfs_fuse_overlay_impl() == PLYFS_OK);
    }

    // 2) OverlayStore 语义 + 崩溃临时清理 + Snapshot/Rollback
    {
        write_bytes(lower_dir + "/ro.txt", "lower-ro", 8, 0444);
        write_bytes(lower_dir + "/del.txt", "to-delete", 9, 0644);
        write_bytes(lower_dir + "/ldir/a.txt", "inside-ldir", 11, 0644);
        if (::symlink("ro.txt", (lower_dir + "/l_rel").c_str()) != 0) {}
        if (::symlink("/etc/hosts", (lower_dir + "/l_abs").c_str()) != 0) {}
        if (::symlink("../escape", (lower_dir + "/l_dot").c_str()) != 0) {}

        // 注入崩溃残留临时文件
        write_bytes(upper_dir + "/stale.copyup.tmp.99", "junk", 4, 0600);
        write_bytes(upper_dir + "/nested/stale2.copyup.tmp.100", "junk", 4, 0600);

        auto rl = std::make_shared<plyfs_fuse::ReadonlyLower>();
        st.check("ReadonlyLower::open_root 成功", rl->open_root(lower_dir));
        auto dl = std::make_shared<plyfs_fuse::DirLowerSource>(rl);

        plyfs_fuse::OverlayStore store;
        std::string err;
        st.check("OverlayStore::open 成功并清扫 2 个残留 *.copyup.tmp.*",
                 store.open(dl, upper_dir,
                            plyfs_fuse::SymlinkPolicy::RejectEscape, &err) &&
                     store.recovered_temp_files_cleaned() == 2);

        // 只读打开不触发 copy-up
        uint64_t h_ro = 0;
        bool is_up = true;
        st.check("只读 open_file('/ro.txt') 不触发 copy-up",
                 store.open_file("/ro.txt", O_RDONLY, &h_ro, &is_up) == 0 &&
                     !is_up);
        char buf[32]{};
        st.check("只读 pread('/ro.txt') == 'lower-ro'",
                 store.pread_handle(h_ro, buf, sizeof(buf), 0) == 8 &&
                     std::memcmp(buf, "lower-ro", 8) == 0);
        store.release_handle(h_ro);

        struct stat tmp_st{};
        st.check("只读后 upper/ro.txt 仍不存在",
                 ::lstat((upper_dir + "/ro.txt").c_str(), &tmp_st) != 0);

        // 写打开触发原子 copy-up，且不修改 lower
        uint64_t h_rw = 0;
        is_up = false;
        st.check("写 open_file('/ro.txt', O_RDWR) 触发 copy-up",
                 store.open_file("/ro.txt", O_RDWR, &h_rw, &is_up) == 0 &&
                     is_up &&
                     store.pwrite_handle(h_rw, "UPPER", 5, 0) == 5);
        store.release_handle(h_rw);
        std::string low_raw;
        st.check("copy-up 写入后 lower/ro.txt 原文未变",
                 read_bytes(lower_dir + "/ro.txt", &low_raw) &&
                     low_raw == "lower-ro");

        // whiteout 与重建
        st.check("unlink('/del.txt') 创建 .wh 并隐藏节点",
                 store.unlink_path("/del.txt") == 0 &&
                     store.stat_path("/del.txt", &tmp_st) == -ENOENT &&
                     ::lstat((upper_dir + "/del.txt.wh").c_str(), &tmp_st) == 0);
        uint64_t h_new = 0;
        st.check("同名 create_file('/del.txt') 移除 .wh 并可写",
                 store.create_file("/del.txt", 0644, O_WRONLY | O_TRUNC, &h_new) == 0 &&
                     store.pwrite_handle(h_new, "reborn", 6, 0) == 6);
        store.release_handle(h_new);
        st.check("重建后 del.txt.wh 已移除",
                 ::lstat((upper_dir + "/del.txt.wh").c_str(), &tmp_st) != 0);

        // rmdir 非空拒绝与 opaque 重建
        st.check("rmdir('/ldir') 非空返回 -ENOTEMPTY",
                 store.rmdir_path("/ldir") == -ENOTEMPTY);
        st.check("unlink('/ldir/a.txt') 后 rmdir('/ldir') 成功",
                 store.unlink_path("/ldir/a.txt") == 0 &&
                     store.rmdir_path("/ldir") == 0 &&
                     store.stat_path("/ldir", &tmp_st) == -ENOENT);
        st.check("mkdir('/ldir') 置 .wh..opq 且旧子项不复活",
                 store.mkdir_path("/ldir", 0755) == 0 &&
                     ::lstat((upper_dir + "/ldir/.wh..opq").c_str(), &tmp_st) == 0 &&
                     store.stat_path("/ldir/a.txt", &tmp_st) == -ENOENT);

        // symlink 策略与保留名拦截
        std::string s_tgt;
        st.check("RejectEscape 放行站内相对 symlink 并拦截绝对/越界 symlink",
                 store.read_symlink("/l_rel", &s_tgt) == 0 &&
                     s_tgt == "ro.txt" &&
                     store.read_symlink("/l_abs", &s_tgt) == -EACCES &&
                     store.read_symlink("/l_dot", &s_tgt) == -EACCES &&
                     store.stat_path("/del.txt.wh", &tmp_st) == -EACCES);

        // snapshot & rollback
        st.check("create_snapshot('snap1') 成功",
                 store.create_snapshot(snaps_dir, "snap1") == 0);
        // 写入干扰状态并创建残缺临时快照
        uint64_t h_extra = 0;
        store.create_file("/after.txt", 0644, O_WRONLY, &h_extra);
        store.pwrite_handle(h_extra, "temp", 4, 0);
        store.release_handle(h_extra);
        store.unlink_path("/ro.txt");
        ::mkdir((snaps_dir + "/.tmp-partial-1").c_str(), 0755);

        std::vector<std::string> snaps;
        st.check("list_snapshots 仅返回完整 snap1（忽略 .tmp-*）",
                 store.list_snapshots(snaps_dir, &snaps) == 0 &&
                     snaps.size() == 1 && snaps[0] == "snap1");
        st.check("rollback_snapshot('.tmp-partial-1') 被拒绝",
                 store.rollback_snapshot(snaps_dir, ".tmp-partial-1") != 0);
        st.check("rollback_snapshot('snap1') 恢复 /ro.txt 并移除 /after.txt",
                 store.rollback_snapshot(snaps_dir, "snap1") == 0 &&
                     store.stat_path("/ro.txt", &tmp_st) == 0 &&
                     store.stat_path("/after.txt", &tmp_st) == -ENOENT);
        store.close();
    }

#ifdef PLYFS_HAVE_SLAB_BACKEND
    // 2b) SlabUpper OverlayStore: 单文件 WAL + copy-up + whiteout/opaque + chmod/utimens/symlink + snapshot/rollback + auto-detect + 崩溃尾部截断恢复
    {
        const std::string slab_upper = base + "/upper_slab";
        const std::string slab_snaps = base + "/snaps_slab";
        ::mkdir(slab_upper.c_str(), 0755);

        auto rl = std::make_shared<plyfs_fuse::ReadonlyLower>();
        st.check("SlabUpper ReadonlyLower::open_root 成功", rl->open_root(lower_dir));
        auto dl = std::make_shared<plyfs_fuse::DirLowerSource>(rl);

        plyfs_fuse::OverlayStore store;
        std::string err;
        st.check("OverlayStore::open(upper_backend='slab') 成功",
                 store.open(dl, slab_upper,
                            plyfs_fuse::SymlinkPolicy::RejectEscape, &err, false, "slab") &&
                     store.is_slab_upper());

        struct stat slab_file_st{};
        st.check("upper_slab/upper.slab 单文件已创建",
                 ::lstat((slab_upper + "/upper.slab").c_str(), &slab_file_st) == 0 &&
                     S_ISREG(slab_file_st.st_mode));

        // 只读打开不触发 copy-up
        uint64_t h_ro = 0;
        bool is_up = true;
        st.check("SlabUpper 只读 open_file('/ro.txt') 不触发 copy-up",
                 store.open_file("/ro.txt", O_RDONLY, &h_ro, &is_up) == 0 && !is_up);
        char buf[32]{};
        st.check("SlabUpper 只读 pread('/ro.txt') == 'lower-ro'",
                 store.pread_handle(h_ro, buf, sizeof(buf), 0) == 8 &&
                     std::memcmp(buf, "lower-ro", 8) == 0);
        store.release_handle(h_ro);

        // 写打开触发 copy-up 到 upper.slab，且 lower 未被修改
        uint64_t h_rw = 0;
        is_up = false;
        st.check("SlabUpper 写 open_file('/ro.txt', O_RDWR) 触发 copy-up",
                 store.open_file("/ro.txt", O_RDWR, &h_rw, &is_up) == 0 &&
                     is_up &&
                     store.pwrite_handle(h_rw, "SLAB!", 5, 0) == 5 &&
                     store.flush_handle(h_rw) == 0);
        store.release_handle(h_rw);
        std::string low_raw;
        st.check("SlabUpper copy-up 写入后 lower/ro.txt 原文未变",
                 read_bytes(lower_dir + "/ro.txt", &low_raw) && low_raw == "lower-ro");

        // POSIX 可执行权限、utimens、symlink
        uint64_t h_sh = 0;
        st.check("SlabUpper create_file('/run.sh', 0755) + 写入成功",
                 store.create_file("/run.sh", 0755, O_RDWR | O_TRUNC, &h_sh) == 0 &&
                     store.pwrite_handle(h_sh, "#!/bin/sh\necho ok\n", 18, 0) == 18);
        store.release_handle(h_sh);
        struct stat sh_st{};
        st.check("SlabUpper 保留 0755 可执行位",
                 store.stat_path("/run.sh", &sh_st) == 0 &&
                     S_ISREG(sh_st.st_mode) && ((sh_st.st_mode & 0777) == 0755));
        st.check("SlabUpper chmod_path('/ro.txt', 0750) 生效",
                 store.chmod_path("/ro.txt", 0750) == 0 &&
                     store.stat_path("/ro.txt", &sh_st) == 0 &&
                     ((sh_st.st_mode & 0777) == 0750));
        struct timespec tv[2]{};
        tv[0].tv_sec = 1700000100;
        tv[1].tv_sec = 1700000200;
        st.check("SlabUpper utimens_path('/ro.txt') 生效",
                 store.utimens_path("/ro.txt", tv) == 0 &&
                     store.stat_path("/ro.txt", &sh_st) == 0 &&
                     sh_st.st_mtim.tv_sec == 1700000200);
        std::string sym_tgt;
        st.check("SlabUpper symlink_path + read_symlink 生效",
                 store.symlink_path("ro.txt", "/up_link") == 0 &&
                     store.stat_path("/up_link", &sh_st) == 0 &&
                     S_ISLNK(sh_st.st_mode) &&
                     store.read_symlink("/up_link", &sym_tgt) == 0 &&
                     sym_tgt == "ro.txt");

        // whiteout、opaque、rename
        struct stat tmp_st{};
        st.check("SlabUpper unlink('/del.txt') 隐藏 lower 文件",
                 store.unlink_path("/del.txt") == 0 &&
                     store.stat_path("/del.txt", &tmp_st) == -ENOENT);
        st.check("SlabUpper rmdir('/ldir') + mkdir('/ldir') 置 opaque 且不复活旧子项",
                 store.rmdir_path("/ldir") == -ENOTEMPTY &&
                     store.unlink_path("/ldir/a.txt") == 0 &&
                     store.rmdir_path("/ldir") == 0 &&
                     store.mkdir_path("/ldir", 0755) == 0 &&
                     store.stat_path("/ldir/a.txt", &tmp_st) == -ENOENT);
        st.check("SlabUpper rename('/run.sh' -> '/run2.sh') 保留权限与内容",
                 store.rename_path("/run.sh", "/run2.sh", 0) == 0 &&
                     store.stat_path("/run.sh", &tmp_st) == -ENOENT &&
                     store.stat_path("/run2.sh", &sh_st) == 0 &&
                     ((sh_st.st_mode & 0777) == 0755));

        // snapshot & rollback
        st.check("SlabUpper create_snapshot('slab_s1') 成功",
                 store.create_snapshot(slab_snaps, "slab_s1") == 0);
        uint64_t h_tmp = 0;
        store.create_file("/transient.txt", 0644, O_WRONLY, &h_tmp);
        store.pwrite_handle(h_tmp, "bye", 3, 0);
        store.release_handle(h_tmp);
        store.unlink_path("/ro.txt");
        st.check("SlabUpper rollback_snapshot('slab_s1') 恢复 /ro.txt 并移除 /transient.txt",
                 store.rollback_snapshot(slab_snaps, "slab_s1") == 0 &&
                     store.stat_path("/ro.txt", &tmp_st) == 0 &&
                     store.stat_path("/transient.txt", &tmp_st) == -ENOENT);
        store.close();

        // 关闭后以 upper_backend='auto' 重新打开：验证自动检测 upper.slab + 持久化状态
        plyfs_fuse::OverlayStore reopened;
        st.check("SlabUpper upper_backend='auto' 自动识别 upper.slab 并保留内容/权限/symlink/whiteout",
                 reopened.open(dl, slab_upper,
                               plyfs_fuse::SymlinkPolicy::RejectEscape, &err, false, "auto") &&
                     reopened.is_slab_upper() &&
                     reopened.stat_path("/del.txt", &tmp_st) == -ENOENT &&
                     reopened.stat_path("/ro.txt", &sh_st) == 0 &&
                     ((sh_st.st_mode & 0777) == 0750) &&
                     reopened.stat_path("/run2.sh", &sh_st) == 0 &&
                     ((sh_st.st_mode & 0777) == 0755) &&
                     reopened.read_symlink("/up_link", &sym_tgt) == 0 &&
                     sym_tgt == "ro.txt");
        uint64_t h_chk = 0;
        char chk_buf[16]{};
        st.check("SlabUpper 重开后 /ro.txt 内容为 'SLAB!-ro'",
                 reopened.open_file("/ro.txt", O_RDONLY, &h_chk) == 0 &&
                     reopened.pread_handle(h_chk, chk_buf, sizeof(chk_buf), 0) == 8 &&
                     std::memcmp(chk_buf, "SLAB!-ro", 8) == 0);
        reopened.release_handle(h_chk);
        reopened.close();

        // 模拟崩溃残留损坏 WAL 尾部：追加 17 字节垃圾后只读重开仍能完整恢复已提交记录
        {
            const int sfd = ::open((slab_upper + "/upper.slab").c_str(), O_WRONLY | O_APPEND);
            if (sfd >= 0) {
                const char junk[17] = "CORRUPT_TAIL_123";
                const ssize_t ignored = ::write(sfd, junk, sizeof(junk));
                (void)ignored;
                ::close(sfd);
            }
        }
        plyfs_fuse::OverlayStore salvaged;
        st.check("SlabUpper 损坏 WAL 尾部后仍可无损回放全部已提交文件与 symlink",
                 salvaged.open(dl, slab_upper,
                               plyfs_fuse::SymlinkPolicy::RejectEscape, &err, true, "auto") &&
                     salvaged.is_slab_upper() &&
                     salvaged.stat_path("/run2.sh", &sh_st) == 0 &&
                     salvaged.read_symlink("/up_link", &sym_tgt) == 0 &&
                     sym_tgt == "ro.txt");
        salvaged.close();
    }
#endif // PLYFS_HAVE_SLAB_BACKEND

#ifdef PLYFS_FUSE_HAS_ARCFMT
    // 3) ArcfmtLowerSource：多格式随机读 + 无缓存禁用 + 宿主注入 sidecar 冷写热命中
    {
        std::vector<uint8_t> big(300u * 1024u);
        for (size_t i = 0; i < big.size(); ++i) {
            big[i] = static_cast<uint8_t>('A' + (i / 64) % 26);
        }
        const std::string small_str = "arcfmt-hello-lnx4\n";
        std::vector<std::pair<std::string, std::vector<uint8_t>>> files = {
            {"hello.txt", std::vector<uint8_t>(small_str.begin(), small_str.end())},
            {"sub/big.bin", big},
        };

        const std::vector<uint8_t> tar_bytes = build_tar_bytes(files);
        std::vector<uint8_t> gz_bytes;
        std::vector<uint8_t> zip_bytes;
        const std::vector<uint8_t> zst_bytes = build_zstd_raw_frame(tar_bytes);
        const bool pack_ok =
            compress_deflate_zlib(tar_bytes, MAX_WBITS + 16, &gz_bytes) &&
            build_zip_bytes(files, &zip_bytes);
        st.check("生成 .tar/.tar.gz/.tar.zst/.zip 测试夹具成功",
                 pack_ok &&
                     write_bytes(arcs_dir + "/a.tar", tar_bytes.data(), tar_bytes.size()) &&
                     write_bytes(arcs_dir + "/a.tar.gz", gz_bytes.data(), gz_bytes.size()) &&
                     write_bytes(arcs_dir + "/a.tar.zst", zst_bytes.data(), zst_bytes.size()) &&
                     write_bytes(arcs_dir + "/a.zip", zip_bytes.data(), zip_bytes.size()));

        const std::vector<std::string> arc_files = {
            arcs_dir + "/a.tar",
            arcs_dir + "/a.tar.gz",
            arcs_dir + "/a.tar.zst",
            arcs_dir + "/a.zip",
        };
        for (const auto &ap : arc_files) {
            plyfs_fuse::ArcfmtLowerSource src;
            std::string aerr;
            const bool ok = src.open(ap, plyfs_fuse::ArchiveKind::Auto, "", &aerr);
            uint64_t h = 0, sz = 0;
            std::vector<uint8_t> slice(4096);
            const ssize_t rn =
                (ok && src.open_readonly_file("/sub/big.bin", &h, &sz) == 0)
                    ? src.pread_handle(h, slice.data(), slice.size(), 131071)
                    : -1;
            if (h != 0) src.close_handle(h);
            const std::string lbl = "无缓存随机读一致: " + ap;
            st.check(lbl.c_str(),
                     ok && !src.sidecar_loaded() && !src.sidecar_saved() &&
                         sz == big.size() && rn == 4096 &&
                         std::memcmp(slice.data(), big.data() + 131071, 4096) == 0);
        }
        struct stat cst{};
        st.check("cache_dir 为空时磁盘零缓存目录写入",
                 ::lstat(cache_dir.c_str(), &cst) != 0);

        // 启用宿主注入 cache_dir：验证 .tar.gz / .tar.zst / .zip 冷写热命中
        for (const std::string &ap :
             {arcs_dir + "/a.tar.gz", arcs_dir + "/a.tar.zst",
              arcs_dir + "/a.zip"}) {
            plyfs_fuse::ArcfmtLowerSource cold;
            const bool cold_ok =
                cold.open(ap, plyfs_fuse::ArchiveKind::Auto, cache_dir);
            st.check(("sidecar 冷开写盘: " + ap).c_str(),
                     cold_ok && !cold.sidecar_loaded() && cold.sidecar_saved());
            cold.close();

            plyfs_fuse::ArcfmtLowerSource hot;
            const bool hot_ok =
                hot.open(ap, plyfs_fuse::ArchiveKind::Auto, cache_dir);
            uint64_t h = 0;
            std::vector<uint8_t> slice(4096);
            const ssize_t rn =
                (hot_ok && hot.open_readonly_file("/sub/big.bin", &h, nullptr) == 0)
                    ? hot.pread_handle(h, slice.data(), slice.size(), 200000)
                    : -1;
            if (h != 0) hot.close_handle(h);
            st.check(("sidecar 热开命中且随机读一致: " + ap).c_str(),
                     hot_ok && hot.sidecar_loaded() && rn == 4096 &&
                         std::memcmp(slice.data(), big.data() + 200000, 4096) == 0);
        }
    }
#endif // PLYFS_FUSE_HAS_ARCFMT

    // 4) Wave 1A: SNAP_DELETE + UPPER_DIRTY_LIST + Scratch Submount rmdir (#48 item 3)
    {
        const std::string w1a_lower = base + "/w1a_lower";
        const std::string w1a_upper = base + "/w1a_upper";
        const std::string w1a_snaps = base + "/w1a_snaps";
        const std::string w1a_scratch = base + "/w1a_scratch_target";
        ::mkdir(w1a_lower.c_str(), 0755);
        ::mkdir(w1a_upper.c_str(), 0755);
        ::mkdir(w1a_snaps.c_str(), 0755);
        ::mkdir(w1a_scratch.c_str(), 0755);
        write_bytes(w1a_lower + "/base.txt", "hello-base", 10);

        auto wrl = std::make_shared<plyfs_fuse::ReadonlyLower>();
        const bool wrl_ok = wrl->open_root(w1a_lower);
        auto wdl = std::make_shared<plyfs_fuse::DirLowerSource>(wrl);
        std::string werr;
        plyfs_fuse::OverlayStore wstore;
        const bool wopen = wrl_ok &&
                           wstore.open(wdl, w1a_upper, plyfs_fuse::SymlinkPolicy::RejectEscape, &werr, false, "dir");
        st.check("Wave1A OverlayStore 打开成功", wopen);
        st.check("Wave1A 挂载 scratch submount /target 成功",
                 wstore.add_scratch_mount("target", w1a_scratch, &werr));

        // Create file inside /target, verify non-empty rmdir returns -ENOTEMPTY, then empty rmdir returns 0 (not -EBUSY)
        uint64_t th = 0;
        const int c_rc = wstore.create_file("/target/build.o", 0644, O_RDWR | O_CREAT | O_TRUNC, &th);
        if (c_rc == 0) {
            wstore.pwrite_handle(th, "OBJ", 3, 0);
            wstore.release_handle(th);
        }
        st.check("Wave1A scratch /target 创建文件成功", c_rc == 0);
        st.check("Wave1A 非空 scratch /target rmdir 返回 -ENOTEMPTY",
                 wstore.rmdir_path("/target") == -ENOTEMPTY);
        st.check("Wave1A 清空后 scratch /target rmdir 返回 0 (修复 #48 EBUSY)",
                 wstore.unlink_path("/target/build.o") == 0 &&
                 wstore.rmdir_path("/target") == 0);
        uint64_t th2 = 0;
        const int c_rc2 = wstore.create_file("/target/rebuilt.o", 0644, O_RDWR | O_CREAT | O_TRUNC, &th2);
        if (c_rc2 == 0) wstore.release_handle(th2);
        st.check("Wave1A rmdir 后 scratch /target 仍可继续写入", c_rc2 == 0);

        // Dirty file + whiteout -> list_upper_dirty
        uint64_t fh = 0;
        if (wstore.create_file("/dirty.txt", 0644, O_RDWR | O_CREAT | O_TRUNC, &fh) == 0) {
            wstore.pwrite_handle(fh, "dirty-payload-123456", 20, 0);
            wstore.release_handle(fh);
        }
        wstore.unlink_path("/base.txt");
        std::vector<plyfs_fuse::OverlayStore::UpperDirtyEntry> dirty;
        std::size_t total = 0;
        uint64_t total_bytes = 0;
        const int drc = wstore.list_upper_dirty(&dirty, 100, &total, &total_bytes);
        bool saw_file = false, saw_wh = false;
        for (const auto &e : dirty) {
            if (e.path == "dirty.txt" && e.kind == 'F') saw_file = true;
            if (e.path == "base.txt.wh" && e.kind == 'W') saw_wh = true;
        }
        st.check("Wave1A list_upper_dirty 返回脏文件与 whiteout 标记",
                 drc == 0 && saw_file && saw_wh && total >= 2 && total_bytes > 0);

        // Snapshot create + delete_snapshot
        st.check("Wave1A create_snapshot('s_del') 成功",
                 wstore.create_snapshot(w1a_snaps, "s_del") == 0);
        std::vector<std::string> snames;
        st.check("Wave1A delete_snapshot('s_del') 成功并从 list_snapshots 移除",
                 wstore.delete_snapshot(w1a_snaps, "s_del") == 0 &&
                 wstore.list_snapshots(w1a_snaps, &snames) == 0 &&
                 snames.empty() &&
                 wstore.delete_snapshot(w1a_snaps, "s_del") == -ENOENT);
        wstore.close();
    }

    rm_rf_tmp(base);
    std::printf("test_plyfs_fuse_overlay summary: %d/%d passed, %d failed\n",
                st.tests - st.failures, st.tests, st.failures);
    return st.failures == 0 ? 0 : 1;
}
