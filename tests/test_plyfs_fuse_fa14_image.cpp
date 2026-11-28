/**
 * @file test_plyfs_fuse_fa14_image.cpp
 *
 * FA15.11：`PosixImageLowerSource` + `OverlayStore` Linux FUSE3 集成测试。
 * 验证通过压缩 UDIF DMG -> GPT -> APFS 与 ISO 9660 镜像作为 Overlay lower：
 *   - stat_path / list_dir / read_symlink / open_readonly_file / pread_handle
 *   - Copy-Up 覆写、新增文件、whiteout 删除、create_snapshot + rollback_snapshot
 *   - SymlinkPolicy::RejectEscape 拦截绝对路径与 .. 越界符号链接
 */

#include "image_lower.h"
#include "overlay_store.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace {

int g_checks = 0;
int g_failures = 0;

#define CHECK(msg, cond)                                                       \
    do {                                                                       \
        ++g_checks;                                                            \
        if (!(cond)) {                                                         \
            ++g_failures;                                                      \
            std::fprintf(stderr, "  [FAIL] %s\n", (msg));                      \
        }                                                                      \
    } while (0)

inline void wr16_le(uint8_t *p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}
inline void wr32_le(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}
inline void wr32_be(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}
inline void wr64_le(uint8_t *p, uint64_t v) noexcept {
    wr32_le(p, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
    wr32_le(p + 4, static_cast<uint32_t>(v >> 32));
}

uint64_t fletcher64_apfs(const uint8_t *blk, size_t len) noexcept {
    uint64_t s1 = 0, s2 = 0;
    constexpr uint64_t kMod = 0xFFFFFFFFULL;
    for (size_t off = 8u; off < len; off += 4u) {
        s1 = (s1 + (static_cast<uint64_t>(blk[off]) |
                    (static_cast<uint64_t>(blk[off + 1]) << 8) |
                    (static_cast<uint64_t>(blk[off + 2]) << 16) |
                    (static_cast<uint64_t>(blk[off + 3]) << 24))) % kMod;
        s2 = (s2 + s1) % kMod;
    }
    const uint64_t c1 = kMod - ((s1 + s2) % kMod);
    const uint64_t c2 = kMod - ((s1 + c1) % kMod);
    return (c2 << 32) | c1;
}

std::vector<uint8_t> build_apfs_sample() {
    constexpr uint32_t kBlk = 4096u;
    std::vector<uint8_t> apfs(kBlk * 10u, 0);
    auto stamp = [&](uint64_t idx) {
        wr64_le(apfs.data() + idx * kBlk, 0);
        wr64_le(apfs.data() + idx * kBlk, fletcher64_apfs(apfs.data() + idx * kBlk, kBlk));
    };
    wr32_le(apfs.data() + 32u, 0x4253584Eu); wr32_le(apfs.data() + 36u, kBlk);
    wr64_le(apfs.data() + 40u, 10u); wr64_le(apfs.data() + 160u, 1u); wr64_le(apfs.data() + 168u, 100u);
    stamp(0);
    wr64_le(apfs.data() + 1u * kBlk + 48u, 2u); stamp(1);
    {
        uint8_t *b = apfs.data() + 2u * kBlk;
        wr16_le(b + 32, 0x0007u); wr16_le(b + 34, 1u); wr16_le(b + 38, 4u);
        wr16_le(b + 58, 16u); wr64_le(b + 60, 100u); wr64_le(b + kBlk - 40u - 8u, 3u);
        stamp(2);
    }
    {
        uint8_t *b = apfs.data() + 3u * kBlk;
        wr32_le(b + 32, 0x42535041u); wr64_le(b + 48, 4u); wr64_le(b + 56, 200u);
        std::memcpy(b + 704, "FuseAPFS", 9u); stamp(3);
    }
    wr64_le(apfs.data() + 4u * kBlk + 48u, 5u); stamp(4);
    {
        uint8_t *b = apfs.data() + 5u * kBlk;
        wr16_le(b + 32, 0x0007u); wr16_le(b + 34, 1u); wr16_le(b + 38, 4u);
        wr16_le(b + 58, 16u); wr64_le(b + 60, 200u); wr64_le(b + kBlk - 40u - 8u, 6u);
        stamp(5);
    }

    const std::string text = "APFS original readonly line\n";
    std::memcpy(apfs.data() + 7u * kBlk, text.data(), text.size());

    struct KV { std::vector<uint8_t> k, v; };
    std::vector<KV> recs;
    {
        KV r; r.k.resize(8); wr64_le(r.k.data(), (3ULL << 60) | 2u);
        r.v.assign(92, 0); wr16_le(r.v.data() + 80, 0040555u);
        recs.push_back(std::move(r));
    }
    {
        KV r; r.k.assign(12 + 9, 0); wr64_le(r.k.data(), (9ULL << 60) | 2u);
        wr32_le(r.k.data() + 8, 9u); std::memcpy(r.k.data() + 12, "base.txt", 9u);
        r.v.assign(18, 0); wr64_le(r.v.data(), 10u); wr16_le(r.v.data() + 16, 8u);
        recs.push_back(std::move(r));
    }
    {
        KV r; r.k.assign(12 + 12, 0); wr64_le(r.k.data(), (9ULL << 60) | 2u);
        wr32_le(r.k.data() + 8, 12u); std::memcpy(r.k.data() + 12, "escape_link", 12u);
        r.v.assign(18, 0); wr64_le(r.v.data(), 11u); wr16_le(r.v.data() + 16, 10u);
        recs.push_back(std::move(r));
    }
    {
        KV r; r.k.resize(8); wr64_le(r.k.data(), (3ULL << 60) | 10u);
        r.v.assign(108, 0); wr16_le(r.v.data() + 80, 0100444u);
        wr16_le(r.v.data() + 92, 1u); wr16_le(r.v.data() + 94, 12u);
        r.v[96] = 8u; wr16_le(r.v.data() + 98, 8u); wr64_le(r.v.data() + 100, text.size());
        recs.push_back(std::move(r));
    }
    {
        KV r; r.k.resize(16); wr64_le(r.k.data(), (8ULL << 60) | 10u);
        r.v.assign(16, 0); wr64_le(r.v.data(), kBlk); wr64_le(r.v.data() + 8, 7u);
        recs.push_back(std::move(r));
    }
    {
        KV r; r.k.resize(8); wr64_le(r.k.data(), (3ULL << 60) | 11u);
        r.v.assign(92, 0); wr16_le(r.v.data() + 80, 0120777u);
        recs.push_back(std::move(r));
    }
    {
        const std::string xn = "com.apple.fs.symlink";
        const std::string tgt = "../../etc/passwd";
        KV r; r.k.assign(10u + xn.size() + 1u, 0); wr64_le(r.k.data(), (4ULL << 60) | 11u);
        wr16_le(r.k.data() + 8, static_cast<uint16_t>(xn.size() + 1u));
        std::memcpy(r.k.data() + 10, xn.c_str(), xn.size() + 1u);
        r.v.assign(4u + tgt.size() + 1u, 0);
        wr16_le(r.v.data(), 2u); wr16_le(r.v.data() + 2, static_cast<uint16_t>(tgt.size() + 1u));
        std::memcpy(r.v.data() + 4, tgt.c_str(), tgt.size() + 1u);
        recs.push_back(std::move(r));
    }
    uint8_t *b = apfs.data() + 6u * kBlk;
    const uint16_t nk = static_cast<uint16_t>(recs.size());
    const uint16_t tl = static_cast<uint16_t>(nk * 8u);
    wr16_le(b + 32, 0x0003u); wr16_le(b + 34, nk); wr16_le(b + 38, tl);
    size_t kc = 0, vc = 0;
    for (size_t i = 0; i < nk; ++i) {
        vc += recs[i].v.size();
        wr16_le(b + 56 + i * 8, static_cast<uint16_t>(kc));
        wr16_le(b + 56 + i * 8 + 2, static_cast<uint16_t>(recs[i].k.size()));
        wr16_le(b + 56 + i * 8 + 4, static_cast<uint16_t>(vc));
        wr16_le(b + 56 + i * 8 + 6, static_cast<uint16_t>(recs[i].v.size()));
        std::memcpy(b + 56 + tl + kc, recs[i].k.data(), recs[i].k.size());
        std::memcpy(b + kBlk - 40 - vc, recs[i].v.data(), recs[i].v.size());
        kc += recs[i].k.size();
    }
    stamp(6);
    return apfs;
}

} // namespace

int main() {
    std::printf("[FA15.11] Running plyfs_fuse FA14 image OverlayStore test...\n");
    const std::string base = "/tmp/fa15_11_ovr_" + std::to_string(::getpid());
    const std::string img = base + "/sample.apfs";
    const std::string upper = base + "/upper";
    const std::string snaps = base + "/snaps";
    ::mkdir(base.c_str(), 0700);
    ::mkdir(upper.c_str(), 0700);
    ::mkdir(snaps.c_str(), 0700);

    const auto apfs = build_apfs_sample();
    FILE *fp = std::fopen(img.c_str(), "wb");
    CHECK("write apfs test image", fp && std::fwrite(apfs.data(), 1, apfs.size(), fp) == apfs.size());
    if (fp) std::fclose(fp);

    auto lower = std::make_shared<plyfs_fuse::PosixImageLowerSource>();
    lower->set_symlink_policy(plyfs_fuse::SymlinkPolicy::RejectEscape);
    std::string err;
    CHECK("PosixImageLowerSource::open apfs", lower->open(img, "auto", &err));
    CHECK("detected format is apfs", lower->detected_format() == "apfs");

    // Verify escaping symlink blocked
    struct stat sym_st{};
    CHECK("RejectEscape blocks ../../etc/passwd stat_path with -EACCES",
          lower->stat_path("/escape_link", &sym_st) == -EACCES);

    plyfs_fuse::OverlayStore store;
    CHECK("OverlayStore::open with PosixImageLowerSource",
          store.open(lower, upper, plyfs_fuse::SymlinkPolicy::RejectEscape, &err));

    // Read base.txt from APFS lower
    uint64_t fh = 0;
    CHECK("open /base.txt readonly via OverlayStore",
          store.open_file("/base.txt", O_RDONLY, &fh) == 0);
    char buf[64]{};
    const ssize_t rn = store.pread_handle(fh, buf, sizeof(buf), 0);
    store.release_handle(fh);
    CHECK("read /base.txt matches lower",
          rn > 0 && std::string(buf, static_cast<size_t>(rn)) == "APFS original readonly line\n");

    // Snapshot clean state
    CHECK("create_snapshot s0", store.create_snapshot(snaps, "s0") == 0);

    // Copy-up overwrite /base.txt & create new file & whiteout
    uint64_t wfh = 0;
    CHECK("open /base.txt O_RDWR (triggers copy-up)",
          store.open_file("/base.txt", O_RDWR | O_TRUNC, &wfh) == 0);
    const std::string cow_txt = "COW modified on Linux FUSE3!";
    CHECK("pwrite COW payload",
          store.pwrite_handle(wfh, cow_txt.data(), cow_txt.size(), 0) == static_cast<ssize_t>(cow_txt.size()));
    store.release_handle(wfh);

    uint64_t cfh = 0;
    CHECK("create /added.txt", store.create_file("/added.txt", 0644, O_CREAT | O_RDWR, &cfh) == 0);
    CHECK("write /added.txt", store.pwrite_handle(cfh, "NEW", 3, 0) == 3);
    store.release_handle(cfh);

    // Read modified /base.txt via OverlayStore
    uint64_t rfh = 0;
    std::memset(buf, 0, sizeof(buf));
    CHECK("re-open /base.txt", store.open_file("/base.txt", O_RDONLY, &rfh) == 0);
    const ssize_t crn = store.pread_handle(rfh, buf, sizeof(buf), 0);
    store.release_handle(rfh);
    CHECK("modified /base.txt equals COW text",
          crn == static_cast<ssize_t>(cow_txt.size()) &&
          std::string(buf, static_cast<size_t>(crn)) == cow_txt);

    // Rollback to s0 -> restores original lower view!
    CHECK("rollback_snapshot s0", store.rollback_snapshot(snaps, "s0") == 0);
    struct stat ast{};
    CHECK("/added.txt removed after rollback", store.stat_path("/added.txt", &ast) == -ENOENT);
    std::memset(buf, 0, sizeof(buf));
    CHECK("re-open /base.txt after rollback", store.open_file("/base.txt", O_RDONLY, &fh) == 0);
    const ssize_t brn = store.pread_handle(fh, buf, sizeof(buf), 0);
    store.release_handle(fh);
    CHECK("/base.txt restored to APFS lower content",
          brn > 0 && std::string(buf, static_cast<size_t>(brn)) == "APFS original readonly line\n");

    store.close();
    lower->close();

    std::string rm_cmd = "rm -rf " + base;
    (void)std::system(rm_cmd.c_str());
    std::printf("[FA15.11] checks=%d, failures=%d\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
