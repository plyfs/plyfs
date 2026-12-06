/**
 * @file test_fa14_05.cpp
 *
 * FA14.05 回归测试：
 *   1. CachedPosixFsOps 三层只读 LRU 缓存（stat / open handle / data）命中、未命中与 LRU 淘汰；
 *   2. 可写 PosixFsOps 旁路透传（不缓存、不保留句柄）；
 *   3. SectionBlockImagePort 只读内存映射与越界/写拒绝；
 *   4. SectionBlockImagePort + Ext2Fs(只读) + CachedPosixFsOps + PosixBackendAdapter 端到端闭环与并发读。
 */

#include "backends/common/block_image_port.h"
#include "backends/ext2/ext2_fs.h"
#include "vfsbridge/cached_posix_fs_ops.h"
#include "vfsbridge/posix_backend_adapter.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace {

struct TestState {
    int checks = 0;
    int failures = 0;

    void check(const char *name, bool ok) {
        ++checks;
        if (!ok) {
            ++failures;
            std::printf("[FAIL] %s\n", name);
        } else {
            std::printf("[PASS] %s\n", name);
        }
        std::fflush(stdout);
    }
};

} // namespace

int main() {
    TestState st;
    wchar_t tmp_dir[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp_dir);
    const std::wstring img_path = std::wstring(tmp_dir) + L"fastfs_fa14_05_" +
                                  std::to_wstring(GetCurrentProcessId()) + L".ext2.img";
    DeleteFileW(img_path.c_str());

    const uint64_t img_size = 4ull * 1024ull * 1024ull;
    std::string fmt_err;
    st.check("格式化 4 MiB ext2 镜像",
             ext2_backend::Ext2Fs::format_image(img_path, img_size, "FA14_05", &fmt_err));

    // 1. 先用可写模式写入测试文件，并验证可写模式旁路 CachedPosixFsOps
    const std::string payload_a(8192, 'A');
    const std::string payload_b(8192, 'B');
    const std::string payload_c(8192, 'C');
    std::string payload_big(32768, '\0');
    for (size_t i = 0; i < payload_big.size(); ++i) {
        payload_big[i] = static_cast<char>('0' + ((i / 256 + i) % 74));
    }
    {
        auto port = std::make_unique<unionfs_backends::FileBlockImagePort>(img_path, false);
        auto fs = std::make_unique<ext2_backend::Ext2Fs>(std::move(port));
        auto cached_rw = std::make_unique<plyfs::CachedPosixFsOps>(std::move(fs));
        st.check("可写后端 is_readonly()==false", !cached_rw->is_readonly());

        void *fh = nullptr;
        st.check("可写模式 create a.bin", cached_rw->create("a.bin", 0644, &fh) == 0);
        size_t bw = 0;
        cached_rw->write(fh, payload_a.data(), payload_a.size(), 0, &bw);
        cached_rw->close(fh);

        st.check("可写模式 create b.bin / c.bin / big.bin",
                 cached_rw->create("b.bin", 0644, &fh) == 0 &&
                     cached_rw->write(fh, payload_b.data(), payload_b.size(), 0, &bw) == 0 &&
                     cached_rw->close(fh) == 0 &&
                     cached_rw->create("c.bin", 0644, &fh) == 0 &&
                     cached_rw->write(fh, payload_c.data(), payload_c.size(), 0, &bw) == 0 &&
                     cached_rw->close(fh) == 0 &&
                     cached_rw->create("big.bin", 0644, &fh) == 0 &&
                     cached_rw->write(fh, payload_big.data(), payload_big.size(), 0, &bw) == 0 &&
                     cached_rw->close(fh) == 0);

        plyfs::PosixStat pst{};
        cached_rw->stat("a.bin", &pst);
        cached_rw->stat("a.bin", &pst);
        const auto cs = cached_rw->cache_stats();
        st.check("可写模式旁路缓存（meta_hits==0, meta_misses==0）",
                 cs.meta_hits == 0 && cs.meta_misses == 0);
    }

    // 2. 创建只读 Windows Section 句柄并测试 SectionBlockImagePort + CachedPosixFsOps
    HANDLE hFile = CreateFileW(img_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    st.check("以只读打开宿主镜像文件", hFile != INVALID_HANDLE_VALUE);
    HANDLE hSec = CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
    st.check("CreateFileMappingW(PAGE_READONLY) 成功", hSec != nullptr);

    {
        // 负向校验：pwrite 拒绝、越界 pread 拒绝
        unionfs_backends::SectionBlockImagePort sec_check(hSec, img_size, "sec-check");
        st.check("SectionBlockImagePort is_open && is_readonly",
                 sec_check.is_open() && sec_check.is_readonly() && sec_check.size() == img_size);
        uint8_t dummy[16] = {};
        st.check("SectionBlockImagePort pwrite 明确拒绝", !sec_check.pwrite(dummy, 4, 0));
        st.check("SectionBlockImagePort 越界 pread 明确拒绝",
                 !sec_check.pread(dummy, 16, img_size - 8));
    }

    {
        auto sec_port = std::make_unique<unionfs_backends::SectionBlockImagePort>(
            hSec, img_size, "fa14-05-section");
        auto fs = std::make_unique<ext2_backend::Ext2Fs>(std::move(sec_port));

        plyfs::PosixCacheConfig cfg;
        cfg.meta_capacity = 2;
        cfg.handle_capacity = 2;
        cfg.data_max_bytes = 16384; // 仅容纳 2 个 8KB 文件，触发第 3 个淘汰
        cfg.data_max_per_file = 16384;

        auto cached_ro = std::make_unique<plyfs::CachedPosixFsOps>(std::move(fs), cfg);
        plyfs::PosixBackendAdapter adapter(std::move(cached_ro));
        auto *c_ptr = static_cast<plyfs::CachedPosixFsOps *>(adapter.ops());

        st.check("Section + CachedPosixFsOps is_readonly()==true", adapter.is_readonly());

        // stat 命中验证
        FileStat fst{};
        st.check("首次 stat a.bin 成功", adapter.stat(L"a.bin", &fst) == 0 && fst.file_size == 8192);
        st.check("二次 stat a.bin 命中缓存", adapter.stat(L"a.bin", &fst) == 0);
        auto cs = c_ptr->cache_stats();
        st.check("meta_misses==1 && meta_hits==1", cs.meta_misses == 1 && cs.meta_hits == 1);

        // open + read 命中验证
        FileHandle fh1 = nullptr;
        st.check("首次 open/read a.bin", adapter.open(L"a.bin", &fh1, false) == 0);
        std::string rb1(8192, '\0');
        size_t br = 0;
        st.check("read a.bin 内容正确",
                 adapter.read(fh1, rb1.data(), rb1.size(), 0, &br) == 0 &&
                     br == 8192 && rb1 == payload_a);
        adapter.close(fh1);

        FileHandle fh2 = nullptr;
        st.check("二次 open/read a.bin 命中 handle 与 data 缓存",
                 adapter.open(L"a.bin", &fh2, false) == 0);
        std::string rb2(8192, '\0');
        st.check("二次 read a.bin 一致",
                 adapter.read(fh2, rb2.data(), rb2.size(), 0, &br) == 0 && rb2 == payload_a);
        adapter.close(fh2);

        cs = c_ptr->cache_stats();
        st.check("handle_hits >= 1 && data_hits >= 1",
                 cs.handle_hits >= 1 && cs.data_hits >= 1);

        // 读入 b.bin 和 c.bin 触发 16KB data_max_bytes LRU 淘汰（总字节 <= 16384）
        auto read_file_via_adapter = [&](const std::wstring &name, const std::string &expected) {
            FileHandle h = nullptr;
            if (adapter.open(name, &h, false) != 0) return false;
            std::string got(expected.size(), '\0');
            size_t r = 0;
            const int rc = adapter.read(h, got.data(), got.size(), 0, &r);
            adapter.close(h);
            return rc == 0 && r == expected.size() && got == expected;
        };
        st.check("读 b.bin 与 c.bin 触发 data LRU 淘汰",
                 read_file_via_adapter(L"b.bin", payload_b) &&
                     read_file_via_adapter(L"c.bin", payload_c));
        cs = c_ptr->cache_stats();
        st.check("cached_data_bytes <= 16384", cs.cached_data_bytes <= 16384);

        // 4 线程并发通过 Section + CachedPosixFsOps 读取
        std::atomic<int> mt_err{0};
        std::vector<std::thread> threads;
        for (int t = 0; t < 4; ++t) {
            threads.emplace_back([&]() {
                for (int r = 0; r < 10; ++r) {
                    if (!read_file_via_adapter(L"a.bin", payload_a) ||
                        !read_file_via_adapter(L"b.bin", payload_b) ||
                        !read_file_via_adapter(L"c.bin", payload_c)) {
                        ++mt_err;
                    }
                }
            });
        }
        for (auto &th : threads) th.join();
        st.check("Section + CachedPosixFsOps 4 线程并发读全数一致", mt_err.load() == 0);

        // 写拒绝
        FileHandle dummy_fh = nullptr;
        st.check("Section 只读视图拒绝 create (EROFS)",
                 adapter.create(L"nope.bin", FILE_ATTRIBUTE_ARCHIVE, &dummy_fh) == EROFS);

        // configure_cache(prefer_zero_data_cache) 与 trim_idle_ms(0) 边界校验
        BackendCacheHints zero_hints;
        zero_hints.prefer_zero_data_cache = true;
        c_ptr->configure_cache(zero_hints);
        auto cs_zero = c_ptr->cache_stats();
        st.check("configure_cache(prefer_zero_data_cache) 清空 data cache 且可读一致",
                 cs_zero.cached_data_bytes == 0 && cs_zero.data_entries == 0 &&
                     read_file_via_adapter(L"a.bin", payload_a));
        st.check("zero data cache 下不再增长 cached_data_bytes",
                 c_ptr->cache_stats().cached_data_bytes == 0);

        const size_t trimmed = c_ptr->trim_idle_ms(0);
        const auto cs_after = c_ptr->cache_stats();
        st.check("trim_idle_ms(0) 彻底清理 meta/handle/data",
                 trimmed >= 1 && cs_after.meta_entries == 0 &&
                     cs_after.handle_entries == 0 && cs_after.data_entries == 0);
    }

    // 3. 大文件分块 LRU 缓存验证（文件大小 > data_max_per_file 且 > whole_file_preload_max）
    {
        auto sec_port = std::make_unique<unionfs_backends::SectionBlockImagePort>(
            hSec, img_size, "fa14-05-chunked");
        auto fs = std::make_unique<ext2_backend::Ext2Fs>(std::move(sec_port));

        plyfs::PosixCacheConfig cfg;
        cfg.meta_capacity = 16;
        cfg.handle_capacity = 8;
        cfg.data_max_bytes = 12288;         // 最多缓存 3 个 4 KiB chunk
        cfg.data_max_per_file = 16384;      // big.bin (32 KiB) 超过单文件阈值，必须走分块缓存
        cfg.whole_file_preload_max = 8192;
        cfg.chunk_size = 4096;

        plyfs::CachedPosixFsOps chunked(std::move(fs), cfg);
        void *fh = nullptr;
        st.check("分块缓存模式 open big.bin 成功", chunked.open("big.bin", false, &fh) == 0 && fh != nullptr);

        // 首次只读 512 字节 -> 仅填充 1 个 4 KiB chunk（不整文件读 32 KiB）
        std::string head(512, '\0');
        size_t br = 0;
        st.check("大文件首次 512B 读内容一致且仅缓存 1 个 4KiB chunk",
                 chunked.read(fh, head.data(), head.size(), 0, &br) == 0 &&
                     br == 512 && head == payload_big.substr(0, 512) &&
                     chunked.cache_stats().cached_data_bytes == 4096 &&
                     chunked.cache_stats().data_misses == 1);

        // 同一 chunk 内继续顺序读 7 次 512B -> 全部命中缓存，0 新增 miss
        bool same_chunk_ok = true;
        for (int i = 1; i < 8; ++i) {
            std::string slice(512, '\0');
            size_t n = 0;
            const uint64_t off = static_cast<uint64_t>(i) * 512ULL;
            if (chunked.read(fh, slice.data(), slice.size(), off, &n) != 0 ||
                n != 512 || slice != payload_big.substr(static_cast<size_t>(off), 512)) {
                same_chunk_ok = false;
                break;
            }
        }
        auto cs_hit = chunked.cache_stats();
        st.check("同 chunk 后续 7 次小读全部命中缓存 (0 新增 miss)",
                 same_chunk_ok && cs_hit.data_hits == 7 && cs_hit.data_misses == 1);

        // 跨 chunk 边界读（offset=3840, len=1024 -> chunk 0 命中 + chunk 1 填充）
        std::string cross(1024, '\0');
        size_t cross_n = 0;
        st.check("跨 chunk 边界读 1024B 字节精确一致",
                 chunked.read(fh, cross.data(), cross.size(), 3840, &cross_n) == 0 &&
                     cross_n == 1024 && cross == payload_big.substr(3840, 1024));
        auto cs_cross = chunked.cache_stats();
        st.check("跨边界读触发 1 次 hit + 1 次 miss 且缓存 8KiB",
                 cs_cross.data_hits == 8 && cs_cross.data_misses == 2 &&
                     cs_cross.cached_data_bytes == 8192);

        // 读取后续 3 个 chunk 触发 12KiB 上限 LRU 淘汰
        bool evict_ok = true;
        for (uint64_t off : {8192ULL, 12288ULL, 16384ULL}) {
            std::string blk(512, '\0');
            size_t n = 0;
            if (chunked.read(fh, blk.data(), blk.size(), off, &n) != 0 ||
                n != 512 || blk != payload_big.substr(static_cast<size_t>(off), 512)) {
                evict_ok = false;
            }
        }
        auto cs_evict = chunked.cache_stats();
        st.check("大文件分块缓存严格遵守 data_max_bytes (<=12288)",
                 evict_ok && cs_evict.cached_data_bytes <= 12288 && cs_evict.data_entries <= 3);

        chunked.close(fh);
    }

    if (hSec) CloseHandle(hSec);
    if (hFile != INVALID_HANDLE_VALUE) CloseHandle(hFile);
    DeleteFileW(img_path.c_str());

    std::printf("test_fa14_05: %d checks, %d failures\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
