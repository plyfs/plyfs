/**
 * @file test_overlay_meta_cache.cpp
 *
 * 共享 OverlayMetaCache 与缓存配置解析回归测试：
 *   1. normalize_key 大小写与斜杠归一；
 *   2. capacity 淘汰与 put_dir_entries 批量预填充（含 alloc_size 对齐与 . / .. 过滤）；
 *   3. invalidate_tree 子树前缀失效（不误伤兄弟前缀）；
 *   4. cached_lookup 在读写模式（仅缓存 Lower）与只读模式（含负查找缓存）下的表现；
 *   5. trim_idle_ms 与 read_overlay_env_u64 / load_overlay_backend_cache_hints 边界校验；
 *   6. 多线程高并发 put / get / put_dir_entries / invalidate_tree / trim_idle_ms 竞态验证。
 */

#include "frontends/common/overlay_meta_cache.h"
#include "unionfs/overlay_filters.h"
#include "unionfs/overlayfs.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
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

class MockBackend final : public Backend {
public:
    explicit MockBackend(std::wstring id, bool readonly_flag = false)
        : id_(std::move(id)), readonly_(readonly_flag) {}

    void add_entry(const std::wstring &rel, const FileStat &st) {
        std::lock_guard<std::mutex> lk(mu_);
        entries_[OverlayMetaCache::normalize_key(rel)] = st;
    }

    int stat(const std::wstring &rel, FileStat *out) override {
        stat_calls_.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lk(mu_);
        auto it = entries_.find(OverlayMetaCache::normalize_key(rel));
        if (it == entries_.end()) return ENOENT;
        if (out) *out = it->second;
        return 0;
    }

    int open(const std::wstring &, FileHandle *, bool) override { return ENOTSUP; }
    int create(const std::wstring &, uint32_t, FileHandle *) override { return EROFS; }
    int read(FileHandle, void *, size_t, uint64_t, size_t *) override { return ENOTSUP; }
    int write(FileHandle, const void *, size_t, uint64_t, size_t *) override { return EROFS; }
    int close(FileHandle) override { return 0; }
    int readdir(const std::wstring &, std::vector<DirEntry> *) override { return 0; }
    int mkdir(const std::wstring &) override { return EROFS; }
    int unlink(const std::wstring &) override { return EROFS; }
    int rmdir(const std::wstring &) override { return EROFS; }
    int rename(const std::wstring &, const std::wstring &) override { return EROFS; }

    std::wstring base_path() const override { return id_; }
    bool is_readonly() const override { return readonly_; }

    int create_sparse(const std::wstring &, uint64_t, uint32_t, FileHandle *) override { return EROFS; }
    int query_block(const std::wstring &, uint64_t, bool *) override { return ENOENT; }
    int mark_block(const std::wstring &, uint64_t) override { return EROFS; }
    int snapshot(const std::wstring &, const std::wstring &) override { return EROFS; }
    int rollback(const std::wstring &, const std::wstring &) override { return EROFS; }

    uint64_t stat_calls() const {
        return stat_calls_.load(std::memory_order_relaxed);
    }

private:
    std::wstring id_;
    bool readonly_ = false;
    mutable std::mutex mu_;
    std::unordered_map<std::wstring, FileStat> entries_;
    std::atomic<uint64_t> stat_calls_{0};
};

} // namespace

int main() {
    TestState st;

    // 1. normalize_key & capacity eviction
    {
        st.check("normalize_key 统一大小写、斜杠与首尾分隔符",
                 OverlayMetaCache::normalize_key(L"\\Dir/Sub//File.TXT/") == L"dir\\sub\\\\file.txt" &&
                     OverlayMetaCache::normalize_key(L"/") == L"");

        OverlayMetaCache cache(2);
        OverlayCachedMeta m1;
        m1.layer = Layer::Lower;
        m1.lower_index = 0;
        m1.stat.file_size = 111;
        cache.put(L"Dir/One.txt", m1);

        OverlayCachedMeta m2 = m1;
        m2.stat.file_size = 222;
        cache.put(L"dir/two.txt", m2);

        OverlayCachedMeta m3 = m1;
        m3.stat.file_size = 333;
        cache.put(L"dir/three.txt", m3);

        OverlayCachedMeta out;
        st.check("capacity=2 淘汰最久未用的 One.txt，大小写不敏感命中 Two/Three",
                 !cache.get(L"dir\\one.txt", &out) &&
                     cache.get(L"DIR\\TWO.TXT", &out) && out.stat.file_size == 222 &&
                     cache.get(L"dir/THREE.txt", &out) && out.stat.file_size == 333);
    }

    // 2. put_dir_entries & invalidate_tree prefix boundary
    {
        OverlayMetaCache cache(64);
        std::vector<DirEntry> entries;
        DirEntry dot{};
        dot.name = L".";
        dot.attributes = FILE_ATTRIBUTE_DIRECTORY;
        entries.push_back(dot);

        DirEntry dotdot{};
        dotdot.name = L"..";
        dotdot.attributes = FILE_ATTRIBUTE_DIRECTORY;
        entries.push_back(dotdot);

        DirEntry f1{};
        f1.name = L"Alpha.CPP";
        f1.attributes = FILE_ATTRIBUTE_ARCHIVE;
        f1.file_size = 5000;
        entries.push_back(f1);

        DirEntry dsub{};
        dsub.name = L"SubDir";
        dsub.attributes = FILE_ATTRIBUTE_DIRECTORY;
        entries.push_back(dsub);

        cache.put_dir_entries(L"src", entries, 0);

        OverlayCachedMeta out;
        st.check("put_dir_entries 忽略 . / .. 并填充 canonical_name 与 4KB alloc_size",
                 cache.size() == 2 &&
                     !cache.get(L"src/.", &out) &&
                     !cache.get(L"src/..", &out) &&
                     cache.get(L"SRC/alpha.cpp", &out) &&
                     out.canonical_name == L"Alpha.CPP" &&
                     out.stat.alloc_size == 8192);

        OverlayCachedMeta extra;
        extra.layer = Layer::Lower;
        extra.lower_index = 0;
        extra.stat.file_size = 7;
        cache.put(L"src/SubDir/deep/leaf.txt", extra);
        cache.put(L"src/SubDir2/keep.txt", extra);

        const size_t removed = cache.invalidate_tree(L"SRC\\subdir");
        st.check("invalidate_tree 精准移除 SubDir 及后代且不误伤 SubDir2 与 alpha.cpp",
                 removed == 2 &&
                     !cache.get(L"src/SubDir", &out) &&
                     !cache.get(L"src/SubDir/deep/leaf.txt", &out) &&
                     cache.get(L"src/SubDir2/keep.txt", &out) &&
                     cache.get(L"src/alpha.cpp", &out));
    }

    // 3. cached_lookup (RW vs RO negative cache) & trim_idle_ms
    {
        auto upper = std::make_unique<MockBackend>(L"upper", false);
        auto lower0_ptr = std::make_unique<MockBackend>(L"lower0", true);
        MockBackend *lower0 = lower0_ptr.get();
        FileStat lower_file{};
        lower_file.attributes = FILE_ATTRIBUTE_ARCHIVE;
        lower_file.file_size = 4096;
        lower0->add_entry(L"pkg/data.bin", lower_file);

        std::vector<std::unique_ptr<Backend>> lowers;
        lowers.push_back(std::move(lower0_ptr));
        OverlayFs ovl(std::move(upper), std::move(lowers));

        // RW mode: Lower hit cached, NotFound NOT cached
        OverlayMetaCache rw_cache(64);
        int li = -1;
        auto r1 = rw_cache.cached_lookup(&ovl, false, L"pkg/data.bin", &li);
        const uint64_t calls_after_first_hit = lower0->stat_calls();
        auto r2 = rw_cache.cached_lookup(&ovl, false, L"PKG\\DATA.BIN", &li);
        st.check("RW 模式 Lower 查找命中 OverlayMetaCache（二次零后端 stat）",
                 r1.layer == Layer::Lower && r2.layer == Layer::Lower && li == 0 &&
                     r2.stat.file_size == 4096 &&
                     lower0->stat_calls() == calls_after_first_hit);

        auto m1 = rw_cache.cached_lookup(&ovl, false, L"pkg/missing.txt", &li);
        const uint64_t calls_after_miss1 = lower0->stat_calls();
        auto m2 = rw_cache.cached_lookup(&ovl, false, L"pkg/missing.txt", &li);
        st.check("RW 模式不负缓存 NotFound",
                 m1.layer == Layer::NotFound && m2.layer == Layer::NotFound &&
                     lower0->stat_calls() > calls_after_miss1);

        // RO mode: NotFound IS negative-cached
        OverlayMetaCache ro_cache(64);
        auto rm1 = ro_cache.cached_lookup(&ovl, true, L"pkg/missing.txt", &li);
        const uint64_t ro_calls1 = lower0->stat_calls();
        auto rm2 = ro_cache.cached_lookup(&ovl, true, L"pkg/missing.txt", &li);
        st.check("RO 模式开启负查找缓存（二次零后端 stat）",
                 rm1.layer == Layer::NotFound && rm2.layer == Layer::NotFound &&
                     lower0->stat_calls() == ro_calls1);

        std::this_thread::sleep_for(std::chrono::milliseconds(40));
        const size_t idle_evicted = ro_cache.trim_idle_ms(20);
        st.check("trim_idle_ms 到期清理负缓存条目",
                 idle_evicted == 1 && ro_cache.size() == 0);
    }

    // 4. Env hints clamping
    {
        SetEnvironmentVariableW(L"PLYFS_DWARFS_WINFSP_DATA_CACHE_MB", L"99999");
        SetEnvironmentVariableW(L"PLYFS_CACHE_IDLE_TTL_SEC", L"invalid_val");
        const auto hints = load_overlay_backend_cache_hints(256, 180ULL);
        SetEnvironmentVariableW(L"PLYFS_DWARFS_WINFSP_DATA_CACHE_MB", L"99999999999999999999999");
        const uint64_t overflow_chk = read_overlay_env_u64(L"PLYFS_DWARFS_WINFSP_DATA_CACHE_MB", 123ULL, 2048ULL);
        SetEnvironmentVariableW(L"PLYFS_DWARFS_WINFSP_DATA_CACHE_MB", nullptr);
        SetEnvironmentVariableW(L"PLYFS_CACHE_IDLE_TTL_SEC", nullptr);
        st.check("load_overlay_backend_cache_hints 钳位/非法回退/溢出保护正常",
                 hints.data_cache_mb == 2048 && hints.idle_ttl_sec == 180 &&
                     overflow_chk == 123);
    }

    // 5. Multi-threaded concurrency storm on OverlayMetaCache
    {
        OverlayMetaCache mt_cache(128);
        std::atomic<bool> stop{false};
        std::atomic<int> err{0};
        std::vector<std::thread> workers;
        for (int t = 0; t < 8; ++t) {
            workers.emplace_back([&, t]() {
                OverlayCachedMeta m;
                m.layer = Layer::Lower;
                m.lower_index = 0;
                for (int i = 0; i < 400; ++i) {
                    const std::wstring key =
                        L"tree" + std::to_wstring(t % 3) + L"\\f" + std::to_wstring(i % 60);
                    m.stat.file_size = static_cast<uint64_t>(i);
                    mt_cache.put(key, m);
                    OverlayCachedMeta out;
                    mt_cache.get(key, &out);
                    if (i % 50 == 0) {
                        mt_cache.invalidate_tree(L"tree" + std::to_wstring(t % 3));
                    }
                    if (i % 90 == 0) {
                        mt_cache.trim_idle_ms(10);
                    }
                }
                if (mt_cache.size() > 128) {
                    err.fetch_add(1, std::memory_order_relaxed);
                }
            });
        }
        for (auto &th : workers) th.join();
        (void)stop;
        st.check("8 线程并发 put/get/invalidate_tree/trim_idle_ms 容量与安全不变量",
                 err.load() == 0 && mt_cache.size() <= 128);
    }

    // 6. OverlayFs empty-RO-upper fast path & LookupResult::lower_index single-stat guarantee
    {
        auto ro_upper = std::make_unique<MockBackend>(L"ro-empty-upper", /*readonly_flag=*/true);
        auto *upper_ptr = ro_upper.get();
        auto lower0 = std::make_unique<MockBackend>(L"lower0", /*readonly_flag=*/true);
        auto lower1 = std::make_unique<MockBackend>(L"lower1", /*readonly_flag=*/true);
        auto *l0_ptr = lower0.get();
        auto *l1_ptr = lower1.get();

        FileStat f0{};
        f0.file_size = 111;
        f0.attributes = FILE_ATTRIBUTE_NORMAL;
        l0_ptr->add_entry(L"base_only.dat", f0);
        l0_ptr->add_entry(L"shadowed.dat", f0);

        FileStat f1{};
        f1.file_size = 222;
        f1.attributes = FILE_ATTRIBUTE_NORMAL;
        l1_ptr->add_entry(L"shadowed.dat", f1);

        std::vector<std::unique_ptr<Backend>> lowers;
        lowers.push_back(std::move(lower0));
        lowers.push_back(std::move(lower1));
        OverlayFs ovl(std::move(ro_upper), std::move(lowers));

        const uint64_t upper_after_ctor = upper_ptr->stat_calls();
        st.check("空只读 upper 构造后启用 empty_ro_upper 快路径", ovl.has_empty_readonly_upper());

        OverlayMetaCache mc(64);
        int li = -1;
        LookupResult r1 = mc.cached_lookup(&ovl, /*read_only=*/true, L"shadowed.dat", &li);
        st.check("多 lower 顶层命中仅触发 1 次 lower1 stat、0 次 upper/lower0 stat",
                 r1.layer == Layer::Lower && r1.lower_index == 1 && li == 1 &&
                     r1.stat.file_size == 222 &&
                     upper_ptr->stat_calls() == upper_after_ctor &&
                     l1_ptr->stat_calls() == 1 && l0_ptr->stat_calls() == 0);

        int li0 = -1;
        LookupResult r0 = mc.cached_lookup(&ovl, /*read_only=*/true, L"base_only.dat", &li0);
        st.check("底层命中返回 lower_index==0 且每层最多 1 次 stat（无二次 stat）",
                 r0.layer == Layer::Lower && r0.lower_index == 0 && li0 == 0 &&
                     r0.stat.file_size == 111 &&
                     upper_ptr->stat_calls() == upper_after_ctor &&
                     l1_ptr->stat_calls() == 2 && l0_ptr->stat_calls() == 1);
    }

    // 7. Composite SubmountBackend + ExcludePrefixBackend + OverlayFs
    {
        auto upper = std::make_unique<MockBackend>(L"rw-upper", /*readonly_flag=*/false);
        auto base = std::make_unique<MockBackend>(L"base-repo", /*readonly_flag=*/true);
        auto nm_env = std::make_unique<MockBackend>(L"nm-env", /*readonly_flag=*/true);
        auto nested_env = std::make_unique<MockBackend>(L"nested-env", /*readonly_flag=*/true);

        FileStat dir_st{};
        dir_st.is_directory = true;
        dir_st.attributes = FILE_ATTRIBUTE_DIRECTORY;
        FileStat base_file{};
        base_file.file_size = 42;
        base_file.attributes = FILE_ATTRIBUTE_NORMAL;
        FileStat stale_nm{};
        stale_nm.file_size = 999;
        stale_nm.attributes = FILE_ATTRIBUTE_NORMAL;
        FileStat fresh_nm{};
        fresh_nm.file_size = 777;
        fresh_nm.attributes = FILE_ATTRIBUTE_NORMAL;
        FileStat nested_pkg{};
        nested_pkg.file_size = 555;
        nested_pkg.attributes = FILE_ATTRIBUTE_NORMAL;

        base->add_entry(L"src\\main.ts", base_file);
        base->add_entry(L"node_modules", dir_st);
        base->add_entry(L"node_modules\\stale.js", stale_nm);

        nm_env->add_entry(L"", dir_st);
        nm_env->add_entry(L"vite", dir_st);
        nm_env->add_entry(L"vite\\index.js", fresh_nm);

        nested_env->add_entry(L"", dir_st);
        nested_env->add_entry(L"pkg.json", nested_pkg);

        std::vector<std::unique_ptr<Backend>> lowers;
        lowers.push_back(make_exclude_prefix_backend(
            std::move(base), {L"node_modules", L"apps\\web\\node_modules"}));
        lowers.push_back(make_submount_backend(std::move(nm_env), L"node_modules"));
        lowers.push_back(make_submount_backend(std::move(nested_env), L"apps\\web\\node_modules"));

        OverlayFs ovl(std::move(upper), std::move(lowers));

        // Base repo file still visible
        LookupResult r_src = ovl.lookup(L"src\\main.ts");
        st.check("复合子挂载保留主仓文件 src\\main.ts",
                 r_src.layer == Layer::Lower && r_src.stat.file_size == 42);

        // Stale base node_modules file is completely shadowed (opaque)
        LookupResult r_stale = ovl.lookup(L"node_modules\\stale.js");
        st.check("复合子挂载完全遮蔽主仓旧 node_modules\\stale.js",
                 r_stale.layer == Layer::NotFound);

        // Submount file resolved via node_modules prefix
        LookupResult r_vite = ovl.lookup(L"node_modules\\vite\\index.js");
        st.check("复合子挂载命中 node_modules\\vite\\index.js",
                 r_vite.layer == Layer::Lower && r_vite.stat.file_size == 777);

        // Nested submount synthesizes intermediate ancestor directories (apps, apps\web)
        LookupResult r_apps = ovl.lookup(L"apps");
        LookupResult r_web = ovl.lookup(L"apps\\web");
        LookupResult r_nested = ovl.lookup(L"apps\\web\\node_modules\\pkg.json");
        st.check("嵌套复合子挂载自动合成祖先目录并命中 apps\\web\\node_modules\\pkg.json",
                 r_apps.layer == Layer::Lower && r_apps.stat.is_directory &&
                     r_web.layer == Layer::Lower && r_web.stat.is_directory &&
                     r_nested.layer == Layer::Lower && r_nested.stat.file_size == 555);
    }

    std::printf("test_overlay_meta_cache: %d checks, %d failures\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
