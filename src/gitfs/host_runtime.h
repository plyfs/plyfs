// SL-4.33：受控挂载宿主运行时；编排 VfsFrontend + ViewMutationConsumer + ProvenSourceBarrier + host_exit 退场协议。
#pragma once
#include "host_exit.h"
#include "view_mutation_barrier.h"
#include "view_mutation_consumer.h"
#include "../backends/git_shared_cache.h"
#include "../vfsbridge/vfsbridge.h"
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace gitfs {

struct ControlledHostConfig {
    std::wstring repo;
    std::wstring data_root;
    std::wstring mount_point;
    // 同时提供 gate_epoch (>0) 与 request_id 时捕获并发布 v2 门绑定身份。
    uint64_t gate_epoch = 0;
    std::string request_id;
    bool overlay_frontend = false;
    bool enable_consumer = true;
    bool use_source_barrier = false;
    bool require_source_barrier = false;
    bool centralized_pointer = false;
    std::string stop_reason = "host-exit-request";
    uint32_t ready_timeout_ms = 20000;
    uint32_t poll_interval_ms = 25;
    uint32_t drain_timeout_ms = 10000;
    void *abort_event = nullptr; // 可选 HANDLE：无有效请求时显式取消，生成失败报告并退出。
    BarrieredViewMutationSource *direct_barrier_source = nullptr; // 仅受控测试或直接拥有 BarrieredSource 时提供。
    CoordinationOptions coordination;
    std::function<int(MountCleanupResult *, std::string *)> cleanup;
    std::function<bool(std::string *)> restore_pointer;
    std::function<void(const HostIdentity &, const CoordinationEndpoint &)> on_ready;
};

struct ControlledHostResult {
    bool mounted = false;
    bool marker_published = false;
    bool request_consumed = false;
    bool report_published = false;
    bool marker_removed = false;
    int exit_code = -1;
    HostIdentity identity;
    CoordinationEndpoint endpoint;
    MutationConsumerStatus consumer_status;
    HostExitReport report;
};

// 严格按 SL-4.29 §5–§6 偏序运行受控宿主：
// 1. mount (+ overlay wait_ready) → 启动可选 ViewMutationConsumer (单参 UnprovenSource 或双参 ProvenSourceBarrier)
// 2. 发布 active.json 并回调 on_ready → 等待 HostRequestGate 或 abort_event
// 3. 停 overlay runner → 先 stop 桥接转发订阅（避免 unmount 关闭 source 时误毒化正常收尾）
// 4. 排空 consumer → consumer.stop() → frontend.unmount() → cleanup → restore_pointer
// 5. 先 publish_host_report 再 remove_host_marker，返回精确退出码（0 仅在全链无错时）。
int run_controlled_mount_host(VfsFrontend &frontend, const ControlledHostConfig &config,
                              ControlledHostResult *out = nullptr, std::string *err = nullptr);

// FG-N4.2c：依据规范化仓库根路径生成唯一 fsmonitor Named Pipe 名称与超轻量 v2 协议 hook 入口。
std::wstring fastgit_fsmonitor_pipe_name(const std::wstring &repo_path);
int fastgit_fsmonitor_hook_main(int argc, wchar_t **argv);

// ==================================================================
// FG-N6 (AS-2)：节点级共享对象缓存存储引擎与同用户命名管道服务端
// ==================================================================

struct SharedObjectCacheConfig {
    std::wstring cache_dir;             // 为空则解析 UNIONFS_CACHE_DIR\git 或 LocalAppData\unionfs-win\cache\git
    std::wstring pipe_name;             // 为空则使用当前用户 SID 派生 pipe 名
    uint64_t budget_bytes = 0;          // 全局配额（0 表示读取环境变量或默认 512MB；若显式设无限则配 has_explicit_budget）
    bool has_explicit_budget = false;   // true 且 budget_bytes==0 → 无上限
    uint64_t per_repo_budget_bytes = 0; // 单仓分摊配额（0 = 不单独限或按全局配额 50%）
    void *shutdown_event = nullptr;     // 可选 HANDLE，外部请求退出
    bool verify_sha_on_get = true;      // 读盘时核验 Git blob SHA-1（A-4 防篡改）
};

/// 解析默认共享 git 对象缓存根目录（遵守 unified-cache.md：<统一缓存根>\git）。
bool fgoc_resolve_default_cache_dir(std::wstring *out, std::string *err = nullptr);

/// 磁盘存储层与配额/LRU/校验/清理引擎（可无 IPC 独立单测）。
class SharedObjectCacheStore {
public:
    static std::unique_ptr<SharedObjectCacheStore> open(const SharedObjectCacheConfig &cfg,
                                                        std::string *err = nullptr);
    ~SharedObjectCacheStore();

    FgocStatus get(const std::string &repo_key, const std::string &sha,
                   std::vector<uint8_t> *out);
    FgocStatus put(const std::string &repo_key, const std::string &sha,
                   const uint8_t *data, size_t len);
    FgocStatReply stat(const std::string &repo_key) const;
    uint32_t sweep_stale_partitions(uint64_t max_age_sec);
    bool save_usage_json() const;

    const std::wstring &cache_root() const { return cache_root_; }
    const std::wstring &objects_root() const { return objects_root_; }
    uint64_t budget_bytes() const { return budget_bytes_; }
    void set_inject_enospc(bool v);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    std::wstring cache_root_;
    std::wstring objects_root_;
    uint64_t budget_bytes_ = 0;

    SharedObjectCacheStore() = default;
    friend struct SharedObjectCacheStoreAccess;
};

/// FG-N6 同用户 Named Pipe 守护进程服务主循环。
class SharedObjectCacheServer {
public:
    static int run(const SharedObjectCacheConfig &cfg, std::string *err = nullptr);
};

} // namespace gitfs
