// SL-4.36：独立监督者进程 G（SupervisorServer）运行时接口。
#pragma once
#include "client_job_registry.h"
#include "lifecycle_gate.h"
#include "supervisor_ipc.h"
#include "view_mutation_coordination.h"
#include <cstdint>
#include <memory>
#include <string>

namespace gitfs {

struct SupervisorConfig {
    std::wstring pipe_name;
    std::wstring host_executable;
    std::wstring runtime_dir;
    uint32_t requester_exit_timeout_ms = 10000;
    uint32_t host_ready_timeout_ms = 15000;
    uint32_t host_exit_timeout_ms = 20000;
    void *shutdown_event = nullptr;
    // FG-N5.1：1 = 传统单槽模式（100% 兼容既有单槽语义）；2..64 = 多槽并发注册表模式
    uint32_t max_slots = 1;
    // FG-N5.1：多槽账本根目录（为空时在测试模式下默认取 <parent(ns.ledger_path)>\slots）
    std::wstring slots_dir;
};

// 独立监督者进程 G：独占持有单槽或受控多槽 LifecycleGate，在本机命名管道上受理来自 R 的受控移交，
// 等 R 真实原 HANDLE 退出后才推进 FinishLocal / 启动或收尾 H(dwarfs-union host-run)。
class SupervisorServer final {
public:
    ~SupervisorServer();
    SupervisorServer(const SupervisorServer &) = delete;
    SupervisorServer &operator=(const SupervisorServer &) = delete;

    // 生产固定入口：仅在 Global\FastGit.Lifecycle.Admission 与 ProgramData\FastGit\lifecycle\ledger 就绪后启用，
    // 否则返回 Unavailable（绝不自动建目录或回退测试目录）。max_slots=1 保持单槽，2..64 启用多槽注册表。
    static GateResult open_production(std::unique_ptr<SupervisorServer> &out,
                                      void *shutdown_event = nullptr,
                                      uint32_t max_slots = 1);

    // 隔离测试入口：仅接受显式非生产命名空间与独立管道名。
    static GateResult open_testing(const GateNamespace &ns, const SupervisorConfig &cfg,
                                   std::unique_ptr<SupervisorServer> &out);

    int run(std::string *err = nullptr);

private:
    struct Impl;
    explicit SupervisorServer(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

} // namespace gitfs
