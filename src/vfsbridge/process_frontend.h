/**
 * @file process_frontend.h
 *
 * 正交进程前端接口。InjectFrontend 实现此接口，与一个挂载 VfsFrontend 组合，
 * 不参与 FrontendType::Auto 的互斥选择。
 */

#pragma once

#include "view_source.h"
#include <cerrno>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

enum class ProcessFrontendPolicy : uint32_t {
    Off,
    Auto,
    Required,
};

enum class ProcessDiagnosticsMode : uint32_t {
    Off = 0,
    Counters = 1,
    SampledTiming = 2,
};

/// 内容 broker 的落盘耐久度。默认值必须保持既有 durable 行为；volatile
/// 只允许由上层显式选择，并且仍返回真实、完整、只读的 session 文件。
enum class MaterializationDurability : uint8_t {
    DurablePersistent = 0,
    VolatileSession = 1,
};

struct ProcessDiagnosticsSnapshot {
    std::string producer;
    uint32_t schema_version = 0;
    std::vector<uint8_t> payload;
    bool complete = false;
    std::string incomplete_reason;
};

struct ProcessFrontendConfig {
    std::wstring root_path;
    ProcessFrontendPolicy policy = ProcessFrontendPolicy::Auto;
    uint64_t small_file_limit = 1024 * 1024;
    // 注入内容缓存预算：max_total_bytes/max_file_count 为 0 表示无限；
    // min_free_space 为 0 表示不启用剩余空间保留检查。
    uint64_t max_total_bytes = 0;
    uint64_t max_file_count = 0;
    uint64_t min_free_space = 0;
    MaterializationDurability materialization_durability =
        MaterializationDurability::DurablePersistent;
    uint32_t broker_timeout_ms = 50;
    bool propagate_children = true;
    ProcessDiagnosticsMode diagnostics_mode = ProcessDiagnosticsMode::Off;
    uint32_t diagnostics_sample_shift = 10;
    bool diagnostics_required = false;
    std::vector<std::wstring> excluded_paths;
};

struct ProcessConfig {
    std::wstring application;
    std::vector<std::wstring> arguments;
    std::wstring working_directory;
    std::map<std::wstring, std::wstring> environment;
};

class ProcessSession {
public:
    virtual ~ProcessSession() = default;
    virtual int wait(uint32_t timeout_ms, uint32_t *exit_code) = 0;
    virtual void stop() = 0;
    virtual int snapshot_diagnostics(ProcessDiagnosticsSnapshot *) {
        return ENOTSUP;
    }
};

class ProcessFrontend {
public:
    virtual ~ProcessFrontend() = default;

    /**
     * 准备目标进程启动。
     *
     * source 非空时启用进程内 fast path；source 为空时仅准备原生启动，目标进程
     * 直接访问已经挂载的合并视图。实现必须支持空 source，供 off 模式以及 auto
     * 模式的 fail-open 回退使用。prepare 失败后，调用方会先 stop() 再决定是否重试。
     */
    virtual int prepare(std::shared_ptr<VfsViewSource> source,
                        const ProcessFrontendConfig &config) = 0;
    virtual int launch(const ProcessConfig &process,
                       std::unique_ptr<ProcessSession> *session) = 0;
    virtual void stop() = 0;
    virtual const std::string &last_error() const = 0;
};
