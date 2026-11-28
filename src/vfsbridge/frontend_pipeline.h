/**
 * @file frontend_pipeline.h
 *
 * 一个挂载前端 + 可选进程前端的生命周期组合器。
 */

#pragma once

#include "process_frontend.h"
#include "vfsbridge.h"
#include <atomic>
#include <memory>
#include <string>
#include <thread>

class VFSBRIDGE_API FrontendPipeline {
public:
    FrontendPipeline(std::unique_ptr<VfsFrontend> mount_frontend,
                     std::unique_ptr<ProcessFrontend> process_frontend = nullptr);
    ~FrontendPipeline();

    FrontendPipeline(const FrontendPipeline &) = delete;
    FrontendPipeline &operator=(const FrontendPipeline &) = delete;

    /// 启动挂载前端、等待 ready，并可选 prepare 进程前端。
    int start(const ProcessFrontendConfig *process_config = nullptr,
              uint32_t ready_timeout_ms = 30000);

    /// 通过已 prepare 的进程前端启动应用；未配置/未 prepare 时返回 ENOTSUP。
    int launch(const ProcessConfig &process,
               std::unique_ptr<ProcessSession> *session);

    /// 停止进程前端，再停止/卸载挂载前端；可重复调用。
    void stop();

    bool running() const { return running_; }
    const std::string &last_error() const { return error_; }

private:
    std::unique_ptr<VfsFrontend> mount_frontend_;
    std::unique_ptr<ProcessFrontend> process_frontend_;
    std::thread mount_thread_;
    std::atomic<bool> running_{false};
    std::atomic<int> mount_run_result_{0};
    bool process_prepared_ = false;
    std::string error_;
};
