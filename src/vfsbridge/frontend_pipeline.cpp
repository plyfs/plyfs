#include "frontend_pipeline.h"

#include <cerrno>
#include <exception>

FrontendPipeline::FrontendPipeline(
    std::unique_ptr<VfsFrontend> mount_frontend,
    std::unique_ptr<ProcessFrontend> process_frontend)
    : mount_frontend_(std::move(mount_frontend)),
      process_frontend_(std::move(process_frontend)) {}

FrontendPipeline::~FrontendPipeline() {
    stop();
}

int FrontendPipeline::start(const ProcessFrontendConfig *process_config,
                            uint32_t ready_timeout_ms) {
    if (running_)
        return 0;
    error_.clear();
    process_prepared_ = false;
    if (!mount_frontend_) {
        error_ = "mount frontend is required";
        return EINVAL;
    }
    if (process_config &&
        process_config->policy == ProcessFrontendPolicy::Required &&
        !process_frontend_) {
        error_ = "required process frontend is not configured";
        return ENOTSUP;
    }

    int rc = mount_frontend_->mount();
    if (rc != 0) {
        error_ = mount_frontend_->last_error();
        return rc;
    }

    mount_run_result_ = 0;
    try {
        mount_thread_ = std::thread([this] {
            mount_run_result_ = mount_frontend_->run();
        });
    } catch (const std::exception &e) {
        error_ = e.what();
        mount_frontend_->unmount();
        return EAGAIN;
    }

    rc = mount_frontend_->wait_ready(ready_timeout_ms);
    if (rc != 0) {
        error_ = mount_frontend_->last_error();
        stop();
        return rc;
    }

    if (process_frontend_ && process_config) {
        const bool injection_enabled =
            process_config->policy != ProcessFrontendPolicy::Off;
        auto source = injection_enabled ? mount_frontend_->view_source()
                                        : nullptr;

        if (injection_enabled && !source &&
            process_config->policy == ProcessFrontendPolicy::Required) {
            error_ = "mount frontend does not provide a view source";
            stop();
            return ENOTSUP;
        }

        rc = process_frontend_->prepare(std::move(source), *process_config);
        if (rc == 0) {
            process_prepared_ = true;
        } else if (process_config->policy == ProcessFrontendPolicy::Auto) {
            // 注入准备可能已经创建了部分资源，先完整清理，再以空 source
            // 明确切换到只走挂载视图的原生启动模式。
            process_frontend_->stop();
            rc = process_frontend_->prepare(nullptr, *process_config);
            if (rc == 0)
                process_prepared_ = true;
        }

        if (!process_prepared_) {
            error_ = process_frontend_->last_error();
            if (error_.empty())
                error_ = "process frontend prepare failed";
            stop();
            return rc != 0 ? rc : EAGAIN;
        }
    }

    running_ = true;
    return 0;
}

int FrontendPipeline::launch(const ProcessConfig &process,
                             std::unique_ptr<ProcessSession> *session) {
    if (!running_)
        return EINVAL;
    if (!process_frontend_ || !process_prepared_) {
        error_ = "process frontend is not prepared";
        return ENOTSUP;
    }
    int rc = process_frontend_->launch(process, session);
    if (rc != 0)
        error_ = process_frontend_->last_error();
    return rc;
}

void FrontendPipeline::stop() {
    if (process_frontend_)
        process_frontend_->stop();
    if (mount_frontend_)
        mount_frontend_->stop();
    if (mount_thread_.joinable())
        mount_thread_.join();
    if (mount_frontend_)
        mount_frontend_->unmount();
    process_prepared_ = false;
    running_ = false;
}
