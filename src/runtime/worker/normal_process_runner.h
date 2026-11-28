/**
 * @file normal_process_runner.h
 *
 * FA05-I02B-6D Normal Mount runner 的私有 Process/Job 生命周期。
 *
 * 该类型只负责当前 Worker 进程 Token 下的单棵进程树；它不接收 IPC、不持有
 * Mount/Generation，也不把 HANDLE 暴露给 Manager/Service。Worker RUN 接线由后续
 * admission 专项单独完成。
 */

#ifndef FASTFS_NORMAL_PROCESS_RUNNER_H
#define FASTFS_NORMAL_PROCESS_RUNNER_H

#include <windows.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace fastfs::worker {

struct NormalProcessLaunchSpec final {
    std::wstring executable_path;
    std::vector<std::wstring> arguments;
    std::wstring working_directory;
};

enum class NormalProcessSessionState : uint32_t {
    Starting = 1,
    Running = 2,
    Stopped = 3,
    Failed = 4,
};

enum class NormalProcessLaunchStep : uint32_t {
    CreateJob = 1,
    ConfigureJob = 2,
    CreateProcess = 3,
    AssignProcess = 4,
    TokenValidation = 5,
    JobMembershipValidation = 6,
    JobLimitValidation = 7,
    Resume = 8,
};

/* 仅供私有生命周期专项注入故障；Worker/IPC 不携带该结构。 */
struct NormalProcessLaunchHooks final {
    bool (*should_fail)(NormalProcessLaunchStep step, void *context) = nullptr;
    void (*process_created)(DWORD process_id, void *context) = nullptr;
    void *context = nullptr;
};

class NormalProcessSession final {
public:
    static bool launch(const NormalProcessLaunchSpec &spec,
                       std::unique_ptr<NormalProcessSession> *out,
                       std::string *error,
                       const NormalProcessLaunchHooks *hooks = nullptr);

    ~NormalProcessSession();

    NormalProcessSession(const NormalProcessSession &) = delete;
    NormalProcessSession &operator=(const NormalProcessSession &) = delete;

    bool wait(uint32_t timeout_ms,
              uint32_t *exit_code,
              std::string *error);
    bool stop(uint32_t timeout_ms, std::string *error);

    NormalProcessSessionState state() const noexcept { return state_; }
    bool running() const noexcept { return state_ == NormalProcessSessionState::Running; }
    bool stopped() const noexcept { return state_ == NormalProcessSessionState::Stopped; }
    DWORD process_id() const noexcept { return process_id_; }
    uint64_t process_creation_time() const noexcept { return process_creation_time_; }

    /* 只暴露可验证事实，不暴露 Process/Job HANDLE。 */
    bool token_matches_current(std::string *error) const;
    bool is_in_session_job(std::string *error) const;
    bool job_has_kill_on_close_only(std::string *error) const;
    bool query_active_processes(uint32_t *active, std::string *error) const;

private:
    NormalProcessSession() = default;

    bool start(const NormalProcessLaunchSpec &spec,
               std::string *error,
               const NormalProcessLaunchHooks *hooks);
    bool should_fail(NormalProcessLaunchStep step) const;
    void notify_process_created();
    bool refresh_state(std::string *error);
    bool wait_job_empty(uint32_t timeout_ms, std::string *error);
    void cleanup_failed();
    void close_handles();

    HANDLE process_ = nullptr;
    HANDLE thread_ = nullptr;
    HANDLE job_ = nullptr;
    bool process_assigned_to_job_ = false;
    const NormalProcessLaunchHooks *hooks_ = nullptr;
    DWORD process_id_ = 0;
    uint64_t process_creation_time_ = 0;
    NormalProcessSessionState state_ = NormalProcessSessionState::Starting;
};

} // namespace fastfs::worker

#endif /* FASTFS_NORMAL_PROCESS_RUNNER_H */
