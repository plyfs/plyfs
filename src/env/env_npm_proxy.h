#pragma once

#include "env_common.h"

#include <atomic>
#include <mutex>
#include <thread>

namespace plyfs_env {

struct NpmProxyStats {
    uint64_t hits = 0;
    uint64_t misses = 0;
    uint64_t bypass = 0;
    uint64_t bytes_served = 0;
};

class NpmCasProxy {
public:
    NpmCasProxy(std::string upstream, fs::path cache_dir,
                std::string host = "127.0.0.1", int port = 0);
    ~NpmCasProxy();

    void start();
    void stop();

    std::string url() const;
    int bound_port() const noexcept { return bound_port_; }
    const std::string &upstream() const noexcept { return upstream_; }
    const fs::path &cache_dir() const noexcept { return cache_dir_; }
    NpmProxyStats stats() const;

private:
    void accept_loop();
    void handle_client(intptr_t client_fd);

    std::string upstream_;
    fs::path cache_dir_;
    std::string host_;
    int requested_port_ = 0;
    int bound_port_ = 0;
    intptr_t listen_fd_ = -1;
    std::atomic<bool> running_{false};
    std::thread accept_thread_;
    mutable std::mutex stats_mu_;
    NpmProxyStats stats_;
};

int cmd_npm_proxy(
    const std::string &upstream,
    const std::string &host,
    int port,
    const fs::path &cache_dir,
    bool once_health,
    bool as_json);

int cmd_npm_ci(
    const std::string &upstream,
    const fs::path &cache_dir,
    const std::optional<fs::path> &cwd,
    const std::vector<std::string> &command);

}  // namespace plyfs_env
