#ifndef FASTFS_SHELL_CLIENT_H
#define FASTFS_SHELL_CLIENT_H

#include "runtime/manager/manager_protocol.h"
#include <string>

namespace fastfs::shell {

struct ClientOptions final {
    // 由 DLL 自身位置解析；不采用 explorer.exe 的模块目录或 PATH。
    std::wstring product_directory;
    // 只允许现有 Manager namespace 格式；非空时禁止 bootstrap。
    std::wstring test_namespace_suffix;
    uint32_t timeout_ms = 1000;
    bool allow_bootstrap = true;
};

struct AcceptedMount final {
    fastfs_request_key key{};
    fastfs_mount_id mount_id{};
    std::string mount_point;
};

enum class WaitResult { Ready, Failed, Timeout, Unavailable };

// 单一总 deadline，最多一次同 key 重试；只等受理，不等 READY。
bool submit_open(const std::wstring &source, const ClientOptions &options,
                 AcceptedMount *out, std::string *error);

// 只读 OPERATION_STATUS；不提交、不卸载、不接管。总预算默认 300 秒。
WaitResult wait_ready(const AcceptedMount &mount, const ClientOptions &options,
                      uint32_t total_timeout_ms = 300000);

} // namespace fastfs::shell
#endif
