/**
 * @file control_protocol.h
 *
 * FA12 LNX-3：user daemon Unix Domain Socket 控制面线协议（长度前缀 + 转义 key=value）。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <sys/types.h>
#include <vector>

namespace plyfs_fuse::control {

inline constexpr int kProtocolVersion = 1;
inline constexpr std::size_t kMaxFrameBytes = 64u * 1024u;

struct MountInfoView {
    std::string mount_id;
    std::string lower_path;
    std::string mount_path;
    pid_t worker_pid = -1;
    std::string symlink_policy;
    std::string mount_ns;
    uid_t owner_uid = 0;
    bool adopted = false;
};

struct ControlRequest {
    int version = kProtocolVersion;
    std::string cmd;
    std::map<std::string, std::string> fields;
};

struct ControlResponse {
    int version = kProtocolVersion;
    bool ok = false;
    std::string error_code = "OK";
    int error_errno = 0;
    std::string message;
    std::map<std::string, std::string> fields;
    std::vector<MountInfoView> mounts;
};

/// 设置 socket 读写超时（毫秒）。
bool set_socket_timeouts(int fd, int timeout_ms);

/// 发送/接收带 4 字节大端长度前缀的帧（拒绝 0 长度或超过 kMaxFrameBytes 的帧）。
bool send_frame(int fd, const std::string &payload, int *errno_out = nullptr);
bool recv_frame(int fd, std::string *payload_out, int *errno_out = nullptr);

/// 文本协议编解码（可用于无 socket 单元测试与线上通讯）。
bool encode_request(const ControlRequest &req, std::string *out);
bool decode_request(const std::string &payload, ControlRequest *out);
bool encode_response(const ControlResponse &resp, std::string *out);
bool decode_response(const std::string &payload, ControlResponse *out);

bool send_request(int fd, const ControlRequest &req, int *errno_out = nullptr);
bool recv_request(int fd, ControlRequest *out, int *errno_out = nullptr);
bool send_response(int fd, const ControlResponse &resp, int *errno_out = nullptr);
bool recv_response(int fd, ControlResponse *out, int *errno_out = nullptr);

} // namespace plyfs_fuse::control
