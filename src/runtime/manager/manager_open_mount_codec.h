#ifndef FASTFS_MANAGER_OPEN_MOUNT_CODEC_H
#define FASTFS_MANAGER_OPEN_MOUNT_CODEC_H

#include "manager_protocol.h"
#include <string>
#include <vector>

namespace fastfs::manager {

// 仅持有 wire 文本/事实；不探测 source，不分配目录、不连接/启动 Manager。
struct OpenMountRequest {
    fastfs_request_key key{};
    std::string source;
};
struct OpenMountReply {
    fastfs_manager_open_mount_reply facts{};
    std::string mount_point;
};
struct OpenMountExchange {
    fastfs_ipc_frame_header header{};
    std::vector<uint8_t> payload;
};

// 纯文本路径规则，供轻量菜单/私有 handoff 复用；不访问文件系统。
bool open_mount_source_path_is_valid(const std::string &path);
bool open_mount_point_path_is_valid(const std::string &path);

bool encode_open_mount_request(const fastfs_request_key &key, const std::string &source,
                               std::vector<uint8_t> *out);
bool decode_open_mount_request(const std::vector<uint8_t> &payload, OpenMountRequest *out);
bool encode_open_mount_reply(const OpenMountReply &reply, std::vector<uint8_t> *out);
bool decode_open_mount_reply(const std::vector<uint8_t> &payload, OpenMountReply *out);

// 轻量 client adapter：调用方提供并在重试间保持 key，frame id 仅做传输关联。
// 不负责 transport/自动启动；manager_client 复用现有 pipe 完成真实 admission。
bool prepare_open_mount_exchange(const fastfs_request_key &key, const std::string &source,
                                 const fastfs_request_id &frame_id, OpenMountExchange *out);
bool parse_open_mount_response(const OpenMountExchange &request,
                               const fastfs_ipc_frame_header &header,
                               const std::vector<uint8_t> &payload, OpenMountReply *out);

} // namespace fastfs::manager
#endif
