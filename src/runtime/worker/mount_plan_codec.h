/**
 * @file mount_plan_codec.h
 *
 * FA05-I02B-6B：独立的 Mount Worker plan 编解码库边界。
 *
 * 本模块只负责版本化 plan schema 的 bounded encode/decode/validate，
 * 不依赖 Backend/Frontend/plugin/decoder，也不打开 source；Manager 与
 * Mount Worker 都只通过本模块交换 plan 事实，避免 Manager 链接 Worker
 * 数据面实现（handoff P0-2）。
 */

#ifndef FASTFS_MOUNT_PLAN_CODEC_H
#define FASTFS_MOUNT_PLAN_CODEC_H

#include "mount_worker_protocol.h"

#include <cstdint>
#include <string>
#include <vector>

#ifdef __cplusplus
extern "C++" {
#endif

namespace fastfs::worker {

/*
 * Manager 写入、Worker 读回的唯一 plan 视图。mount/worker/view/generation/request
 * 五个 ID 域不复用：mount_id 标识挂载对象，worker_id 标识执行进程的逻辑身份，
 * view_id/generation_id 锁定可运行视图，request_key.client_id/request_id 属于客户端请求作用域。
 */
struct MountWorkerPlan final {
    fastfs_mount_id mount_id{};
    fastfs_worker_id worker_id{};
    fastfs_request_key request_key{};
    uint32_t frontend = FASTFS_FRONTEND_AUTO;
    uint64_t flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    uint64_t requested_budget_bytes = 0;
    uint32_t exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    fastfs_runtime_capabilities_t required_capabilities = 0;
    fastfs_runtime_capabilities_t supported_capabilities = 0;
    fastfs_view_id view_id{};
    fastfs_generation_id generation_id{};
    std::string source;
    std::string mount_point;
    std::string upper_path;
    /* FA06.11 §6.1：挂载点目录 identity（128-bit FileIdInfo 形状）。
     * 缺失（struct_size == 0）表示本 plan 没有 identity 事实，Worker 必须拒绝。 */
    fastfs_mount_directory_identity_v1 directory_identity{};
    /* 临时 Service-owned readonly plan：控制断线停止投影，不等待接管。 */
    bool stop_on_control_disconnect = false;
    /* Canonical Store ObjectDescriptor wire bytes; codec keeps them opaque. */
    bool shared_base_section = false;
    fastfs_runtime_id shared_cache_domain_id{};
    fastfs_view_id shared_view_id{};
    fastfs_generation_id shared_generation_id{};
    fastfs_runtime_id shared_pin_request_id{};
    fastfs_runtime_id shared_unpin_request_id{};
    /* 非零时，Worker 在 PIN_VIEW 前先走显式 machine-shared admission。 */
    fastfs_runtime_id shared_grant_id{};
    uint64_t shared_grant_revision = 0;
    std::vector<uint8_t> shared_object_descriptor;
};

/* 纯文本路径门禁：UTF-8 -> wide、绝对路径、控制字符与 device namespace 拒绝。 */
bool utf8_to_wide(const std::string &value, std::wstring *out);

bool path_is_safe(const std::string &value, std::wstring *wide);

/* 返回值为稳定 FastFS status；error 只供本地诊断，不进入 Service 日志。 */
bool validate_mount_worker_plan(const MountWorkerPlan &plan,
                                fastfs_status_t *status,
                                std::string *error);

/* 生成 bounded、带 schema/digest envelope 的完整 plan 文件字节。 */
bool encode_mount_worker_plan(const MountWorkerPlan &plan,
                              std::vector<uint8_t> *out,
                              fastfs_status_t *status,
                              std::string *error);

bool write_mount_worker_plan(const std::wstring &path,
                             const MountWorkerPlan &plan,
                             fastfs_status_t *status,
                             std::string *error);

bool read_mount_worker_plan(const std::wstring &path,
                            MountWorkerPlan *out,
                            fastfs_status_t *status,
                            std::string *error);

const char *worker_state_name(uint32_t state) noexcept;

} // namespace fastfs::worker

#ifdef __cplusplus
}
#endif

#endif /* FASTFS_MOUNT_PLAN_CODEC_H */
