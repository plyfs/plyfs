/**
 * @file service_owned_frontend_policy.h
 *
 * FA10 SHARE-42：Service-owned Worker 的 Frontend 外部运行库准入策略。
 */

#ifndef FASTFS_SERVICE_OWNED_FRONTEND_POLICY_H
#define FASTFS_SERVICE_OWNED_FRONTEND_POLICY_H

#include "../../contracts/fastfs_runtime_contract.h"

#include <cstdint>

namespace fastfs::worker {

/*
 * WinFsp frontend 依赖安装在 Program Files 的 winfsp-x64.dll；它不在
 * Service Worker bundle 的固定目录/句柄 pin 范围内。SHARE-42 的
 * Service-owned Worker 只允许从可信 bundle 或 System32 解析代码，因此
 * 在外部 DLL 纳入相同信任/pin 合同前必须拒绝显式 WinFsp，并让 Auto 跳过它。
 */
constexpr bool service_owned_frontend_request_allowed(
    uint32_t frontend) noexcept
{
    return frontend == FASTFS_FRONTEND_AUTO ||
           frontend == FASTFS_FRONTEND_PROJFS ||
           frontend == FASTFS_FRONTEND_DOKAN;
}

constexpr bool service_owned_auto_frontend_candidate_allowed(
    uint32_t frontend) noexcept
{
    return frontend == FASTFS_FRONTEND_PROJFS ||
           frontend == FASTFS_FRONTEND_DOKAN;
}

} // namespace fastfs::worker

#endif /* FASTFS_SERVICE_OWNED_FRONTEND_POLICY_H */
