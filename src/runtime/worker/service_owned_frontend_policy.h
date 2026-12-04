/**
 * @file service_owned_frontend_policy.h
 *
 * FA10 SHARE-42：Service-owned Worker 的 Frontend 外部运行库准入策略。
 */

#ifndef FASTFS_SERVICE_OWNED_FRONTEND_POLICY_H
#define FASTFS_SERVICE_OWNED_FRONTEND_POLICY_H

#include "../../contracts/fastfs_runtime_contract.h"

#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <string>
#ifdef _WIN32
#include <windows.h>
#endif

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

/*
 * 解析 PLYFS_DEFAULT_FRONTEND（可由 config.toml [mount] default_frontend 注入），
 * 默认返回 FASTFS_FRONTEND_AUTO（按 Dokan > ProjFS > WinFsp 自动选择）。
 */
inline uint32_t resolve_configured_default_frontend_id(
    bool allow_winfsp = false)
{
    std::string raw;
#ifdef _WIN32
    wchar_t buf[64]{};
    const DWORD len = GetEnvironmentVariableW(L"PLYFS_DEFAULT_FRONTEND", buf, 64);
    if (len > 0 && len < 64) {
        raw.reserve(len);
        for (DWORD i = 0; i < len; ++i) {
            if (buf[i] <= 0x7F) {
                raw.push_back(static_cast<char>(
                    std::tolower(static_cast<unsigned char>(buf[i]))));
            }
        }
    }
#else
    if (const char *env = std::getenv("PLYFS_DEFAULT_FRONTEND")) {
        for (; *env != '\0'; ++env) {
            raw.push_back(static_cast<char>(
                std::tolower(static_cast<unsigned char>(*env))));
        }
    }
#endif
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.front())))
        raw.erase(raw.begin());
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.back())))
        raw.pop_back();

    if (raw == "dokan") return FASTFS_FRONTEND_DOKAN;
    if (raw == "projfs") return FASTFS_FRONTEND_PROJFS;
    if (raw == "winfsp") {
        return allow_winfsp ? FASTFS_FRONTEND_WINFSP : FASTFS_FRONTEND_AUTO;
    }
    return FASTFS_FRONTEND_AUTO;
}

inline const char *frontend_id_display_name(uint32_t frontend) noexcept
{
    switch (frontend) {
    case FASTFS_FRONTEND_DOKAN:  return "dokan";
    case FASTFS_FRONTEND_PROJFS: return "projfs";
    case FASTFS_FRONTEND_WINFSP: return "winfsp";
    case FASTFS_FRONTEND_AUTO:   return "auto";
    default:                     return "unknown";
    }
}

} // namespace fastfs::worker

#endif /* FASTFS_SERVICE_OWNED_FRONTEND_POLICY_H */
