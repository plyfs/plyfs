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
 * Service-owned Worker 外部驱动运行库统一准入策略：
 * WinFsp (winfsp-x64.dll) 与 Dokany 2 (dokan2.dll) 均由 Worker 在加载插件前
 * 通过 fastfs::security::verify_and_load_trusted_driver_dll() 完成统一校验
 * （受控路径 + 无 reparse + 管理员只读 ACL + 句柄 Pin + 离线 Authenticode +
 *  LOAD_LIBRARY_SEARCH_SYSTEM32 加载 + 导出符号校验），因此三端（CLI / CowGit /
 * Service）统一支持 WinFsp > Dokan > ProjFS 优先级与配置覆盖。
 */
constexpr bool service_owned_frontend_request_allowed(
    uint32_t frontend) noexcept
{
    return frontend == FASTFS_FRONTEND_AUTO ||
           frontend == FASTFS_FRONTEND_WINFSP ||
           frontend == FASTFS_FRONTEND_DOKAN ||
           frontend == FASTFS_FRONTEND_PROJFS;
}

constexpr bool service_owned_auto_frontend_candidate_allowed(
    uint32_t frontend) noexcept
{
    return frontend == FASTFS_FRONTEND_WINFSP ||
           frontend == FASTFS_FRONTEND_DOKAN ||
           frontend == FASTFS_FRONTEND_PROJFS;
}

/*
 * 解析 PLYFS_DEFAULT_FRONTEND（可由 config.toml [mount] default_frontend 注入），
 * 默认返回 FASTFS_FRONTEND_AUTO（统一按 WinFsp > Dokan > ProjFS 自动选择）。
 */
inline uint32_t resolve_configured_default_frontend_id(
    bool allow_winfsp = true)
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

/*
 * 若 PLYFS_DEFAULT_FRONTEND 配置为非内置的外部前端插件名（安全小写标识符），
 * 返回该插件名；否则返回空字符串。
 */
inline std::string resolve_configured_external_frontend_name()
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

    if (raw.empty() || raw == "auto" || raw == "winfsp" ||
        raw == "dokan" || raw == "projfs" || raw.size() > 48) {
        return {};
    }
    if (!(raw[0] >= 'a' && raw[0] <= 'z')) return {};
    for (char ch : raw) {
        if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
              ch == '-' || ch == '_')) {
            return {};
        }
    }
    return raw;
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
