#include "mount_worker.h"
#include "../config/plyfs_config.h"

#include <windows.h>

#if defined(FASTFS_TEST_BOUND_MOUNT_WORKER)
#include <cstdint>
#endif
#if defined(FASTFS_TEST_BOUND_MOUNT_WORKER) && defined(FASTFS_TEST_WRAP_BOUND_LOOKUP)
#include "../service/service_pipe_security.h"
#include <cstring>
#include <vector>
#endif
#include <cwchar>

namespace {

bool restrict_service_worker_dll_search_path()
{
    using SetDefaultDllDirectoriesFn = BOOL (WINAPI *)(DWORD);
    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    if (kernel32 == nullptr) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return false;
    }
    const auto set_default_directories =
        reinterpret_cast<SetDefaultDllDirectoriesFn>(
            GetProcAddress(kernel32, "SetDefaultDllDirectories"));
    if (set_default_directories == nullptr) {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return false;
    }
    return set_default_directories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR |
                                   LOAD_LIBRARY_SEARCH_SYSTEM32) != FALSE;
}

bool parse_timeout(const wchar_t *value, uint32_t *out)
{
    if (value == nullptr || out == nullptr || *value == L'\0') return false;
    unsigned long parsed = 0;
    for (const wchar_t *cursor = value; *cursor != L'\0'; ++cursor) {
        if (*cursor < L'0' || *cursor > L'9') return false;
        const unsigned long digit = static_cast<unsigned long>(*cursor - L'0');
        if (parsed > (0xFFFFFFFFUL - digit) / 10UL) return false;
        parsed = parsed * 10UL + digit;
    }
    if (parsed == 0 || parsed > 30000UL) return false;
    *out = static_cast<uint32_t>(parsed);
    return true;
}

bool parse_inherited_handle(const wchar_t *value, HANDLE *out)
{
    if (value == nullptr || out == nullptr || *value == L'\0') return false;
    uintptr_t parsed = 0;
    for (const wchar_t *cursor = value; *cursor != L'\0'; ++cursor) {
        if (*cursor < L'0' || *cursor > L'9') return false;
        const uintptr_t digit = static_cast<uintptr_t>(*cursor - L'0');
        if (parsed > (UINTPTR_MAX - digit) / static_cast<uintptr_t>(10))
            return false;
        parsed = parsed * static_cast<uintptr_t>(10) + digit;
    }
    if (parsed == 0) return false;
    *out = reinterpret_cast<HANDLE>(parsed);
    DWORD flags = 0;
    if (GetHandleInformation(*out, &flags) == FALSE ||
        SetHandleInformation(*out, HANDLE_FLAG_INHERIT, 0) == FALSE)
        return false;
    return true;
}

#if defined(FASTFS_TEST_BOUND_MOUNT_WORKER)
bool parse_u32_positive(const wchar_t *value, DWORD *out)
{
    if (value == nullptr || out == nullptr || *value == L'\0') return false;
    uint64_t parsed = 0;
    for (const wchar_t *cursor = value; *cursor != L'\0'; ++cursor) {
        if (*cursor < L'0' || *cursor > L'9') return false;
        const uint64_t digit = static_cast<uint64_t>(*cursor - L'0');
        if (parsed > (UINT32_MAX - digit) / 10ULL) return false;
        parsed = parsed * 10ULL + digit;
    }
    if (parsed == 0 || parsed > UINT32_MAX) return false;
    *out = static_cast<DWORD>(parsed);
    return true;
}

bool parse_u64_positive(const wchar_t *value, uint64_t *out)
{
    if (value == nullptr || out == nullptr || *value == L'\0') return false;
    uint64_t parsed = 0;
    for (const wchar_t *cursor = value; *cursor != L'\0'; ++cursor) {
        if (*cursor < L'0' || *cursor > L'9') return false;
        const uint64_t digit = static_cast<uint64_t>(*cursor - L'0');
        if (parsed > (UINT64_MAX - digit) / 10ULL) return false;
        parsed = parsed * 10ULL + digit;
    }
    if (parsed == 0) return false;
    *out = parsed;
    return true;
}
#endif

int usage()
{
    return static_cast<int>(FASTFS_STATUS_INVALID_ARGUMENT);
}

} // namespace

#if defined(FASTFS_TEST_BOUND_MOUNT_WORKER) && defined(FASTFS_TEST_WRAP_BOUND_LOOKUP)
namespace {
BOOL WINAPI wrapped_lookup_account_name(LPCWSTR system, LPCWSTR account, PSID sid, LPDWORD sid_bytes,
                                        LPWSTR domain, LPDWORD domain_chars, PSID_NAME_USE use)
{
    using LookupFn = decltype(&LookupAccountNameW);
    static LookupFn real_lookup = []() -> LookupFn {
        HMODULE advapi = ::GetModuleHandleW(L"advapi32.dll");
        if (!advapi) advapi = ::LoadLibraryW(L"advapi32.dll");
        return advapi ? reinterpret_cast<LookupFn>(::GetProcAddress(advapi, "LookupAccountNameW")) : nullptr;
    }();
    if (real_lookup && real_lookup(system, account, sid, sid_bytes, domain, domain_chars, use)) {
        return TRUE;
    }
    const DWORD real_err = ::GetLastError();
    if (real_err != ERROR_INSUFFICIENT_BUFFER && system == nullptr && account != nullptr &&
        (::_wcsicmp(account, L"NT SERVICE\\PlyFS") == 0 ||
         ::_wcsicmp(account, L"NT SERVICE\\FastFS") == 0)) {
        std::vector<uint8_t> derived;
        DWORD derive_err = ERROR_SUCCESS;
        if (!fastfs::service::derive_fastfs_service_sid(&derived, &derive_err) || derived.empty()) {
            ::SetLastError(derive_err != ERROR_SUCCESS ? derive_err : real_err);
            return FALSE;
        }
        if (!sid_bytes || !domain_chars) {
            ::SetLastError(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        const DWORD needed_sid = static_cast<DWORD>(derived.size());
        static constexpr wchar_t kDomain[] = L"NT SERVICE";
        static constexpr DWORD kDomainCharsNoNul = 10;
        static constexpr DWORD kDomainCharsWithNul = 11;
        const bool need_more = (*sid_bytes < needed_sid) || (*domain_chars < kDomainCharsWithNul) ||
                               !sid || !domain;
        *sid_bytes = needed_sid;
        if (need_more) {
            *domain_chars = kDomainCharsWithNul;
            ::SetLastError(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        std::memcpy(sid, derived.data(), needed_sid);
        std::memcpy(domain, kDomain, sizeof(kDomain));
        *domain_chars = kDomainCharsNoNul;
        if (use) *use = SidTypeWellKnownGroup;
        ::SetLastError(ERROR_SUCCESS);
        return TRUE;
    }
    ::SetLastError(real_err);
    return FALSE;
}
} // namespace
extern "C" {
decltype(&LookupAccountNameW) __wrap___imp_LookupAccountNameW = wrapped_lookup_account_name;
}
#endif

int wmain(int argc, wchar_t **argv)
{
    fastfs::worker::MountWorkerConfig config;
    for (int index = 1; index < argc; ++index) {
        const wchar_t *argument = argv[index];
        if (std::wcscmp(argument, L"--plan") == 0 && index + 1 < argc) {
            config.plan_path = argv[++index];
        } else if (std::wcscmp(argument, L"--control-pipe") == 0 &&
                   index + 1 < argc) {
            config.control_pipe_name = argv[++index];
        } else if (std::wcscmp(argument, L"--service-pipe") == 0 &&
                   index + 1 < argc) {
            config.service_pipe_name = argv[++index];
        } else if (std::wcscmp(argument, L"--runtime-root") == 0 &&
                   index + 1 < argc) {
            config.runtime_root = argv[++index];
        } else if (std::wcscmp(argument, L"--service-owned") == 0) {
            /* Service-launched Workers must not search CWD/PATH for DLLs.
             * The supervisor appends this flag to its fixed-image command. */
            if (!restrict_service_worker_dll_search_path()) {
                return static_cast<int>(FASTFS_STATUS_INTERNAL);
            }
            config.service_owned = true;
        } else if (std::wcscmp(argument, L"--service-owned-provider") == 0) {
            /* 这是 ACL provider 身份的独立证明，不等同于 Service-owned
             * image/loader admission；最终校验放在参数解析结束后，因为
             * supervisor 会统一在命令尾追加 --service-owned。 */
            config.service_owned_provider = true;
        } else if (std::wcscmp(argument, L"--start-gate-handle") == 0 &&
                   index + 1 < argc) {
            if (!parse_inherited_handle(argv[++index],
                                        &config.start_gate_handle)) {
                return usage();
            }
        } else if (std::wcscmp(argument, L"--job-pin-handle") == 0 &&
                   index + 1 < argc) {
            if (!parse_inherited_handle(argv[++index],
                                        &config.job_pin_handle)) {
                return usage();
            }
#if defined(FASTFS_TEST_INITIAL_READY_BARRIER)
        } else if (std::wcscmp(argument, L"--initial-ready-barrier") == 0 &&
                   index + 1 < argc) {
            config.initial_ready_barrier_event_name = argv[++index];
        } else if (std::wcscmp(argument, L"--initial-ready-release") == 0 &&
                   index + 1 < argc) {
            config.initial_ready_release_event_name = argv[++index];
#endif
#if defined(FASTFS_TEST_BOUND_MOUNT_WORKER)
        } else if (std::wcscmp(argument, L"--bound-carrier-fixture-root") == 0 &&
                   index + 1 < argc) {
            config.bound_carrier_fixture_root = argv[++index];
        } else if (std::wcscmp(argument, L"--bound-expected-server-pid") == 0 &&
                   index + 1 < argc) {
            if (!parse_u32_positive(argv[++index],
                                    &config.bound_expected_server_pid)) {
                return usage();
            }
        } else if (std::wcscmp(argument, L"--bound-expected-server-create-time") == 0 &&
                   index + 1 < argc) {
            if (!parse_u64_positive(argv[++index],
                                    &config.bound_expected_server_creation_time)) {
                return usage();
            }
#endif
        } else if (std::wcscmp(argument, L"--timeout-ms") == 0 &&
                   index + 1 < argc) {
            if (!parse_timeout(argv[++index], &config.connect_timeout_ms)) {
                return usage();
            }
        } else {
            return usage();
        }
    }
    if (config.plan_path.empty() || config.control_pipe_name.empty() ||
        (config.start_gate_handle == nullptr) !=
            (config.job_pin_handle == nullptr) ||
        (config.start_gate_handle != nullptr && !config.service_owned) ||
        (config.service_owned_provider && !config.service_owned)) {
        return usage();
    }
#if defined(FASTFS_TEST_INITIAL_READY_BARRIER)
    if (config.initial_ready_barrier_event_name.empty() !=
            config.initial_ready_release_event_name.empty() ||
        config.initial_ready_barrier_event_name.size() > 240 ||
        config.initial_ready_release_event_name.size() > 240 ||
        config.initial_ready_barrier_event_name.find(L'\0') != std::wstring::npos ||
        config.initial_ready_release_event_name.find(L'\0') != std::wstring::npos) {
        return usage();
    }
#endif
#if defined(FASTFS_TEST_BOUND_MOUNT_WORKER)
    {
        const bool has_fixture_root = !config.bound_carrier_fixture_root.empty();
        const bool has_pid = config.bound_expected_server_pid != 0;
        const bool has_ctime = config.bound_expected_server_creation_time != 0;
        if ((has_fixture_root != has_pid) || (has_fixture_root != has_ctime) ||
            config.bound_carrier_fixture_root.size() > 32000 ||
            config.bound_carrier_fixture_root.find(L'\0') != std::wstring::npos) {
            return usage();
        }
    }
#endif

    const auto loaded_cfg =
        plyfs::config::load_and_apply_runtime_config(config.service_owned);
    config.allow_unsigned_driver_dll = loaded_cfg.config.allow_unsigned_driver_dll;

    // 默认将挂载 worker 设为 BELOW_NORMAL 优先级，确保后台解压绝不抢占前台游戏主线程算力；
    // 如需恢复普通优先级可通过 PLYFS_WORKER_PRIORITY=normal 覆盖。
    {
        wchar_t prio_buf[32]{};
        const DWORD n = GetEnvironmentVariableW(
            L"PLYFS_WORKER_PRIORITY", prio_buf, static_cast<DWORD>(std::size(prio_buf)));
        bool keep_normal = false;
        if (n > 0 && n < std::size(prio_buf)) {
            if (_wcsicmp(prio_buf, L"normal") == 0 ||
                _wcsicmp(prio_buf, L"above_normal") == 0) {
                keep_normal = true;
            }
        }
        if (!keep_normal) {
            SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);
        }
    }

    fastfs::worker::MountWorkerHost worker;
    const fastfs_status_t start_status = worker.start(config);
    if (start_status != FASTFS_STATUS_OK) {
        return static_cast<int>(start_status);
    }
    return worker.run()
        ? static_cast<int>(FASTFS_STATUS_OK)
        : static_cast<int>(worker.last_status() == FASTFS_STATUS_OK
                               ? FASTFS_STATUS_INTERNAL
                               : worker.last_status());
}
