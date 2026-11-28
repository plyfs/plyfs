/**
 * FA05-I02B-6D 产品入口的本地边界专项。
 *
 * 不启动 SCM/Manager；确认不满足绝对路径契约时在 IPC 前 fail-closed。
 * 真实产品链由 dwarfs-union.exe run 的独立 E2E 记录证明。
 */

#include "runtime/manager/manager_client.h"

#include <windows.h>

#include <cstdio>
#include <string>

int main()
{
    fastfs::manager::ProductManagerRunConfig config;
    config.source = L"relative-source";
    config.mount_point = L"C:\\fastfs-product-test-mount";
    config.executable_path = L"C:\\Windows\\System32\\whoami.exe";

    fastfs::manager::ProductManagerRunResult result;
    std::string error;
    const bool rejected =
        !fastfs::manager::run_product_manager_entry(config, &result, &error) &&
        !error.empty() && !result.manager_started;
    std::printf("product entry local path gate: %s\n", rejected ? "PASS" : "FAIL");

    wchar_t temp_path[32768] = {};
    const DWORD temp_length = GetTempPathW(
        static_cast<DWORD>(sizeof(temp_path) / sizeof(temp_path[0])),
        temp_path);
    std::wstring absent_root;
    if (temp_length != 0 &&
        temp_length < sizeof(temp_path) / sizeof(temp_path[0])) {
        absent_root = std::wstring(temp_path, temp_length) +
            L"fa10-operation-status-missing-" +
            std::to_wstring(
                static_cast<unsigned long long>(GetCurrentProcessId())) +
            L"-" + std::to_wstring(
                static_cast<unsigned long long>(GetTickCount64()));
    }
    wchar_t previous_root[32768] = {};
    const DWORD previous_length = GetEnvironmentVariableW(
        L"FASTFS_MANAGER_RUNTIME_ROOT", previous_root,
        static_cast<DWORD>(sizeof(previous_root) / sizeof(previous_root[0])));
    const bool had_previous_root = previous_length != 0 &&
        previous_length < sizeof(previous_root) / sizeof(previous_root[0]);
    const std::wstring previous_root_text(
        previous_root, had_previous_root ? previous_length : 0);
    const bool environment_set = temp_length != 0 &&
        temp_length < sizeof(temp_path) / sizeof(temp_path[0]) &&
        GetFileAttributesW(absent_root.c_str()) == INVALID_FILE_ATTRIBUTES &&
        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT",
                                absent_root.c_str()) != FALSE;

    fastfs::manager::ProductManagerOperationStatusConfig status_config;
    fastfs_runtime_id_init(&status_config.operation_id);
    status_config.operation_id.bytes[0] = 0x5A;
    fastfs::manager::ProductManagerOperationStatusResult status_result;
    error.clear();
    const bool status_failed_before_manager = environment_set &&
        !fastfs::manager::operation_status_product_manager_entry(
            status_config, &status_result, &error) &&
        !error.empty() && !status_result.manager_started &&
        GetFileAttributesW(absent_root.c_str()) == INVALID_FILE_ATTRIBUTES;
    std::printf("operation STATUS 缺少 caller outbox 时不启动 Manager/创建 runtime: %s\n",
                status_failed_before_manager ? "PASS" : "FAIL");

    const bool environment_restored = !environment_set ||
        SetEnvironmentVariableW(
            L"FASTFS_MANAGER_RUNTIME_ROOT",
            had_previous_root ? previous_root_text.c_str() : nullptr) != FALSE;
    std::printf("product entry 环境恢复: %s\n",
                environment_restored ? "PASS" : "FAIL");
    return rejected && status_failed_before_manager && environment_restored
        ? 0 : 1;
}
