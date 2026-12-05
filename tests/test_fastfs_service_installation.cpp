/**
 * FA05-PROD-01 安装契约专项。
 *
 * 默认只验证固定服务配置和路径边界，不触碰本机 SCM。真实 install/start/stop/
 * uninstall 由显式生产准入命令单独记录，不能用本专项替代。
 */

#include "runtime/service/service_installation.h"

#include <windows.h>

#include <cstdio>
#include <cstring>
#include <string>

namespace {

int g_tests = 0;
int g_failures = 0;

#define CHECK(name, expression) do {                                      \
    ++g_tests;                                                            \
    if (expression) {                                                     \
        std::printf("  PASS: %s\n", name);                               \
    } else {                                                              \
        std::printf("  FAIL: %s\n", name);                              \
        ++g_failures;                                                     \
    }                                                                     \
} while (0)

std::wstring sibling_service_path()
{
    wchar_t buffer[32768] = {};
    const DWORD length = GetModuleFileNameW(
        nullptr, buffer, static_cast<DWORD>(std::size(buffer)));
    if (length == 0 || length >= std::size(buffer)) return {};
    std::wstring path(buffer, length);
    const size_t slash = path.find_last_of(L"\\/");
    return (slash == std::wstring::npos ? std::wstring() :
            path.substr(0, slash + 1)) + L"plyfs-service.exe";
}

std::wstring protected_bundle_service_path()
{
    return L"C:\\Program Files\\FastFS-FA10-SHARE42-TEST-20260929-A4\\bin\\plyfs-service.exe";
}

} // namespace

int main(int argc, char **argv)
{
    using namespace fastfs::service;
    if (argc == 2 && std::strcmp(argv[1], "--status-probe") == 0) {
        ServiceStatusSnapshot status;
        DWORD error = ERROR_SUCCESS;
        if (!query_service_status(&status, &error)) {
            std::printf("FAIL: read-only SCM status error=%lu\n",
                        static_cast<unsigned long>(error));
            return 1;
        }
        std::printf("PASS: read-only SCM status state=%lu start_type=%lu\n",
                    static_cast<unsigned long>(status.current_state),
                    static_cast<unsigned long>(status.start_type));
        return 0;
    }
    if (argc != 1) {
        std::fprintf(stderr, "usage: test_fastfs_service_installation [--status-probe]\n");
        return 2;
    }
    std::printf("==== FA05 FastFS Service installation contract ====\n");

    std::wstring module_path;
    DWORD error = ERROR_SUCCESS;
    CHECK("能获取当前模块绝对路径",
          current_module_path(&module_path, &error) &&
          !module_path.empty() &&
          module_path.find(L'\\') != std::wstring::npos);

    std::wstring quoted;
    CHECK("ImagePath 对带空格路径加引号",
          quote_service_image_path(L"C:\\Program Files\\PlyFS\\plyfs-service.exe",
                                   &quoted,
                                   &error) &&
          quoted == L"\"C:\\Program Files\\PlyFS\\plyfs-service.exe\"");
    CHECK("ImagePath 拒绝内嵌引号",
          !quote_service_image_path(L"C:\\FastFS\\bad\"path.exe",
                                    &quoted,
                                    &error));

    ServiceInstallConfiguration configuration;
    const std::wstring service_path = sibling_service_path();
    CHECK("固定 plyfs-service.exe 路径可生成安装配置",
          build_service_install_configuration(service_path,
                                               &configuration,
                                               &error));
    CHECK("产品安装配置固定使用唯一机器级 PlyFS Service",
          configuration.service_name == L"PlyFS");
    CHECK("安装配置使用固定 Service 名称和受限账户",
          configuration.service_name == FASTFS_SERVICE_NAME &&
          configuration.account_name ==
              ServiceSecurityPolicy::service_account_name);
    CHECK("安装配置保持自动启动、不延迟启动和独立 Service SID",
          configuration.start_type == SERVICE_AUTO_START &&
          !configuration.delayed_auto_start &&
          configuration.service_sid_unrestricted);
    CHECK("安装配置带有限故障重启策略",
          configuration.failure_reset_period_seconds != 0 &&
          configuration.failure_restart_delay_ms != 0);
    CHECK("相对路径或非 FastFS 二进制被拒绝",
          !build_service_install_configuration(L"plyfs-service.exe",
                                               &configuration,
                                               &error));

    wchar_t original_directory[32768]{};
    const DWORD directory_length = GetCurrentDirectoryW(
        static_cast<DWORD>(std::size(original_directory)), original_directory);
    const size_t service_slash = service_path.find_last_of(L"\\/");
    const bool directory_changed = directory_length != 0 &&
        directory_length < std::size(original_directory) &&
        service_slash != std::wstring::npos &&
        SetCurrentDirectoryW(service_path.substr(0, service_slash).c_str());
    CHECK("即使当前目录存在 Service 文件仍拒绝相对安装路径",
          directory_changed &&
          !build_service_install_configuration(L"plyfs-service.exe",
                                               &configuration, &error) &&
          error == ERROR_BAD_PATHNAME);
    CHECK("拒绝受当前盘符目录影响的安装路径",
          directory_changed && service_path.size() >= 2 &&
          !build_service_install_configuration(
              service_path.substr(0, 2) + L"plyfs-service.exe",
              &configuration, &error) && error == ERROR_BAD_PATHNAME);
    if (directory_changed) {
        CHECK("安装路径负测后恢复测试工作目录",
              SetCurrentDirectoryW(original_directory));
    }

    const std::wstring development_service = sibling_service_path();
    CHECK("开发 build 根不满足受保护安装根准入",
          !validate_service_installation_root(development_service, &error));

    const std::wstring protected_service = protected_bundle_service_path();
    if (GetFileAttributesW(protected_service.c_str()) != INVALID_FILE_ATTRIBUTES) {
        CHECK("Program Files 隔离 bundle 通过安装根 owner/DACL/reparse 验证",
              validate_service_installation_root(protected_service, &error));
    } else {
        std::printf("  SKIP: Program Files SHARE42 A4 bundle 不存在，跳过受保护正例\n");
    }

    std::printf("==== FA05-PROD-01 installation contract: %d/%d passed ====\n",
                g_tests - g_failures,
                g_tests);
    return g_failures == 0 ? 0 : 1;
}
