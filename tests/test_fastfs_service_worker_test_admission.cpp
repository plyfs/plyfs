/* SHARE-94：只验证 Service-owned Worker supervisor 测试入口的构建/pipe 门禁。
 * 本测试不启动 Service、SCM、Worker，也不创建命名 pipe。 */

#include "runtime/service/service_host.h"
#include "runtime/service/service_protocol.h"

#include <windows.h>

#include <cstdio>
#include <string>

namespace {

int g_checks = 0;
int g_failures = 0;

void check(const char *name, bool passed)
{
    ++g_checks;
    std::printf("%s %s\n", passed ? "PASS" : "FAIL", name);
    if (!passed) ++g_failures;
}

bool make_test_root(std::wstring *out)
{
    if (out == nullptr) return false;
    wchar_t temp[MAX_PATH]{};
    const DWORD length = GetTempPathW(MAX_PATH, temp);
    if (length == 0 || length >= MAX_PATH) return false;
    *out = std::wstring(temp, length) + L"FastFS.Share94.Admission." +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    if (CreateDirectoryW(out->c_str(), nullptr) == FALSE) return false;
    const DWORD attributes = GetFileAttributesW(out->c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

std::wstring test_pipe(unsigned suffix)
{
    return std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + L"share94." +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64()) + L"." + std::to_wstring(suffix);
}

} // namespace

int main()
{
    using fastfs::service::ServiceHost;
    std::wstring test_root;
    const bool root_ready = make_test_root(&test_root);
    std::string error;
    const bool configured_root = root_ready &&
        fastfs::service::configure_test_program_data_root(test_root, &error);
    check("先建立唯一非 reparse 临时根，避免 ServiceHost 构造触及产品 ProgramData",
          configured_root);
    if (!configured_root) return 1;

    ServiceHost fixed_service;
    check("固定 FastFS pipe 不允许启用 SHARE-94 测试 Worker supervisor",
          !fixed_service.configure_test_service_owned_worker_supervisor(&error));

    ServiceHost unrelated_pipe(L"\\\\.\\pipe\\NotFastFSTest.share94");
    check("非 FastFS.Test pipe 不允许启用测试 Worker supervisor",
          !unrelated_pipe.configure_test_service_owned_worker_supervisor(&error));

    ServiceHost isolated_service(test_pipe(1));
    const bool enabled =
        isolated_service.configure_test_service_owned_worker_supervisor(&error);
    check("仅 SHARE-37 专用测试构建接受唯一隔离 test pipe",
          enabled && error.empty());
    check("隔离测试 supervisor 配置重复调用保持幂等",
          isolated_service.configure_test_service_owned_worker_supervisor(&error));

    std::printf("SUMMARY checks=%d failures=%d\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
