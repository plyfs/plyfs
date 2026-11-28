/** FA05-I02B-6D：Normal Mount 单活动 session owner 专项。 */

#include "runtime/worker/normal_process_owner.h"

#include <windows.h>

#include <cstdio>
#include <string>

namespace {
int g_tests = 0;
int g_failures = 0;

#define CHECK(label, condition) do { \
    ++g_tests; \
    if (!(condition)) { \
        ++g_failures; \
        std::printf("FAIL: %s\n", label); \
    } \
} while (0)

std::wstring system_path(const wchar_t *leaf)
{
    wchar_t buffer[MAX_PATH]{};
    const UINT size = GetSystemDirectoryW(buffer, MAX_PATH);
    if (size == 0 || size >= MAX_PATH) return {};
    std::wstring path(buffer, size);
    path += L"\\";
    path += leaf;
    return path;
}
}

int main()
{
    using fastfs::worker::NormalProcessLaunchSpec;
    using fastfs::worker::NormalProcessOwner;
    using fastfs::worker::NormalProcessOwnerState;

    const std::wstring cmd = system_path(L"cmd.exe");
    const std::wstring system_dir = system_path(L"").substr(
        0, system_path(L"").find_last_of(L'\\'));
    NormalProcessLaunchSpec long_spec;
    long_spec.executable_path = cmd;
    long_spec.working_directory = system_dir;
    long_spec.arguments = {L"/c", L"ping -n 30 127.0.0.1 > nul"};

    NormalProcessOwner owner;
    std::string error;
    CHECK("owner 接受首个 session",
          owner.launch(long_spec, &error) && owner.running());
    const DWORD first_pid = owner.process_id();
    CHECK("owner 保存首个 process identity",
          first_pid != 0);
    CHECK("owner 拒绝重复 launch，不创建第二棵树",
          !owner.launch(long_spec, &error) && owner.process_id() == first_pid &&
          owner.state() == NormalProcessOwnerState::Running);
    CHECK("STOP 收口 owner session",
          owner.stop(5000, &error) &&
          owner.state() == NormalProcessOwnerState::Stopped);
    CHECK("STOP 终态幂等",
          owner.stop(1000, &error) &&
          owner.state() == NormalProcessOwnerState::Stopped);
    CHECK("STOPPED owner 不隐式重启",
          !owner.launch(long_spec, &error) &&
          owner.state() == NormalProcessOwnerState::Stopped);

    NormalProcessOwner failed_owner;
    NormalProcessLaunchSpec invalid = long_spec;
    invalid.executable_path = L"C:\\does-not-exist\\fastfs-owner.exe";
    CHECK("启动失败进入终态",
          !failed_owner.launch(invalid, &error) &&
          failed_owner.state() == NormalProcessOwnerState::Failed);
    CHECK("FAILED owner 不隐式重启",
          !failed_owner.launch(long_spec, &error) &&
          failed_owner.state() == NormalProcessOwnerState::Failed);

    std::printf("==== Worker Process Owner: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
