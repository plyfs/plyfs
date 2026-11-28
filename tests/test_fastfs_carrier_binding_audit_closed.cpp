// 真实 production 库：默认关闭和普通进程 provider 写前拒绝，不打开机器 namespace。
#include "runtime/security/carrier_binding_audit.h"
#include <sddl.h>
#include <cstdio>
using namespace fastfs::security;
int main() {
    BYTE admin[SECURITY_MAX_SID_SIZE]{}; DWORD size = sizeof(admin); BOOL member = FALSE;
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admin, &size) || !CheckTokenMembership(nullptr, admin, &member)) return 1;
    if (member) { std::puts("SKIP ordinary token required"); return 77; }
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return 1;
    DWORD count = 0; GetTokenInformation(token, TokenUser, nullptr, 0, &count); std::vector<uint8_t> data(count);
    LPWSTR user = nullptr;
    if (!count || !GetTokenInformation(token, TokenUser, data.data(), count, &count) ||
        !ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER *>(data.data())->User.Sid, &user)) { CloseHandle(token); return 1; }
    fastfs::manager::CarrierBinding binding;
    binding.user_sid = user; LocalFree(user); binding.provider_sid = L"S-1-5-80-1-2-3-4-5";
    binding.installation_parent = L"D:\\FA07.Unopened\\FastFS-MountCarriers"; binding.anchor = binding.installation_parent + L"\\v2";
    fastfs_runtime_id_init(&binding.installation_config_id); binding.installation_config_id.bytes[0] = 1;
    fastfs_runtime_id_init(&binding.bootstrap_id); binding.bootstrap_id.bytes[0] = 2;
    fastfs_runtime_id_init(&binding.mount_id); binding.mount_id.bytes[0] = 3;
    binding.leaf_path = binding.anchor + L"\\" + binding.user_sid + L"\\mounts\\03000000000000000000000000000000";
    unsigned i = 0;
    for (auto *identity : {&binding.parent_identity, &binding.anchor_identity, &binding.user_identity, &binding.mounts_identity, &binding.leaf_identity}) {
        identity->volume_serial = 1; identity->file_id[0] = static_cast<uint8_t>(++i);
    }
    CarrierBindingAudit audit; CarrierBindingAuditOptions options; options.enabled = true; unsigned passed = 0;
    if (audit.open(binding, binding.mount_id, token) == FASTFS_STATUS_UNSUPPORTED && !audit.snapshot()) ++passed;
    auto absent = binding; absent.leaf_identity = {};
    if (audit.open(absent, absent.mount_id, token, options) == FASTFS_STATUS_INVALID_ARGUMENT && !audit.snapshot()) ++passed;
    std::string error;
    if (audit.open(binding, binding.mount_id, token, options, &error) == FASTFS_STATUS_ACCESS_DENIED && error.find("provider") != std::string::npos && !audit.snapshot()) ++passed;
    if (audit.revalidate() == FASTFS_STATUS_BUSY && !audit.snapshot()) ++passed;
    CloseHandle(token);
    std::printf("RESULT %u PASS / %u FAIL; production closed paths only\n", passed, 4 - passed); return passed == 4 ? 0 : 1;
}
