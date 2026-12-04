#ifndef FASTFS_SHELL_REGISTRATION_H
#define FASTFS_SHELL_REGISTRATION_H
#include <windows.h>
#include <string>

namespace fastfs::shell {
inline constexpr wchar_t kCommandClsidText[] = L"{15BE20FA-C4C0-458E-8BCF-6C90455AD271}";
inline constexpr wchar_t kRegistrationClassKey[] =
    L"CLSID\\{15BE20FA-C4C0-458E-8BCF-6C90455AD271}";
inline constexpr wchar_t kRegistrationVerbKey[] = L"*\\shell\\PlyFS.OpenAsFolder";
inline constexpr wchar_t kDirUnmountClsidText[] = L"{7C6A58B2-3E49-4F91-9A2E-4D12F8B50C94}";
inline constexpr wchar_t kDirUnmountClassKey[] =
    L"CLSID\\{7C6A58B2-3E49-4F91-9A2E-4D12F8B50C94}";
inline constexpr wchar_t kDirUnmountVerbKey[] = L"Directory\\shell\\PlyFS.Unmount";
inline constexpr wchar_t kRegistrationOwner[] = L"PlyFS.Shell.v2";

enum class RegistrationAction { Register, Unregister };
struct RegistrationRequest {
    RegistrationAction action = RegistrationAction::Register;
    // 已规范化的绝对本地 bin 路径，无末尾分隔符；卸载无需旧文件仍存在。
    std::wstring product_directory;
    // 升级必须显式给出当前目录；空值只允许首次注册或同目录幂等重试。
    std::wstring expected_previous_directory;
    // 安装器模式：允许在校验归属为 PlyFS/历史 FastArchive 后，事务内迁移旧键或更新安装目录。
    bool migrate_legacy_or_relocate = false;
};

// classes_root 必须是调用方预先打开的 64 位 Classes 根。产品只用 HKCU\Software\Classes；
// 测试只用独占临时根。仅操作固定 CLSID、InprocServer32 和 verb，拒绝未知内容。
DWORD apply_registration(HKEY classes_root, const RegistrationRequest &request,
                         std::wstring *detail);
#ifdef FASTFS_SHELL_REGISTRATION_TEST_HOOKS
using RegistrationBeforeCommit = void (*)();
void registration_test_before_commit(RegistrationBeforeCommit hook);
#endif
} // namespace fastfs::shell
#endif
