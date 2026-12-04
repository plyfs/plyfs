#include "shell_registration.h"
#include <ktmw32.h>
#include <atomic>
#include <cwchar>
#include <vector>

namespace fastfs::shell {
namespace {
constexpr wchar_t kTitle[] = L"PlyFS";
constexpr wchar_t kDirUnmountTitle[] = L"PlyFS Unmount";
constexpr wchar_t kV1Title[] = L"\u4f7f\u7528 PlyFS \u6253\u5f00\u4e3a\u6587\u4ef6\u5939";
constexpr wchar_t kV1Owner[] = L"PlyFS.Shell.v1";
constexpr wchar_t kLegacyVerbKey[] = L"*\\shell\\FastArchive.OpenAsFolder";
constexpr wchar_t kLegacyOwner[] = L"FastArchive.Shell.v1";
constexpr wchar_t kInprocKey[] = L"CLSID\\{15BE20FA-C4C0-458E-8BCF-6C90455AD271}\\InprocServer32";
constexpr wchar_t kDirUnmountInprocKey[] =
    L"CLSID\\{7C6A58B2-3E49-4F91-9A2E-4D12F8B50C94}\\InprocServer32";
constexpr wchar_t kDll[] = L"\\plyfs-shell-command.dll";
constexpr REGSAM kAccess = KEY_READ | KEY_WRITE | DELETE | KEY_WOW64_64KEY;
#ifdef FASTFS_SHELL_REGISTRATION_TEST_HOOKS
std::atomic<RegistrationBeforeCommit> g_before_commit{nullptr};
#endif

class Key final {
public:
    HKEY value = nullptr;
    ~Key() { close(); }
    void close() { if (value) { RegCloseKey(value); value = nullptr; } }
};
class Transaction final {
public:
    HANDLE value = INVALID_HANDLE_VALUE;
    bool committed = false;
    ~Transaction() {
        if (value != INVALID_HANDLE_VALUE) {
            if (!committed) RollbackTransaction(value);
            CloseHandle(value);
        }
    }
};
bool same_directory(const std::wstring &a, const std::wstring &b) {
    return CompareStringOrdinal(a.c_str(), static_cast<int>(a.size()), b.c_str(),
                                static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}
bool directory_valid(const std::wstring &path) {
    if (path.size() < 4 || path.size() > 32000 || path[1] != L':' || path[2] != L'\\' ||
        !((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) ||
        path.back() == L'\\') return false;
    for (size_t i = 0; i < path.size(); ++i) {
        wchar_t c = path[i];
        if (c < 32 || c == L'/' || c == L'"' || c == L'<' || c == L'>' || c == L'|' ||
            c == L'*' || c == L'?' || (c == L':' && i != 1)) return false;
    }
    for (size_t start = 3; start < path.size();) {
        const auto end = path.find(L'\\', start);
        auto component = path.substr(start, end == std::wstring::npos ? end : end - start);
        if (component.empty() || component == L"." || component == L".." ||
            component.back() == L'.' || component.back() == L' ') return false;
        auto base = component.substr(0, component.find(L'.'));
        while (!base.empty() && base.back() == L' ') base.pop_back();
        if (_wcsicmp(base.c_str(), L"CON") == 0 || _wcsicmp(base.c_str(), L"PRN") == 0 ||
            _wcsicmp(base.c_str(), L"AUX") == 0 || _wcsicmp(base.c_str(), L"NUL") == 0 ||
            _wcsicmp(base.c_str(), L"CONIN$") == 0 || _wcsicmp(base.c_str(), L"CONOUT$") == 0)
            return false;
        if (base.size() == 4 && (_wcsnicmp(base.c_str(), L"COM", 3) == 0 ||
            _wcsnicmp(base.c_str(), L"LPT", 3) == 0) &&
            ((base[3] >= L'1' && base[3] <= L'9') || base[3] == 0xb9 ||
             base[3] == 0xb2 || base[3] == 0xb3)) return false;
        if (end == std::wstring::npos) break;
        start = end + 1;
    }
    return true;
}
DWORD result(DWORD code, std::wstring *detail, const wchar_t *message) {
    if (detail) *detail = message;
    return code;
}
DWORD open_key(HKEY root, const wchar_t *path, HANDLE transaction, Key *out, bool *exists) {
    DWORD code = RegOpenKeyTransactedW(root, path, 0, kAccess, &out->value, transaction, nullptr);
    *exists = code == ERROR_SUCCESS;
    return code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND ? ERROR_SUCCESS : code;
}
DWORD string_value(HKEY key, const wchar_t *name, std::wstring *out) {
    DWORD type = 0, bytes = 0;
    DWORD code = RegQueryValueExW(key, name, nullptr, &type, nullptr, &bytes);
    if (code != ERROR_SUCCESS) return code;
    if (type != REG_SZ || bytes < sizeof(wchar_t) || bytes > 65536 || bytes % sizeof(wchar_t))
        return ERROR_INVALID_DATA;
    std::vector<wchar_t> data(bytes / sizeof(wchar_t));
    code = RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<BYTE *>(data.data()), &bytes);
    if (code != ERROR_SUCCESS) return code;
    if (type != REG_SZ || bytes != data.size() * sizeof(wchar_t) || data.back() != 0)
        return ERROR_INVALID_DATA;
    out->assign(data.data(), data.size() - 1);
    return out->find(L'\0') == std::wstring::npos ? ERROR_SUCCESS : ERROR_INVALID_DATA;
}
DWORD exact_value(HKEY key, const wchar_t *name, const wchar_t *expected) {
    std::wstring actual;
    DWORD code = string_value(key, name, &actual);
    return code != ERROR_SUCCESS ? code : actual == expected ? ERROR_SUCCESS : ERROR_INVALID_DATA;
}
DWORD shape(HKEY key, DWORD values, const wchar_t *child) {
    DWORD children = 0, count = 0;
    DWORD code = RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, &children, nullptr, nullptr,
                                  &count, nullptr, nullptr, nullptr, nullptr);
    if (code != ERROR_SUCCESS) return code;
    if (count != values || children != (child ? 1u : 0u)) return ERROR_INVALID_DATA;
    if (child) {
        wchar_t name[64];
        DWORD length = 64;
        code = RegEnumKeyExW(key, 0, name, &length, nullptr, nullptr, nullptr, nullptr);
        if (code != ERROR_SUCCESS) return code;
        if (_wcsicmp(name, child) != 0) return ERROR_INVALID_DATA;
    }
    return ERROR_SUCCESS;
}
DWORD snapshot_pair(HKEY cls, HKEY inproc, HKEY verb,
                    const wchar_t *expected_title,
                    const wchar_t *expected_owner,
                    const wchar_t *expected_clsid_text,
                    std::wstring *directory) {
    DWORD code = shape(cls, 3, L"InprocServer32");
    if (!code) code = shape(inproc, 2, nullptr);
    if (!code) code = shape(verb, 5, nullptr);
    if (!code) code = exact_value(cls, L"", expected_title);
    if (!code) code = exact_value(cls, L"PlyFSOwner", expected_owner);
    if (!code) code = string_value(cls, L"PlyFSProductDirectory", directory);
    if (!code && !directory_valid(*directory)) code = ERROR_INVALID_DATA;
    if (!code) code = exact_value(inproc, L"ThreadingModel", L"Both");
    if (!code) code = exact_value(verb, L"", expected_title);
    if (!code) code = exact_value(verb, L"PlyFSOwner", expected_owner);
    if (!code) code = exact_value(verb, L"ExplorerCommandHandler", expected_clsid_text);
    if (!code) code = exact_value(verb, L"MultiSelectModel", L"Single");
    std::wstring value;
    if (!code) code = string_value(verb, L"PlyFSProductDirectory", &value);
    if (!code && !same_directory(value, *directory)) code = ERROR_INVALID_DATA;
    if (!code) code = string_value(inproc, L"", &value);
    if (!code && !same_directory(value, *directory + kDll)) code = ERROR_INVALID_DATA;
    return code;
}
DWORD snapshot_v2(HKEY cls, HKEY inproc, HKEY verb,
                  HKEY dir_cls, HKEY dir_inproc, HKEY dir_verb,
                  std::wstring *directory) {
    DWORD code = snapshot_pair(cls, inproc, verb, kTitle, kRegistrationOwner,
                               kCommandClsidText, directory);
    std::wstring dir_directory;
    if (!code) {
        code = snapshot_pair(dir_cls, dir_inproc, dir_verb, kDirUnmountTitle,
                             kRegistrationOwner, kDirUnmountClsidText, &dir_directory);
    }
    if (!code && !same_directory(*directory, dir_directory)) code = ERROR_INVALID_DATA;
    return code;
}
DWORD set(HKEY key, const wchar_t *name, const std::wstring &value) {
    return RegSetValueExW(key, name, 0, REG_SZ, reinterpret_cast<const BYTE *>(value.c_str()),
                          static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
}
DWORD create(HKEY root, const wchar_t *path, HANDLE transaction, Key *key) {
    if (key->value) return ERROR_SUCCESS;
    DWORD disposition = 0;
    DWORD code = RegCreateKeyTransactedW(root, path, 0, nullptr, REG_OPTION_NON_VOLATILE,
                                        kAccess, nullptr, &key->value, &disposition, transaction, nullptr);
    // 初读为缺失的叶键必须仍是本事务创建；不覆盖并发出现的未知内容。
    return code ? code : disposition == REG_CREATED_NEW_KEY ? ERROR_SUCCESS : ERROR_ALREADY_EXISTS;
}
DWORD write_pair(HKEY classes_root, HANDLE transaction,
                 const wchar_t *cls_path, const wchar_t *inproc_path, const wchar_t *verb_path,
                 const wchar_t *title, const wchar_t *clsid_text,
                 const std::wstring &product_directory,
                 Key *cls, Key *inproc, Key *verb) {
    DWORD code = create(classes_root, cls_path, transaction, cls);
    if (!code) code = create(classes_root, inproc_path, transaction, inproc);
    if (!code) code = create(classes_root, verb_path, transaction, verb);
    if (!code) code = set(cls->value, L"", title);
    if (!code) code = set(cls->value, L"PlyFSOwner", kRegistrationOwner);
    if (!code) code = set(cls->value, L"PlyFSProductDirectory", product_directory);
    if (!code) code = set(inproc->value, L"", product_directory + kDll);
    if (!code) code = set(inproc->value, L"ThreadingModel", L"Both");
    if (!code) code = set(verb->value, L"", title);
    if (!code) code = set(verb->value, L"PlyFSOwner", kRegistrationOwner);
    if (!code) code = set(verb->value, L"PlyFSProductDirectory", product_directory);
    if (!code) code = set(verb->value, L"ExplorerCommandHandler", clsid_text);
    if (!code) code = set(verb->value, L"MultiSelectModel", L"Single");
    return code;
}
} // namespace

#ifdef FASTFS_SHELL_REGISTRATION_TEST_HOOKS
void registration_test_before_commit(RegistrationBeforeCommit hook) { g_before_commit.store(hook); }
#endif

DWORD apply_registration(HKEY classes_root, const RegistrationRequest &request, std::wstring *detail) {
    try {
        if (!classes_root || classes_root == INVALID_HANDLE_VALUE || sizeof(void *) != 8 ||
            !directory_valid(request.product_directory) ||
            (!request.expected_previous_directory.empty() && !directory_valid(request.expected_previous_directory)) ||
            (request.action != RegistrationAction::Register && request.action != RegistrationAction::Unregister))
            return result(ERROR_INVALID_PARAMETER, detail, L"注册请求必须使用 x64 和规范绝对本地目录");
        Transaction transaction;
        transaction.value = CreateTransaction(nullptr, nullptr, 0, 0, 0, 0, nullptr);
        if (transaction.value == INVALID_HANDLE_VALUE)
            return result(GetLastError(), detail, L"无法创建注册事务，未执行非事务回退");
        Key cls, inproc, verb, dir_cls, dir_inproc, dir_verb;
        bool cls_exists = false, inproc_exists = false, verb_exists = false;
        bool dir_cls_exists = false, dir_inproc_exists = false, dir_verb_exists = false;
        DWORD code = open_key(classes_root, kRegistrationClassKey, transaction.value, &cls, &cls_exists);
        if (!code) code = open_key(classes_root, kInprocKey, transaction.value, &inproc, &inproc_exists);
        if (!code) code = open_key(classes_root, kRegistrationVerbKey, transaction.value, &verb, &verb_exists);
        if (!code) code = open_key(classes_root, kDirUnmountClassKey, transaction.value, &dir_cls, &dir_cls_exists);
        if (!code) code = open_key(classes_root, kDirUnmountInprocKey, transaction.value, &dir_inproc, &dir_inproc_exists);
        if (!code) code = open_key(classes_root, kDirUnmountVerbKey, transaction.value, &dir_verb, &dir_verb_exists);
        if (code) return result(code, detail, L"读取注册快照失败，事务已回滚");
        const bool file_all = cls_exists && inproc_exists && verb_exists;
        const bool dir_none = !dir_cls_exists && !dir_inproc_exists && !dir_verb_exists;
        const bool dir_all = dir_cls_exists && dir_inproc_exists && dir_verb_exists;
        const bool empty = !cls_exists && !inproc_exists && !verb_exists && dir_none;
        bool migrated_legacy = false;
        bool is_v1_layout = false;
        if (request.action == RegistrationAction::Register &&
            request.migrate_legacy_or_relocate) {
            Key legacy_verb;
            bool legacy_verb_exists = false;
            code = open_key(classes_root, kLegacyVerbKey, transaction.value,
                            &legacy_verb, &legacy_verb_exists);
            if (code) return result(code, detail, L"读取历史注册快照失败，事务已回滚");
            if (legacy_verb_exists &&
                exact_value(legacy_verb.value, L"FastFSOwner", kLegacyOwner) == ERROR_SUCCESS) {
                legacy_verb.close();
                code = RegDeleteKeyTransactedW(classes_root, kLegacyVerbKey,
                                               KEY_WOW64_64KEY, 0,
                                               transaction.value, nullptr);
                if (code) return result(code, detail, L"清理历史 FastArchive 右键键失败，事务已回滚");
                migrated_legacy = true;
            }
            if (cls_exists &&
                exact_value(cls.value, L"FastFSOwner", kLegacyOwner) == ERROR_SUCCESS) {
                RegDeleteValueW(cls.value, L"FastFSOwner");
                RegDeleteValueW(cls.value, L"FastFSProductDirectory");
                migrated_legacy = true;
            }
        }
        std::wstring previous;
        if (!empty && !migrated_legacy) {
            if (file_all && dir_all) {
                code = snapshot_v2(cls.value, inproc.value, verb.value,
                                   dir_cls.value, dir_inproc.value, dir_verb.value, &previous);
            } else if (file_all && dir_none &&
                       (request.migrate_legacy_or_relocate || request.action == RegistrationAction::Unregister)) {
                code = snapshot_pair(cls.value, inproc.value, verb.value,
                                     kV1Title, kV1Owner, kCommandClsidText, &previous);
                if (code == ERROR_SUCCESS) {
                    is_v1_layout = true;
                }
            } else {
                return result(ERROR_INVALID_DATA, detail, L"发现不完整旧注册，保留全部原内容");
            }
            if (code) return result(code, detail, L"旧注册归属、固定值或子键形状不匹配，未写入");
            if (!request.expected_previous_directory.empty() &&
                !same_directory(previous, request.expected_previous_directory))
                return result(ERROR_REVISION_MISMATCH, detail, L"预期旧目录与完整快照不匹配");
            if (!same_directory(previous, request.product_directory) &&
                !request.migrate_legacy_or_relocate &&
                (request.action == RegistrationAction::Unregister || request.expected_previous_directory.empty()))
                return result(ERROR_REVISION_MISMATCH, detail, L"目录不匹配；切换目录必须显式指定旧目录");
        } else if (empty && !request.expected_previous_directory.empty()) {
            return result(ERROR_REVISION_MISMATCH, detail, L"预期旧注册不存在，未写入");
        }
        if (request.action == RegistrationAction::Register) {
            code = write_pair(classes_root, transaction.value,
                              kRegistrationClassKey, kInprocKey, kRegistrationVerbKey,
                              kTitle, kCommandClsidText, request.product_directory,
                              &cls, &inproc, &verb);
            if (!code) {
                code = write_pair(classes_root, transaction.value,
                                  kDirUnmountClassKey, kDirUnmountInprocKey, kDirUnmountVerbKey,
                                  kDirUnmountTitle, kDirUnmountClsidText, request.product_directory,
                                  &dir_cls, &dir_inproc, &dir_verb);
            }
        } else if (!empty) {
            inproc.close(); cls.close(); verb.close();
            dir_inproc.close(); dir_cls.close(); dir_verb.close();
            code = RegDeleteKeyTransactedW(classes_root, kInprocKey, KEY_WOW64_64KEY, 0, transaction.value, nullptr);
            if (!code) code = RegDeleteKeyTransactedW(classes_root, kRegistrationClassKey, KEY_WOW64_64KEY, 0, transaction.value, nullptr);
            if (!code) code = RegDeleteKeyTransactedW(classes_root, kRegistrationVerbKey, KEY_WOW64_64KEY, 0, transaction.value, nullptr);
            if (!is_v1_layout) {
                if (!code) code = RegDeleteKeyTransactedW(classes_root, kDirUnmountInprocKey, KEY_WOW64_64KEY, 0, transaction.value, nullptr);
                if (!code) code = RegDeleteKeyTransactedW(classes_root, kDirUnmountClassKey, KEY_WOW64_64KEY, 0, transaction.value, nullptr);
                if (!code) code = RegDeleteKeyTransactedW(classes_root, kDirUnmountVerbKey, KEY_WOW64_64KEY, 0, transaction.value, nullptr);
            }
        }
        if (code) return result(code, detail, L"注册写入或卸载失败，事务已回滚");
#ifdef FASTFS_SHELL_REGISTRATION_TEST_HOOKS
        if (auto hook = g_before_commit.load()) hook();
#endif
        // 可能分配内存的输出在提交前完成，提交后不再有可抛异常的工作。
        result(ERROR_SUCCESS, detail, request.action == RegistrationAction::Register ?
               L"注册事务已提交" : L"精确卸载事务已提交");
        if (!CommitTransaction(transaction.value))
            return result(GetLastError(), detail, L"提交注册事务失败，未执行非事务回退");
        transaction.committed = true;
        return ERROR_SUCCESS;
    } catch (...) {
        if (detail) { try { *detail = L"注册事务异常，全部修改已回滚"; } catch (...) {} }
        return ERROR_OPERATION_ABORTED;
    }
}
} // namespace fastfs::shell
