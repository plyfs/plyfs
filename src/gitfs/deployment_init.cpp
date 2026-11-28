// SL-4.37：受控部署根初始化器与受限 Windows DACL / 账本只读核验实现。
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "deployment_init.h"
#include <windows.h>
#include <aclapi.h>
#include <knownfolders.h>
#include <shlobj.h>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace gitfs {
namespace {

namespace fs = std::filesystem;

struct HandleCloser {
    HANDLE value = nullptr;
    explicit HandleCloser(HANDLE h = nullptr) : value(h == INVALID_HANDLE_VALUE ? nullptr : h) {}
    ~HandleCloser() {
        if (value) CloseHandle(value);
    }
    HandleCloser(const HandleCloser &) = delete;
    HandleCloser &operator=(const HandleCloser &) = delete;
};

struct LocalMemGuard {
    void *ptr = nullptr;
    ~LocalMemGuard() {
        if (ptr) LocalFree(ptr);
    }
    LocalMemGuard(const LocalMemGuard &) = delete;
    LocalMemGuard &operator=(const LocalMemGuard &) = delete;
    LocalMemGuard() = default;
};

constexpr DWORD kWriteOrControlAccessMask =
    GENERIC_ALL | GENERIC_WRITE | WRITE_DAC | WRITE_OWNER | DELETE |
    FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
    FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD;

bool make_well_known_sid(WELL_KNOWN_SID_TYPE type, std::vector<BYTE> &out, uint32_t *err_out = nullptr) {
    out.assign(SECURITY_MAX_SID_SIZE, 0);
    DWORD sz = SECURITY_MAX_SID_SIZE;
    if (!CreateWellKnownSid(type, nullptr, out.data(), &sz)) {
        if (err_out) *err_out = GetLastError();
        out.clear();
        return false;
    }
    out.resize(sz);
    return true;
}

bool current_token_user_sid(std::vector<BYTE> &out, uint32_t *err_out = nullptr) {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        if (err_out) *err_out = GetLastError();
        return false;
    }
    HandleCloser tg(tok);
    DWORD needed = 0;
    GetTokenInformation(tok, TokenUser, nullptr, 0, &needed);
    if (!needed) {
        if (err_out) *err_out = GetLastError();
        return false;
    }
    std::vector<BYTE> buf(needed);
    if (!GetTokenInformation(tok, TokenUser, buf.data(), needed, &needed)) {
        if (err_out) *err_out = GetLastError();
        return false;
    }
    const auto *tu = reinterpret_cast<const TOKEN_USER *>(buf.data());
    if (!tu->User.Sid || !IsValidSid(tu->User.Sid)) {
        if (err_out) *err_out = ERROR_INVALID_SID;
        return false;
    }
    const DWORD sid_len = GetLengthSid(tu->User.Sid);
    out.resize(sid_len);
    std::memcpy(out.data(), tu->User.Sid, sid_len);
    return true;
}

bool normalize_absolute_no_dot(const std::wstring &raw, fs::path &norm_out, std::string *err) {
    if (raw.empty() || raw.find(L'\0') != std::wstring::npos) {
        if (err) *err = "部署根路径为空或含 NUL";
        return false;
    }
    fs::path p(raw);
    if (!p.is_absolute()) {
        if (err) *err = "部署根路径必须是绝对路径";
        return false;
    }
    for (const auto &comp : p) {
        const auto &s = comp.native();
        if (s == L"." || s == L"..") {
            if (err) *err = "部署根路径包含相对段";
            return false;
        }
    }
    p = p.lexically_normal().make_preferred();
    std::wstring s = p.native();
    while (s.size() > 3 && (s.back() == L'\\' || s.back() == L'/')) s.pop_back();
    norm_out = fs::path(s);
    return true;
}

DeploymentCode probe_existing_chain_no_reparse(const fs::path &target, bool allow_missing_tail,
                                               bool expect_dir_if_exists, uint32_t *win32_out,
                                               std::string *detail_out) {
    fs::path cur = target.root_path();
    for (const auto &part : target.relative_path()) {
        cur /= part;
        const bool is_leaf = (cur == target);
        HandleCloser h(CreateFileW(cur.c_str(), FILE_READ_ATTRIBUTES,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   nullptr, OPEN_EXISTING,
                                   FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
        if (!h.value) {
            const DWORD gle = GetLastError();
            if (gle == ERROR_FILE_NOT_FOUND || gle == ERROR_PATH_NOT_FOUND) {
                if (allow_missing_tail) return DeploymentCode::Ok;
                if (win32_out) *win32_out = gle;
                if (detail_out) *detail_out = "部署路径节点缺失: " + cur.string();
                return DeploymentCode::Missing;
            }
            if (win32_out) *win32_out = gle;
            if (detail_out) *detail_out = "无法访问路径节点 err=" + std::to_string(gle);
            return DeploymentCode::IoError;
        }
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(h.value, &info)) {
            const DWORD gle = GetLastError();
            if (win32_out) *win32_out = gle;
            if (detail_out) *detail_out = "查询路径属性失败 err=" + std::to_string(gle);
            return DeploymentCode::IoError;
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            if (win32_out) *win32_out = ERROR_REPARSE_TAG_MISMATCH;
            if (detail_out) *detail_out = "检测到重解析点/联接/符号链接，拒绝信任";
            return DeploymentCode::ReparseDetected;
        }
        const bool is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (!is_leaf && !is_dir) {
            if (win32_out) *win32_out = ERROR_DIRECTORY;
            if (detail_out) *detail_out = "父级节点不是目录";
            return DeploymentCode::InvalidLayout;
        }
        if (is_leaf && is_dir != expect_dir_if_exists) {
            if (win32_out) *win32_out = expect_dir_if_exists ? ERROR_DIRECTORY : ERROR_INVALID_DATA;
            if (detail_out) *detail_out = expect_dir_if_exists ? "期望目录但实为文件" : "期望账本文件但实为目录";
            return DeploymentCode::InvalidLayout;
        }
        if (is_leaf && !is_dir && info.nNumberOfLinks != 1) {
            if (win32_out) *win32_out = ERROR_INVALID_DATA;
            if (detail_out) *detail_out = "账本文件硬链接数不为 1";
            return DeploymentCode::InvalidLayout;
        }
    }
    return DeploymentCode::Ok;
}

bool apply_protected_dacl(const std::wstring &object_path, DeploymentAclMode mode,
                          bool is_dir, uint32_t *err_out, std::string *detail_out) {
    std::vector<BYTE> sys_sid, admin_sid, cur_sid;
    if (!make_well_known_sid(WinLocalSystemSid, sys_sid, err_out) ||
        !make_well_known_sid(WinBuiltinAdministratorsSid, admin_sid, err_out)) {
        if (detail_out) *detail_out = "构建 SYSTEM/Administrators SID 失败";
        return false;
    }
    if (mode == DeploymentAclMode::TestingCurrentUserProtected &&
        !current_token_user_sid(cur_sid, err_out)) {
        if (detail_out) *detail_out = "读取当前令牌用户 SID 失败";
        return false;
    }

    const DWORD inheritance = is_dir ? (SUB_CONTAINERS_AND_OBJECTS_INHERIT) : NO_INHERITANCE;
    std::vector<EXPLICIT_ACCESSW> eas;
    auto push_ea = [&](std::vector<BYTE> &sid_bytes) {
        EXPLICIT_ACCESSW ea{};
        ea.grfAccessPermissions = FILE_ALL_ACCESS;
        ea.grfAccessMode = GRANT_ACCESS;
        ea.grfInheritance = inheritance;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
        ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(sid_bytes.data());
        eas.push_back(ea);
    };
    push_ea(sys_sid);
    push_ea(admin_sid);
    if (mode == DeploymentAclMode::TestingCurrentUserProtected) {
        EXPLICIT_ACCESSW ea{};
        ea.grfAccessPermissions = FILE_ALL_ACCESS;
        ea.grfAccessMode = GRANT_ACCESS;
        ea.grfInheritance = inheritance;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea.Trustee.TrusteeType = TRUSTEE_IS_USER;
        ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(cur_sid.data());
        eas.push_back(ea);
    }

    PACL new_dacl_raw = nullptr;
    const DWORD acl_rc = SetEntriesInAclW(static_cast<ULONG>(eas.size()), eas.data(), nullptr, &new_dacl_raw);
    LocalMemGuard acl_guard;
    acl_guard.ptr = new_dacl_raw;
    if (acl_rc != ERROR_SUCCESS || !new_dacl_raw) {
        if (err_out) *err_out = acl_rc;
        if (detail_out) *detail_out = "SetEntriesInAclW 失败 err=" + std::to_string(acl_rc);
        return false;
    }

    std::wstring mutable_path = object_path;
    const DWORD set_rc = SetNamedSecurityInfoW(
        mutable_path.data(), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, new_dacl_raw, nullptr);
    if (set_rc != ERROR_SUCCESS) {
        if (err_out) *err_out = set_rc;
        if (detail_out) *detail_out = "SetNamedSecurityInfoW 失败 err=" + std::to_string(set_rc);
        return false;
    }
    return true;
}

DeploymentCode verify_single_object_dacl(const std::wstring &path, bool require_admin_only,
                                         bool *acl_protected_out, bool *no_unpriv_out,
                                         uint32_t *win32_out, std::string *detail_out) {
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd_raw = nullptr;
    const DWORD rc = GetNamedSecurityInfoW(
        path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        nullptr, nullptr, &dacl, nullptr, &sd_raw);
    LocalMemGuard sd_guard;
    sd_guard.ptr = sd_raw;
    if (rc != ERROR_SUCCESS || !sd_raw) {
        if (win32_out) *win32_out = rc;
        if (detail_out) *detail_out = "GetNamedSecurityInfoW 读取 DACL 失败 err=" + std::to_string(rc);
        return DeploymentCode::IoError;
    }

    SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
    DWORD rev = 0;
    if (!GetSecurityDescriptorControl(sd_raw, &ctrl, &rev)) {
        const DWORD gle = GetLastError();
        if (win32_out) *win32_out = gle;
        if (detail_out) *detail_out = "GetSecurityDescriptorControl 失败 err=" + std::to_string(gle);
        return DeploymentCode::IoError;
    }
    const bool has_dacl = (ctrl & SE_DACL_PRESENT) != 0 && dacl != nullptr;
    const bool protected_dacl = (ctrl & SE_DACL_PROTECTED) != 0;
    if (!has_dacl || !protected_dacl) {
        if (acl_protected_out) *acl_protected_out = false;
        if (detail_out) *detail_out = has_dacl ? "DACL 未设置 PROTECTED_DACL 禁止继承" : "DACL 缺失或为 NULL DACL";
        return DeploymentCode::WeakAcl;
    }
    if (acl_protected_out) *acl_protected_out = true;

    ACL_SIZE_INFORMATION acl_info{};
    if (!GetAclInformation(dacl, &acl_info, sizeof(acl_info), AclSizeInformation) || acl_info.AceCount == 0) {
        if (detail_out) *detail_out = "DACL ACE 信息无效或为空";
        return DeploymentCode::WeakAcl;
    }

    std::vector<BYTE> sys_sid, admin_sid, world_sid, auth_sid, users_sid, anon_sid;
    if (!make_well_known_sid(WinLocalSystemSid, sys_sid) ||
        !make_well_known_sid(WinBuiltinAdministratorsSid, admin_sid) ||
        !make_well_known_sid(WinWorldSid, world_sid) ||
        !make_well_known_sid(WinAuthenticatedUserSid, auth_sid) ||
        !make_well_known_sid(WinBuiltinUsersSid, users_sid) ||
        !make_well_known_sid(WinAnonymousSid, anon_sid)) {
        if (detail_out) *detail_out = "构造标准 SID 用于 ACL 比对失败";
        return DeploymentCode::IoError;
    }

    for (DWORD i = 0; i < acl_info.AceCount; ++i) {
        LPVOID ace_raw = nullptr;
        if (!GetAce(dacl, i, &ace_raw) || !ace_raw) continue;
        const auto *hdr = reinterpret_cast<const ACE_HEADER *>(ace_raw);
        if (hdr->AceFlags & INHERIT_ONLY_ACE) continue;
        if (hdr->AceType == ACCESS_ALLOWED_ACE_TYPE) {
            const auto *allowed = reinterpret_cast<const ACCESS_ALLOWED_ACE *>(ace_raw);
            PSID sid = const_cast<DWORD *>(&allowed->SidStart);
            const ACCESS_MASK mask = allowed->Mask;
            if ((mask & kWriteOrControlAccessMask) == 0) continue;

            if (EqualSid(sid, world_sid.data()) || EqualSid(sid, auth_sid.data()) ||
                EqualSid(sid, users_sid.data()) || EqualSid(sid, anon_sid.data())) {
                if (no_unpriv_out) *no_unpriv_out = false;
                if (detail_out) *detail_out = "DACL 授予非特权组（Everyone/Users/AuthenticatedUsers）写/控制权限";
                return DeploymentCode::WeakAcl;
            }
            if (require_admin_only && !EqualSid(sid, sys_sid.data()) && !EqualSid(sid, admin_sid.data())) {
                if (no_unpriv_out) *no_unpriv_out = false;
                if (detail_out) *detail_out = "生产模式 DACL 存在非 SYSTEM/Administrators 写/控制权限 ACE";
                return DeploymentCode::WeakAcl;
            }
        }
    }

    if (no_unpriv_out) *no_unpriv_out = true;
    return DeploymentCode::Ok;
}

} // namespace

const char *deployment_code_name(DeploymentCode code) {
    switch (code) {
    case DeploymentCode::Ok: return "Ok";
    case DeploymentCode::Missing: return "Missing";
    case DeploymentCode::AlreadyInitialized: return "AlreadyInitialized";
    case DeploymentCode::ReparseDetected: return "ReparseDetected";
    case DeploymentCode::WeakAcl: return "WeakAcl";
    case DeploymentCode::InvalidLayout: return "InvalidLayout";
    case DeploymentCode::LedgerBlockedOrCorrupt: return "LedgerBlockedOrCorrupt";
    case DeploymentCode::IoError: return "IoError";
    case DeploymentCode::Busy: return "Busy";
    }
    return "Unknown";
}

bool resolve_production_deployment_root(std::wstring *root_dir, std::string *err) {
    if (err) err->clear();
    if (!root_dir) return false;
    root_dir->clear();
    PWSTR pd = nullptr;
    const HRESULT hr = SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DONT_VERIFY, nullptr, &pd);
    if (FAILED(hr) || !pd) {
        if (pd) CoTaskMemFree(pd);
        if (err) *err = "ProgramData 已知目录查询失败 hr=" + std::to_string(static_cast<long>(hr));
        return false;
    }
    fs::path p = fs::path(pd) / L"FastGit";
    CoTaskMemFree(pd);
    *root_dir = p.make_preferred().native();
    return true;
}

DeploymentInitResult initialize_deployment_root(const std::wstring &root_dir,
                                                const DeploymentInitOptions &opts) {
    DeploymentInitResult out;
    fs::path norm_root;
    if (!normalize_absolute_no_dot(root_dir, norm_root, &out.detail)) {
        out.code = DeploymentCode::InvalidLayout;
        out.win32_error = ERROR_INVALID_NAME;
        return out;
    }
    const fs::path lc_dir = norm_root / L"lifecycle";
    const fs::path ledger_path = lc_dir / L"ledger";

    const DWORD existing_ledger_attr = GetFileAttributesW(ledger_path.c_str());
    if (existing_ledger_attr != INVALID_FILE_ATTRIBUTES) {
        out.code = DeploymentCode::AlreadyInitialized;
        out.win32_error = ERROR_FILE_EXISTS;
        out.detail = "账本已存在，严禁覆盖、重置或截断现有记录";
        return out;
    }

    std::string probe_detail;
    uint32_t probe_err = 0;
    const DeploymentCode root_probe = probe_existing_chain_no_reparse(norm_root, true, true, &probe_err, &probe_detail);
    if (root_probe != DeploymentCode::Ok) {
        out.code = root_probe;
        out.win32_error = probe_err;
        out.detail = probe_detail;
        return out;
    }
    const DeploymentCode lc_probe = probe_existing_chain_no_reparse(lc_dir, true, true, &probe_err, &probe_detail);
    if (lc_probe != DeploymentCode::Ok) {
        out.code = lc_probe;
        out.win32_error = probe_err;
        out.detail = probe_detail;
        return out;
    }

    std::error_code ec;
    if (!fs::exists(norm_root, ec) && !fs::create_directories(norm_root, ec)) {
        out.code = DeploymentCode::IoError;
        out.win32_error = static_cast<uint32_t>(ec.value() ? ec.value() : ERROR_CANNOT_MAKE);
        out.detail = "创建部署根目录失败: " + ec.message();
        return out;
    }
    if (!apply_protected_dacl(norm_root.native(), opts.acl_mode, true, &out.win32_error, &out.detail)) {
        out.code = DeploymentCode::IoError;
        return out;
    }

    if (!fs::exists(lc_dir, ec) && !fs::create_directory(lc_dir, ec)) {
        out.code = DeploymentCode::IoError;
        out.win32_error = static_cast<uint32_t>(ec.value() ? ec.value() : ERROR_CANNOT_MAKE);
        out.detail = "创建 lifecycle 目录失败: " + ec.message();
        return out;
    }
    if (!apply_protected_dacl(lc_dir.native(), opts.acl_mode, true, &out.win32_error, &out.detail)) {
        out.code = DeploymentCode::IoError;
        return out;
    }

    const GateResult gr = LifecycleGate::initialize_ledger_explicit(ledger_path.native());
    if (!gr) {
        out.code = (gr.code == GateCode::Blocked) ? DeploymentCode::ReparseDetected : DeploymentCode::IoError;
        out.win32_error = gr.win32_error;
        out.detail = "写入创世 Idle 账本失败: " + gr.detail;
        return out;
    }
    if (!apply_protected_dacl(ledger_path.native(), opts.acl_mode, false, &out.win32_error, &out.detail)) {
        out.code = DeploymentCode::IoError;
        return out;
    }

    DeploymentVerifyOptions vopts;
    vopts.require_admin_only = (opts.acl_mode == DeploymentAclMode::ProductionAdminOnly);
    out.verification = verify_deployment_root(norm_root.native(), vopts);
    out.code = out.verification.code;
    out.win32_error = out.verification.win32_error;
    out.detail = out.verification.detail;
    out.initialized = out.verification.healthy;
    return out;
}

DeploymentVerifyResult verify_deployment_root(const std::wstring &root_dir,
                                            const DeploymentVerifyOptions &opts) {
    DeploymentVerifyResult res;
    fs::path norm_root;
    if (!normalize_absolute_no_dot(root_dir, norm_root, &res.detail)) {
        res.code = DeploymentCode::InvalidLayout;
        res.win32_error = ERROR_INVALID_NAME;
        return res;
    }
    res.root_dir = norm_root.native();
    res.lifecycle_dir = (norm_root / L"lifecycle").native();
    res.ledger_path = (norm_root / L"lifecycle" / L"ledger").native();

    for (const auto &item : {std::make_pair(res.root_dir, true),
                            std::make_pair(res.lifecycle_dir, true),
                            std::make_pair(res.ledger_path, false)}) {
        const DeploymentCode pc = probe_existing_chain_no_reparse(
            item.first, false, item.second, &res.win32_error, &res.detail);
        if (pc != DeploymentCode::Ok) {
            res.code = pc;
            return res;
        }
    }
    res.reparse_free = true;

    for (const std::wstring &obj : {res.root_dir, res.lifecycle_dir, res.ledger_path}) {
        bool obj_prot = false;
        bool obj_priv = false;
        const DeploymentCode ac = verify_single_object_dacl(
            obj, opts.require_admin_only, &obj_prot, &obj_priv, &res.win32_error, &res.detail);
        if (ac != DeploymentCode::Ok) {
            res.acl_protected = obj_prot;
            res.no_unprivileged_write = obj_priv;
            res.code = ac;
            return res;
        }
    }
    res.acl_protected = true;
    res.no_unprivileged_write = true;

    const GateResult lres = LifecycleGate::verify_ledger_readonly(res.ledger_path, &res.ledger_snapshot);
    if (!lres) {
        res.win32_error = lres.win32_error;
        res.detail = lres.detail;
        res.code = (lres.code == GateCode::Unavailable)
                       ? DeploymentCode::Missing
                       : (lres.code == GateCode::Io ? DeploymentCode::IoError
                                                    : DeploymentCode::LedgerBlockedOrCorrupt);
        return res;
    }

    res.healthy = true;
    res.code = DeploymentCode::Ok;
    res.detail = "healthy";
    return res;
}

DeploymentVerifyResult verify_production_deployment() {
    std::wstring root;
    std::string err;
    if (!resolve_production_deployment_root(&root, &err)) {
        DeploymentVerifyResult r;
        r.code = DeploymentCode::IoError;
        r.detail = err;
        return r;
    }
    return verify_deployment_root(root, {true});
}

DeploymentResetResult reset_blocked_deployment_root(const std::wstring &root_dir,
                                                  const DeploymentInitOptions &opts,
                                                  const std::wstring &mutex_name) {
    DeploymentResetResult out;
    fs::path norm_root;
    if (!normalize_absolute_no_dot(root_dir, norm_root, &out.detail)) {
        out.code = DeploymentCode::InvalidLayout;
        out.win32_error = ERROR_INVALID_NAME;
        return out;
    }

    const fs::path lc_dir = norm_root / L"lifecycle";
    const fs::path ledger_path = lc_dir / L"ledger";
    const fs::path diag_path(ledger_path.native() + L".blocked.info");
    const fs::path archive_root = norm_root / L"archive";

    // 1. 校验目录链与账本/诊断侧车不存在重解析点或异常文件类型。
    for (const auto &item : {std::make_pair(norm_root.native(), true),
                            std::make_pair(lc_dir.native(), true),
                            std::make_pair(ledger_path.native(), false)}) {
        const DeploymentCode pc = probe_existing_chain_no_reparse(
            item.first, false, item.second, &out.win32_error, &out.detail);
        if (pc != DeploymentCode::Ok) {
            out.code = pc;
            return out;
        }
    }
    if (GetFileAttributesW(diag_path.c_str()) != INVALID_FILE_ATTRIBUTES) {
        const DeploymentCode pc = probe_existing_chain_no_reparse(
            diag_path.native(), false, false, &out.win32_error, &out.detail);
        if (pc != DeploymentCode::Ok) {
            out.code = pc;
            return out;
        }
    }
    if (GetFileAttributesW(archive_root.c_str()) != INVALID_FILE_ATTRIBUTES) {
        const DeploymentCode pc = probe_existing_chain_no_reparse(
            archive_root.native(), false, true, &out.win32_error, &out.detail);
        if (pc != DeploymentCode::Ok) {
            out.code = pc;
            return out;
        }
    }

    // 2. 复位前必须先确认现有目录与账本满足受保护 DACL。
    const bool require_admin = (opts.acl_mode == DeploymentAclMode::ProductionAdminOnly);
    for (const std::wstring &obj : {norm_root.native(), lc_dir.native(), ledger_path.native()}) {
        bool prot = false;
        bool priv = false;
        const DeploymentCode ac = verify_single_object_dacl(
            obj, require_admin, &prot, &priv, &out.win32_error, &out.detail);
        if (ac != DeploymentCode::Ok) {
            out.code = ac;
            return out;
        }
    }

    // 3. 若指定单槽互斥量，确认无存活监督者 G 持有，并在复位期间持锁防并发竞态。
    struct MutexReleaseGuard {
        HANDLE h = nullptr;
        bool held = false;
        ~MutexReleaseGuard() {
            if (held && h) ReleaseMutex(h);
        }
    };
    HandleCloser slot_mtx;
    MutexReleaseGuard slot_guard;
    if (!mutex_name.empty()) {
        slot_mtx.value = CreateMutexW(nullptr, FALSE, mutex_name.c_str());
        if (!slot_mtx.value) {
            out.code = DeploymentCode::IoError;
            out.win32_error = GetLastError();
            out.detail = "打开单槽互斥量失败";
            return out;
        }
        const DWORD wr = WaitForSingleObject(slot_mtx.value, 0);
        if (wr == WAIT_TIMEOUT) {
            out.code = DeploymentCode::Busy;
            out.win32_error = WAIT_TIMEOUT;
            out.detail = "检测到监督者 G 仍在运行并持有单槽互斥量；请先停止 supervisor-run 后再复位";
            return out;
        }
        if (wr == WAIT_FAILED) {
            out.code = DeploymentCode::IoError;
            out.win32_error = GetLastError();
            out.detail = "检查单槽互斥量状态失败";
            return out;
        }
        slot_guard.h = slot_mtx.value;
        slot_guard.held = true;
    }

    // 4. 仅允许复位 Blocked/Corrupt 账本；健康 Idle/Closed 账本一律拒绝。
    GateSnapshot prev_snap;
    const GateResult lres = LifecycleGate::verify_ledger_readonly(ledger_path.native(), &prev_snap);
    if (lres) {
        out.code = DeploymentCode::AlreadyInitialized;
        out.win32_error = ERROR_INVALID_STATE;
        out.detail = "当前账本处于健康的 Idle/Closed 状态，严禁重置健康生产账本";
        return out;
    }
    if (lres.code == GateCode::Unavailable) {
        out.code = DeploymentCode::Missing;
        out.win32_error = lres.win32_error;
        out.detail = lres.detail;
        return out;
    }
    if (lres.code != GateCode::Blocked) {
        out.code = DeploymentCode::IoError;
        out.win32_error = lres.win32_error;
        out.detail = lres.detail;
        return out;
    }

    // 5. 创建受保护归档目录 `<root>\archive\blocked-<UTC>-<tick>\` 并原子迁出旧账本与诊断侧车。
    std::error_code ec;
    if (!fs::exists(archive_root, ec) && !fs::create_directory(archive_root, ec)) {
        out.code = DeploymentCode::IoError;
        out.win32_error = static_cast<uint32_t>(ec.value() ? ec.value() : ERROR_CANNOT_MAKE);
        out.detail = "创建 archive 根目录失败: " + ec.message();
        return out;
    }
    if (!apply_protected_dacl(archive_root.native(), opts.acl_mode, true, &out.win32_error, &out.detail)) {
        out.code = DeploymentCode::IoError;
        return out;
    }

    SYSTEMTIME st{};
    GetSystemTime(&st);
    wchar_t tag_buf[64];
    std::swprintf(tag_buf, sizeof(tag_buf) / sizeof(tag_buf[0]),
                  L"blocked-%04u%02u%02u-%02u%02u%02u-%llu",
                  static_cast<unsigned>(st.wYear),
                  static_cast<unsigned>(st.wMonth),
                  static_cast<unsigned>(st.wDay),
                  static_cast<unsigned>(st.wHour),
                  static_cast<unsigned>(st.wMinute),
                  static_cast<unsigned>(st.wSecond),
                  static_cast<unsigned long long>(GetTickCount64()));
    const fs::path archive_dir = archive_root / tag_buf;
    if (!fs::create_directory(archive_dir, ec)) {
        out.code = DeploymentCode::IoError;
        out.win32_error = static_cast<uint32_t>(ec.value() ? ec.value() : ERROR_CANNOT_MAKE);
        out.detail = "创建阻塞归档子目录失败: " + ec.message();
        return out;
    }
    if (!apply_protected_dacl(archive_dir.native(), opts.acl_mode, true, &out.win32_error, &out.detail)) {
        out.code = DeploymentCode::IoError;
        return out;
    }

    const fs::path archived_ledger = archive_dir / L"ledger";
    if (!MoveFileExW(ledger_path.c_str(), archived_ledger.c_str(), MOVEFILE_WRITE_THROUGH)) {
        out.code = DeploymentCode::IoError;
        out.win32_error = GetLastError();
        out.detail = "归档迁移阻塞账本失败";
        return out;
    }
    apply_protected_dacl(archived_ledger.native(), opts.acl_mode, false, nullptr, nullptr);

    const bool had_diag = (GetFileAttributesW(diag_path.c_str()) != INVALID_FILE_ATTRIBUTES);
    const fs::path archived_diag = archive_dir / L"ledger.blocked.info";
    if (had_diag) {
        if (!MoveFileExW(diag_path.c_str(), archived_diag.c_str(), MOVEFILE_WRITE_THROUGH)) {
            out.code = DeploymentCode::IoError;
            out.win32_error = GetLastError();
            out.detail = "归档迁移阻塞诊断侧车失败";
            return out;
        }
        apply_protected_dacl(archived_diag.native(), opts.acl_mode, false, nullptr, nullptr);
    }

    char utc_buf[40];
    std::snprintf(utc_buf, sizeof(utc_buf), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
                  static_cast<unsigned>(st.wYear),
                  static_cast<unsigned>(st.wMonth),
                  static_cast<unsigned>(st.wDay),
                  static_cast<unsigned>(st.wHour),
                  static_cast<unsigned>(st.wMinute),
                  static_cast<unsigned>(st.wSecond),
                  static_cast<unsigned>(st.wMilliseconds));
    const fs::path manifest_path = archive_dir / L"archive-manifest.txt";
    {
        std::string mf;
        mf += "schema=1\n";
        mf += std::string("archived_utc=") + utc_buf + "\n";
        mf += "previous_state=" + std::to_string(static_cast<unsigned>(prev_snap.state)) + "\n";
        mf += "previous_epoch=" + std::to_string(prev_snap.epoch) + "\n";
        mf += "previous_seq=" + std::to_string(prev_snap.seq) + "\n";
        mf += "previous_request_id=" + prev_snap.active_request_id + "\n";
        mf += "previous_last_win32=" + std::to_string(prev_snap.last_win32) + "\n";
        mf += "previous_blocked_timestamp=" + prev_snap.blocked_timestamp + "\n";
        mf += "previous_blocked_detail=" + prev_snap.blocked_detail + "\n";
        mf += "verify_detail=" + lres.detail + "\n";
        mf += std::string("had_diag_sidecar=") + (had_diag ? "1" : "0") + "\n";
        HandleCloser mh(CreateFileW(manifest_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                    CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (mh.value) {
            DWORD wr = 0;
            if (WriteFile(mh.value, mf.data(), static_cast<DWORD>(mf.size()), &wr, nullptr)) {
                FlushFileBuffers(mh.value);
            }
        }
        apply_protected_dacl(manifest_path.native(), opts.acl_mode, false, nullptr, nullptr);
    }

    // 6. 重建创世 Idle 账本并执行全套受控部署核验。
    const DeploymentInitResult ir = initialize_deployment_root(norm_root.native(), opts);
    out.archive_dir = archive_dir.native();
    out.verification = ir.verification;
    out.code = ir.code;
    out.win32_error = ir.win32_error;
    out.detail = ir.detail;
    out.reset = ir.initialized;
    return out;
}

} // namespace gitfs
