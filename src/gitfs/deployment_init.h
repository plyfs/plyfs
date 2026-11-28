// SL-4.37：受控部署根初始化器与受限 Windows DACL / 账本完整性只读核验接口。
#pragma once
#include "lifecycle_gate.h"
#include <cstdint>
#include <string>

namespace gitfs {

enum class DeploymentCode : uint32_t {
    Ok = 0,
    Missing = 1,
    AlreadyInitialized = 2,
    ReparseDetected = 3,
    WeakAcl = 4,
    InvalidLayout = 5,
    LedgerBlockedOrCorrupt = 6,
    IoError = 7,
    Busy = 8
};

enum class DeploymentAclMode : uint32_t {
    ProductionAdminOnly = 1,
    TestingCurrentUserProtected = 2
};

struct DeploymentInitOptions {
    DeploymentAclMode acl_mode = DeploymentAclMode::ProductionAdminOnly;
};

struct DeploymentVerifyOptions {
    bool require_admin_only = true;
};

struct DeploymentVerifyResult {
    DeploymentCode code = DeploymentCode::Missing;
    uint32_t win32_error = 0;
    bool healthy = false;
    bool reparse_free = false;
    bool acl_protected = false;
    bool no_unprivileged_write = false;
    GateSnapshot ledger_snapshot{};
    std::wstring root_dir;
    std::wstring lifecycle_dir;
    std::wstring ledger_path;
    std::string detail;
};

struct DeploymentInitResult {
    DeploymentCode code = DeploymentCode::IoError;
    uint32_t win32_error = 0;
    bool initialized = false;
    DeploymentVerifyResult verification{};
    std::string detail;
};

const char *deployment_code_name(DeploymentCode code);

bool resolve_production_deployment_root(std::wstring *root_dir, std::string *err = nullptr);

DeploymentInitResult initialize_deployment_root(const std::wstring &root_dir,
                                                const DeploymentInitOptions &opts = {});

DeploymentVerifyResult verify_deployment_root(const std::wstring &root_dir,
                                            const DeploymentVerifyOptions &opts = {});

struct DeploymentResetResult {
    bool reset = false;
    DeploymentCode code = DeploymentCode::IoError;
    uint32_t win32_error = 0;
    std::wstring archive_dir;
    std::string detail;
    DeploymentVerifyResult verification;
};

DeploymentVerifyResult verify_production_deployment();

// 对处于 Blocked/Corrupt 状态的受控部署目录执行归档复位：
// 1. 检查目录链无重解析点且现存对象仍满足受保护 DACL；
// 2. 可选检查单槽互斥量（无存活监督者持有）；
// 3. 拒绝重置健康的 Idle/Closed 账本（返回 AlreadyInitialized）；
// 4. 将旧账本与 `.blocked.info` 诊断侧车原子迁入 `<root>\archive\blocked-<UTC>-<tick>\`，再重建创世 Idle 账本。
DeploymentResetResult reset_blocked_deployment_root(const std::wstring &root_dir,
                                                  const DeploymentInitOptions &opts = {},
                                                  const std::wstring &mutex_name = L"");

} // namespace gitfs
