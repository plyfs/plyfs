#pragma once

#include <cstdint>
#include <string>

namespace fastfs::security {

enum class ReparsePolicy {
    kFail,   // 现状：发现 reparse 即拒绝整单
    kWarn,   // 默认：不阻断，逐条告警；安全线不放松
    kIgnore  // 不阻断、不报告；仅"不报告"，不是"跳过检查"
};

struct MountAuditPolicy {
    ReparsePolicy reparse = ReparsePolicy::kWarn;  // 默认 warn
    size_t max_existing_entries = 0;               // 0 = 不限（默认）
    unsigned max_scan_depth = 64;                  // 硬上限，超深只告警不整单拒绝
    size_t warn_entry_threshold = 10000;           // 超过则打软告警
};

const MountAuditPolicy &mount_audit_policy();

// 仅测试构建：强制指定一份策略（跳过文件加载），用于三态与阈值用例。
#if defined(FASTFS_TEST_POLICY_PATH_HOOK)
void set_mount_audit_policy_for_test(const MountAuditPolicy &policy);
// 仅测试构建：从 ini 文件加载策略（缺失键保持默认值）。
bool load_mount_audit_policy_from_file_for_test(const std::wstring &path,
                                                MountAuditPolicy *out);
#endif

// 三态值到稳定文本（用于配置回显 / 诊断）。
const char *reparse_policy_name(ReparsePolicy policy);

/*
 * FA10 第 2 票：per-mount 覆盖解析。
 *
 * mount_flags 的 bit 4/5 编码 4 个取值（0=未指定、1=fail、2=warn、3=ignore）。
 * 返回 true 表示该挂载显式指定了策略，out 有效；返回 false 表示"未指定"，
 * 调用方应继续使用机器级 ProgramData 默认。
 *
 * 安全边界：machine-shared / SHARED_BASE_SECTION 路径不接受 per-mount 覆盖，
 * 一律按 fail 处理（共享视图根必须是本地真实目录这条前提不放空）。
 */
bool reparse_policy_from_mount_flags(uint64_t mount_flags,
                                     ReparsePolicy *out);

// 可观察告警出口。默认写 stderr（一行，带 "fastfs-policy:" 前缀）；
// 服务/Worker 可在启动时安装自己的 sink，把告警写进服务日志或 Worker error。
// sink 为空表示保持默认 stderr 行为。sink 只在进程启动阶段安装一次，不保证线程安全。
using PolicyWarningSink = void (*)(const std::string &message);
void set_policy_warning_sink(PolicyWarningSink sink);
// 按策略发射一条告警：kWarn 输出，kIgnore 静默，kFail 也输出（失败前记录原因）。
void report_policy_event(ReparsePolicy policy, const std::string &message);

}  // namespace fastfs::security
