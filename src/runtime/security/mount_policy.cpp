#include "mount_policy.h"

#include "../../contracts/fastfs_runtime_contract.h"

#include <cstdio>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <utility>

#if defined(FASTFS_TEST_POLICY_PATH_HOOK)
#include <windows.h>
#endif

namespace fastfs::security {
namespace {

constexpr const wchar_t *kPolicyFile =
    L"C:\\ProgramData\\PlyFS\\config\\mount-policy.ini";
constexpr const wchar_t *kPolicyFileFallback =
    L"C:\\Program Files\\PlyFS\\config\\mount-policy.ini";

std::wstring trim(const std::wstring &s) {
    size_t left = 0;
    size_t right = s.size();
    while (left < right && std::iswspace(s[left])) ++left;
    while (right > left && std::iswspace(s[right - 1])) --right;
    return s.substr(left, right - left);
}

bool parse_bool(const std::wstring &s, bool default_value) {
    const auto t = trim(s);
    if (t.empty()) return default_value;
    if (t == L"true" || t == L"True" || t == L"TRUE" || t == L"1" || t == L"yes" ||
        t == L"Yes" || t == L"YES" || t == L"on" || t == L"On" || t == L"ON")
        return true;
    if (t == L"false" || t == L"False" || t == L"FALSE" || t == L"0" ||
        t == L"no" || t == L"No" || t == L"NO" || t == L"off" || t == L"Off" ||
        t == L"OFF")
        return false;
    return default_value;
}

ReparsePolicy parse_reparse_policy(const std::wstring &s, ReparsePolicy default_value) {
    const auto t = trim(s);
    if (t.empty()) return default_value;
    if (t == L"fail" || t == L"Fail" || t == L"FAIL" || t == L"forbid" ||
        t == L"deny")
        return ReparsePolicy::kFail;
    if (t == L"ignore" || t == L"Ignore" || t == L"IGNORE")
        return ReparsePolicy::kIgnore;
    // 默认为 warn，所有其他未识别值也回退到 warn
    return ReparsePolicy::kWarn;
}

size_t parse_size(const std::wstring &s, size_t default_value) {
    const auto t = trim(s);
    if (t.empty()) return default_value;
    size_t v = 0;
    size_t consumed = 0;
    for (wchar_t c : t) {
        if (c < L'0' || c > L'9') break;
        const size_t digit = static_cast<size_t>(c - L'0');
        // 溢出保护：超出可表示范围时回退默认值而不是静默截断。
        if (v > (SIZE_MAX - digit) / 10) return default_value;
        v = v * 10 + digit;
        ++consumed;
    }
    // 完全没有数字、或数字后有非数字尾巴，都视为非法并回退默认值。
    if (consumed == 0 || consumed != t.size()) return default_value;
    return v;
}

unsigned parse_uint(const std::wstring &s, unsigned default_value) {
    const auto v = parse_size(s, (size_t)default_value);
    if (v > (size_t)0xFFFFFFFFu) return default_value;
    return (unsigned)v;
}

void load_from_file(const std::wstring &path, MountAuditPolicy *out) {
    std::ifstream in(std::filesystem::path(path), std::ios::in);
    if (!in.is_open()) return;
    std::string line;
    while (std::getline(in, line)) {
        // 转换为宽字符，尽量处理 UTF-8；简单做
        std::wstring wline(line.begin(), line.end());
        const size_t eq = wline.find(L'=');
        if (eq == std::wstring::npos) continue;
        const auto key = trim(wline.substr(0, eq));
        const auto val = trim(wline.substr(eq + 1));
        if (key == L"reparse_policy" || key == L"reparse") {
            out->reparse = parse_reparse_policy(val, out->reparse);
        } else if (key == L"max_existing_entries" || key == L"max_entries") {
            out->max_existing_entries = parse_size(val, out->max_existing_entries);
        } else if (key == L"max_scan_depth" || key == L"max_depth") {
            out->max_scan_depth = parse_uint(val, out->max_scan_depth);
        } else if (key == L"warn_entry_threshold" || key == L"warn_threshold") {
            out->warn_entry_threshold = parse_size(val, out->warn_entry_threshold);
        }
    }
}

#if defined(FASTFS_TEST_POLICY_PATH_HOOK)
// 仅测试构建：允许指定一份策略文件，避免依赖真实 ProgramData。
std::wstring test_policy_path() {
    wchar_t buffer[32768] = {};
    const DWORD length = GetEnvironmentVariableW(
        L"FASTFS_MOUNT_POLICY_FILE", buffer, 32768);
    return length != 0 && length < 32768 ? std::wstring(buffer, length) : std::wstring();
}
#endif

PolicyWarningSink &warning_sink() {
    static PolicyWarningSink sink = nullptr;
    return sink;
}

MountAuditPolicy &mutable_policy() {
    static MountAuditPolicy policy = [] {
        MountAuditPolicy p;
#if defined(FASTFS_TEST_POLICY_PATH_HOOK)
        const std::wstring override = test_policy_path();
        if (!override.empty()) {
            load_from_file(override, &p);
            return p;
        }
#endif
        // 只读加载 ProgramData；失败则使用默认值
        load_from_file(kPolicyFile, &p);
        if (std::filesystem::exists(kPolicyFileFallback)) {
            // fallback 可选
            load_from_file(kPolicyFileFallback, &p);
        }
        return p;
    }();
    return policy;
}

}  // namespace

const char *reparse_policy_name(ReparsePolicy policy) {
    switch (policy) {
        case ReparsePolicy::kFail: return "fail";
        case ReparsePolicy::kWarn: return "warn";
        case ReparsePolicy::kIgnore: return "ignore";
    }
    return "warn";
}

bool reparse_policy_from_mount_flags(uint64_t mount_flags,
                                     ReparsePolicy *out) {
    if (out == nullptr) return false;
    // machine-shared / SHARED_BASE_SECTION 路径不接受 per-mount 覆盖：
    // 共享视图根必须是本地真实目录这条前提不放空，一律按 fail 处理。
    if ((mount_flags & FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION) != 0) {
        *out = ReparsePolicy::kFail;
        return true;
    }
    const uint32_t value = fastfs_mount_flags_reparse_policy(mount_flags);
    switch (value) {
        case 1:
            *out = ReparsePolicy::kFail;
            return true;
        case 2:
            *out = ReparsePolicy::kWarn;
            return true;
        case 3:
            *out = ReparsePolicy::kIgnore;
            return true;
        default:
            return false;  // 未指定：调用方继续用机器级默认
    }
}

void set_policy_warning_sink(PolicyWarningSink sink) {
    warning_sink() = sink;
}

void report_policy_event(ReparsePolicy policy, const std::string &message) {
    if (policy == ReparsePolicy::kIgnore) return;  // 不报告，但不是跳过检查
    std::string line = "fastfs-policy: ";
    line += message;
    if (PolicyWarningSink sink = warning_sink()) {
        sink(line);
        return;
    }
    std::fputs(line.c_str(), stderr);
    std::fputc('\n', stderr);
}

const MountAuditPolicy &mount_audit_policy() {
    return mutable_policy();
}

#if defined(FASTFS_TEST_POLICY_PATH_HOOK)
void set_mount_audit_policy_for_test(const MountAuditPolicy &policy) {
    mutable_policy() = policy;
}

bool load_mount_audit_policy_from_file_for_test(
    const std::wstring &path, MountAuditPolicy *out) {
    if (out == nullptr) return false;
    MountAuditPolicy parsed;
    load_from_file(path, &parsed);
    mutable_policy() = parsed;
    *out = parsed;
    return true;
}
#endif

}  // namespace fastfs::security
