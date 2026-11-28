/**
 * @file cmd_parse.cpp
 *
 * fastgit CLI 的纯参数解析实现。保持这里无 I/O，便于独立单测。
 */

#include "cmd_parse.h"

#include <cwchar>

namespace gitfs {
namespace {

void set_error(std::wstring *error, const std::wstring &message) {
    if (error)
        *error = message;
}

bool known_command(const std::wstring &subcommand) {
    return subcommand == L"convert" || subcommand == L"enable" ||
           subcommand == L"mount" || subcommand == L"unmount" ||
           subcommand == L"restore" || subcommand == L"stop" ||
           subcommand == L"status" || subcommand == L"repair" ||
           subcommand == L"checkout" || subcommand == L"clone" ||
           subcommand == L"merge" || subcommand == L"recycle" ||
           subcommand == L"config" || subcommand == L"sandbox" ||
           subcommand == L"host-run" ||
           subcommand == L"supervisor-run" || subcommand == L"supervisor-init" ||
           subcommand == L"supervisor-verify" || subcommand == L"supervisor-reset" ||
           subcommand == L"supervisor-slots" ||
           subcommand == L"cache-run" || subcommand == L"cache-status" ||
           subcommand == L"cache-stop" ||
           subcommand == L"_reap-trash" || subcommand == L"_fsmonitor";
}

bool supports_supervised(const std::wstring &subcommand,
                         const std::wstring &sandbox_action = L"") {
    if (subcommand == L"sandbox")
        return sandbox_action == L"create" || sandbox_action == L"fork";
    return subcommand == L"convert" || subcommand == L"enable" ||
           subcommand == L"mount" || subcommand == L"unmount" ||
           subcommand == L"restore" || subcommand == L"stop" ||
           subcommand == L"status" || subcommand == L"repair" ||
           subcommand == L"config" || subcommand == L"clone" ||
           subcommand == L"checkout";
}

bool parse_ascii_request_id(const std::wstring &w, std::string *out) {
    if (w.empty() || w.size() > 64) return false;
    std::string ascii;
    ascii.reserve(w.size());
    for (wchar_t c : w) {
        if (c < 0x20 || c > 0x7e) return false;
        ascii.push_back(static_cast<char>(c));
    }
    *out = ascii;
    return true;
}

bool parse_positive_u64(const std::wstring &w, uint64_t *out) {
    if (w.empty()) return false;
    uint64_t val = 0;
    for (wchar_t c : w) {
        if (c < L'0' || c > L'9') return false;
        const uint64_t d = static_cast<uint64_t>(c - L'0');
        if (val > (UINT64_MAX - d) / 10) return false;
        val = val * 10 + d;
    }
    if (val == 0) return false;
    *out = val;
    return true;
}

bool expect_count(const std::wstring &subcommand, size_t minimum,
                  size_t maximum, const std::vector<std::wstring> &positional,
                  std::wstring *error) {
    if (positional.size() >= minimum && positional.size() <= maximum)
        return true;
    if (error) {
        *error = subcommand + L" 参数数量错误（需要 " +
                 std::to_wstring(minimum) + L"-" +
                 std::to_wstring(maximum) + L" 个位置参数，实得 " +
                 std::to_wstring(positional.size()) + L"）";
    }
    return false;
}

} // namespace

bool parse_gitfs_command(const std::vector<std::wstring> &args,
                         GitfsCommandPlan *plan,
                         std::wstring *error) {
    if (error)
        error->clear();
    if (!plan) {
        set_error(error, L"内部错误：plan 为空");
        return false;
    }
    *plan = GitfsCommandPlan{};
    if (args.empty()) {
        set_error(error, L"缺少 gitfs 子命令");
        return false;
    }

    plan->subcommand = args[0];
    if (!known_command(plan->subcommand)) {
        set_error(error, L"未知 gitfs 子命令：" + plan->subcommand);
        return false;
    }

    // merge 的参数属于 git 自身，repo 固定为第一个位置参数；其余内容不能
    // 经过 wrapper flag parser，否则 --abort/-m/--no-commit 等会被误拒绝。
    if (plan->subcommand == L"merge") {
        if (args.size() < 2) {
            set_error(error, L"merge 需要 <repo> 参数");
            return false;
        }
        plan->positional.push_back(args[1]);
        plan->passthrough.assign(args.begin() + 2, args.end());
        return true;
    }

    size_t start_idx = 1;
    if (plan->subcommand == L"sandbox") {
        if (args.size() < 2 || args[1].empty() || args[1][0] == L'-') {
            set_error(error, L"sandbox 需要 <create|fork|snapshot|reset|list|destroy> 子操作");
            return false;
        }
        plan->sandbox_action = args[1];
        if (plan->sandbox_action != L"create" && plan->sandbox_action != L"fork" &&
            plan->sandbox_action != L"snapshot" && plan->sandbox_action != L"reset" &&
            plan->sandbox_action != L"list" && plan->sandbox_action != L"destroy") {
            set_error(error, L"未知 sandbox 子操作：" + plan->sandbox_action);
            return false;
        }
        start_idx = 2;
    }

    for (size_t i = start_idx; i < args.size(); ++i) {
        const std::wstring &arg = args[i];
        if (!arg.empty() && arg[0] == L'-') {
            if (arg == L"--force" &&
                (plan->subcommand == L"checkout" ||
                 (plan->subcommand == L"sandbox" && plan->sandbox_action == L"destroy"))) {
                plan->force = true;
            } else if (arg == L"--full" && plan->subcommand == L"clone") {
                plan->full = true;
            } else if (arg == L"--data-dir" &&
                       (plan->subcommand == L"convert" ||
                        plan->subcommand == L"enable" ||
                        plan->subcommand == L"clone" ||
                        plan->subcommand == L"mount" ||
                        plan->subcommand == L"unmount" ||
                        plan->subcommand == L"restore" ||
                        plan->subcommand == L"stop" ||
                        plan->subcommand == L"status" ||
                        plan->subcommand == L"repair" ||
                        plan->subcommand == L"config" ||
                        plan->subcommand == L"checkout" ||
                        plan->subcommand == L"sandbox" ||
                        plan->subcommand == L"host-run")) {
                if (plan->subcommand == L"config" && !plan->data_dir.empty()) {
                    set_error(error, L"config 只允许一个 --data-dir");
                    return false;
                }
                if (i + 1 >= args.size() || args[i + 1].empty() ||
                    args[i + 1][0] == L'-') {
                    set_error(error, L"--data-dir 需要 <path> 参数");
                    return false;
                }
                plan->data_dir = args[++i];
            } else if (arg == L"--ref" && plan->subcommand == L"sandbox" &&
                       plan->sandbox_action == L"create") {
                if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1][0] == L'-') {
                    set_error(error, L"--ref 需要 <ref> 参数");
                    return false;
                }
                plan->sandbox_ref = args[++i];
            } else if (arg == L"--branch" && plan->subcommand == L"sandbox" &&
                       (plan->sandbox_action == L"create" || plan->sandbox_action == L"fork")) {
                if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1][0] == L'-') {
                    set_error(error, L"--branch 需要 <name> 参数");
                    return false;
                }
                plan->sandbox_branch = args[++i];
            } else if (arg == L"--to" && plan->subcommand == L"sandbox" &&
                       plan->sandbox_action == L"reset") {
                if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1][0] == L'-') {
                    set_error(error, L"--to 需要 <snap|ref> 参数");
                    return false;
                }
                plan->reset_to = args[++i];
            } else if (arg == L"--base" && plan->subcommand == L"sandbox" &&
                       plan->sandbox_action == L"reset") {
                plan->reset_base = true;
            } else if (arg == L"--supervised") {
                if (!supports_supervised(plan->subcommand, plan->sandbox_action)) {
                    set_error(error, plan->subcommand + L" 不支持 --supervised");
                    return false;
                }
                plan->supervised = true;
            } else if ((plan->subcommand == L"supervisor-slots" ||
                        supports_supervised(plan->subcommand, plan->sandbox_action)) &&
                       arg == L"--supervisor-pipe") {
                if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1][0] == L'-') {
                    set_error(error, L"--supervisor-pipe 需要 <pipe> 参数");
                    return false;
                }
                const std::wstring &p = args[++i];
                if (p.rfind(L"\\\\.\\pipe\\", 0) != 0) {
                    set_error(error, L"--supervisor-pipe 必须是有效命名管道（\\\\.\\pipe\\...）");
                    return false;
                }
                plan->supervisor_pipe = p;
            } else if (plan->subcommand == L"host-run" && arg == L"--no-barrier") {
                plan->no_barrier = true;
            } else if (plan->subcommand == L"host-run" && arg == L"--gate-epoch") {
                if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1][0] == L'-' ||
                    !parse_positive_u64(args[i + 1], &plan->gate_epoch)) {
                    set_error(error, L"--gate-epoch 需要正整数参数");
                    return false;
                }
                ++i;
            } else if (plan->subcommand == L"host-run" && arg == L"--request-id") {
                if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1][0] == L'-' ||
                    !parse_ascii_request_id(args[i + 1], &plan->request_id)) {
                    set_error(error, L"--request-id 需要 1-64 字符的可打印 ASCII 参数");
                    return false;
                }
                ++i;
            } else if (plan->subcommand == L"host-run" && arg == L"--custody-spec-pipe") {
                if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1][0] == L'-') {
                    set_error(error, L"--custody-spec-pipe 需要 <pipe> 参数");
                    return false;
                }
                plan->custody_spec_pipe = args[++i];
            } else if (plan->subcommand == L"host-run" && arg == L"--ready-file") {
                if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1][0] == L'-') {
                    set_error(error, L"--ready-file 需要 <path> 参数");
                    return false;
                }
                plan->ready_file = args[++i];
            } else if ((plan->subcommand == L"supervisor-run" || plan->subcommand == L"cache-run") &&
                       arg == L"--shutdown-event") {
                if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1][0] == L'-') {
                    set_error(error, L"--shutdown-event 需要 <name> 参数");
                    return false;
                }
                plan->shutdown_event = args[++i];
            } else if (plan->subcommand == L"cache-run" && arg == L"--cache-dir") {
                if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1][0] == L'-') {
                    set_error(error, L"--cache-dir 需要 <path> 参数");
                    return false;
                }
                plan->cache_dir = args[++i];
            } else if ((plan->subcommand == L"cache-run" || plan->subcommand == L"cache-status" ||
                        plan->subcommand == L"cache-stop") &&
                       arg == L"--cache-pipe") {
                if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1][0] == L'-') {
                    set_error(error, L"--cache-pipe 需要 <pipe> 参数");
                    return false;
                }
                const std::wstring &p = args[++i];
                if (p.rfind(L"\\\\.\\pipe\\", 0) != 0) {
                    set_error(error, L"--cache-pipe 必须是有效命名管道（\\\\.\\pipe\\...）");
                    return false;
                }
                plan->cache_pipe = p;
            } else if (plan->subcommand == L"cache-run" && arg == L"--budget-mb") {
                if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1][0] == L'-') {
                    set_error(error, L"--budget-mb 需要 0..1048576 的整数参数");
                    return false;
                }
                uint64_t val = 0;
                for (wchar_t ch : args[i + 1]) {
                    if (ch < L'0' || ch > L'9') {
                        set_error(error, L"--budget-mb 需要 0..1048576 的整数参数");
                        return false;
                    }
                    val = val * 10 + static_cast<uint64_t>(ch - L'0');
                    if (val > 1048576ull) {
                        set_error(error, L"--budget-mb 需要 0..1048576 的整数参数");
                        return false;
                    }
                }
                plan->cache_budget_mb = val;
                plan->cache_budget_set = true;
                ++i;
            } else if (plan->subcommand == L"supervisor-run" && arg == L"--multi-slot") {
                plan->multi_slot = true;
            } else if (plan->subcommand == L"supervisor-run" && arg == L"--max-slots") {
                uint64_t n = 0;
                if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1][0] == L'-' ||
                    !parse_positive_u64(args[i + 1], &n) || n < 2 || n > 64) {
                    set_error(error, L"--max-slots 需要 2..64 的整数参数");
                    return false;
                }
                plan->max_slots = static_cast<uint32_t>(n);
                plan->multi_slot = true;
                ++i;
            } else if (plan->subcommand == L"supervisor-init" && arg == L"--confirm-production-init") {
                plan->confirm_production_init = true;
            } else if (plan->subcommand == L"supervisor-reset" && arg == L"--archive-blocked") {
                plan->archive_blocked = true;
            } else if (plan->subcommand == L"supervisor-reset" && arg == L"--confirm-production-reset") {
                plan->confirm_production_reset = true;
            } else if (arg == L"--force" || arg == L"--full") {
                set_error(error, plan->subcommand + L" 不允许标志：" + arg);
                return false;
            } else {
                set_error(error, L"未识别标志：" + arg);
                return false;
            }
        } else {
            plan->positional.push_back(arg);
        }
    }

    if (plan->subcommand == L"config" &&
        (plan->data_dir.empty() || (plan->positional.size() == 1 && plan->positional[0].empty()))) {
        set_error(error, L"config 需要 <project> 和一个非空 --data-dir <new-root>");
        return false;
    }
    if (!plan->supervisor_pipe.empty() && !plan->supervised && plan->subcommand != L"supervisor-slots") {
        set_error(error, L"--supervisor-pipe 需要配合 --supervised 使用");
        return false;
    }
    if (plan->subcommand == L"sandbox") {
        if (plan->sandbox_action == L"create" || plan->sandbox_action == L"fork" ||
            plan->sandbox_action == L"snapshot")
            return expect_count(L"sandbox " + plan->sandbox_action, 2, 2, plan->positional, error);
        if (plan->sandbox_action == L"reset") {
            if (plan->reset_base == !plan->reset_to.empty()) {
                set_error(error, L"sandbox reset 必须且只能指定 --to <snap|ref> 或 --base 之一");
                return false;
            }
            return expect_count(L"sandbox reset", 1, 1, plan->positional, error);
        }
        if (plan->sandbox_action == L"list")
            return expect_count(L"sandbox list", 0, 1, plan->positional, error);
        if (plan->sandbox_action == L"destroy")
            return expect_count(L"sandbox destroy", 1, 1, plan->positional, error);
    }
    if (plan->subcommand == L"host-run") {
        if (!expect_count(plan->subcommand, 1, 1, plan->positional, error))
            return false;
        if (plan->gate_epoch == 0 || plan->request_id.empty()) {
            set_error(error, L"host-run 必须同时提供非零 --gate-epoch 与非空 --request-id");
            return false;
        }
        return true;
    }
    if (plan->subcommand == L"checkout" || plan->subcommand == L"_fsmonitor")
        return expect_count(plan->subcommand, 2, 2, plan->positional, error);
    if (plan->subcommand == L"clone")
        return expect_count(plan->subcommand, 1, 2, plan->positional, error);
    if (plan->subcommand == L"recycle" || plan->subcommand == L"supervisor-run" ||
        plan->subcommand == L"supervisor-init" || plan->subcommand == L"supervisor-verify" ||
        plan->subcommand == L"supervisor-reset" || plan->subcommand == L"supervisor-slots" ||
        plan->subcommand == L"cache-run" || plan->subcommand == L"cache-status" ||
        plan->subcommand == L"cache-stop")
        return expect_count(plan->subcommand, 0, 0, plan->positional, error);
    return expect_count(plan->subcommand, 1, 1, plan->positional, error);
}

std::wstring clone_dir_from_url(const std::wstring &url) {
    std::wstring value = url;
    while (!value.empty() &&
           (value.back() == L'/' || value.back() == L'\\'))
        value.pop_back();
    size_t slash = value.find_last_of(L"/\\");
    std::wstring name = slash == std::wstring::npos
                          ? value
                          : value.substr(slash + 1);
    if (name.size() >= 4 &&
        name.compare(name.size() - 4, 4, L".git") == 0)
        name.resize(name.size() - 4);
    return name;
}

} // namespace gitfs
