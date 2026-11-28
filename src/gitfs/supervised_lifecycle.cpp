// SL-4.35：产品受控 CLI 与门控受保护生命周期入口实现。
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "supervised_lifecycle.h"
#include "checkout.h"
#include "clone.h"
#include "deployment_init.h"
#include "supervisor_ipc.h"
#include "supervisor_runtime.h"
#include "../backends/git_object_store.h"
#include <windows.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>

namespace gitfs {
namespace {

std::string json_escape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
        case '\\': out += "\\\\"; break;
        case '"': out += "\\\""; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default: out += c; break;
        }
    }
    return out;
}

struct HandleCloser {
    HANDLE value = nullptr;
    ~HandleCloser() {
        if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value);
    }
};

bool read_host_custody_spec_pipe(const std::wstring &pipe_name, ControlledHostCustodySpec *spec,
                                 std::string *err) {
    if (!spec || pipe_name.empty()) {
        if (err) *err = "custody spec 管道名为空";
        return false;
    }
    HANDLE raw_pipe = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 200; ++i) {
        raw_pipe = CreateFileW(pipe_name.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (raw_pipe != INVALID_HANDLE_VALUE) break;
        const DWORD gle = GetLastError();
        if (gle != ERROR_PIPE_BUSY && gle != ERROR_FILE_NOT_FOUND) {
            if (err) *err = "打开 custody spec 管道失败 err=" + std::to_string(gle);
            return false;
        }
        Sleep(15);
    }
    if (raw_pipe == INVALID_HANDLE_VALUE) {
        if (err) *err = "连接 custody spec 管道超时: " + wide_to_utf8(pipe_name);
        return false;
    }
    HandleCloser pipe{raw_pipe};
    DWORD mode = PIPE_READMODE_MESSAGE;
    SetNamedPipeHandleState(pipe.value, &mode, nullptr, nullptr);

    ControlledHostCustodySpec tmp{};
    DWORD got = 0;
    if (!ReadFile(pipe.value, &tmp, sizeof(tmp), &got, nullptr) || got != sizeof(tmp)) {
        if (err) *err = "读取 custody spec 帧失败 err=" + std::to_string(GetLastError());
        return false;
    }
    if (tmp.version != 1 || tmp.g_proc == 0 || tmp.g_thread == 0 || tmp.custody_ctrl_pipe[0] == L'\0') {
        if (err) *err = "custody spec 帧字段无效";
        return false;
    }
    tmp.custody_ctrl_pipe[255] = L'\0';
    *spec = tmp;
    return true;
}

bool write_ready_file_atomic(const std::wstring &ready_path, const HostIdentity &hid,
                             const CoordinationEndpoint &ep, std::string *err) {
    if (ready_path.empty()) return true;
    const std::wstring tmp_path = ready_path + L".tmp." + std::to_wstring(GetCurrentProcessId());
    std::string ep_pipe = wide_to_utf8(ep.pipe);
    std::string body =
        "{\n"
        "  \"pipe\": \"" + json_escape(ep_pipe) + "\",\n"
        "  \"owner_pid\": " + std::to_string(ep.owner.pid) + ",\n"
        "  \"owner_creation\": " + std::to_string(ep.owner.creation_time) + ",\n"
        "  \"repo\": \"" + json_escape(ep.repository) + "\",\n"
        "  \"gen\": \"" + json_escape(ep.generation) + "\",\n"
        "  \"cgen\": \"" + json_escape(ep.content_generation) + "\",\n"
        "  \"host_pid\": " + std::to_string(hid.pid) + ",\n"
        "  \"host_creation\": " + std::to_string(hid.creation_time) + ",\n"
        "  \"gate_epoch\": " + std::to_string(hid.gate_epoch) + ",\n"
        "  \"request_id\": \"" + json_escape(hid.request_id) + "\"\n"
        "}\n";
    HANDLE h = CreateFileW(tmp_path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        if (err) *err = "创建 ready_file 临时文件失败 err=" + std::to_string(GetLastError());
        return false;
    }
    DWORD written = 0;
    const BOOL ok = WriteFile(h, body.data(), static_cast<DWORD>(body.size()), &written, nullptr) &&
                    written == body.size() && FlushFileBuffers(h);
    const DWORD werr = ok ? 0 : GetLastError();
    CloseHandle(h);
    if (!ok) {
        DeleteFileW(tmp_path.c_str());
        if (err) *err = "写入 ready_file 失败 err=" + std::to_string(werr);
        return false;
    }
    if (!MoveFileExW(tmp_path.c_str(), ready_path.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        const DWORD merr = GetLastError();
        DeleteFileW(tmp_path.c_str());
        if (err) *err = "发布 ready_file 失败 err=" + std::to_string(merr);
        return false;
    }
    return true;
}

const char *gate_code_name(GateCode code) {
    switch (code) {
    case GateCode::Ok: return "Ok";
    case GateCode::Unavailable: return "Unavailable";
    case GateCode::Busy: return "Busy";
    case GateCode::Blocked: return "Blocked";
    case GateCode::IdentityMismatch: return "IdentityMismatch";
    case GateCode::RoleViolation: return "RoleViolation";
    case GateCode::Protocol: return "Protocol";
    case GateCode::InvalidState: return "InvalidState";
    case GateCode::Timeout: return "Timeout";
    case GateCode::Io: return "Io";
    }
    return "Unknown";
}

bool read_client_layout_flag(uint32_t *flag_out, std::string *err) {
    if (flag_out) *flag_out = kSupervisorFlagNone;
    wchar_t buf[32] = {};
    const DWORD n = GetEnvironmentVariableW(L"FASTGIT_LAYOUT", buf, 32);
    if (n == 0) {
        return true;
    }
    if (n >= 32) {
        if (err) *err = "FASTGIT_LAYOUT 取值非法（超长，仅支持 w|x|z）";
        return false;
    }
    std::wstring val(buf, n);
    if (val == L"w" || val == L"W") {
        if (flag_out) *flag_out = kSupervisorFlagLayoutW;
        return true;
    }
    if (val == L"x" || val == L"X") {
        if (flag_out) *flag_out = kSupervisorFlagLayoutX;
        return true;
    }
    if (val == L"z" || val == L"Z") {
        if (flag_out) *flag_out = kSupervisorFlagLayoutZ;
        return true;
    }
    if (err) *err = "FASTGIT_LAYOUT 取值非法（仅支持 w|x|z）: " + wide_to_utf8(val);
    return false;
}

bool read_client_frontend_flag(uint32_t *flag_out, std::string *err) {
    if (flag_out) *flag_out = kSupervisorFlagNone;
    wchar_t buf[32] = {};
    const DWORD n = GetEnvironmentVariableW(L"FASTGIT_FRONTEND", buf, 32);
    if (n == 0) {
        return true;
    }
    if (n >= 32) {
        if (err) *err = "FASTGIT_FRONTEND 取值非法（超长，仅支持 projfs|dokan|winfsp）";
        return false;
    }
    std::wstring val(buf, n);
    std::wstring lower = val;
    for (wchar_t &c : lower) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c + 32);
    }
    if (lower == L"projfs") {
        if (flag_out) *flag_out = kSupervisorFlagFrontendProjFs;
        return true;
    }
    if (lower == L"dokan") {
        if (flag_out) *flag_out = kSupervisorFlagFrontendDokan;
        return true;
    }
    if (lower == L"winfsp") {
        if (flag_out) *flag_out = kSupervisorFlagFrontendWinFsp;
        return true;
    }
    if (err) *err = "FASTGIT_FRONTEND 取值非法（仅支持 projfs|dokan|winfsp）: " + wide_to_utf8(val);
    return false;
}

} // namespace

bool SupervisedGateContext::validate(std::string *err) const {
    if (!gate) {
        if (err) *err = "受控门控拒绝：缺少 LifecycleGate 实例（Unavailable）";
        return false;
    }
    const auto snap = gate->query();
    if (snap.blocked) {
        if (err) *err = "受控门控拒绝：单槽账本处于 Blocked 状态";
        return false;
    }
    if (!permit.valid()) {
        if (err) *err = "受控门控拒绝：PhasePermit 无效";
        return false;
    }
    if (permit.epoch != snap.epoch || permit.request_id != snap.active_request_id) {
        if (err) *err = "受控门控拒绝：PhasePermit 代际或 request_id 与单槽不匹配";
        return false;
    }
    if (expected_action == HandoffAction::ExitHost) {
        if (snap.state != LedgerKind::Accepted || snap.active_action != HandoffAction::ExitHost ||
            permit.allowed_action != HandoffAction::ExitHost) {
            if (err) *err = "受控退场拒绝：账本或 PhasePermit 未处于 Accepted(ExitHost) 状态";
            return false;
        }
    } else if (expected_action == HandoffAction::FinishLocal) {
        if (snap.state != LedgerKind::Accepted || snap.active_action != HandoffAction::FinishLocal) {
            if (err) *err = "受控本地写操作拒绝：账本未处于 Accepted(FinishLocal) 状态";
            return false;
        }
    } else {
        if (err) *err = "受控门控拒绝：未受支持的期待动作类型";
        return false;
    }
    return true;
}

int fastgit_convert_gated(SupervisedGateContext &ctx, const std::wstring &repo,
                          EnableResult *out, std::string *err,
                          const std::wstring &cli_data_dir) {
    if (ctx.expected_action != HandoffAction::FinishLocal) ctx.expected_action = HandoffAction::FinishLocal;
    if (!ctx.validate(err)) return -1;
    return fastgit_convert(repo, out, err, cli_data_dir);
}

int fastgit_unmount_gated(SupervisedGateContext &ctx, const std::wstring &repo,
                          const HostExitRequirements &requirements,
                          uint32_t timeout_ms, jobs::CustodyReceiver *receiver,
                          HostExitObservation *obs_out, std::string *err,
                          const std::wstring &cli_data_dir) {
    if (obs_out) *obs_out = {};
    if (err) err->clear();
    if (ctx.expected_action != HandoffAction::ExitHost) {
        if (err) *err = "受控卸载拒绝：上下文必须预期 ExitHost";
        return -1;
    }
    if (!ctx.validate(err)) return -1;

    std::wstring data_root;
    if (!resolve_existing_data_root(repo, cli_data_dir, &data_root, err, true)) return -1;
    HostIdentity loc;
    loc.data_root.path = data_root;
    const std::wstring marker = host_marker_path(loc);
    HostIdentity hid;
    const auto hr = read_host_identity(marker, &hid);
    if (!hr.success) {
        if (err) {
            *err = "受控卸载拒绝（Unverified）：受控宿主标记 active.json 缺失或不可信"
                   "（err=" + std::to_string(hr.primary.error) + "），禁止退回旧幂等卸载";
        }
        return -1;
    }
    if (hid.gate_epoch != ctx.permit.epoch) {
        if (err) *err = "受控卸载拒绝：active.json gate_epoch 与门控代际不匹配";
        return -1;
    }

    const auto gr = ctx.gate->observe_host_exit_and_finish(hid, requirements, timeout_ms, receiver, obs_out);
    if (!gr) {
        if (err) {
            *err = std::string("受控卸载观测或账本封口失败（") + gate_code_name(gr.code) +
                   "）: " + gr.detail;
        }
        return -1;
    }
    return 0;
}

int fastgit_restore_gated(SupervisedGateContext &ctx, const std::wstring &target,
                          std::string *err,
                          const std::wstring &cli_data_dir) {
    if (ctx.expected_action != HandoffAction::FinishLocal) ctx.expected_action = HandoffAction::FinishLocal;
    if (!ctx.validate(err)) return -1;
    return fastgit_stop(target, err, cli_data_dir);
}

int fastgit_relocate_gated(SupervisedGateContext &ctx, const std::wstring &project,
                           const std::wstring &new_root, std::string *err) {
    if (ctx.expected_action != HandoffAction::FinishLocal) ctx.expected_action = HandoffAction::FinishLocal;
    if (!ctx.validate(err)) return -1;
    return fastgit_relocate(project, new_root, err);
}

int fastgit_clone_gated(SupervisedGateContext &ctx, const std::wstring &url,
                        const std::wstring &dir, bool full, std::string *err,
                        const std::wstring &data_dir) {
    if (ctx.expected_action != HandoffAction::FinishLocal) ctx.expected_action = HandoffAction::FinishLocal;
    if (!ctx.validate(err)) return -1;
    return fastgit_clone(url, dir, full, err, data_dir);
}

template <size_t N>
void copy_ascii_req(char (&dst)[N], const std::string &src) {
    std::memset(dst, '\0', N);
    const size_t n = std::min(src.size(), N - 1);
    if (n) std::memcpy(dst, src.data(), n);
}

template <size_t N>
void copy_wide_req(wchar_t (&dst)[N], const std::wstring &src) {
    std::wmemset(dst, L'\0', N);
    const size_t n = std::min(src.size(), N - 1);
    if (n) std::wmemcpy(dst, src.data(), n);
}

int run_supervised_cli_command(const GitfsCommandPlan &plan, std::string *err) {
    if (err) err->clear();
    if (!plan.supervised) {
        if (err) *err = "内部错误：缺少 --supervised 标志";
        return -1;
    }

    const std::wstring &sub = plan.subcommand;
    bool created_sandbox_for_rollback = false;
    SandboxInfo created_sandbox_info;
    if (sub == L"sandbox") {
        if (plan.sandbox_action == L"create") {
            SandboxCreateOptions opts;
            opts.ref = plan.sandbox_ref;
            opts.branch = plan.sandbox_branch;
            opts.data_dir = plan.data_dir;
            if (fastgit_sandbox_create(plan.positional[0], plan.positional[1], opts,
                                       &created_sandbox_info, err) != 0)
                return -1;
            created_sandbox_for_rollback = true;
        } else if (plan.sandbox_action == L"fork") {
            SandboxCreateOptions opts;
            opts.branch = plan.sandbox_branch;
            opts.data_dir = plan.data_dir;
            if (fastgit_sandbox_fork(plan.positional[0], plan.positional[1], opts,
                                     &created_sandbox_info, err) != 0)
                return -1;
            created_sandbox_for_rollback = true;
        } else {
            if (err) *err = "仅 sandbox create/fork 支持 --supervised";
            return -1;
        }
    }
    auto rollback_sandbox = [&]() {
        if (!created_sandbox_for_rollback) return;
        std::string ignore_err;
        fastgit_sandbox_destroy(created_sandbox_info.sandbox_path, false,
                                created_sandbox_info.data_root, &ignore_err);
    };

    if (sub == L"checkout") {
        if (fastgit_checkout_supervised(plan.positional[0], plan.positional[1], plan.force,
                                        plan.supervisor_pipe, plan.data_dir, err) != 0) {
            return -1;
        }
        fprintf(stdout,
                "[fastgit-supervised] checkout 完成: %ls -> %ls%s\n",
                plan.positional[0].c_str(),
                plan.positional[1].c_str(),
                plan.force ? " (--force)" : "");
        return 0;
    }

    SupervisorRequest req{};
    if (sub == L"status" || sub == L"repair") {
        req.op = static_cast<uint32_t>(SupervisorOp::Query);
        copy_wide_req(req.target, plan.positional[0]);
        copy_wide_req(req.data_dir, plan.data_dir);
    } else if (sub == L"convert" || sub == L"enable") {
        uint32_t layout_flag = kSupervisorFlagNone;
        if (!read_client_layout_flag(&layout_flag, err)) return -1;
        req.op = static_cast<uint32_t>(SupervisorOp::Convert);
        req.flags |= layout_flag;
        copy_ascii_req(req.request_id, supervisor_generate_request_id("cli-convert"));
        copy_wide_req(req.target, plan.positional[0]);
        copy_wide_req(req.data_dir, plan.data_dir);
    } else if (sub == L"mount") {
        uint32_t frontend_flag = kSupervisorFlagNone;
        if (!read_client_frontend_flag(&frontend_flag, err)) return -1;
        req.op = static_cast<uint32_t>(SupervisorOp::Mount);
        req.flags |= frontend_flag;
        copy_ascii_req(req.request_id, supervisor_generate_request_id("cli-mount"));
        copy_wide_req(req.target, plan.positional[0]);
        copy_wide_req(req.data_dir, plan.data_dir);
    } else if (sub == L"unmount") {
        req.op = static_cast<uint32_t>(SupervisorOp::Unmount);
        copy_ascii_req(req.request_id, supervisor_generate_request_id("cli-unmount"));
        copy_wide_req(req.target, plan.positional[0]);
        copy_wide_req(req.data_dir, plan.data_dir);
    } else if (sub == L"restore" || sub == L"stop") {
        req.op = static_cast<uint32_t>(SupervisorOp::Restore);
        copy_ascii_req(req.request_id, supervisor_generate_request_id("cli-restore"));
        copy_wide_req(req.target, plan.positional[0]);
        copy_wide_req(req.data_dir, plan.data_dir);
    } else if (sub == L"config") {
        req.op = static_cast<uint32_t>(SupervisorOp::Relocate);
        copy_ascii_req(req.request_id, supervisor_generate_request_id("cli-relocate"));
        copy_wide_req(req.target, plan.positional[0]);
        copy_wide_req(req.secondary, plan.data_dir);
    } else if (sub == L"clone") {
        uint32_t layout_flag = kSupervisorFlagNone;
        if (!read_client_layout_flag(&layout_flag, err)) return -1;
        req.op = static_cast<uint32_t>(SupervisorOp::Clone);
        if (plan.full) req.flags |= kSupervisorFlagFull;
        req.flags |= layout_flag;
        copy_ascii_req(req.request_id, supervisor_generate_request_id("cli-clone"));
        copy_wide_req(req.target, plan.positional[0]);
        copy_wide_req(req.secondary, plan.positional.size() > 1 ? plan.positional[1] : clone_dir_from_url(plan.positional[0]));
        copy_wide_req(req.data_dir, plan.data_dir);
    } else if (sub == L"sandbox") {
        uint32_t frontend_flag = kSupervisorFlagNone;
        if (!read_client_frontend_flag(&frontend_flag, err)) {
            rollback_sandbox();
            return -1;
        }
        req.op = static_cast<uint32_t>(SupervisorOp::Mount);
        req.flags |= frontend_flag;
        copy_ascii_req(req.request_id, supervisor_generate_request_id("cli-sb-mount"));
        copy_wide_req(req.target, created_sandbox_info.sandbox_path);
        copy_wide_req(req.data_dir, created_sandbox_info.data_root);
    } else {
        if (err) *err = "当前子命令不支持 --supervised";
        rollback_sandbox();
        return -1;
    }

    const std::wstring sup_pipe =
        plan.supervisor_pipe.empty() ? std::wstring(kSupervisorProductionPipe) : plan.supervisor_pipe;
    SupervisorResponse resp{};
    std::string ipc_err;
    if (!supervisor_ipc_call(sup_pipe, req, &resp, 5000, &ipc_err)) {
        rollback_sandbox();
        if (err) {
            *err = ipc_err + "（production_admission=false，不回退到无门控旧入口）";
        }
        return -1;
    }

    const GateCode gc = static_cast<GateCode>(resp.gate_code);
    if (!resp.accepted) {
        rollback_sandbox();
        if (err) {
            std::string msg = std::string("独立监督者 G 拒绝 [") + gate_code_name(gc) + "]";
            if (resp.detail[0] != '\0') msg += std::string(": ") + resp.detail;
            if (resp.last_op_error[0] != '\0') msg += std::string(" (last_op_error=") + resp.last_op_error + ")";
            *err = msg;
        }
        return -1;
    }

    if (sub == L"status" || sub == L"repair") {
        if (resp.blocked != 0 && resp.last_op_error[0] != '\0') {
            fprintf(stdout,
                    "[fastgit-supervised] gate state=%u epoch=%llu seq=%llu blocked=%u mounted=%u last_op_error=%s\n",
                    resp.state, static_cast<unsigned long long>(resp.epoch),
                    static_cast<unsigned long long>(resp.seq), resp.blocked, resp.mounted,
                    resp.last_op_error);
        } else {
            fprintf(stdout, "[fastgit-supervised] gate state=%u epoch=%llu seq=%llu blocked=%u mounted=%u\n",
                    resp.state, static_cast<unsigned long long>(resp.epoch),
                    static_cast<unsigned long long>(resp.seq), resp.blocked, resp.mounted);
        }
        return fastgit_status(plan.positional[0], err, plan.data_dir);
    }

    fprintf(stdout,
            "[fastgit-supervised] handoff accepted epoch=%llu seq=%llu request_id=%s action=%u"
            " (异步移交已持久化，请由独立只读 status 查询终态)\n",
            static_cast<unsigned long long>(resp.epoch),
            static_cast<unsigned long long>(resp.seq),
            resp.active_request_id,
            resp.active_action);
    return 0;
}

int run_supervisor_cli(const GitfsCommandPlan &plan, std::string *err) {
    if (err) err->clear();
    if (plan.subcommand != L"supervisor-run") {
        if (err) *err = "内部错误：非 supervisor-run 命令";
        return -1;
    }
    HandleCloser sd_ev;
    if (!plan.shutdown_event.empty()) {
        sd_ev.value = OpenEventW(SYNCHRONIZE, FALSE, plan.shutdown_event.c_str());
        if (!sd_ev.value) {
            if (err) *err = "supervisor-run 无法打开 --shutdown-event err=" + std::to_string(GetLastError());
            return -1;
        }
    }
    std::unique_ptr<SupervisorServer> server;
    const uint32_t max_slots = plan.multi_slot ? (plan.max_slots ? plan.max_slots : 16u) : 1u;
    const auto open_res = SupervisorServer::open_production(server, sd_ev.value, max_slots);
    if (!open_res || !server) {
        if (err) {
            *err = std::string("supervisor-run 拒绝启动 [") + gate_code_name(open_res.code) +
                   "]: " + open_res.detail + "（production_admission=false，不自动初始化生产账本）";
        }
        return -1;
    }
    return server->run(err);
}

int run_supervisor_slots_cli(const GitfsCommandPlan &plan, std::string *err) {
    if (err) err->clear();
    if (plan.subcommand != L"supervisor-slots") {
        if (err) *err = "内部错误：非 supervisor-slots 命令";
        return -1;
    }
    const std::wstring sup_pipe =
        plan.supervisor_pipe.empty() ? std::wstring(kSupervisorProductionPipe) : plan.supervisor_pipe;

    uint32_t total_printed = 0;
    for (uint32_t idx = 0; idx < 256u; ++idx) {
        SupervisorRequest req{};
        req.op = static_cast<uint32_t>(SupervisorOp::ListSlots);
        req.flags = idx;
        SupervisorResponse resp{};
        std::string ipc_err;
        if (!supervisor_ipc_call(sup_pipe, req, &resp, 5000, &ipc_err)) {
            if (err) {
                *err = (idx == 0 ? std::string("Unavailable: ") : std::string("IPC 中断: ")) +
                       ipc_err + "（production_admission=false）";
            }
            return -1;
        }
        const GateCode gc = static_cast<GateCode>(resp.gate_code);
        if (!resp.accepted) {
            if (gc == GateCode::Unavailable) {
                break;
            }
            if (err) {
                *err = std::string("supervisor-slots 查询失败 [") + gate_code_name(gc) + "]: " +
                       resp.detail;
            }
            return -1;
        }

        const size_t rlen = wcsnlen(resp.mounted_repo, sizeof(resp.mounted_repo) / sizeof(wchar_t));
        const std::wstring repo_w(resp.mounted_repo, rlen);
        fprintf(stdout,
                "[fastgit-slot] idx=%u state=%u epoch=%llu seq=%llu blocked=%u mounted=%u "
                "host_pid=%u repo=%ls detail=%s%s%s\n",
                idx,
                resp.state,
                static_cast<unsigned long long>(resp.epoch),
                static_cast<unsigned long long>(resp.seq),
                resp.blocked,
                resp.mounted,
                resp.host_pid,
                repo_w.empty() ? L"-" : repo_w.c_str(),
                resp.detail[0] ? resp.detail : "-",
                resp.last_op_error[0] ? " last_op_error=" : "",
                resp.last_op_error[0] ? resp.last_op_error : "");
        ++total_printed;
    }
    fprintf(stdout, "[fastgit-slots] total=%u\n", total_printed);
    return 0;
}

int run_supervisor_init_cli(const GitfsCommandPlan &plan, std::string *err) {
    if (err) err->clear();
    if (plan.subcommand != L"supervisor-init") {
        if (err) *err = "内部错误：非 supervisor-init 命令";
        return -1;
    }
    if (!plan.confirm_production_init) {
        if (err) {
            *err = "supervisor-init 拒绝执行（Unavailable）：必须显式传入 --confirm-production-init "
                   "方可在 ProgramData\\FastGit 执行管理员受控初始化（当前零副作用退出，production_admission=false）";
        }
        return -1;
    }
    std::wstring prod_root;
    std::string rerr;
    if (!resolve_production_deployment_root(&prod_root, &rerr)) {
        if (err) *err = "supervisor-init 解析生产部署目录失败: " + rerr;
        return -1;
    }
    const auto ir = initialize_deployment_root(prod_root, {DeploymentAclMode::ProductionAdminOnly});
    if (!ir.initialized) {
        if (err) {
            *err = std::string("supervisor-init 失败 [") + deployment_code_name(ir.code) +
                   "]: " + ir.detail + " (win32=" + std::to_string(ir.win32_error) + ")";
        }
        return -1;
    }
    fprintf(stdout,
            "[fastgit-deploy] 生产受控部署目录初始化并核验通过 root=%ls seq=%llu epoch=%llu\n",
            prod_root.c_str(),
            static_cast<unsigned long long>(ir.verification.ledger_snapshot.seq),
            static_cast<unsigned long long>(ir.verification.ledger_snapshot.epoch));
    return 0;
}

int run_supervisor_verify_cli(const GitfsCommandPlan &plan, std::string *err) {
    if (err) err->clear();
    if (plan.subcommand != L"supervisor-verify") {
        if (err) *err = "内部错误：非 supervisor-verify 命令";
        return -1;
    }
    const auto ver = verify_production_deployment();
    if (!ver.healthy) {
        if (err) {
            const char *gate_tag = (ver.code == DeploymentCode::Missing) ? "Unavailable" : "Blocked";
            std::string msg = std::string("生产部署核验未通过 [") + gate_tag + "/" +
                              deployment_code_name(ver.code) + "]: " + ver.detail;
            if (ver.code == DeploymentCode::LedgerBlockedOrCorrupt) {
                const auto &s = ver.ledger_snapshot;
                msg += " | snapshot(state=" + std::to_string(static_cast<unsigned>(s.state)) +
                       ", epoch=" + std::to_string(s.epoch) +
                       ", seq=" + std::to_string(s.seq) +
                       ", win32=" + std::to_string(s.last_win32);
                if (!s.active_request_id.empty()) msg += ", req=" + s.active_request_id;
                if (!s.blocked_timestamp.empty()) msg += ", ts=" + s.blocked_timestamp;
                if (!s.blocked_detail.empty()) msg += ", blocked_detail=" + s.blocked_detail;
                msg += ") | 修复提示：先确认并停止 supervisor-run，再以管理员执行 "
                       "`dwarfs-union.exe gitfs supervisor-reset --archive-blocked --confirm-production-reset`";
            }
            msg += "（production_admission=false）";
            *err = std::move(msg);
        }
        return -1;
    }
    fprintf(stdout,
            "[fastgit-deploy] healthy=1 reparse_free=%d acl_protected=%d no_unprivileged_write=%d "
            "state=%u epoch=%llu seq=%llu ledger=%ls\n",
            ver.reparse_free ? 1 : 0,
            ver.acl_protected ? 1 : 0,
            ver.no_unprivileged_write ? 1 : 0,
            static_cast<unsigned>(ver.ledger_snapshot.state),
            static_cast<unsigned long long>(ver.ledger_snapshot.epoch),
            static_cast<unsigned long long>(ver.ledger_snapshot.seq),
            ver.ledger_path.c_str());
    return 0;
}

int run_supervisor_reset_cli(const GitfsCommandPlan &plan, std::string *err) {
    if (err) err->clear();
    if (plan.subcommand != L"supervisor-reset") {
        if (err) *err = "内部错误：非 supervisor-reset 命令";
        return -1;
    }
    if (!plan.archive_blocked || !plan.confirm_production_reset) {
        if (err) {
            *err = "supervisor-reset 拒绝执行（Unavailable）：必须同时显式传入 --archive-blocked 与 "
                   "--confirm-production-reset 方可在 ProgramData\\FastGit 执行管理员受控归档复位"
                   "（当前零副作用退出，production_admission=false）";
        }
        return -1;
    }
    std::wstring prod_root;
    std::string rerr;
    if (!resolve_production_deployment_root(&prod_root, &rerr)) {
        if (err) *err = "supervisor-reset 解析生产部署目录失败: " + rerr;
        return -1;
    }
    const auto rr = reset_blocked_deployment_root(
        prod_root, {DeploymentAclMode::ProductionAdminOnly}, L"Global\\FastGit.Lifecycle.Admission");
    if (!rr.reset) {
        if (err) {
            const char *gate_tag = (rr.code == DeploymentCode::Missing)
                                       ? "Unavailable"
                                       : (rr.code == DeploymentCode::Busy ? "Busy" : "Blocked");
            *err = std::string("supervisor-reset 拒绝或失败 [") + gate_tag + "/" +
                   deployment_code_name(rr.code) + "]: " + rr.detail +
                   " (win32=" + std::to_string(rr.win32_error) + ", production_admission=false)";
        }
        return -1;
    }
    fprintf(stdout,
            "[fastgit-deploy] 已归档阻塞账本并重建创世账本 root=%ls archive=%ls seq=%llu epoch=%llu\n",
            prod_root.c_str(),
            rr.archive_dir.c_str(),
            static_cast<unsigned long long>(rr.verification.ledger_snapshot.seq),
            static_cast<unsigned long long>(rr.verification.ledger_snapshot.epoch));
    return 0;
}

int run_controlled_host_cli(const GitfsCommandPlan &plan, std::string *err) {
    if (err) err->clear();
    if (plan.subcommand != L"host-run" || plan.positional.empty()) {
        if (err) *err = "host-run 缺少 <repo> 参数";
        return -1;
    }
    if (plan.gate_epoch == 0 || plan.request_id.empty()) {
        if (err) *err = "host-run 拒绝：缺少有效 --gate-epoch 或 --request-id（绝不回退旧挂载）";
        return -1;
    }

    ControlledMountRequest req;
    req.repo = plan.positional[0];
    req.cli_data_dir = plan.data_dir;
    req.gate_epoch = plan.gate_epoch;
    req.request_id = plan.request_id;
    req.enable_consumer = true;
    req.use_source_barrier = !plan.no_barrier;
    req.require_source_barrier = !plan.no_barrier;

    HandleCloser g_proc_closer, g_thread_closer;
    if (!plan.custody_spec_pipe.empty()) {
        ControlledHostCustodySpec spec{};
        if (!read_host_custody_spec_pipe(plan.custody_spec_pipe, &spec, err)) {
            return -1;
        }
        g_proc_closer.value = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(spec.g_proc));
        g_thread_closer.value = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(spec.g_thread));
        req.custody.enabled = true;
        req.custody.supervisor_process = g_proc_closer.value;
        req.custody.supervisor_thread = g_thread_closer.value;
        req.custody.control_pipe = spec.custody_ctrl_pipe;
        req.custody.control_timeout_ms = 5000;
    }

    std::string ready_err;
    if (!plan.ready_file.empty()) {
        req.on_ready = [&](const HostIdentity &hid, const CoordinationEndpoint &ep) {
            write_ready_file_atomic(plan.ready_file, hid, ep, &ready_err);
        };
    }

    ControlledHostResult res;
    std::string run_err;
    const int rc = fastgit_mount_controlled(req, &res, &run_err);
    if (!ready_err.empty()) {
        if (!run_err.empty()) run_err += "; ";
        run_err += ready_err;
    }
    if (err) *err = run_err;
    return res.marker_published ? res.exit_code : rc;
}

} // namespace gitfs
