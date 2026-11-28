// SL-4.36：独立监督者 G 与 --supervised 客户端间的本机命名管道协议。
#pragma once
#include "lifecycle_gate.h"
#include <cstdint>
#include <string>
#include <type_traits>

namespace gitfs {

inline constexpr wchar_t kSupervisorProductionPipe[] = L"\\\\.\\pipe\\FastGit.Lifecycle.Admission";
inline constexpr uint32_t kSupervisorWireMagic = 0x46475356u; // "FGSV"
inline constexpr uint32_t kSupervisorWireVersion = 1u;

enum class SupervisorOp : uint32_t {
    Query = 1,
    Convert = 2,
    Mount = 3,
    Unmount = 4,
    Restore = 5,
    Relocate = 6,
    Clone = 7,
    Shutdown = 8,
    // FG-N5.1 多槽注册表枚举：req.flags 传入 0-based 槽位下标；越界返回 accepted=0 / GateCode::Unavailable
    ListSlots = 9
};

enum SupervisorFlags : uint32_t {
    kSupervisorFlagNone = 0,
    kSupervisorFlagFull = 1u << 0,
    kSupervisorFlagNoBarrier = 1u << 1,
    kSupervisorFlagLayoutW = 1u << 2,
    kSupervisorFlagLayoutX = 1u << 3,
    kSupervisorFlagLayoutZ = 1u << 4,
    kSupervisorFlagLayoutMask = kSupervisorFlagLayoutW | kSupervisorFlagLayoutX | kSupervisorFlagLayoutZ,
    kSupervisorFlagFrontendProjFs = 1u << 5,
    kSupervisorFlagFrontendDokan = 1u << 6,
    kSupervisorFlagFrontendWinFsp = 1u << 7,
    kSupervisorFlagFrontendMask = kSupervisorFlagFrontendProjFs | kSupervisorFlagFrontendDokan | kSupervisorFlagFrontendWinFsp
};

struct SupervisorRequest {
    uint32_t magic = kSupervisorWireMagic;
    uint32_t version = kSupervisorWireVersion;
    uint32_t op = 0;
    uint32_t flags = 0;
    char request_id[65]{};
    wchar_t target[512]{};
    wchar_t secondary[512]{};
    wchar_t data_dir[512]{};
};
static_assert(std::is_trivially_copyable_v<SupervisorRequest>);

struct SupervisorResponse {
    uint32_t magic = kSupervisorWireMagic;
    uint32_t version = kSupervisorWireVersion;
    uint32_t accepted = 0;
    uint32_t gate_code = static_cast<uint32_t>(GateCode::Unavailable);
    uint32_t win32_error = 0;
    uint32_t state = static_cast<uint32_t>(LedgerKind::Idle);
    uint32_t active_action = static_cast<uint32_t>(HandoffAction::None);
    uint64_t epoch = 0;
    uint64_t seq = 0;
    uint32_t blocked = 0;
    uint32_t mounted = 0;
    uint32_t completed = 0;
    uint32_t host_pid = 0;
    uint64_t host_creation = 0;
    char active_request_id[65]{};
    wchar_t endpoint_pipe[260]{};
    wchar_t mounted_repo[512]{};
    char endpoint_repo[512]{};
    char endpoint_gen[128]{};
    char endpoint_cgen[128]{};
    char last_op_error[256]{};
    char detail[256]{};
};
static_assert(std::is_trivially_copyable_v<SupervisorResponse>);

std::string supervisor_generate_request_id(const char *prefix);

bool supervisor_ipc_call(const std::wstring &pipe_name, const SupervisorRequest &req,
                         SupervisorResponse *resp, uint32_t timeout_ms = 5000,
                         std::string *err = nullptr);

} // namespace gitfs
