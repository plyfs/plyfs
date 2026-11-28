// SL-4.36：本机命名管道客户端与请求 ID 生成实现。
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "supervisor_ipc.h"
#include <windows.h>
#include <bcrypt.h>
#include <cstring>
#include <string>

namespace gitfs {
namespace {

template <size_t N>
void clamp_ascii(char (&buf)[N]) {
    buf[N - 1] = '\0';
}

template <size_t N>
void clamp_wide(wchar_t (&buf)[N]) {
    buf[N - 1] = L'\0';
}

} // namespace

std::string supervisor_generate_request_id(const char *prefix) {
    std::string p = prefix ? prefix : "req";
    if (p.size() > 40) p.resize(40);
    for (char &c : p) {
        if (static_cast<unsigned char>(c) < 0x21 || static_cast<unsigned char>(c) > 0x7e) c = '-';
    }
    unsigned char raw[8]{};
    if (BCryptGenRandom(nullptr, raw, sizeof(raw), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        const DWORD pid = GetCurrentProcessId();
        const ULONGLONG tc = GetTickCount64();
        std::memcpy(raw, &pid, 4);
        std::memcpy(raw + 4, &tc, 4);
    }
    static const char kHex[] = "0123456789abcdef";
    std::string out = p + "-";
    for (unsigned char b : raw) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0f]);
    }
    return out;
}

bool supervisor_ipc_call(const std::wstring &pipe_name, const SupervisorRequest &req,
                         SupervisorResponse *resp, uint32_t timeout_ms, std::string *err) {
    if (err) err->clear();
    if (!resp) {
        if (err) *err = "SupervisorResponse 输出指针为空";
        return false;
    }
    *resp = {};
    if (pipe_name.empty()) {
        if (err) *err = "监督者管道名为空";
        return false;
    }

    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    HANDLE pipe = INVALID_HANDLE_VALUE;
    for (;;) {
        pipe = CreateFileW(pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (pipe != INVALID_HANDLE_VALUE) break;
        const DWORD gle = GetLastError();
        if (gle == ERROR_FILE_NOT_FOUND || gle == ERROR_PATH_NOT_FOUND) {
            resp->gate_code = static_cast<uint32_t>(GateCode::Unavailable);
            resp->win32_error = gle;
            if (err) {
                *err = "未检测到独立监督者 G 管道（Unavailable，err=" + std::to_string(gle) +
                       "；未启用独立监督者时 --supervised 绝不回退旧入口）";
            }
            return false;
        }
        if (gle != ERROR_PIPE_BUSY) {
            resp->gate_code = static_cast<uint32_t>(GateCode::Unavailable);
            resp->win32_error = gle;
            if (err) *err = "连接监督者管道失败 err=" + std::to_string(gle);
            return false;
        }
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline) {
            resp->gate_code = static_cast<uint32_t>(GateCode::Timeout);
            resp->win32_error = ERROR_SEM_TIMEOUT;
            if (err) *err = "等待监督者管道空闲超时";
            return false;
        }
        const DWORD rem = static_cast<DWORD>(deadline - now);
        if (!WaitNamedPipeW(pipe_name.c_str(), rem > 250 ? 250 : rem)) {
            Sleep(15);
        }
    }

    struct PipeGuard {
        HANDLE h;
        ~PipeGuard() {
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }
    } guard{pipe};

    DWORD mode = PIPE_READMODE_MESSAGE;
    if (!SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr)) {
        const DWORD gle = GetLastError();
        resp->gate_code = static_cast<uint32_t>(GateCode::Io);
        resp->win32_error = gle;
        if (err) *err = "设置监督者管道消息模式失败 err=" + std::to_string(gle);
        return false;
    }

    SupervisorRequest wire_req = req;
    wire_req.magic = kSupervisorWireMagic;
    wire_req.version = kSupervisorWireVersion;
    clamp_ascii(wire_req.request_id);
    clamp_wide(wire_req.target);
    clamp_wide(wire_req.secondary);
    clamp_wide(wire_req.data_dir);

    DWORD written = 0;
    if (!WriteFile(pipe, &wire_req, sizeof(wire_req), &written, nullptr) || written != sizeof(wire_req)) {
        const DWORD gle = GetLastError();
        resp->gate_code = static_cast<uint32_t>(GateCode::Io);
        resp->win32_error = gle;
        if (err) *err = "发送监督者请求帧失败 err=" + std::to_string(gle);
        return false;
    }

    SupervisorResponse tmp{};
    DWORD got = 0;
    if (!ReadFile(pipe, &tmp, sizeof(tmp), &got, nullptr) || got != sizeof(tmp)) {
        const DWORD gle = GetLastError();
        resp->gate_code = static_cast<uint32_t>(GateCode::Io);
        resp->win32_error = gle;
        if (err) *err = "读取监督者响应帧失败 err=" + std::to_string(gle);
        return false;
    }
    if (tmp.magic != kSupervisorWireMagic || tmp.version != kSupervisorWireVersion) {
        resp->gate_code = static_cast<uint32_t>(GateCode::Protocol);
        resp->win32_error = ERROR_INVALID_DATA;
        if (err) *err = "监督者响应协议头无效";
        return false;
    }
    clamp_ascii(tmp.active_request_id);
    clamp_wide(tmp.endpoint_pipe);
    clamp_wide(tmp.mounted_repo);
    clamp_ascii(tmp.endpoint_repo);
    clamp_ascii(tmp.endpoint_gen);
    clamp_ascii(tmp.endpoint_cgen);
    clamp_ascii(tmp.last_op_error);
    clamp_ascii(tmp.detail);
    *resp = tmp;
    return true;
}

} // namespace gitfs
