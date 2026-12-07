/**
 * @file fastfs_control_sdk.cpp
 *
 * FA15.14 跨平台公共控制中间层（C ABI + UTF-8 JSON）实现。
 * 对接 Windows Manager Pipe、单机直连（LOCAL_DIRECT）控制面，固化 FastGit「一核两域」
 * 边界与系统目录契约，并向订阅者实时推送状态机与进度事件。
 */

#include "fastfs_control_sdk.h"

#include "backends/common/io_diagnostics.h"
#include "runtime/cache_root.h"
#include "runtime/manager/caller_mount_outbox.h"
#include "runtime/manager/manager_client.h"
#include "runtime/manifest/plugin_manifest.h"
#include "runtime/mount_plan/container_inspect.h"
#include "runtime/mount_plan/format_probe.h"
#include "runtime/security/mount_policy.h"
#include "runtime/security/trusted_driver_dll.h"
#include "runtime/security/volume_mount_reparse.h"
#include "runtime/worker/mount_worker_protocol.h"
#include "runtime/worker/service_owned_frontend_policy.h"

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {

std::string json_escape(const std::string &input)
{
    std::string out;
    out.reserve(input.size() + 8);
    for (unsigned char uc : input) {
        switch (uc) {
        case '\"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (uc < 0x20u) {
                char buf[8]{};
                std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(uc));
                out += buf;
            } else {
                out.push_back(static_cast<char>(uc));
            }
            break;
        }
    }
    return out;
}

bool utf8_to_wide(const char *s, std::wstring *out)
{
    if (!out) return false;
    out->clear();
    if (!s || !s[0]) return true;
    const int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, nullptr, 0);
    if (needed <= 0) return false;
    std::wstring ws(static_cast<size_t>(needed - 1), L'\0');
    const int written = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, ws.data(), needed);
    if (written <= 0) return false;
    *out = std::move(ws);
    return true;
}

std::string wide_to_utf8(const std::wstring &ws)
{
    if (ws.empty()) return {};
    const int needed = WideCharToMultiByte(
        CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    const int written = WideCharToMultiByte(
        CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), out.data(), needed, nullptr, nullptr);
    if (written <= 0) return {};
    return out;
}

char *alloc_c_string(const std::string &s)
{
    char *p = static_cast<char *>(std::malloc(s.size() + 1));
    if (!p) return nullptr;
    if (!s.empty()) {
        std::memcpy(p, s.data(), s.size());
    }
    p[s.size()] = '\0';
    return p;
}

fastfs_ctrl_status_t emit_error_json(fastfs_ctrl_status_t st,
                                     const char *code,
                                     const std::string &msg,
                                     char **out_json)
{
    if (out_json) {
        std::ostringstream oss;
        oss << "{\"ok\":false,\"status\":" << static_cast<int>(st)
            << ",\"error\":\"" << json_escape(code ? code : "error") << "\""
            << ",\"message\":\"" << json_escape(msg) << "\"}";
        *out_json = alloc_c_string(oss.str());
    }
    return st;
}

fastfs_ctrl_status_t emit_ok_json(const std::string &json, char **out_json)
{
    if (!out_json) return FASTFS_CTRL_ERR_INVALID_ARG;
    *out_json = alloc_c_string(json);
    if (!*out_json) return FASTFS_CTRL_ERR_INTERNAL;
    return FASTFS_CTRL_OK;
}

const char *transport_name(uint32_t t) noexcept
{
    switch (t) {
    case FASTFS_CTRL_TRANSPORT_WINDOWS_MANAGER_PIPE: return "windows_manager_pipe";
    case FASTFS_CTRL_TRANSPORT_LINUX_UDS: return "linux_uds";
    case FASTFS_CTRL_TRANSPORT_LOCAL_DIRECT: return "local_direct";
    default: return "auto";
    }
}

const char *ctrl_mount_state_name(uint32_t s) noexcept
{
    switch (s) {
    case FASTFS_CTRL_MOUNT_STATE_STARTING: return "starting";
    case FASTFS_CTRL_MOUNT_STATE_READY: return "ready";
    case FASTFS_CTRL_MOUNT_STATE_DRAINING: return "draining";
    case FASTFS_CTRL_MOUNT_STATE_STOPPED: return "stopped";
    case FASTFS_CTRL_MOUNT_STATE_FAILED: return "failed";
    default: return "none";
    }
}

const char *runtime_mount_state_name(uint32_t state) noexcept
{
    switch (state) {
    case FASTFS_MOUNT_STATE_CREATED: return "created";
    case FASTFS_MOUNT_STATE_STARTING: return "starting";
    case FASTFS_MOUNT_STATE_READY: return "ready";
    case FASTFS_MOUNT_STATE_DRAINING: return "draining";
    case FASTFS_MOUNT_STATE_STOPPED: return "stopped";
    case FASTFS_MOUNT_STATE_FAILED: return "failed";
    default: return "unknown";
    }
}

const char *observation_name(uint32_t observation) noexcept
{
    switch (observation) {
    case FASTFS_MANAGER_MOUNT_OBSERVATION_UNTRUSTED: return "untrusted";
    case FASTFS_MANAGER_MOUNT_OBSERVATION_RUNNING: return "running";
    case FASTFS_MANAGER_MOUNT_OBSERVATION_DEAD: return "dead";
    case FASTFS_MANAGER_MOUNT_OBSERVATION_TERMINAL: return "terminal";
    case FASTFS_MANAGER_MOUNT_OBSERVATION_ORPHANED: return "orphaned";
    default: return "unknown";
    }
}

fastfs_ctrl_mount_state_t to_ctrl_mount_state(uint32_t state) noexcept
{
    switch (state) {
    case FASTFS_MOUNT_STATE_CREATED:
    case FASTFS_MOUNT_STATE_STARTING: return FASTFS_CTRL_MOUNT_STATE_STARTING;
    case FASTFS_MOUNT_STATE_READY: return FASTFS_CTRL_MOUNT_STATE_READY;
    case FASTFS_MOUNT_STATE_DRAINING: return FASTFS_CTRL_MOUNT_STATE_DRAINING;
    case FASTFS_MOUNT_STATE_STOPPED: return FASTFS_CTRL_MOUNT_STATE_STOPPED;
    case FASTFS_MOUNT_STATE_FAILED: return FASTFS_CTRL_MOUNT_STATE_FAILED;
    default: return FASTFS_CTRL_MOUNT_STATE_NONE;
    }
}

std::string runtime_id_hex(const fastfs_runtime_id &value)
{
    static constexpr char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(sizeof(value.bytes) * 2);
    for (uint8_t b : value.bytes) {
        result.push_back(hex[(b >> 4) & 0x0Fu]);
        result.push_back(hex[b & 0x0Fu]);
    }
    return result;
}

int hex_nibble(char c) noexcept
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool parse_mount_id_hex(const std::string &hex_str, fastfs_mount_id *out)
{
    if (!out || hex_str.size() != sizeof(out->bytes) * 2) return false;
    fastfs_runtime_id_init(out);
    for (size_t i = 0; i < sizeof(out->bytes); ++i) {
        const int hi = hex_nibble(hex_str[i * 2]);
        const int lo = hex_nibble(hex_str[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out->bytes[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return fastfs_runtime_id_is_valid(out) && !fastfs_runtime_id_is_zero(out);
}

std::string caps_to_json_array(uint32_t caps)
{
    std::vector<const char *> items;
    if ((caps & BACKEND_CAP_READONLY) != 0) items.push_back("readonly");
    if ((caps & BACKEND_CAP_WRITABLE) != 0) items.push_back("writable");
    if ((caps & BACKEND_CAP_BLOCK_CONTAINER) != 0) items.push_back("block_container");
    if ((caps & BACKEND_CAP_REMOTE_HTTP) != 0) items.push_back("remote_http");
    if ((caps & BACKEND_CAP_SHELL_VISIBLE) != 0) items.push_back("shell_visible");
    if ((caps & BACKEND_CAP_REMOTE_SFTP) != 0) items.push_back("remote_sftp");
    std::ostringstream oss;
    oss << "[";
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "\"" << items[i] << "\"";
    }
    oss << "]";
    return oss.str();
}

std::string to_lower_ascii(std::string s)
{
    for (char &c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool path_has_dir(const std::wstring &p) noexcept
{
    const DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool path_has_file(const std::wstring &p) noexcept
{
    const DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool is_controlled_fastgit_workspace_path(const std::wstring &source)
{
    if (source.empty()) return false;
    // FastGit 受控部署数据目录或显式 .fastgit 标记目录绝不允许由静态 Mount Domain 接管
    std::string lower = to_lower_ascii(wide_to_utf8(source));
    for (char &c : lower) {
        if (c == '/') c = '\\';
    }
    if (lower.find("\\programdata\\fastgit") != std::string::npos ||
        lower.find(":\\programdata\\fastgit") != std::string::npos) {
        return true;
    }
    if (path_has_dir(source)) {
        if (path_has_dir(source + L"\\.fastgit") || path_has_file(source + L"\\.fastgit")) {
            return true;
        }
    }
    return false;
}

struct Subscription {
    uint64_t id = 0;
    fastfs_ctrl_event_callback cb = nullptr;
    void *user_data = nullptr;
};

struct DirectMountRecord {
    std::string mount_id_hex;
    std::string source_utf8;
    std::string mount_point_utf8;
    std::string backend_name;
    uint32_t state = FASTFS_CTRL_MOUNT_STATE_READY;
    bool persistent = false;
    uint64_t created_tick_ms = 0;
};

} // namespace

struct fastfs_ctrl_client {
    uint32_t requested_transport = FASTFS_CTRL_TRANSPORT_AUTO;
    uint32_t effective_transport = FASTFS_CTRL_TRANSPORT_WINDOWS_MANAGER_PIPE;
    bool service_or_shell_context = false;
    uint32_t timeout_ms = 300000u;
    std::wstring plugins_dir;
    std::wstring manager_namespace_suffix;
    std::wstring linux_uds_path;

    std::mutex mu;
    uint64_t next_sub_id = 1u;
    std::atomic<uint64_t> next_event_seq{1u};
    std::atomic<uint64_t> events_dispatched{0u};
    std::atomic<uint64_t> next_direct_seq{1u};
    std::vector<Subscription> subs;
    std::vector<DirectMountRecord> direct_mounts;

    std::wstring effective_plugins_dir() const
    {
        return plugins_dir.empty()
            ? fastfs::manifest::executable_plugins_directory()
            : plugins_dir;
    }

    void emit_event(uint32_t type,
                    uint32_t domain,
                    uint32_t mount_state,
                    uint32_t progress_percent,
                    uint64_t bytes_done,
                    uint64_t bytes_total,
                    const std::string &mount_id_hex,
                    const std::string &detail_json)
    {
        std::vector<Subscription> snapshot;
        {
            std::lock_guard<std::mutex> lk(mu);
            snapshot = subs;
        }
        if (snapshot.empty()) return;

        fastfs_ctrl_event ev{};
        ev.struct_size = static_cast<uint32_t>(sizeof(ev));
        ev.abi_version = FASTFS_CONTROL_SDK_ABI_VERSION;
        ev.sequence = next_event_seq.fetch_add(1u);
        ev.type = type;
        ev.domain = domain;
        ev.mount_state = mount_state;
        ev.progress_percent = progress_percent;
        ev.bytes_done = bytes_done;
        ev.bytes_total = bytes_total;
        ev.mount_id_hex = mount_id_hex.c_str();
        ev.detail_json = detail_json.c_str();

        for (const auto &sub : snapshot) {
            if (sub.cb) {
                sub.cb(&ev, sub.user_data);
                events_dispatched.fetch_add(1u);
            }
        }
    }
};

uint32_t fastfs_ctrl_abi_version(void)
{
    return FASTFS_CONTROL_SDK_ABI_VERSION;
}

fastfs_ctrl_client *fastfs_ctrl_client_create(const fastfs_ctrl_client_config *config)
{
    uint32_t transport = FASTFS_CTRL_TRANSPORT_AUTO;
    bool service_or_shell = false;
    uint32_t timeout_ms = 300000u;
    std::wstring plugins_dir;
    std::wstring ns_suffix;
    std::wstring uds_path;

    if (config) {
        if (config->struct_size != sizeof(*config) ||
            config->abi_version != FASTFS_CONTROL_SDK_ABI_VERSION) {
            return nullptr;
        }
        if (config->transport > FASTFS_CTRL_TRANSPORT_LOCAL_DIRECT) {
            return nullptr;
        }
        transport = config->transport;
        service_or_shell = (config->service_or_shell_context != 0u);
        if (config->timeout_ms != 0u) timeout_ms = config->timeout_ms;
        if (!utf8_to_wide(config->plugins_dir_utf8, &plugins_dir) ||
            !utf8_to_wide(config->manager_namespace_suffix_utf8, &ns_suffix) ||
            !utf8_to_wide(config->linux_uds_path_utf8, &uds_path)) {
            return nullptr;
        }
    }

    auto *c = new (std::nothrow) fastfs_ctrl_client();
    if (!c) return nullptr;
    c->requested_transport = transport;
    c->effective_transport = (transport == FASTFS_CTRL_TRANSPORT_AUTO)
        ? static_cast<uint32_t>(FASTFS_CTRL_TRANSPORT_WINDOWS_MANAGER_PIPE)
        : transport;
    c->service_or_shell_context = service_or_shell;
    c->timeout_ms = timeout_ms;
    c->plugins_dir = std::move(plugins_dir);
    c->manager_namespace_suffix = std::move(ns_suffix);
    c->linux_uds_path = std::move(uds_path);
    return c;
}

void fastfs_ctrl_client_destroy(fastfs_ctrl_client *client)
{
    delete client;
}

void fastfs_ctrl_string_free(char *json_str)
{
    std::free(json_str);
}

fastfs_ctrl_status_t fastfs_ctrl_list_backends(fastfs_ctrl_client *client,
                                               char **out_json)
{
    if (!out_json) return FASTFS_CTRL_ERR_INVALID_ARG;
    *out_json = nullptr;
    if (!client) {
        return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_client",
                               "client handle is null", out_json);
    }

    fastfs::manifest::PluginManifest manifest;
    std::string err;
    const std::wstring pdir = client->effective_plugins_dir();
    if (!fastfs::manifest::load_plugin_manifest(pdir, &manifest, &err)) {
        return emit_error_json(FASTFS_CTRL_ERR_NOT_FOUND, "manifest_unreadable", err, out_json);
    }

    const auto entries = fastfs::manifest::list_backends(manifest, true, false);
    std::ostringstream oss;
    oss << "{\"ok\":true,\"command\":\"backends\",\"count\":" << entries.size()
        << ",\"backends\":[";
    for (size_t i = 0; i < entries.size(); ++i) {
        if (i > 0) oss << ",";
        const auto &b = entries[i];
        const std::string dll_utf8 = wide_to_utf8(b.plugin_dll);
        oss << "{\"name\":\"" << json_escape(b.name) << "\","
            << "\"plugin_dll\":\"" << json_escape(dll_utf8) << "\","
            << "\"license\":\"" << json_escape(b.license) << "\","
            << "\"builtin\":" << (b.builtin ? "true" : "false") << ","
            << "\"probe_tier\":\"" << fastfs::manifest::probe_tier_name(b.probe_tier) << "\","
            << "\"probe_priority\":" << b.probe_priority << ","
            << "\"shell_visible\":" << (b.shell_visible ? "true" : "false") << ","
            << "\"capabilities\":" << caps_to_json_array(b.capabilities) << ","
            << "\"extensions\":[";
        for (size_t j = 0; j < b.extensions.size(); ++j) {
            if (j > 0) oss << ",";
            oss << "\"" << json_escape(b.extensions[j]) << "\"";
        }
        oss << "],\"options\":[";
        for (size_t j = 0; j < b.options.size(); ++j) {
            if (j > 0) oss << ",";
            const auto &o = b.options[j];
            oss << "{\"name\":\"" << json_escape(o.name) << "\","
                << "\"type\":\"" << fastfs::manifest::option_type_name(o.type) << "\","
                << "\"required\":" << (o.required ? "true" : "false") << ","
                << "\"sensitive\":" << (o.sensitive ? "true" : "false") << ","
                << "\"default\":\"" << json_escape(o.default_value) << "\","
                << "\"has_range\":" << (o.has_range ? "true" : "false") << ","
                << "\"min\":" << static_cast<long long>(o.min_value) << ","
                << "\"max\":" << static_cast<long long>(o.max_value) << ","
                << "\"allowed_values\":[";
            for (size_t k = 0; k < o.allowed_values.size(); ++k) {
                if (k > 0) oss << ",";
                oss << "\"" << json_escape(o.allowed_values[k]) << "\"";
            }
            oss << "],\"description\":\"" << json_escape(o.description) << "\"}";
        }
        oss << "]}";
    }
    oss << "]}";
    return emit_ok_json(oss.str(), out_json);
}

fastfs_ctrl_status_t fastfs_ctrl_inspect(fastfs_ctrl_client *client,
                                         const char *uri_utf8,
                                         const fastfs_ctrl_inspect_options *options,
                                         char **out_json)
{
    if (!out_json) return FASTFS_CTRL_ERR_INVALID_ARG;
    *out_json = nullptr;
    if (!client || !uri_utf8 || !uri_utf8[0]) {
        return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_argument",
                               "client and non-empty uri_utf8 are required", out_json);
    }

    InspectOptions iopts;
    iopts.plugins_dir = client->effective_plugins_dir();
    iopts.service_or_shell_context = client->service_or_shell_context;
    if (options) {
        if (options->struct_size != sizeof(*options) ||
            options->abi_version != FASTFS_CONTROL_SDK_ABI_VERSION) {
            return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_options_abi",
                                   "inspect options struct_size or abi_version mismatch", out_json);
        }
        iopts.slot_override = options->slot_override;
        iopts.has_slot_override = (options->has_slot_override != 0u);
        iopts.allow_remote_http = (options->allow_remote_http != 0u);
    }

    std::wstring wuri;
    if (!utf8_to_wide(uri_utf8, &wuri)) {
        return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_utf8",
                               "uri_utf8 is not valid UTF-8", out_json);
    }

    InspectResult result;
    std::string err;
    if (!fastfs_inspect_source(wuri, iopts, &result, &err)) {
        const std::string low = to_lower_ascii(err);
        if (low.find("--allow-remote") != std::string::npos ||
            low.find("forbidden") != std::string::npos) {
            return emit_error_json(FASTFS_CTRL_ERR_POLICY_REJECTED, "policy_rejected", err, out_json);
        }
        if (low.find("does not exist") != std::string::npos ||
            low.find("unreachable") != std::string::npos) {
            return emit_error_json(FASTFS_CTRL_ERR_NOT_FOUND, "source_not_found", err, out_json);
        }
        return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "inspect_failed", err, out_json);
    }
    return emit_ok_json(fastfs_format_inspect_json(result), out_json);
}

static fastfs_ctrl_status_t check_mount_domain_guard(fastfs_ctrl_client *client,
                                                     const fastfs_ctrl_mount_request *request,
                                                     const std::wstring &wsource,
                                                     char **out_json)
{
    if (request->domain == FASTFS_CTRL_DOMAIN_FASTGIT ||
        (request->flags & FASTFS_CTRL_MOUNT_FLAG_FASTGIT_WORKSPACE) != 0u) {
        const std::string msg =
            "FastGit dual-domain boundary violation: FASTGIT_WORKSPACE cannot be driven via Mount Domain; use `dwarfs-union gitfs <enable|mount|checkout|stop|repair>`";
        client->emit_event(
            FASTFS_CTRL_EVENT_DOMAIN_BOUNDARY_DENIED,
            FASTFS_CTRL_DOMAIN_FASTGIT,
            FASTFS_CTRL_MOUNT_STATE_FAILED,
            0u, 0u, 0u, "",
            std::string("{\"reason\":\"fastgit_domain_disallowed_in_mount_api\"}"));
        return emit_error_json(FASTFS_CTRL_ERR_DOMAIN_BOUNDARY, "domain_boundary_violation",
                               msg, out_json);
    }

    if (request->domain != FASTFS_CTRL_DOMAIN_MOUNT) {
        return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_domain",
                               "unsupported control domain", out_json);
    }

    if (is_controlled_fastgit_workspace_path(wsource)) {
        const std::string msg =
            "FastGit dual-domain boundary violation: controlled FastGit workspace/deployment path cannot be attached as Mount Domain";
        client->emit_event(
            FASTFS_CTRL_EVENT_DOMAIN_BOUNDARY_DENIED,
            FASTFS_CTRL_DOMAIN_FASTGIT,
            FASTFS_CTRL_MOUNT_STATE_FAILED,
            0u, 0u, 0u, "",
            std::string("{\"reason\":\"controlled_fastgit_workspace_path\"}"));
        return emit_error_json(FASTFS_CTRL_ERR_DOMAIN_BOUNDARY, "domain_boundary_violation",
                               msg, out_json);
    }

    return FASTFS_CTRL_OK;
}

static uint64_t map_reparse_policy_flags(uint32_t policy) noexcept
{
    switch (policy) {
    case FASTFS_CTRL_REPARSE_FAIL: return FASTFS_MOUNT_FLAG_REPARSE_POLICY_FAIL;
    case FASTFS_CTRL_REPARSE_WARN: return FASTFS_MOUNT_FLAG_REPARSE_POLICY_WARN;
    case FASTFS_CTRL_REPARSE_IGNORE: return FASTFS_MOUNT_FLAG_REPARSE_POLICY_IGNORE;
    default: return 0u;
    }
}

fastfs_ctrl_status_t fastfs_ctrl_mount(fastfs_ctrl_client *client,
                                       const fastfs_ctrl_mount_request *request,
                                       char **out_json)
{
    if (!out_json) return FASTFS_CTRL_ERR_INVALID_ARG;
    *out_json = nullptr;
    if (!client || !request) {
        return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_argument",
                               "client and request are required", out_json);
    }
    if (request->struct_size != sizeof(*request) ||
        request->abi_version != FASTFS_CONTROL_SDK_ABI_VERSION) {
        return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_request_abi",
                               "mount request struct_size or abi_version mismatch", out_json);
    }
    if (!request->source_utf8 || !request->source_utf8[0]) {
        return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "missing_source",
                               "source_utf8 is required", out_json);
    }

    std::wstring wsource, wmount, wbackend, wopid;
    if (!utf8_to_wide(request->source_utf8, &wsource) ||
        !utf8_to_wide(request->mount_point_utf8, &wmount) ||
        !utf8_to_wide(request->backend_utf8, &wbackend) ||
        !utf8_to_wide(request->operation_id_hex, &wopid)) {
        return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_utf8",
                               "mount request string contains invalid UTF-8", out_json);
    }

    // 1. 一核两域边界优先判定（任何传输通道都必须拦截）
    const fastfs_ctrl_status_t guard_st = check_mount_domain_guard(client, request, wsource, out_json);
    if (guard_st != FASTFS_CTRL_OK) {
        return guard_st;
    }

    // 2. 只读优先门禁
    if ((request->flags & FASTFS_CTRL_MOUNT_FLAG_READONLY) == 0u) {
        return emit_error_json(FASTFS_CTRL_ERR_POLICY_REJECTED, "readonly_required",
                               "FASTFS_CTRL_MOUNT_FLAG_READONLY is required on Mount Domain",
                               out_json);
    }

    if (client->effective_transport == FASTFS_CTRL_TRANSPORT_LINUX_UDS) {
        return emit_error_json(FASTFS_CTRL_ERR_UNSUPPORTED, "linux_uds_unavailable_on_windows",
                               "LINUX_UDS transport is reserved for Linux fastfsd control sockets",
                               out_json);
    }

    // 3. LOCAL_DIRECT：受控内存单机直连会话 + 完整状态机与进度事件推送
    if (client->effective_transport == FASTFS_CTRL_TRANSPORT_LOCAL_DIRECT) {
        FormatProbeOptions popts;
        popts.plugins_dir = client->effective_plugins_dir();
#if defined(UNIONFS_PACKAGE_MIT_ONLY)
        popts.is_projfs = true;
#else
        const uint32_t cfg_fe =
            fastfs::worker::resolve_configured_default_frontend_id(true);
        popts.is_projfs = (cfg_fe == FASTFS_FRONTEND_PROJFS) ||
                          (cfg_fe != FASTFS_FRONTEND_WINFSP &&
                           cfg_fe != FASTFS_FRONTEND_DOKAN &&
                           !fastfs::security::probe_trusted_winfsp_runtime() &&
                           !fastfs::security::probe_dokany_runtime().ready());
#endif
        popts.allow_remote_http = ((request->flags & FASTFS_CTRL_MOUNT_FLAG_ALLOW_REMOTE) != 0u);
        popts.service_or_shell_context = client->service_or_shell_context;
        if (!wbackend.empty()) {
            std::string bk = to_lower_ascii(request->backend_utf8);
            popts.backend_override = std::move(bk);
        }

        BackendPlan plan;
        std::string probe_err;
        if (!fastfs_resolve_backend_ex(wsource, popts, &plan, &probe_err)) {
            const std::string low = to_lower_ascii(probe_err);
            const auto code = (low.find("--allow-remote") != std::string::npos ||
                               low.find("forbidden") != std::string::npos)
                ? FASTFS_CTRL_ERR_POLICY_REJECTED
                : FASTFS_CTRL_ERR_INVALID_ARG;
            client->emit_event(FASTFS_CTRL_EVENT_MOUNT_STATE, FASTFS_CTRL_DOMAIN_MOUNT,
                               FASTFS_CTRL_MOUNT_STATE_FAILED, 0u, 0u, 0u, "",
                               std::string("{\"error\":\"") + json_escape(probe_err) + "\"}");
            return emit_error_json(code, "source_rejected", probe_err, out_json);
        }

        const uint64_t seq = client->next_direct_seq.fetch_add(1u);
        char mid_buf[33]{};
        std::snprintf(mid_buf, sizeof(mid_buf), "fa15140000000001%016llx",
                      static_cast<unsigned long long>(seq));
        const std::string mount_id(mid_buf);
        const std::string mount_point_utf8 = wmount.empty()
            ? (std::string("direct://auto/") + mount_id)
            : std::string(request->mount_point_utf8);

        client->emit_event(FASTFS_CTRL_EVENT_MOUNT_STATE, FASTFS_CTRL_DOMAIN_MOUNT,
                           FASTFS_CTRL_MOUNT_STATE_STARTING, 10u, 0u, 100u, mount_id,
                           "{\"stage\":\"resolve_backend\"}");
        client->emit_event(FASTFS_CTRL_EVENT_PROGRESS, FASTFS_CTRL_DOMAIN_MOUNT,
                           FASTFS_CTRL_MOUNT_STATE_STARTING, 100u, 100u, 100u, mount_id,
                           std::string("{\"backend\":\"") + json_escape(plan.backend_name) + "\"}");

        {
            std::lock_guard<std::mutex> lk(client->mu);
            DirectMountRecord rec;
            rec.mount_id_hex = mount_id;
            rec.source_utf8 = wide_to_utf8(
                plan.effective_source_path.empty() ? wsource : plan.effective_source_path);
            rec.mount_point_utf8 = mount_point_utf8;
            rec.backend_name = plan.backend_name;
            rec.state = FASTFS_CTRL_MOUNT_STATE_READY;
            rec.persistent = ((request->flags & FASTFS_CTRL_MOUNT_FLAG_PERSISTENT) != 0u);
            rec.created_tick_ms = GetTickCount64();
            client->direct_mounts.push_back(std::move(rec));
        }

        client->emit_event(FASTFS_CTRL_EVENT_MOUNT_STATE, FASTFS_CTRL_DOMAIN_MOUNT,
                           FASTFS_CTRL_MOUNT_STATE_READY, 100u, 100u, 100u, mount_id,
                           "{\"mount_state\":\"ready\"}");
        client->emit_event(FASTFS_CTRL_EVENT_MOUNT_LIST_CHANGED, FASTFS_CTRL_DOMAIN_MOUNT,
                           FASTFS_CTRL_MOUNT_STATE_READY, 100u, 0u, 0u, mount_id,
                           "{\"action\":\"added\"}");

        std::ostringstream oss;
        oss << "{\"ok\":true,\"command\":\"mount\",\"transport\":\"local_direct\","
            << "\"domain\":\"mount\",\"mount_id\":\"" << mount_id << "\","
            << "\"mount_point\":\"" << json_escape(mount_point_utf8) << "\","
            << "\"backend\":\"" << json_escape(plan.backend_name) << "\","
            << "\"mount_state\":\"ready\",\"mode\":\"readonly\"}";
        return emit_ok_json(oss.str(), out_json);
    }

    // 4. WINDOWS_MANAGER_PIPE：桥接现有 Manager C++ client
    fastfs::manager::ProductManagerMountConfig cfg;
    cfg.manager_namespace_suffix = client->manager_namespace_suffix;
    cfg.source = wsource;
    cfg.mount_point = wmount;
    cfg.timeout_ms = client->timeout_ms;
    cfg.lifetime_mode = ((request->flags & FASTFS_CTRL_MOUNT_FLAG_PERSISTENT) != 0u)
        ? FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT
        : FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY;
    cfg.mount_flags = map_reparse_policy_flags(request->reparse_policy);
    if (request->operation_id_hex && request->operation_id_hex[0]) {
        std::string parse_err;
        if (!fastfs::manager::parse_caller_mount_operation_id(
                request->operation_id_hex, &cfg.operation_id, &parse_err)) {
            return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_operation_id",
                                   parse_err, out_json);
        }
    }

    client->emit_event(FASTFS_CTRL_EVENT_MOUNT_STATE, FASTFS_CTRL_DOMAIN_MOUNT,
                       FASTFS_CTRL_MOUNT_STATE_STARTING, 0u, 0u, 0u, "",
                       "{\"transport\":\"windows_manager_pipe\"}");

    fastfs::manager::ProductManagerMountResult mres;
    std::string merr;
    if (!fastfs::manager::mount_product_manager_entry(cfg, &mres, &merr)) {
        const std::string fail_mid = mres.open_accepted
            ? runtime_id_hex(mres.mount_reply.mount_id)
            : std::string();
        client->emit_event(FASTFS_CTRL_EVENT_MOUNT_STATE, FASTFS_CTRL_DOMAIN_MOUNT,
                           FASTFS_CTRL_MOUNT_STATE_FAILED, 0u, 0u, 0u, fail_mid,
                           std::string("{\"message\":\"") + json_escape(merr) + "\"}");
        return emit_error_json(FASTFS_CTRL_ERR_BACKEND_REJECTED, "manager_rejected",
                               merr, out_json);
    }

    const std::string mid = runtime_id_hex(mres.mount_reply.mount_id);
    const std::string mp = wmount.empty() ? mres.mount_point : std::string(request->mount_point_utf8);
    const auto ev_state = to_ctrl_mount_state(mres.mount_reply.mount_state);
    client->emit_event(FASTFS_CTRL_EVENT_MOUNT_STATE, FASTFS_CTRL_DOMAIN_MOUNT,
                       ev_state, 100u, 0u, 0u, mid,
                       std::string("{\"mount_state\":\"") +
                           runtime_mount_state_name(mres.mount_reply.mount_state) + "\"}");
    client->emit_event(FASTFS_CTRL_EVENT_MOUNT_LIST_CHANGED, FASTFS_CTRL_DOMAIN_MOUNT,
                       ev_state, 100u, 0u, 0u, mid, "{\"action\":\"added\"}");

    std::ostringstream oss;
    oss << "{\"ok\":true,\"command\":\"mount\",\"transport\":\"windows_manager_pipe\","
        << "\"domain\":\"mount\",\"source\":\"" << json_escape(request->source_utf8) << "\","
        << "\"mount_point\":\"" << json_escape(mp) << "\","
        << "\"mount_id\":\"" << mid << "\","
        << "\"mount_state\":\"" << runtime_mount_state_name(mres.mount_reply.mount_state) << "\","
        << "\"mode\":\"readonly\",\"manager\":\"" << (mres.manager_started ? "started" : "reused") << "\"}";
    return emit_ok_json(oss.str(), out_json);
}

fastfs_ctrl_status_t fastfs_ctrl_open_default(fastfs_ctrl_client *client,
                                              const char *source_utf8,
                                              uint32_t flags,
                                              char **out_json)
{
    fastfs_ctrl_mount_request req;
    fastfs_ctrl_mount_request_init(&req);
    req.source_utf8 = source_utf8;
    req.mount_point_utf8 = nullptr;
    req.flags = flags;
    return fastfs_ctrl_mount(client, &req, out_json);
}

fastfs_ctrl_status_t fastfs_ctrl_unmount(fastfs_ctrl_client *client,
                                         const char *mount_id_hex,
                                         const char *operation_id_hex,
                                         char **out_json)
{
    if (!out_json) return FASTFS_CTRL_ERR_INVALID_ARG;
    *out_json = nullptr;
    if (!client || !mount_id_hex || !mount_id_hex[0]) {
        return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_argument",
                               "client and mount_id_hex are required", out_json);
    }

    fastfs_mount_id mid{};
    if (!parse_mount_id_hex(mount_id_hex, &mid)) {
        return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_mount_id",
                               "mount_id_hex must be non-zero 32 hex chars", out_json);
    }

    if (client->effective_transport == FASTFS_CTRL_TRANSPORT_LINUX_UDS) {
        return emit_error_json(FASTFS_CTRL_ERR_UNSUPPORTED, "linux_uds_unavailable_on_windows",
                               "LINUX_UDS transport is reserved for Linux fastfsd control sockets",
                               out_json);
    }

    if (client->effective_transport == FASTFS_CTRL_TRANSPORT_LOCAL_DIRECT) {
        bool found = false;
        {
            std::lock_guard<std::mutex> lk(client->mu);
            for (auto &rec : client->direct_mounts) {
                if (_stricmp(rec.mount_id_hex.c_str(), mount_id_hex) == 0 &&
                    rec.state != FASTFS_CTRL_MOUNT_STATE_STOPPED) {
                    rec.state = FASTFS_CTRL_MOUNT_STATE_STOPPED;
                    found = true;
                    break;
                }
            }
        }
        if (!found) {
            return emit_error_json(FASTFS_CTRL_ERR_NOT_FOUND, "mount_not_found",
                                   "active direct mount not found", out_json);
        }
        client->emit_event(FASTFS_CTRL_EVENT_MOUNT_STATE, FASTFS_CTRL_DOMAIN_MOUNT,
                           FASTFS_CTRL_MOUNT_STATE_DRAINING, 50u, 0u, 0u, mount_id_hex,
                           "{\"mount_state\":\"draining\"}");
        client->emit_event(FASTFS_CTRL_EVENT_MOUNT_STATE, FASTFS_CTRL_DOMAIN_MOUNT,
                           FASTFS_CTRL_MOUNT_STATE_STOPPED, 100u, 0u, 0u, mount_id_hex,
                           "{\"mount_state\":\"stopped\"}");
        client->emit_event(FASTFS_CTRL_EVENT_MOUNT_LIST_CHANGED, FASTFS_CTRL_DOMAIN_MOUNT,
                           FASTFS_CTRL_MOUNT_STATE_STOPPED, 100u, 0u, 0u, mount_id_hex,
                           "{\"action\":\"removed\"}");
        std::ostringstream oss;
        oss << "{\"ok\":true,\"command\":\"unmount\",\"transport\":\"local_direct\","
            << "\"mount_id\":\"" << json_escape(mount_id_hex) << "\",\"mount_state\":\"stopped\"}";
        return emit_ok_json(oss.str(), out_json);
    }

    fastfs::manager::ProductManagerMountControlConfig cfg;
    cfg.manager_namespace_suffix = client->manager_namespace_suffix;
    cfg.mount_id = mid;
    cfg.timeout_ms = client->timeout_ms;
    if (operation_id_hex && operation_id_hex[0]) {
        std::string perr;
        if (!fastfs::manager::parse_caller_mount_operation_id(
                operation_id_hex, &cfg.operation_id, &perr)) {
            return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_operation_id",
                                   perr, out_json);
        }
    }

    client->emit_event(FASTFS_CTRL_EVENT_MOUNT_STATE, FASTFS_CTRL_DOMAIN_MOUNT,
                       FASTFS_CTRL_MOUNT_STATE_DRAINING, 0u, 0u, 0u, mount_id_hex,
                       "{\"mount_state\":\"draining\"}");

    fastfs::manager::ProductManagerMountControlResult res;
    std::string err;
    if (!fastfs::manager::unmount_product_manager_entry(cfg, &res, &err)) {
        return emit_error_json(FASTFS_CTRL_ERR_BACKEND_REJECTED, "manager_rejected", err, out_json);
    }

    const auto ev_state = to_ctrl_mount_state(res.unmount_reply.mount_state);
    client->emit_event(FASTFS_CTRL_EVENT_MOUNT_STATE, FASTFS_CTRL_DOMAIN_MOUNT,
                       ev_state, 100u, 0u, 0u, mount_id_hex,
                       std::string("{\"mount_state\":\"") +
                           runtime_mount_state_name(res.unmount_reply.mount_state) + "\"}");
    client->emit_event(FASTFS_CTRL_EVENT_MOUNT_LIST_CHANGED, FASTFS_CTRL_DOMAIN_MOUNT,
                       ev_state, 100u, 0u, 0u, mount_id_hex, "{\"action\":\"removed\"}");

    std::ostringstream oss;
    oss << "{\"ok\":true,\"command\":\"unmount\",\"transport\":\"windows_manager_pipe\","
        << "\"mount_id\":\"" << json_escape(mount_id_hex) << "\","
        << "\"mount_state\":\"" << runtime_mount_state_name(res.unmount_reply.mount_state) << "\","
        << "\"manager\":\"" << (res.manager_started ? "started" : "reused") << "\"}";
    return emit_ok_json(oss.str(), out_json);
}

fastfs_ctrl_status_t fastfs_ctrl_list_mounts(fastfs_ctrl_client *client,
                                             char **out_json)
{
    if (!out_json) return FASTFS_CTRL_ERR_INVALID_ARG;
    *out_json = nullptr;
    if (!client) {
        return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_client",
                               "client handle is null", out_json);
    }

    if (client->effective_transport == FASTFS_CTRL_TRANSPORT_LINUX_UDS) {
        return emit_error_json(FASTFS_CTRL_ERR_UNSUPPORTED, "linux_uds_unavailable_on_windows",
                               "LINUX_UDS transport is reserved for Linux fastfsd control sockets",
                               out_json);
    }

    if (client->effective_transport == FASTFS_CTRL_TRANSPORT_LOCAL_DIRECT) {
        std::vector<DirectMountRecord> snap;
        {
            std::lock_guard<std::mutex> lk(client->mu);
            snap = client->direct_mounts;
        }
        std::ostringstream oss;
        oss << "{\"ok\":true,\"command\":\"list\",\"transport\":\"local_direct\","
            << "\"record_count\":" << snap.size() << ",\"records\":[";
        for (size_t i = 0; i < snap.size(); ++i) {
            if (i > 0) oss << ",";
            const auto &r = snap[i];
            oss << "{\"mount_id\":\"" << json_escape(r.mount_id_hex) << "\","
                << "\"source\":\"" << json_escape(r.source_utf8) << "\","
                << "\"mount_point\":\"" << json_escape(r.mount_point_utf8) << "\","
                << "\"backend\":\"" << json_escape(r.backend_name) << "\","
                << "\"mount_state\":\"" << ctrl_mount_state_name(r.state) << "\","
                << "\"persistent\":" << (r.persistent ? "true" : "false") << "}";
        }
        oss << "]}";
        return emit_ok_json(oss.str(), out_json);
    }

    fastfs::manager::ProductManagerListConfig cfg;
    cfg.manager_namespace_suffix = client->manager_namespace_suffix;
    cfg.timeout_ms = client->timeout_ms;
    fastfs::manager::ProductManagerListResult res;
    std::string err;
    if (!fastfs::manager::list_product_manager_entry(cfg, &res, &err)) {
        return emit_error_json(FASTFS_CTRL_ERR_BACKEND_REJECTED, "manager_rejected", err, out_json);
    }

    std::ostringstream oss;
    oss << "{\"ok\":true,\"command\":\"list\",\"transport\":\"windows_manager_pipe\","
        << "\"manager_state\":" << res.list_reply.manager_state << ","
        << "\"manager\":\"" << (res.manager_started ? "started" : "reused") << "\","
        << "\"record_count\":" << res.list_reply.record_count << ",\"records\":[";
    for (size_t i = 0; i < res.records.size(); ++i) {
        if (i > 0) oss << ",";
        const auto &rec = res.records[i];
        const std::string mid = rec.mount_id_valid ? runtime_id_hex(rec.mount_id) : "";
        const std::string wid = rec.worker_id_valid ? runtime_id_hex(rec.worker_id) : "";
        oss << "{\"mount_id\":\"" << json_escape(mid) << "\","
            << "\"mount_state\":\"" << runtime_mount_state_name(rec.mount_state) << "\","
            << "\"observation\":\"" << observation_name(rec.observation) << "\","
            << "\"worker_id\":\"" << json_escape(wid) << "\","
            << "\"process_id\":" << rec.process_id << "}";
    }
    oss << "]}";
    return emit_ok_json(oss.str(), out_json);
}

fastfs_ctrl_status_t fastfs_ctrl_status(fastfs_ctrl_client *client,
                                        const char *mount_id_hex,
                                        const char *operation_id_hex,
                                        char **out_json)
{
    if (!out_json) return FASTFS_CTRL_ERR_INVALID_ARG;
    *out_json = nullptr;
    if (!client || !mount_id_hex || !mount_id_hex[0]) {
        return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_argument",
                               "client and mount_id_hex are required", out_json);
    }

    fastfs_mount_id mid{};
    if (!parse_mount_id_hex(mount_id_hex, &mid)) {
        return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_mount_id",
                               "mount_id_hex must be non-zero 32 hex chars", out_json);
    }

    if (client->effective_transport == FASTFS_CTRL_TRANSPORT_LINUX_UDS) {
        return emit_error_json(FASTFS_CTRL_ERR_UNSUPPORTED, "linux_uds_unavailable_on_windows",
                               "LINUX_UDS transport is reserved for Linux fastfsd control sockets",
                               out_json);
    }

    if (client->effective_transport == FASTFS_CTRL_TRANSPORT_LOCAL_DIRECT) {
        std::lock_guard<std::mutex> lk(client->mu);
        for (const auto &r : client->direct_mounts) {
            if (_stricmp(r.mount_id_hex.c_str(), mount_id_hex) == 0) {
                std::ostringstream oss;
                oss << "{\"ok\":true,\"command\":\"status\",\"transport\":\"local_direct\","
                    << "\"mount_id\":\"" << json_escape(r.mount_id_hex) << "\","
                    << "\"mount_point\":\"" << json_escape(r.mount_point_utf8) << "\","
                    << "\"backend\":\"" << json_escape(r.backend_name) << "\","
                    << "\"mount_state\":\"" << ctrl_mount_state_name(r.state) << "\"}";
                return emit_ok_json(oss.str(), out_json);
            }
        }
        return emit_error_json(FASTFS_CTRL_ERR_NOT_FOUND, "mount_not_found",
                               "direct mount id not found", out_json);
    }

    fastfs::manager::ProductManagerMountControlConfig cfg;
    cfg.manager_namespace_suffix = client->manager_namespace_suffix;
    cfg.mount_id = mid;
    cfg.timeout_ms = client->timeout_ms;
    if (operation_id_hex && operation_id_hex[0]) {
        std::string perr;
        if (!fastfs::manager::parse_caller_mount_operation_id(
                operation_id_hex, &cfg.operation_id, &perr)) {
            return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_operation_id",
                                   perr, out_json);
        }
    }

    fastfs::manager::ProductManagerMountControlResult res;
    std::string err;
    if (!fastfs::manager::status_product_manager_entry(cfg, &res, &err)) {
        return emit_error_json(FASTFS_CTRL_ERR_BACKEND_REJECTED, "manager_rejected", err, out_json);
    }

    const auto &rec = res.status_reply.record;
    std::ostringstream oss;
    oss << "{\"ok\":true,\"command\":\"status\",\"transport\":\"windows_manager_pipe\","
        << "\"mount_id\":\"" << json_escape(mount_id_hex) << "\","
        << "\"mount_state\":\"" << runtime_mount_state_name(rec.mount_state) << "\","
        << "\"observation\":\"" << observation_name(rec.observation) << "\","
        << "\"worker_observed\":" << (rec.worker_id_valid ? "true" : "false") << ","
        << "\"process_id\":" << rec.process_id << ","
        << "\"manager\":\"" << (res.manager_started ? "started" : "reused") << "\"}";
    return emit_ok_json(oss.str(), out_json);
}

fastfs_ctrl_status_t fastfs_ctrl_stats(fastfs_ctrl_client *client,
                                       const char *mount_id_hex,
                                       char **out_json)
{
    if (!out_json) return FASTFS_CTRL_ERR_INVALID_ARG;
    *out_json = nullptr;
    if (!client) {
        return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_client",
                               "client handle is null", out_json);
    }

    if (mount_id_hex && mount_id_hex[0]) {
        fastfs_mount_id mid{};
        if (!parse_mount_id_hex(mount_id_hex, &mid)) {
            return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_mount_id",
                                   "mount_id_hex must be non-zero 32 hex chars", out_json);
        }
    }

    size_t direct_total = 0;
    size_t direct_ready = 0;
    {
        std::lock_guard<std::mutex> lk(client->mu);
        direct_total = client->direct_mounts.size();
        for (const auto &r : client->direct_mounts) {
            if (r.state == FASTFS_CTRL_MOUNT_STATE_READY) ++direct_ready;
        }
    }

    const fastfs::ProductCacheRoots cache_roots = fastfs::resolve_product_cache_roots();
    const auto io_snap = unionfs_backends::global_io_diagnostics().snapshot();
    std::ostringstream oss;
    oss << "{\"ok\":true,\"command\":\"stats\","
        << "\"abi_version\":" << FASTFS_CONTROL_SDK_ABI_VERSION << ","
        << "\"transport\":\"" << transport_name(client->effective_transport) << "\","
        << "\"mount_id\":\"" << json_escape(mount_id_hex ? mount_id_hex : "") << "\","
        << "\"direct_mounts_total\":" << direct_total << ","
        << "\"direct_mounts_ready\":" << direct_ready << ","
        << "\"events_dispatched\":" << client->events_dispatched.load() << ","
        << "\"cache_root\":\"" << json_escape(wide_to_utf8(cache_roots.root)) << "\","
        << "\"cache_enabled\":" << (!cache_roots.root.empty() ? "true" : "false") << ","
        << "\"io_counters_schema_version\":1,"
        << "\"io_counters\":" << unionfs_backends::format_io_diagnostics_json(io_snap) << "}";
    return emit_ok_json(oss.str(), out_json);
}

fastfs_ctrl_status_t fastfs_ctrl_subscribe_events(fastfs_ctrl_client *client,
                                                  fastfs_ctrl_event_callback callback,
                                                  void *user_data,
                                                  uint64_t *out_subscription_id)
{
    if (!client || !callback || !out_subscription_id) {
        return FASTFS_CTRL_ERR_INVALID_ARG;
    }
    std::lock_guard<std::mutex> lk(client->mu);
    const uint64_t id = client->next_sub_id++;
    client->subs.push_back({id, callback, user_data});
    *out_subscription_id = id;
    return FASTFS_CTRL_OK;
}

fastfs_ctrl_status_t fastfs_ctrl_unsubscribe_events(fastfs_ctrl_client *client,
                                                    uint64_t subscription_id)
{
    if (!client || subscription_id == 0u) {
        return FASTFS_CTRL_ERR_INVALID_ARG;
    }
    std::lock_guard<std::mutex> lk(client->mu);
    for (auto it = client->subs.begin(); it != client->subs.end(); ++it) {
        if (it->id == subscription_id) {
            client->subs.erase(it);
            return FASTFS_CTRL_OK;
        }
    }
    return FASTFS_CTRL_ERR_NOT_FOUND;
}

fastfs_ctrl_status_t fastfs_ctrl_get_domain_contract(fastfs_ctrl_client *client,
                                                     char **out_json)
{
    if (!out_json) return FASTFS_CTRL_ERR_INVALID_ARG;
    *out_json = nullptr;
    if (!client) {
        return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_client",
                               "client handle is null", out_json);
    }

    std::ostringstream oss;
    oss << "{\"ok\":true,\"command\":\"domain-contract\","
        << "\"contract_name\":\"fastfs_fastgit_one_core_two_domains\","
        << "\"abi_version\":" << FASTFS_CONTROL_SDK_ABI_VERSION << ","
        << "\"shared_data_plane\":[\"git-backend.dll\",\"VfsFrontend\",\"ViewMutationSource\"],"
        << "\"domains\":["
        << "{\"id\":\"mount\",\"enum_value\":" << FASTFS_CTRL_DOMAIN_MOUNT << ","
        << "\"role\":\"Static Volume and Image Mount Domain\","
        << "\"readonly_by_default\":true,"
        << "\"control_plane\":[\"fastfs-control-sdk\",\"fastfs-manager\",\"fastfs-service\",\"fastfsd\"],"
        << "\"rejects_fastgit_workspaces\":true},"
        << "{\"id\":\"fastgit\",\"enum_value\":" << FASTFS_CTRL_DOMAIN_FASTGIT << ","
        << "\"role\":\"FastGit Workspace Domain\","
        << "\"control_plane\":[\"dwarfs-union gitfs <enable|mount|checkout|stop|repair>\",\"fastgit_supervisor\"],"
        << "\"writable_workspace_governed_by_ledger\":true,"
        << "\"disallows_generic_mount_control\":true}"
        << "]}";
    return emit_ok_json(oss.str(), out_json);
}

fastfs_ctrl_status_t fastfs_ctrl_fastgit_workspace_status(fastfs_ctrl_client *client,
                                                          const char *repo_path_utf8,
                                                          char **out_json)
{
    if (!out_json) return FASTFS_CTRL_ERR_INVALID_ARG;
    *out_json = nullptr;
    if (!client || !repo_path_utf8 || !repo_path_utf8[0]) {
        return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_argument",
                               "client and repo_path_utf8 are required", out_json);
    }

    std::wstring wrepo;
    if (!utf8_to_wide(repo_path_utf8, &wrepo)) {
        return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_utf8",
                               "repo_path_utf8 is invalid UTF-8", out_json);
    }
    if (!path_has_dir(wrepo)) {
        return emit_error_json(FASTFS_CTRL_ERR_NOT_FOUND, "repo_not_found",
                               "repository directory does not exist", out_json);
    }

    const bool is_git_repo = fastfs_is_git_repo_dir(wrepo);
    const bool has_fastgit_marker = path_has_dir(wrepo + L"\\.fastgit") ||
                                    path_has_file(wrepo + L"\\.fastgit");
    const std::wstring ledger_path = L"C:\\ProgramData\\FastGit\\lifecycle\\ledger.bin";
    const bool production_ledger_present = path_has_file(ledger_path);
    const std::string detail_json = std::string("{\"is_git_repo\":") +
        (is_git_repo ? "true" : "false") + ",\"has_fastgit_marker\":" +
        (has_fastgit_marker ? "true" : "false") + "}";

    client->emit_event(FASTFS_CTRL_EVENT_FASTGIT_WORKSPACE_STATE,
                       FASTFS_CTRL_DOMAIN_FASTGIT,
                       FASTFS_CTRL_MOUNT_STATE_NONE,
                       0u, 0u, 0u, "", detail_json);

    std::ostringstream oss;
    oss << "{\"ok\":true,\"domain\":\"fastgit\","
        << "\"repo_path\":\"" << json_escape(repo_path_utf8) << "\","
        << "\"is_git_repo\":" << (is_git_repo ? "true" : "false") << ","
        << "\"has_fastgit_marker\":" << (has_fastgit_marker ? "true" : "false") << ","
        << "\"production_deployment_root\":\"C:\\\\ProgramData\\\\FastGit\","
        << "\"production_ledger_present\":" << (production_ledger_present ? "true" : "false") << ","
        << "\"recommended_cli\":\"dwarfs-union gitfs <enable|mount|checkout|stop|repair> \\\""
        << json_escape(repo_path_utf8) << "\\\"\","
        << "\"mount_domain_allowed\":false}";
    return emit_ok_json(oss.str(), out_json);
}

fastfs_ctrl_status_t fastfs_ctrl_get_system_directories(fastfs_ctrl_client *client,
                                                        char **out_json)
{
    if (!out_json) return FASTFS_CTRL_ERR_INVALID_ARG;
    *out_json = nullptr;
    if (!client) {
        return emit_error_json(FASTFS_CTRL_ERR_INVALID_ARG, "invalid_client",
                               "client handle is null", out_json);
    }

    const fastfs::ProductCacheRoots cache_roots = fastfs::resolve_product_cache_roots();
    const std::string cache_utf8 = wide_to_utf8(cache_roots.root);
    const std::string legacy_utf8 = wide_to_utf8(cache_roots.legacy_dir);
    const std::string plugins_utf8 = wide_to_utf8(client->effective_plugins_dir());

    std::ostringstream oss;
    oss << "{\"ok\":true,\"command\":\"system-dirs\","
        << "\"abi_version\":" << FASTFS_CONTROL_SDK_ABI_VERSION << ","
        << "\"transport\":\"" << transport_name(client->effective_transport) << "\","
        << "\"cache_root\":\"" << json_escape(cache_utf8) << "\","
        << "\"legacy_sidecar_dir\":\"" << json_escape(legacy_utf8) << "\","
        << "\"plugins_dir\":\"" << json_escape(plugins_utf8) << "\","
        << "\"service_install_root\":\"C:\\\\Program Files\\\\PlyFS\","
        << "\"service_program_data_root\":\"C:\\\\ProgramData\\\\PlyFS\","
        << "\"fastgit_deployment_root\":\"C:\\\\ProgramData\\\\FastGit\","
        << "\"diagnostics_subdir\":\"diagnostics\","
        << "\"linux_uds_default_path\":\"/run/fastfs/fastfsd.sock\","
        << "\"uninstall_cleanup_policy\":{"
        << "\"remove_service_binaries\":true,"
        << "\"remove_runtime_temp\":true,"
        << "\"preserve_user_cache_by_default\":true,"
        << "\"preserve_fastgit_ledger_by_default\":true"
        << "}}";
    return emit_ok_json(oss.str(), out_json);
}
