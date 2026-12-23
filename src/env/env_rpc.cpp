#include "env_rpc.h"

#include <cstring>

#ifndef _WIN32
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace plyfs_env {

namespace {
std::string escape_kv(const std::string &s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '=': out += "\\="; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

std::string unescape_kv(const std::string &s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size()) {
            char n = s[++i];
            switch (n) {
                case '\\': out.push_back('\\'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case '=': out.push_back('='); break;
                default:
                    out.push_back('\\');
                    out.push_back(n);
                    break;
            }
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

std::map<std::string, std::string> parse_kv_payload(const std::string &body) {
    std::map<std::string, std::string> out;
    for (const auto &line : split_lines(body)) {
        if (line.empty()) continue;
        // Find first unescaped '='
        size_t eq = std::string::npos;
        for (size_t i = 0; i < line.size(); ++i) {
            if (line[i] == '\\') {
                ++i;
                continue;
            }
            if (line[i] == '=') {
                eq = i;
                break;
            }
        }
        if (eq == std::string::npos) continue;
        std::string k = unescape_kv(line.substr(0, eq));
        std::string v = unescape_kv(line.substr(eq + 1));
        out[k] = v;
    }
    return out;
}

#ifndef _WIN32
void write_all(int fd, const void *buf, size_t len) {
    const auto *p = static_cast<const uint8_t *>(buf);
    size_t sent = 0;
    while (sent < len) {
#ifdef MSG_NOSIGNAL
        ssize_t n = ::send(fd, p + sent, len - sent, MSG_NOSIGNAL);
#else
        ssize_t n = ::send(fd, p + sent, len - sent, 0);
#endif
        if (n <= 0) throw EnvError("failed sending control-sock frame");
        sent += static_cast<size_t>(n);
    }
}

void read_exact(int fd, void *buf, size_t len, const char *what) {
    auto *p = static_cast<uint8_t *>(buf);
    size_t got = 0;
    while (got < len) {
        ssize_t n = ::recv(fd, p + got, len - got, 0);
        if (n <= 0) throw EnvError(std::string("unexpected EOF reading ") + what);
        got += static_cast<size_t>(n);
    }
}
#endif
}  // namespace

std::map<std::string, std::string> control_sock_rpc(
    const std::string &sock_path,
    const std::string &cmd,
    const std::map<std::string, std::string> &fields,
    double timeout_sec) {
#ifdef _WIN32
    (void)sock_path;
    (void)cmd;
    (void)fields;
    (void)timeout_sec;
    throw EnvError("control-sock Unix domain RPC is not supported on Windows");
#else
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) throw EnvError("failed to create AF_UNIX socket");

    struct timeval tv{};
    tv.tv_sec = static_cast<time_t>(timeout_sec);
    tv.tv_usec = static_cast<suseconds_t>((timeout_sec - static_cast<double>(tv.tv_sec)) * 1e6);
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (sock_path.size() >= sizeof(addr.sun_path)) {
        ::close(fd);
        throw EnvError("control-sock path too long: " + sock_path);
    }
    std::strncpy(addr.sun_path, sock_path.c_str(), sizeof(addr.sun_path) - 1);

    if (::connect(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        throw EnvError("cannot connect to control-sock: " + sock_path);
    }

    try {
        std::string payload = "version=1\ncmd=" + escape_kv(cmd) + "\n";
        for (const auto &kv : fields) {
            payload += escape_kv(kv.first) + "=" + escape_kv(kv.second) + "\n";
        }
        uint32_t net_len = htonl(static_cast<uint32_t>(payload.size()));
        write_all(fd, &net_len, 4);
        write_all(fd, payload.data(), payload.size());

        uint32_t resp_net_len = 0;
        read_exact(fd, &resp_net_len, 4, "control-sock response header");
        uint32_t resp_len = ntohl(resp_net_len);
        if (resp_len > 4u * 1024u * 1024u) {
            throw EnvError("control-sock response frame too large");
        }
        std::string resp_body(resp_len, '\0');
        if (resp_len > 0) {
            read_exact(fd, &resp_body[0], resp_len, "control-sock response body");
        }
        ::close(fd);
        return parse_kv_payload(resp_body);
    } catch (...) {
        ::close(fd);
        throw;
    }
#endif
}

Json handle_snapshot_cmd(
    const std::string &sock_path,
    const std::string &action,
    const std::string &name) {
    if (sock_path.empty()) {
        throw EnvError("--sock <control-sock-path> is required for overlay snapshots");
    }
    if (action == "list") {
        auto resp = control_sock_rpc(sock_path, "SNAP_LIST");
        auto it_status = resp.find("status");
        if (it_status != resp.end() && it_status->second != "ok") {
            throw EnvError("SNAP_LIST failed: " + resp["error"]);
        }
        Json snaps = Json::array();
        int count = 0;
        if (resp.count("count")) {
            try { count = std::stoi(resp["count"]); } catch (...) { count = 0; }
        }
        for (int i = 0; i < count; ++i) {
            auto it = resp.find("s." + std::to_string(i));
            if (it != resp.end()) snaps.push_back(it->second);
        }
        Json res = Json::object();
        res.set("ok", true);
        res.set("snapshots", std::move(snaps));
        return res;
    }

    std::string rpc_cmd;
    if (action == "create") rpc_cmd = "SNAP_CREATE";
    else if (action == "rollback") rpc_cmd = "SNAP_ROLLBACK";
    else if (action == "delete") rpc_cmd = "SNAP_DELETE";
    else throw EnvError("unknown snapshot action: " + action);

    if (name.empty()) {
        throw EnvError("snapshot name is required for action: " + action);
    }
    auto resp = control_sock_rpc(sock_path, rpc_cmd, {{"name", name}});
    auto it_status = resp.find("status");
    if (it_status != resp.end() && it_status->second != "ok") {
        throw EnvError(rpc_cmd + " failed: " + resp["error"]);
    }
    Json res = Json::object();
    res.set("ok", true);
    res.set("action", action);
    res.set("name", name);
    return res;
}

}  // namespace plyfs_env
