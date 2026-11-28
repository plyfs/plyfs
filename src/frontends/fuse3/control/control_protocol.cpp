/**
 * @file control_protocol.cpp
 *
 * FA12 LNX-3：Unix Domain Socket 控制面线协议编解码与帧传输。
 */

#include "control_protocol.h"

#include <arpa/inet.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace plyfs_fuse::control {

namespace {

bool is_valid_key(const std::string &key) {
    if (key.empty()) return false;
    for (unsigned char ch : key) {
        if (ch < 0x20u || ch == '=' || ch == '\n' || ch == '\r' || ch == '\\') {
            return false;
        }
    }
    return true;
}

bool escape_value(const std::string &in, std::string *out) {
    out->clear();
    out->reserve(in.size());
    for (char ch : in) {
        if (ch == '\0') return false;
        switch (ch) {
        case '\\':
            *out += "\\\\";
            break;
        case '\n':
            *out += "\\n";
            break;
        case '\r':
            *out += "\\r";
            break;
        case '=':
            *out += "\\=";
            break;
        default:
            out->push_back(ch);
            break;
        }
    }
    return true;
}

bool unescape_value(const std::string &in, std::string *out) {
    out->clear();
    out->reserve(in.size());
    for (std::size_t i = 0; i < in.size(); ++i) {
        const char ch = in[i];
        if (ch == '\0') return false;
        if (ch != '\\') {
            out->push_back(ch);
            continue;
        }
        if (i + 1 >= in.size()) return false;
        const char next = in[++i];
        switch (next) {
        case '\\':
            out->push_back('\\');
            break;
        case 'n':
            out->push_back('\n');
            break;
        case 'r':
            out->push_back('\r');
            break;
        case '=':
            out->push_back('=');
            break;
        default:
            return false;
        }
    }
    return true;
}

bool append_kv(std::string *dst, const std::string &key, const std::string &val) {
    if (!is_valid_key(key)) return false;
    std::string esc;
    if (!escape_value(val, &esc)) return false;
    *dst += key;
    dst->push_back('=');
    *dst += esc;
    dst->push_back('\n');
    return true;
}

bool parse_kv_lines(const std::string &payload,
                    std::map<std::string, std::string> *kv_out) {
    kv_out->clear();
    if (payload.empty() || payload.size() > kMaxFrameBytes) return false;
    std::size_t pos = 0;
    while (pos < payload.size()) {
        const std::size_t nl = payload.find('\n', pos);
        if (nl == std::string::npos) return false;
        const std::string line = payload.substr(pos, nl - pos);
        pos = nl + 1;
        if (line.empty()) continue;

        const std::size_t eq = line.find('=');
        if (eq == std::string::npos || eq == 0) return false;
        const std::string key = line.substr(0, eq);
        if (!is_valid_key(key)) return false;
        std::string val;
        if (!unescape_value(line.substr(eq + 1), &val)) return false;
        (*kv_out)[key] = std::move(val);
    }
    return true;
}

bool parse_int_strict(const std::string &s, long long *out) {
    if (s.empty()) return false;
    char *end = nullptr;
    errno = 0;
    const long long v = std::strtoll(s.c_str(), &end, 10);
    if (errno != 0 || end == s.c_str() || *end != '\0') return false;
    *out = v;
    return true;
}

bool write_exact(int fd, const void *buf, std::size_t len, int *errno_out) {
    const uint8_t *p = static_cast<const uint8_t *>(buf);
    std::size_t done = 0;
    while (done < len) {
        const ssize_t n = ::send(fd, p + done, len - done, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno_out) *errno_out = errno;
            return false;
        }
        if (n == 0) {
            if (errno_out) *errno_out = EPIPE;
            return false;
        }
        done += static_cast<std::size_t>(n);
    }
    return true;
}

bool read_exact(int fd, void *buf, std::size_t len, int *errno_out) {
    uint8_t *p = static_cast<uint8_t *>(buf);
    std::size_t done = 0;
    while (done < len) {
        const ssize_t n = ::recv(fd, p + done, len - done, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno_out) *errno_out = errno;
            return false;
        }
        if (n == 0) {
            if (errno_out) *errno_out = ECONNRESET;
            return false;
        }
        done += static_cast<std::size_t>(n);
    }
    return true;
}

} // namespace

bool set_socket_timeouts(int fd, int timeout_ms) {
    if (fd < 0 || timeout_ms <= 0) return false;
    struct timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    return ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0 &&
           ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) == 0;
}

bool send_frame(int fd, const std::string &payload, int *errno_out) {
    if (fd < 0 || payload.empty() || payload.size() > kMaxFrameBytes) {
        if (errno_out) *errno_out = EMSGSIZE;
        return false;
    }
    const uint32_t net_len = htonl(static_cast<uint32_t>(payload.size()));
    return write_exact(fd, &net_len, sizeof(net_len), errno_out) &&
           write_exact(fd, payload.data(), payload.size(), errno_out);
}

bool recv_frame(int fd, std::string *payload_out, int *errno_out) {
    if (!payload_out || fd < 0) {
        if (errno_out) *errno_out = EINVAL;
        return false;
    }
    payload_out->clear();
    uint32_t net_len = 0;
    if (!read_exact(fd, &net_len, sizeof(net_len), errno_out)) {
        return false;
    }
    const uint32_t len = ntohl(net_len);
    if (len == 0 || len > kMaxFrameBytes) {
        if (errno_out) *errno_out = EMSGSIZE;
        return false;
    }
    std::string buf(len, '\0');
    if (!read_exact(fd, &buf[0], len, errno_out)) {
        return false;
    }
    *payload_out = std::move(buf);
    return true;
}

bool encode_request(const ControlRequest &req, std::string *out) {
    if (!out || req.cmd.empty()) return false;
    out->clear();
    if (!append_kv(out, "version", std::to_string(req.version)) ||
        !append_kv(out, "cmd", req.cmd)) {
        return false;
    }
    for (const auto &kv : req.fields) {
        if (kv.first == "version" || kv.first == "cmd") continue;
        if (!append_kv(out, kv.first, kv.second)) return false;
    }
    return true;
}

bool decode_request(const std::string &payload, ControlRequest *out) {
    if (!out) return false;
    std::map<std::string, std::string> kv;
    if (!parse_kv_lines(payload, &kv)) return false;
    auto it_ver = kv.find("version");
    auto it_cmd = kv.find("cmd");
    if (it_ver == kv.end() || it_cmd == kv.end() || it_cmd->second.empty()) {
        return false;
    }
    long long ver = 0;
    if (!parse_int_strict(it_ver->second, &ver) || ver != kProtocolVersion) {
        return false;
    }
    ControlRequest req;
    req.version = static_cast<int>(ver);
    req.cmd = it_cmd->second;
    kv.erase(it_ver);
    kv.erase(it_cmd);
    req.fields = std::move(kv);
    *out = std::move(req);
    return true;
}

bool encode_response(const ControlResponse &resp, std::string *out) {
    if (!out) return false;
    out->clear();
    if (!append_kv(out, "version", std::to_string(resp.version)) ||
        !append_kv(out, "status", resp.ok ? "ok" : "error") ||
        !append_kv(out, "code",
                   resp.error_code.empty() ? (resp.ok ? "OK" : "EIO")
                                           : resp.error_code) ||
        !append_kv(out, "errno", std::to_string(resp.error_errno)) ||
        !append_kv(out, "msg", resp.message)) {
        return false;
    }
    for (const auto &kv : resp.fields) {
        if (kv.first == "version" || kv.first == "status" ||
            kv.first == "code" || kv.first == "errno" ||
            kv.first == "msg" ||
            (kv.first == "mount_count" && !resp.mounts.empty())) {
            continue;
        }
        if (!append_kv(out, kv.first, kv.second)) return false;
    }
    if (!resp.mounts.empty()) {
        if (!append_kv(out, "mount_count", std::to_string(resp.mounts.size()))) {
            return false;
        }
        for (std::size_t i = 0; i < resp.mounts.size(); ++i) {
            const auto &m = resp.mounts[i];
            const std::string p = "m." + std::to_string(i) + ".";
            if (!append_kv(out, p + "id", m.mount_id) ||
                !append_kv(out, p + "lower", m.lower_path) ||
                !append_kv(out, p + "mount", m.mount_path) ||
                !append_kv(out, p + "pid", std::to_string(m.worker_pid)) ||
                !append_kv(out, p + "symlink_policy", m.symlink_policy) ||
                !append_kv(out, p + "mnt_ns", m.mount_ns) ||
                !append_kv(out, p + "owner_uid", std::to_string(m.owner_uid)) ||
                !append_kv(out, p + "adopted", m.adopted ? "1" : "0")) {
                return false;
            }
        }
    }
    return true;
}

bool decode_response(const std::string &payload, ControlResponse *out) {
    if (!out) return false;
    std::map<std::string, std::string> kv;
    if (!parse_kv_lines(payload, &kv)) return false;

    auto it_ver = kv.find("version");
    auto it_st = kv.find("status");
    if (it_ver == kv.end() || it_st == kv.end()) return false;
    long long ver = 0;
    if (!parse_int_strict(it_ver->second, &ver) || ver != kProtocolVersion) {
        return false;
    }
    if (it_st->second != "ok" && it_st->second != "error") return false;

    ControlResponse resp;
    resp.version = static_cast<int>(ver);
    resp.ok = (it_st->second == "ok");
    if (auto it = kv.find("code"); it != kv.end()) resp.error_code = it->second;
    if (auto it = kv.find("errno"); it != kv.end()) {
        long long e = 0;
        if (!parse_int_strict(it->second, &e)) return false;
        resp.error_errno = static_cast<int>(e);
    }
    if (auto it = kv.find("msg"); it != kv.end()) resp.message = it->second;

    const bool has_mount_entries = (kv.find("m.0.id") != kv.end());
    if (auto it = kv.find("mount_count"); it != kv.end() && has_mount_entries) {
        long long cnt = 0;
        if (!parse_int_strict(it->second, &cnt) || cnt < 0 || cnt > 4096) {
            return false;
        }
        resp.mounts.reserve(static_cast<std::size_t>(cnt));
        for (long long i = 0; i < cnt; ++i) {
            const std::string p = "m." + std::to_string(i) + ".";
            MountInfoView m;
            m.mount_id = kv[p + "id"];
            m.lower_path = kv[p + "lower"];
            m.mount_path = kv[p + "mount"];
            long long pid_v = -1;
            if (!parse_int_strict(kv[p + "pid"], &pid_v)) return false;
            m.worker_pid = static_cast<pid_t>(pid_v);
            m.symlink_policy = kv[p + "symlink_policy"];
            m.mount_ns = kv[p + "mnt_ns"];
            long long uid_v = 0;
            if (!parse_int_strict(kv[p + "owner_uid"], &uid_v) || uid_v < 0) {
                return false;
            }
            m.owner_uid = static_cast<uid_t>(uid_v);
            m.adopted = (kv[p + "adopted"] == "1");
            resp.mounts.push_back(std::move(m));
        }
    }

    for (const auto &item : kv) {
        if (item.first == "version" || item.first == "status" ||
            item.first == "code" || item.first == "errno" ||
            item.first == "msg" ||
            (item.first == "mount_count" && has_mount_entries) ||
            item.first.rfind("m.", 0) == 0) {
            continue;
        }
        resp.fields[item.first] = item.second;
    }

    *out = std::move(resp);
    return true;
}

bool send_request(int fd, const ControlRequest &req, int *errno_out) {
    std::string payload;
    if (!encode_request(req, &payload)) {
        if (errno_out) *errno_out = EINVAL;
        return false;
    }
    return send_frame(fd, payload, errno_out);
}

bool recv_request(int fd, ControlRequest *out, int *errno_out) {
    std::string payload;
    if (!recv_frame(fd, &payload, errno_out)) return false;
    if (!decode_request(payload, out)) {
        if (errno_out) *errno_out = EPROTO;
        return false;
    }
    return true;
}

bool send_response(int fd, const ControlResponse &resp, int *errno_out) {
    std::string payload;
    if (!encode_response(resp, &payload)) {
        if (errno_out) *errno_out = EINVAL;
        return false;
    }
    return send_frame(fd, payload, errno_out);
}

bool recv_response(int fd, ControlResponse *out, int *errno_out) {
    std::string payload;
    if (!recv_frame(fd, &payload, errno_out)) return false;
    if (!decode_response(payload, out)) {
        if (errno_out) *errno_out = EPROTO;
        return false;
    }
    return true;
}

} // namespace plyfs_fuse::control
