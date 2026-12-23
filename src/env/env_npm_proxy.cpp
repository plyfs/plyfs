#include "env_npm_proxy.h"

#include <algorithm>
#include <chrono>
#include <csignal>
#include <cstring>
#include <iostream>
#include <sstream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
using SockType = SOCKET;
constexpr SockType kInvalidSock = INVALID_SOCKET;
inline void close_sock(SockType s) { if (s != INVALID_SOCKET) closesocket(s); }
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
using SockType = int;
constexpr SockType kInvalidSock = -1;
inline void close_sock(SockType s) { if (s >= 0) ::close(s); }
#endif

namespace plyfs_env {

namespace {
#ifdef _WIN32
struct WsaInit {
    WsaInit() {
        WSADATA d{};
        WSAStartup(MAKEWORD(2, 2), &d);
    }
};
void ensure_wsa() {
    static WsaInit init;
    (void)init;
}
#else
void ensure_wsa() {}
#endif

std::atomic<bool> g_stop_signal{false};
void on_signal(int) { g_stop_signal.store(true); }

bool send_all_sock(SockType s, const void *buf, size_t len) {
    const auto *p = static_cast<const char *>(buf);
    size_t sent = 0;
    while (sent < len) {
#ifdef MSG_NOSIGNAL
        int n = static_cast<int>(::send(s, p + sent, static_cast<int>(len - sent), MSG_NOSIGNAL));
#else
        int n = static_cast<int>(::send(s, p + sent, static_cast<int>(len - sent), 0));
#endif
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

void set_sock_timeout(SockType s, int sec) {
#ifdef _WIN32
    DWORD ms = static_cast<DWORD>(sec * 1000);
    ::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&ms), sizeof(ms));
    ::setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char *>(&ms), sizeof(ms));
#else
    struct timeval tv{};
    tv.tv_sec = sec;
    tv.tv_usec = 0;
    ::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

bool is_cacheable_path(const std::string &path) {
    std::string base = path;
    auto q = base.find('?');
    if (q != std::string::npos) base = base.substr(0, q);
    return ends_with(base, ".tgz") || base.find("/-/") != std::string::npos;
}

std::string compute_cache_key(const std::string &path, const std::string &auth) {
    if (auth.empty()) return sha256_hex_bytes(path.data(), path.size());
    auto auth_raw = sha256_raw(auth.data(), auth.size());
    std::string combined = path;
    combined.push_back('\0');
    combined += "auth:";
    combined.append(reinterpret_cast<const char *>(auth_raw.data()), auth_raw.size());
    return sha256_hex_bytes(combined.data(), combined.size());
}

struct UpstreamResponse {
    int status = 502;
    std::string content_type = "application/octet-stream";
    std::string body;
    std::string error;
};

std::string decode_chunked(const std::string &raw) {
    std::string out;
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t crlf = raw.find("\r\n", pos);
        if (crlf == std::string::npos) break;
        std::string sz_str = trim(raw.substr(pos, crlf - pos));
        auto semi = sz_str.find(';');
        if (semi != std::string::npos) sz_str = sz_str.substr(0, semi);
        size_t chunk_len = 0;
        try {
            chunk_len = std::stoull(sz_str, nullptr, 16);
        } catch (...) {
            break;
        }
        pos = crlf + 2;
        if (chunk_len == 0) break;
        if (pos + chunk_len > raw.size()) {
            out.append(raw.data() + pos, raw.size() - pos);
            break;
        }
        out.append(raw.data() + pos, chunk_len);
        pos += chunk_len + 2;
    }
    return out;
}

UpstreamResponse fetch_http_direct(
    const std::string &upstream_base,
    const std::string &method,
    const std::string &req_path,
    const std::map<std::string, std::string> &fwd_headers) {
    UpstreamResponse res;
    std::string rest = upstream_base.substr(7);  // strip "http://"
    std::string hostport = rest;
    std::string base_path;
    auto slash = rest.find('/');
    if (slash != std::string::npos) {
        hostport = rest.substr(0, slash);
        base_path = rest.substr(slash);
        while (!base_path.empty() && base_path.back() == '/') base_path.pop_back();
    }
    std::string host = hostport;
    std::string port = "80";
    auto colon = hostport.rfind(':');
    if (colon != std::string::npos) {
        host = hostport.substr(0, colon);
        port = hostport.substr(colon + 1);
    }

    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *ai = nullptr;
    if (::getaddrinfo(host.c_str(), port.c_str(), &hints, &ai) != 0 || !ai) {
        res.error = "failed to resolve upstream host: " + host;
        return res;
    }

    SockType s = kInvalidSock;
    for (auto *p = ai; p; p = p->ai_next) {
        s = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s == kInvalidSock) continue;
        set_sock_timeout(s, 30);
        if (::connect(s, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0) break;
        close_sock(s);
        s = kInvalidSock;
    }
    ::freeaddrinfo(ai);
    if (s == kInvalidSock) {
        res.error = "cannot connect to upstream: " + hostport;
        return res;
    }

    std::string full_path = base_path + req_path;
    if (full_path.empty() || full_path.front() != '/') full_path = "/" + full_path;

    std::string req = method + " " + full_path + " HTTP/1.1\r\n";
    req += "Host: " + hostport + "\r\n";
    req += "Connection: close\r\n";
    for (const auto &kv : fwd_headers) {
        req += kv.first + ": " + kv.second + "\r\n";
    }
    req += "\r\n";

    if (!send_all_sock(s, req.data(), req.size())) {
        close_sock(s);
        res.error = "failed sending request to upstream";
        return res;
    }

    std::string raw;
    char buf[16384];
    int64_t expected_total = -1;
    while (true) {
        int n = static_cast<int>(::recv(s, buf, sizeof(buf), 0));
        if (n <= 0) break;
        raw.append(buf, static_cast<size_t>(n));
        if (expected_total < 0) {
            auto sep_pos = raw.find("\r\n\r\n");
            if (sep_pos != std::string::npos) {
                for (const auto &hl : split_lines(raw.substr(0, sep_pos))) {
                    auto c = hl.find(':');
                    if (c == std::string::npos) continue;
                    if (to_lower(trim(hl.substr(0, c))) == "content-length") {
                        try {
                            expected_total = static_cast<int64_t>(sep_pos + 4) + std::stoll(trim(hl.substr(c + 1)));
                        } catch (...) {}
                    }
                }
            }
        }
        if (expected_total >= 0 && static_cast<int64_t>(raw.size()) >= expected_total) {
            break;
        }
    }
    close_sock(s);

    auto sep = raw.find("\r\n\r\n");
    if (sep == std::string::npos) {
        res.error = "malformed HTTP response from upstream";
        return res;
    }
    std::string hdr_block = raw.substr(0, sep);
    std::string body = raw.substr(sep + 4);
    auto hlines = split_lines(hdr_block);
    if (hlines.empty()) {
        res.error = "empty HTTP response from upstream";
        return res;
    }
    {
        std::istringstream iss(hlines[0]);
        std::string ver;
        iss >> ver >> res.status;
    }
    bool chunked = false;
    for (size_t i = 1; i < hlines.size(); ++i) {
        auto c = hlines[i].find(':');
        if (c == std::string::npos) continue;
        std::string k = to_lower(trim(hlines[i].substr(0, c)));
        std::string v = trim(hlines[i].substr(c + 1));
        if (k == "content-type") res.content_type = v;
        if (k == "transfer-encoding" && to_lower(v).find("chunked") != std::string::npos) {
            chunked = true;
        }
    }
    if (chunked && method != "HEAD") body = decode_chunked(body);
    res.body = std::move(body);
    return res;
}

UpstreamResponse fetch_via_curl(
    const std::string &upstream_base,
    const std::string &method,
    const std::string &req_path,
    const std::map<std::string, std::string> &fwd_headers,
    const fs::path &cache_dir) {
    UpstreamResponse res;
    auto curl = find_executable("curl");
    if (!curl) {
        res.error = "curl not found on PATH for HTTPS upstream";
        return res;
    }
    std::string base = upstream_base;
    while (!base.empty() && base.back() == '/') base.pop_back();
    std::string url = base + req_path;

    fs::create_directories(cache_dir);
    fs::path tmp_hdr = cache_dir / (".tmp-curl-hdr-" + random_hex(6));
    fs::path tmp_body = cache_dir / (".tmp-curl-body-" + random_hex(6));

    std::vector<std::string> cmd = {
        path_utf8(*curl), "-sS", "-L", "--http1.1",
        "-D", path_utf8(tmp_hdr),
        "-o", path_utf8(tmp_body),
        "-w", "%{http_code}"
    };
    if (method == "HEAD") cmd.push_back("-I");
    for (const auto &kv : fwd_headers) {
        cmd.push_back("-H");
        cmd.push_back(kv.first + ": " + kv.second);
    }
    cmd.push_back(url);

    auto pr = run_process(cmd, std::nullopt, {}, std::nullopt, true, 120);
    std::error_code ec;
    if (pr.exit_code != 0) {
        res.error = "curl failed: " + trim(pr.stderr_data);
        fs::remove(tmp_hdr, ec);
        fs::remove(tmp_body, ec);
        return res;
    }
    try {
        res.status = std::stoi(trim(pr.stdout_data));
    } catch (...) {
        res.status = 502;
    }
    if (fs::is_regular_file(tmp_hdr, ec)) {
        for (const auto &line : split_lines(read_file_bytes(tmp_hdr))) {
            auto c = line.find(':');
            if (c == std::string::npos) continue;
            if (to_lower(trim(line.substr(0, c))) == "content-type") {
                res.content_type = trim(line.substr(c + 1));
            }
        }
    }
    if (method != "HEAD" && fs::is_regular_file(tmp_body, ec)) {
        res.body = read_file_bytes(tmp_body);
    }
    fs::remove(tmp_hdr, ec);
    fs::remove(tmp_body, ec);
    return res;
}

UpstreamResponse fetch_upstream(
    const std::string &upstream_base,
    const std::string &method,
    const std::string &req_path,
    const std::map<std::string, std::string> &fwd_headers,
    const fs::path &cache_dir) {
    if (starts_with(upstream_base, "http://")) {
        return fetch_http_direct(upstream_base, method, req_path, fwd_headers);
    }
    return fetch_via_curl(upstream_base, method, req_path, fwd_headers, cache_dir);
}

std::string reason_phrase(int code) {
    switch (code) {
        case 200: return "OK";
        case 204: return "No Content";
        case 304: return "Not Modified";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 502: return "Bad Gateway";
        default: return "OK";
    }
}
}  // namespace

NpmCasProxy::NpmCasProxy(std::string upstream, fs::path cache_dir, std::string host, int port)
    : upstream_(std::move(upstream)),
      cache_dir_(std::move(cache_dir)),
      host_(std::move(host)),
      requested_port_(port) {
    while (!upstream_.empty() && upstream_.back() == '/') upstream_.pop_back();
}

NpmCasProxy::~NpmCasProxy() { stop(); }

void NpmCasProxy::start() {
    ensure_wsa();
    fs::create_directories(cache_dir_);

    SockType s = ::socket(AF_INET, SOCK_STREAM, 0);
    if (s == kInvalidSock) throw EnvError("failed creating proxy listen socket");

    int one = 1;
    ::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char *>(&one), sizeof(one));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(requested_port_));
    if (::inet_pton(AF_INET, host_.c_str(), &addr.sin_addr) != 1) {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }
    if (::bind(s, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0) {
        close_sock(s);
        throw EnvError("failed binding npm-proxy on " + host_ + ":" + std::to_string(requested_port_));
    }
    if (::listen(s, 64) != 0) {
        close_sock(s);
        throw EnvError("failed listen() on npm-proxy socket");
    }
    sockaddr_in actual{};
    socklen_t alen = sizeof(actual);
    if (::getsockname(s, reinterpret_cast<sockaddr *>(&actual), &alen) == 0) {
        bound_port_ = ntohs(actual.sin_port);
    }

    listen_fd_ = static_cast<intptr_t>(s);
    running_.store(true);
    accept_thread_ = std::thread(&NpmCasProxy::accept_loop, this);
}

void NpmCasProxy::stop() {
    if (!running_.exchange(false)) return;
    if (accept_thread_.joinable()) accept_thread_.join();
    SockType s = static_cast<SockType>(listen_fd_);
    listen_fd_ = static_cast<intptr_t>(kInvalidSock);
    if (s != kInvalidSock) close_sock(s);
}

std::string NpmCasProxy::url() const {
    return "http://" + host_ + ":" + std::to_string(bound_port_) + "/";
}

NpmProxyStats NpmCasProxy::stats() const {
    std::lock_guard<std::mutex> lk(stats_mu_);
    return stats_;
}

void NpmCasProxy::accept_loop() {
    while (running_.load()) {
        SockType s = static_cast<SockType>(listen_fd_);
        if (s == kInvalidSock) break;
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s, &rfds);
        struct timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 100000;  // 100ms
        int sr = ::select(static_cast<int>(s) + 1, &rfds, nullptr, nullptr, &tv);
        if (sr <= 0 || !running_.load()) continue;

        sockaddr_in cli{};
        socklen_t clen = sizeof(cli);
        SockType c = ::accept(s, reinterpret_cast<sockaddr *>(&cli), &clen);
        if (c == kInvalidSock) continue;
        set_sock_timeout(c, 30);
        std::thread([this, c]() { this->handle_client(static_cast<intptr_t>(c)); }).detach();
    }
}

void NpmCasProxy::handle_client(intptr_t client_fd) {
    SockType c = static_cast<SockType>(client_fd);
    std::string req_buf;
    char buf[4096];
    while (req_buf.find("\r\n\r\n") == std::string::npos && req_buf.size() < 65536) {
        int n = static_cast<int>(::recv(c, buf, sizeof(buf), 0));
        if (n <= 0) break;
        req_buf.append(buf, static_cast<size_t>(n));
    }
    auto sep = req_buf.find("\r\n\r\n");
    if (sep == std::string::npos) {
        close_sock(c);
        return;
    }

    auto lines = split_lines(req_buf.substr(0, sep));
    if (lines.empty()) {
        close_sock(c);
        return;
    }

    std::string method, req_path;
    {
        std::istringstream iss(lines[0]);
        iss >> method >> req_path;
    }

    std::map<std::string, std::string> fwd_headers;
    std::string auth_hdr;
    for (size_t i = 1; i < lines.size(); ++i) {
        auto col = lines[i].find(':');
        if (col == std::string::npos) continue;
        std::string k = trim(lines[i].substr(0, col));
        std::string v = trim(lines[i].substr(col + 1));
        std::string kl = to_lower(k);
        if (kl == "authorization") {
            auth_hdr = v;
            fwd_headers["Authorization"] = v;
        } else if (kl == "accept") {
            fwd_headers["Accept"] = v;
        } else if (kl == "user-agent") {
            fwd_headers["User-Agent"] = v;
        } else if (kl == "npm-auth-type") {
            fwd_headers["npm-auth-type"] = v;
        }
    }

    auto write_resp = [&](int code, const std::string &ctype, const std::string &cache_hdr,
                          const std::string &body) {
        std::string resp = "HTTP/1.1 " + std::to_string(code) + " " + reason_phrase(code) + "\r\n";
        resp += "Content-Type: " + ctype + "\r\n";
        resp += "Content-Length: " + std::to_string(body.size()) + "\r\n";
        if (!cache_hdr.empty()) resp += "X-Plyfs-Cache: " + cache_hdr + "\r\n";
        resp += "Connection: close\r\n\r\n";
        send_all_sock(c, resp.data(), resp.size());
        if (method != "HEAD" && !body.empty()) {
            send_all_sock(c, body.data(), body.size());
        }
    };

    if (req_path == "/__plyfs_health") {
        auto st = stats();
        Json sj = Json::object();
        sj.set("hits", st.hits);
        sj.set("misses", st.misses);
        sj.set("bypass", st.bypass);
        sj.set("bytes_served", st.bytes_served);
        Json h = Json::object();
        h.set("ok", true);
        h.set("upstream", upstream_);
        h.set("stats", std::move(sj));
        write_resp(200, "application/json", "", h.dump(0));
        close_sock(c);
        return;
    }

    if (method != "GET" && method != "HEAD") {
        write_resp(405, "application/json", "", "{\"error\":\"method not allowed\"}");
        close_sock(c);
        return;
    }

    if (is_cacheable_path(req_path)) {
        std::string key = compute_cache_key(req_path, auth_hdr);
        fs::path data_path = cache_dir_ / (key + ".tgz");
        fs::path meta_path = cache_dir_ / (key + ".json");
        std::error_code ec;
        if (fs::is_regular_file(data_path, ec)) {
            std::string body = read_file_bytes(data_path);
            std::string ctype = "application/octet-stream";
            if (fs::is_regular_file(meta_path, ec)) {
                try {
                    Json mj = Json::parse(read_file_bytes(meta_path));
                    if (auto *ct = mj.get("content_type"); ct && ct->is_string()) ctype = ct->as_string();
                } catch (...) {}
            }
            {
                std::lock_guard<std::mutex> lk(stats_mu_);
                stats_.hits++;
                stats_.bytes_served += body.size();
            }
            write_resp(200, ctype, "HIT", body);
            close_sock(c);
            return;
        }

        auto up = fetch_upstream(upstream_, method, req_path, fwd_headers, cache_dir_);
        if (!up.error.empty()) {
            Json err = Json::object();
            err.set("error", up.error);
            write_resp(502, "application/json", "MISS", err.dump(0));
            close_sock(c);
            return;
        }
        if (up.status == 200 && method == "GET") {
            atomic_write_string(data_path, up.body);
            Json mj = Json::object();
            mj.set("path", req_path);
            mj.set("content_type", up.content_type);
            mj.set("size", up.body.size());
            atomic_write_string(meta_path, mj.dump(2) + "\n");
        }
        {
            std::lock_guard<std::mutex> lk(stats_mu_);
            stats_.misses++;
            stats_.bytes_served += up.body.size();
        }
        write_resp(up.status, up.content_type, "MISS", up.body);
        close_sock(c);
        return;
    }

    auto up = fetch_upstream(upstream_, method, req_path, fwd_headers, cache_dir_);
    if (!up.error.empty()) {
        Json err = Json::object();
        err.set("error", up.error);
        write_resp(502, "application/json", "BYPASS", err.dump(0));
        close_sock(c);
        return;
    }
    {
        std::lock_guard<std::mutex> lk(stats_mu_);
        stats_.bypass++;
        stats_.bytes_served += up.body.size();
    }
    write_resp(up.status, up.content_type, "BYPASS", up.body);
    close_sock(c);
}

int cmd_npm_proxy(
    const std::string &upstream,
    const std::string &host,
    int port,
    const fs::path &cache_dir,
    bool once_health,
    bool as_json) {
    NpmCasProxy proxy(upstream, cache_dir, host, port);
    proxy.start();

    Json info = Json::object();
    info.set("ok", true);
    info.set("url", proxy.url());
    info.set("upstream", proxy.upstream());
    info.set("cache_dir", path_utf8(proxy.cache_dir()));

    if (as_json) {
        std::cout << info.dump(0) << std::endl;
    } else {
        std::cout << "plyfs-env npm-proxy listening at " << proxy.url()
                  << " -> " << proxy.upstream() << " (cache=" << path_utf8(proxy.cache_dir()) << ")"
                  << std::endl;
    }

    if (once_health) {
        proxy.stop();
        return 0;
    }

    g_stop_signal.store(false);
    std::signal(SIGINT, on_signal);
#ifndef _WIN32
    std::signal(SIGTERM, on_signal);
#endif
    while (!g_stop_signal.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    proxy.stop();
    return 0;
}

int cmd_npm_ci(
    const std::string &upstream,
    const fs::path &cache_dir,
    const std::optional<fs::path> &cwd,
    const std::vector<std::string> &command) {
    std::vector<std::string> cmd = command;
    if (!cmd.empty() && cmd[0] == "--") cmd.erase(cmd.begin());
    if (cmd.empty()) cmd = {"npm", "ci"};

    NpmCasProxy proxy(upstream, cache_dir, "127.0.0.1", 0);
    proxy.start();
    std::map<std::string, std::string> env = {
        {"npm_config_registry", proxy.url()},
        {"npm_config_replace_registry_host", "always"},
    };
    int rc = 1;
    try {
        auto pr = run_process(cmd, cwd, env, std::nullopt, false);
        rc = pr.exit_code;
    } catch (...) {
        proxy.stop();
        throw;
    }
    proxy.stop();
    return rc;
}

}  // namespace plyfs_env
