#include "update_http_win.h"

#ifdef _WIN32
#include <windows.h>
#include <winhttp.h>

#include <vector>

namespace plyfs::update {
namespace {

std::wstring utf8_to_wide(const std::string &s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

struct ParsedHttpsUrl {
    std::wstring host;
    std::wstring path;
    INTERNET_PORT port = INTERNET_DEFAULT_HTTPS_PORT;
};

bool parse_https_url(const std::string &url, ParsedHttpsUrl *out, std::string *error) {
    if (url.rfind("https://", 0) != 0) {
        if (error) *error = "only https:// URLs are allowed";
        return false;
    }
    const std::wstring wurl = utf8_to_wide(url);
    URL_COMPONENTSW uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host_buf[512]{};
    wchar_t path_buf[2048]{};
    uc.lpszHostName = host_buf;
    uc.dwHostNameLength = static_cast<DWORD>(sizeof(host_buf) / sizeof(host_buf[0]));
    uc.lpszUrlPath = path_buf;
    uc.dwUrlPathLength = static_cast<DWORD>(sizeof(path_buf) / sizeof(path_buf[0]));
    if (!WinHttpCrackUrl(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0, &uc) ||
        uc.nScheme != INTERNET_SCHEME_HTTPS || uc.dwHostNameLength == 0) {
        if (error) *error = "invalid https:// URL";
        return false;
    }
    out->host.assign(uc.lpszHostName, uc.dwHostNameLength);
    out->path.assign(uc.lpszUrlPath, uc.dwUrlPathLength);
    if (out->path.empty()) out->path = L"/";
    out->port = uc.nPort;
    return true;
}

struct WinHttpHandle {
    HINTERNET h = nullptr;
    ~WinHttpHandle() { if (h) WinHttpCloseHandle(h); }
};

bool open_https_request(const ParsedHttpsUrl &u,
                        uint32_t timeout_ms,
                        WinHttpHandle *session,
                        WinHttpHandle *connect,
                        WinHttpHandle *request,
                        DWORD *http_status,
                        std::string *error) {
    session->h = WinHttpOpen(L"PlyFS-Updater/1.0",
                             WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                             WINHTTP_NO_PROXY_NAME,
                             WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session->h) {
        if (error) *error = "WinHttpOpen failed (" + std::to_string(GetLastError()) + ")";
        return false;
    }
    WinHttpSetTimeouts(session->h, static_cast<int>(timeout_ms),
                       static_cast<int>(timeout_ms),
                       static_cast<int>(timeout_ms),
                       static_cast<int>(timeout_ms));
    DWORD redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    WinHttpSetOption(session->h, WINHTTP_OPTION_REDIRECT_POLICY,
                     &redirect_policy, sizeof(redirect_policy));

    connect->h = WinHttpConnect(session->h, u.host.c_str(), u.port, 0);
    if (!connect->h) {
        if (error) *error = "WinHttpConnect failed (" + std::to_string(GetLastError()) + ")";
        return false;
    }
    request->h = WinHttpOpenRequest(connect->h, L"GET", u.path.c_str(),
                                    nullptr, WINHTTP_NO_REFERER,
                                    WINHTTP_DEFAULT_ACCEPT_TYPES,
                                    WINHTTP_FLAG_SECURE);
    if (!request->h) {
        if (error) *error = "WinHttpOpenRequest failed (" + std::to_string(GetLastError()) + ")";
        return false;
    }
    if (!WinHttpSendRequest(request->h, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(request->h, nullptr)) {
        if (error) *error = "HTTPS request failed (" + std::to_string(GetLastError()) + ")";
        return false;
    }
    DWORD status = 0;
    DWORD status_sz = sizeof(status);
    if (!WinHttpQueryHeaders(request->h,
                             WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX,
                             &status, &status_sz, WINHTTP_NO_HEADER_INDEX)) {
        if (error) *error = "WinHttpQueryHeaders failed";
        return false;
    }
    if (http_status) *http_status = status;
    if (status < 200 || status >= 300) {
        if (error) *error = "HTTPS server returned HTTP " + std::to_string(status);
        return false;
    }
    return true;
}

} // namespace

bool http_get_https_text(const std::string &url,
                         std::string *out_body,
                         std::string *error,
                         size_t max_bytes,
                         uint32_t timeout_ms) {
    if (!out_body) return false;
    out_body->clear();
    ParsedHttpsUrl u;
    if (!parse_https_url(url, &u, error)) return false;

    WinHttpHandle session, connect, request;
    DWORD status = 0;
    if (!open_https_request(u, timeout_ms, &session, &connect, &request, &status, error)) {
        return false;
    }
    std::vector<char> buf(16384);
    while (true) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(request.h, &avail)) {
            if (error) *error = "WinHttpQueryDataAvailable failed";
            return false;
        }
        if (avail == 0) break;
        DWORD to_read = avail < buf.size() ? avail : static_cast<DWORD>(buf.size());
        DWORD read_n = 0;
        if (!WinHttpReadData(request.h, buf.data(), to_read, &read_n)) {
            if (error) *error = "WinHttpReadData failed";
            return false;
        }
        if (read_n == 0) break;
        if (out_body->size() + read_n > max_bytes) {
            if (error) *error = "HTTPS response exceeded max_bytes limit";
            return false;
        }
        out_body->append(buf.data(), read_n);
    }
    return true;
}

bool http_download_https_file(const std::string &url,
                              const std::string &dest_path,
                              uint64_t *bytes_written,
                              std::string *error,
                              uint64_t max_bytes,
                              uint32_t timeout_ms) {
    ParsedHttpsUrl u;
    if (!parse_https_url(url, &u, error)) return false;

    WinHttpHandle session, connect, request;
    DWORD status = 0;
    if (!open_https_request(u, timeout_ms, &session, &connect, &request, &status, error)) {
        return false;
    }

    const std::wstring wdest = utf8_to_wide(dest_path);
    for (size_t pos = 0; pos < wdest.size(); ++pos) {
        if (wdest[pos] == L'\\' || wdest[pos] == L'/') {
            if (pos <= 2 && wdest.size() >= 2 && wdest[1] == L':') continue;
            std::wstring sub = wdest.substr(0, pos);
            if (!sub.empty()) CreateDirectoryW(sub.c_str(), nullptr);
        }
    }
    const std::wstring wpart = wdest + L".part." + std::to_wstring(GetCurrentProcessId());
    HANDLE hf = CreateFileW(wpart.c_str(), GENERIC_WRITE, 0, nullptr,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) {
        if (error) *error = "cannot create download file: " + dest_path;
        return false;
    }

    uint64_t total = 0;
    std::vector<char> buf(65536);
    bool ok = true;
    while (ok) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(request.h, &avail)) {
            if (error) *error = "WinHttpQueryDataAvailable failed during download";
            ok = false;
            break;
        }
        if (avail == 0) break;
        DWORD to_read = avail < buf.size() ? avail : static_cast<DWORD>(buf.size());
        DWORD read_n = 0;
        if (!WinHttpReadData(request.h, buf.data(), to_read, &read_n)) {
            if (error) *error = "WinHttpReadData failed during download";
            ok = false;
            break;
        }
        if (read_n == 0) break;
        if (total + read_n > max_bytes) {
            if (error) *error = "downloaded file exceeded max_bytes limit";
            ok = false;
            break;
        }
        DWORD wr = 0;
        if (!WriteFile(hf, buf.data(), read_n, &wr, nullptr) || wr != read_n) {
            if (error) *error = "disk write failed during download";
            ok = false;
            break;
        }
        total += wr;
    }
    FlushFileBuffers(hf);
    CloseHandle(hf);
    if (!ok) {
        DeleteFileW(wpart.c_str());
        return false;
    }
    if (!MoveFileExW(wpart.c_str(), wdest.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(wpart.c_str());
        if (error) *error = "atomic move failed for downloaded file";
        return false;
    }
    if (bytes_written) *bytes_written = total;
    return true;
}

bool show_update_toast_notification(const std::string &new_version,
                                    const std::string &current_version,
                                    bool staged_ready,
                                    bool zh_ui) {
    // Sanitize version strings strictly to [0-9A-Za-z._-] before building toast XML.
    auto safe = [](const std::string &s) {
        std::string out;
        for (char c : s) {
            if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
                (c >= 'A' && c <= 'Z') || c == '.' || c == '-' || c == '_') {
                out.push_back(c);
            }
        }
        return out;
    };
    const std::string nv = safe(new_version);
    const std::string cv = safe(current_version);
    if (nv.empty()) return false;

    const std::string title = zh_ui
        ? ("PlyFS v" + nv + (staged_ready ? " 已就绪" : " 新版本可用"))
        : ("PlyFS v" + nv + (staged_ready ? " ready to install" : " available"));
    const std::string body = zh_ui
        ? ("当前版本 v" + cv + "；运行 `plyfs update` 即可升级。")
        : ("Current v" + cv + "; run `plyfs update` to upgrade.");

    std::wstring ps =
        L"powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command \""
        L"[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null;"
        L"$xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent("
        L"[Windows.UI.Notifications.ToastTemplateType]::ToastText02);"
        L"$nodes = $xml.GetElementsByTagName('text');"
        L"$nodes.Item(0).AppendChild($xml.CreateTextNode('" + utf8_to_wide(title) + L"')) > $null;"
        L"$nodes.Item(1).AppendChild($xml.CreateTextNode('" + utf8_to_wide(body) + L"')) > $null;"
        L"$toast = [Windows.UI.Notifications.ToastNotification]::new($xml);"
        L"[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('PlyFS').Show($toast)\"";

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> cmd(ps.begin(), ps.end());
    cmd.push_back(L'\0');
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        return false;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

} // namespace plyfs::update
#else
namespace plyfs::update {

bool http_get_https_text(const std::string &,
                         std::string *,
                         std::string *error,
                         size_t,
                         uint32_t) {
    if (error) *error = "WinHTTP transport is only available on Windows";
    return false;
}

bool http_download_https_file(const std::string &,
                              const std::string &,
                              uint64_t *,
                              std::string *error,
                              uint64_t,
                              uint32_t) {
    if (error) *error = "WinHTTP transport is only available on Windows";
    return false;
}

bool show_update_toast_notification(const std::string &,
                                    const std::string &,
                                    bool,
                                    bool) {
    return false;
}

} // namespace plyfs::update
#endif
