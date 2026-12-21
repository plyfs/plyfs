/**
 * @file update_http_win.h
 *
 * Windows WinHTTP HTTPS-only fetcher, file downloader, and optional Windows Toast
 * notification helper for `plyfs update`. Pure MIT, zero external dependencies.
 */

#pragma once

#include <cstdint>
#include <string>

namespace plyfs::update {

/// Fetch a small HTTPS text/JSON resource (e.g. update-manifest.json or .sig).
/// Strictly enforces `https://` scheme and `max_bytes` cap (default 1 MiB).
bool http_get_https_text(const std::string &url,
                         std::string *out_body,
                         std::string *error = nullptr,
                         size_t max_bytes = 1024u * 1024u,
                         uint32_t timeout_ms = 15000u);

/// Download an HTTPS asset to `dest_path` (atomic write via `.part` temp file).
/// Strictly enforces `https://` scheme and `max_bytes` cap (default 512 MiB).
bool http_download_https_file(const std::string &url,
                              const std::string &dest_path,
                              uint64_t *bytes_written = nullptr,
                              std::string *error = nullptr,
                              uint64_t max_bytes = 512ULL * 1024ULL * 1024ULL,
                              uint32_t timeout_ms = 120000u);

/// Best-effort non-blocking Windows Toast notification for `plyfs update --check-bg`.
/// No-op on non-Windows platforms.
bool show_update_toast_notification(const std::string &new_version,
                                    const std::string &current_version,
                                    bool staged_ready,
                                    bool zh_ui);

} // namespace plyfs::update
