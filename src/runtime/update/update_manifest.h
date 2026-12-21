/**
 * @file update_manifest.h
 *
 * Signed update manifest verification, edition/channel pinning (`install-meta.json`),
 * cached check state (`update-state.json`), and non-blocking CLI hint helpers.
 * Pure MIT, zero external dependencies, cross-platform C++17.
 */

#pragma once

#include <array>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace plyfs::update {

struct TrustedUpdateKey {
    std::string key_id;
    std::string edition_scope; // "public" (covers mit + full-gpl) or specific edition
    bool is_backup = false;
    std::array<uint8_t, 32> pubkey{};
};

struct SignatureEnvelope {
    std::string format; // "plyfs-ed25519-v1"
    std::string key_id;
    std::array<uint8_t, 64> sig{};
};

struct UpdateAsset {
    std::string platform; // e.g. "windows-x64", "linux-x64", "macos-arm64"
    std::string filename;
    std::string url;
    std::string sha256;   // 64 lowercase hex chars
    uint64_t size = 0;
};

struct UpdateManifest {
    int schema_version = 0;
    std::string edition;          // "mit" | "full-gpl" | "commercial"
    std::string channel;          // "stable" | "beta"
    std::string version;          // SemVer e.g. "0.5.5"
    std::string published_at;     // ISO-8601 UTC e.g. "2026-12-21T00:00:00Z"
    std::string min_upgrade_from; // Optional minimum version
    std::string release_notes_url;
    bool requires_driver_upgrade = false;
    std::map<std::string, UpdateAsset> assets;
};

struct InstallMeta {
    std::string edition = "mit";          // "mit" | "full-gpl" | "commercial"
    std::string channel = "stable";       // "stable" | "beta"
    std::string install_mode = "portable"; // "machine" | "user" | "portable"
    std::string install_dir;
    bool elevated_updater_registered = false;
};

struct UpdateState {
    int64_t last_checked_unix = 0;
    std::string latest_version;
    std::string latest_published_at;
    std::string release_notes_url;
    std::string ignored_version;
    std::string staged_version;
    std::string staged_installer_path;
    bool requires_driver_upgrade = false;
};

enum class UpdateDecision {
    UpToDate,
    UpdateAvailable,
    Ignored,
    Rejected,
};

struct UpdateEvaluation {
    UpdateDecision decision = UpdateDecision::Rejected;
    std::string reason;
    std::string verified_key_id;
    bool verified_by_backup_key = false;
    UpdateManifest manifest;
    UpdateAsset selected_asset;
};

/// Parse a SemVer string ("X.Y.Z" with optional leading 'v' and optional "-pre").
struct SemVer {
    int major = 0;
    int minor = 0;
    int patch = 0;
    std::string prerelease;
};

bool parse_semver(std::string_view text, SemVer *out);

/// Compare two SemVer strings: returns -1 (a < b), 0 (a == b), +1 (a > b).
/// Returns 0 if either is invalid (use `parse_semver` first to validate).
int compare_semver(std::string_view a, std::string_view b);

/// Parse a `plyfs-ed25519-v1` detached signature envelope.
bool parse_signature_envelope(std::string_view sig_text,
                              SignatureEnvelope *out,
                              std::string *error = nullptr);

/// Parse `update-manifest.json` bytes into `UpdateManifest`.
bool parse_update_manifest_json(std::string_view json_text,
                                UpdateManifest *out,
                                std::string *error = nullptr);

/// Built-in trusted public keys for the public PlyFS release channel.
/// Returns an empty list if real release keys have not been embedded yet (compile-time override supported).
std::vector<TrustedUpdateKey> builtin_trusted_keys();

/// Resolve the default official manifest URL for a given edition + channel.
/// Always returns a hardcoded HTTPS URL (never reads untrusted user URLs in elevated mode).
std::string default_manifest_url(std::string_view edition, std::string_view channel);

/// Verify detached Ed25519 signature over `manifest_bytes`, parse manifest, and enforce:
///   - key edition scope matches `local_meta.edition`
///   - manifest edition == `local_meta.edition`
///   - manifest channel == `configured_channel`
///   - anti-rollback (`version > current_version`, and `published_at >= state.latest_published_at`)
///   - `min_upgrade_from` (if present, `current_version >= min_upgrade_from`)
///   - HTTPS asset URL + valid 64-hex SHA-256 + `size > 0` for `platform`
///   - `ignored_version` check
UpdateEvaluation evaluate_signed_update_manifest(
    std::string_view manifest_bytes,
    std::string_view signature_text,
    const std::vector<TrustedUpdateKey> &trusted_keys,
    const InstallMeta &local_meta,
    std::string_view current_version,
    std::string_view configured_channel,
    std::string_view platform,
    const UpdateState &prior_state);

/// Verify a downloaded installer file against `expected_sha256` and `expected_size`.
bool verify_downloaded_asset(const std::string &file_path,
                             const UpdateAsset &asset,
                             std::string *error = nullptr);

/// Load/save `install-meta.json` (resides beside install root).
bool load_install_meta(const std::string &meta_path, InstallMeta *out);
bool save_install_meta(const std::string &meta_path,
                       const InstallMeta &meta,
                       std::string *error = nullptr);

/// Load/save user-scoped `update-state.json`.
std::string resolve_update_state_path();
bool load_update_state(const std::string &state_path, UpdateState *out);
bool save_update_state(const std::string &state_path,
                       const UpdateState &state,
                       std::string *error = nullptr);

/// Non-blocking CLI update hint (reads only local `UpdateState`, zero network I/O).
/// Returns empty string when no hint should be shown (up-to-date, ignored, mode=="off",
/// non-TTY, json_mode, or CI/PLYFS_NO_UPDATE_CHECK).
std::string format_cached_update_hint(const UpdateState &state,
                                      std::string_view current_version,
                                      std::string_view update_mode,
                                      bool is_tty,
                                      bool json_mode,
                                      bool zh_ui);

} // namespace plyfs::update
