/**
 * @file sshfs_args.h
 * @brief Seamless OpenSSH / sshfs-win CLI argument parser & translator to PlyFS SFTP mount args.
 */

#pragma once

#include "backends/sftp/sftp_uri.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

namespace plyfs_cli {

struct SshfsParsedArgs {
    bool show_help = false;
    bool show_version = false;
    bool dry_run = false;
    bool writable = false;               // Default read-only; opt-in via --rw / -o rw
    std::string normalized_sftp_uri;     // sftp://... (without #opt=)
    std::string mount_point;             // Directory or drive letter (e.g. X:)
    std::string frontend;                // "" (auto) | "projfs" | "dokan" | "winfsp"
    std::string plugins_dir;
    std::vector<std::pair<std::string, std::string>> backend_opts; // PlyFS --opt k=v pairs
};

inline bool is_windows_drive_mount_point(const std::string &mp) noexcept {
    if (mp.size() == 2) {
        return std::isalpha(static_cast<unsigned char>(mp[0])) && mp[1] == ':';
    }
    if (mp.size() == 3) {
        return std::isalpha(static_cast<unsigned char>(mp[0])) && mp[1] == ':' &&
               (mp[2] == '\\' || mp[2] == '/');
    }
    return false;
}

inline bool is_windows_drive_mount_point_w(const std::wstring &mp) noexcept {
    if (mp.size() == 2) {
        return ((mp[0] >= L'A' && mp[0] <= L'Z') || (mp[0] >= L'a' && mp[0] <= L'z')) &&
               mp[1] == L':';
    }
    if (mp.size() == 3) {
        return ((mp[0] >= L'A' && mp[0] <= L'Z') || (mp[0] >= L'a' && mp[0] <= L'z')) &&
               mp[1] == L':' && (mp[2] == L'\\' || mp[2] == L'/');
    }
    return false;
}

inline std::string sshfs_to_lower(std::string s) {
    for (char &c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

inline bool parse_sshfs_option_list(const std::string &opt_arg,
                                    std::vector<std::pair<std::string, std::string>> *opts,
                                    std::string *port_override,
                                    bool *writable_out,
                                    std::string *error_out) {
    size_t pos = 0;
    while (pos < opt_arg.size()) {
        size_t comma = opt_arg.find(',', pos);
        if (comma == std::string::npos) comma = opt_arg.size();
        const std::string item = opt_arg.substr(pos, comma - pos);
        pos = comma + 1;
        if (item.empty()) continue;

        const size_t eq = item.find('=');
        if (eq == std::string::npos) {
            const std::string flag = sshfs_to_lower(item);
            if (flag == "rw" || flag == "readwrite") {
                if (writable_out) *writable_out = true;
                continue;
            }
            if (flag == "ro" || flag == "readonly") {
                if (writable_out) *writable_out = false;
                continue;
            }
            // Common sshfs / FUSE compatibility flags accepted gracefully
            if (flag == "reconnect" ||
                flag == "allow_other" || flag == "default_permissions" ||
                flag == "auto_cache" || flag == "defer_permissions") {
                continue;
            }
            if (flag == "follow_symlinks") {
                opts->emplace_back("follow_symlinks", "true");
                continue;
            }
            if (error_out) *error_out = "sshfs: unsupported option flag '" + item + "'";
            return false;
        }

        const std::string raw_k = sshfs_to_lower(item.substr(0, eq));
        const std::string val = item.substr(eq + 1);
        if (raw_k.empty() || val.empty()) {
            if (error_out) *error_out = "sshfs: malformed -o option '" + item + "'";
            return false;
        }

        // Map OpenSSH / sshfs option aliases to sftp-backend OptionSpec keys
        if (raw_k == "port") {
            if (port_override) *port_override = val;
        } else if (raw_k == "identityfile" || raw_k == "identity_file" || raw_k == "key") {
            opts->emplace_back("key", val);
        } else if (raw_k == "stricthostkeychecking" || raw_k == "strict_host_key") {
            std::string lv = sshfs_to_lower(val);
            if (lv == "ask") lv = "accept-new";
            opts->emplace_back("strict_host_key", lv);
        } else if (raw_k == "userknownhostsfile" || raw_k == "known_hosts") {
            opts->emplace_back("known_hosts", val);
        } else if (raw_k == "serveraliveinterval" || raw_k == "keepalive_sec") {
            opts->emplace_back("keepalive_sec", val);
        } else if (raw_k == "connecttimeout" || raw_k == "timeout_sec") {
            opts->emplace_back("timeout_sec", val);
        } else if (raw_k == "ssh_config") {
            opts->emplace_back("ssh_config", val);
        } else if (raw_k == "rw") {
            const std::string lv = sshfs_to_lower(val);
            if (lv == "1" || lv == "true" || lv == "yes" || lv == "on") {
                if (writable_out) *writable_out = true;
            } else if (lv == "0" || lv == "false" || lv == "no" || lv == "off") {
                if (writable_out) *writable_out = false;
            } else {
                if (error_out) *error_out = "sshfs: invalid boolean for -o rw='" + val + "'";
                return false;
            }
        } else if (raw_k == "passphrase" || raw_k == "password" ||
                   raw_k == "agent" || raw_k == "follow_symlinks" ||
                   raw_k == "pool_size" || raw_k == "meta_ttl_sec" ||
                   raw_k == "block_kb" || raw_k == "cache_mb") {
            opts->emplace_back(raw_k, val);
        } else if (raw_k == "cache_timeout" || raw_k == "dir_cache_timeout" ||
                   raw_k == "attr_timeout" || raw_k == "entry_timeout") {
            opts->emplace_back("meta_ttl_sec", val);
        } else if (raw_k == "volname" || raw_k == "uid" || raw_k == "gid" ||
                   raw_k == "umask" || raw_k == "compression") {
            // Ignored harmless sshfs compat options for seamless migration
            continue;
        } else {
            if (error_out) *error_out = "sshfs: unknown -o option '" + raw_k + "'";
            return false;
        }
    }
    return true;
}

inline bool inject_port_into_sftp_uri(std::string *uri,
                                      const std::string &port_str,
                                      std::string *error_out) {
    if (!uri || port_str.empty()) return true;
    uint32_t p = 0;
    for (char c : port_str) {
        if (c < '0' || c > '9') {
            if (error_out) *error_out = "sshfs: invalid port '" + port_str + "'";
            return false;
        }
        p = p * 10 + static_cast<uint32_t>(c - '0');
        if (p > 65535) break;
    }
    if (p < 1 || p > 65535) {
        if (error_out) *error_out = "sshfs: port must be in 1..65535";
        return false;
    }
    if (!sftp_backend::is_sftp_uri(*uri)) return false;

    const size_t auth_start = 7;
    size_t auth_end = uri->find_first_of("/?#", auth_start);
    if (auth_end == std::string::npos) auth_end = uri->size();
    const size_t at = uri->rfind('@', auth_end - 1);
    const size_t host_start = (at != std::string::npos && at >= auth_start) ? (at + 1) : auth_start;
    std::string hostport = uri->substr(host_start, auth_end - host_start);

    // Strip existing port if any
    if (!hostport.empty() && hostport[0] == '[') {
        const size_t rbr = hostport.find(']');
        if (rbr != std::string::npos) {
            hostport = hostport.substr(0, rbr + 1);
        }
    } else {
        const size_t colon = hostport.rfind(':');
        if (colon != std::string::npos) {
            hostport.resize(colon);
        }
    }

    uri->replace(host_start, auth_end - host_start, hostport + ":" + std::to_string(p));
    return true;
}

inline bool parse_sshfs_args(const std::vector<std::string> &args,
                             SshfsParsedArgs *out,
                             std::string *error_out) {
    if (!out) return false;
    *out = SshfsParsedArgs{};

    std::vector<std::string> positional;
    std::string port_override;

    for (size_t i = 0; i < args.size(); ++i) {
        const std::string &a = args[i];
        if (a == "-h" || a == "--help") {
            out->show_help = true;
            return true;
        }
        if (a == "-V" || a == "--version") {
            out->show_version = true;
            return true;
        }
        if (a == "--dry-run" || a == "--print-uri") {
            out->dry_run = true;
            continue;
        }
        if (a == "-p" || a == "--port") {
            if (i + 1 >= args.size()) {
                if (error_out) *error_out = "sshfs: missing value for '" + a + "'";
                return false;
            }
            port_override = args[++i];
            continue;
        }
        if (a == "-i" || a == "--identity" || a == "--key") {
            if (i + 1 >= args.size()) {
                if (error_out) *error_out = "sshfs: missing value for '" + a + "'";
                return false;
            }
            out->backend_opts.emplace_back("key", args[++i]);
            continue;
        }
        if (a == "-F") {
            if (i + 1 >= args.size()) {
                if (error_out) *error_out = "sshfs: missing value for '-F'";
                return false;
            }
            out->backend_opts.emplace_back("ssh_config", args[++i]);
            continue;
        }
        if (a == "-f" || a == "--frontend") {
            if (i + 1 >= args.size()) {
                if (error_out) *error_out = "sshfs: missing value for '" + a + "'";
                return false;
            }
            const std::string fe = sshfs_to_lower(args[++i]);
            if (fe != "auto" && fe != "projfs" && fe != "dokan" && fe != "winfsp") {
                if (error_out) *error_out = "sshfs: --frontend must be auto|projfs|dokan|winfsp";
                return false;
            }
            out->frontend = fe;
            continue;
        }
        if (a == "--plugins-dir") {
            if (i + 1 >= args.size()) {
                if (error_out) *error_out = "sshfs: missing value for '--plugins-dir'";
                return false;
            }
            out->plugins_dir = args[++i];
            continue;
        }
        if (a == "-o" || a == "--opt") {
            if (i + 1 >= args.size()) {
                if (error_out) *error_out = "sshfs: missing value for '" + a + "'";
                return false;
            }
            if (!parse_sshfs_option_list(args[++i], &out->backend_opts, &port_override, &out->writable, error_out)) {
                return false;
            }
            continue;
        }
        if (a == "--rw" || a == "--readwrite") {
            out->writable = true;
            continue;
        }
        if (a == "-r" || a == "--ro" || a == "--readonly") {
            out->writable = false;
            continue;
        }
        if (a == "-C") {
            // Harmless sshfs compat switch (compression)
            continue;
        }
        if (!a.empty() && a[0] == '-') {
            if (error_out) *error_out = "sshfs: unrecognized option '" + a + "'";
            return false;
        }
        positional.push_back(a);
    }

    if (positional.size() != 2) {
        if (error_out) {
            *error_out = "sshfs: expected <remote> <mount_point> (e.g. user@host:/path D:\\mnt\\srv or X:)";
        }
        return false;
    }

    std::string uri;
    if (!sftp_backend::normalize_sshfs_target_to_sftp_uri(positional[0], &uri, error_out)) {
        return false;
    }
    if (!port_override.empty() && !inject_port_into_sftp_uri(&uri, port_override, error_out)) {
        return false;
    }

    // Validate URI syntax immediately (without touching disk/env yet)
    sftp_backend::SftpUriSpec check_spec;
    if (!sftp_backend::parse_sftp_uri(uri, &check_spec, error_out, false)) {
        return false;
    }

    out->normalized_sftp_uri = std::move(uri);
    out->mount_point = positional[1];
    return true;
}

inline std::string effective_sshfs_frontend_label(const SshfsParsedArgs &parsed) {
    if (!parsed.frontend.empty()) {
        return parsed.frontend;
    }
    if (parsed.writable) {
        return std::string("auto-rw(dokan>winfsp)");
    }
    return is_windows_drive_mount_point(parsed.mount_point)
        ? std::string("auto-drive(dokan>winfsp>projfs)")
        : std::string("auto(dokan>projfs>winfsp)");
}

inline bool is_sensitive_sshfs_opt_key(const std::string &key) {
    const std::string k = sshfs_to_lower(key);
    return k == "password" || k == "passphrase" || k == "recovery_key";
}

inline void print_sshfs_dry_run(FILE *fp, const SshfsParsedArgs &parsed) {
    const std::string fe = effective_sshfs_frontend_label(parsed);
    std::fprintf(fp, "uri: %s\nmount: %s\nmode: %s\nfrontend: %s\n",
                 sftp_backend::redact_sftp_spec(parsed.normalized_sftp_uri).c_str(),
                 parsed.mount_point.c_str(),
                 parsed.writable ? "rw" : "readonly",
                 fe.c_str());
    for (const auto &kv : parsed.backend_opts) {
        std::fprintf(fp, "opt: %s=%s\n",
                     kv.first.c_str(),
                     is_sensitive_sshfs_opt_key(kv.first) ? "***" : kv.second.c_str());
    }
}

inline void print_sshfs_usage(FILE *fp, const char *prog_name) {
    const char *prog = (prog_name && prog_name[0]) ? prog_name : "plyfs-sshfs";
    std::fprintf(fp,
        "%s - Windows SSHFS powered by PlyFS (Dokany primary / ProjFS driverless fallback / WinFsp)\n\n"
        "Usage:\n"
        "  %s [options] [user@]host[:/remote/path] <mount_dir_or_drive>\n"
        "  %s [options] sftp://[user@]host[:port][/remote/path] <mount_dir_or_drive>\n\n"
        "Options:\n"
        "  --rw                           Enable writable SFTP mount (requires Dokany or WinFsp; default read-only)\n"
        "  -r, --ro                       Force read-only SFTP mount (default)\n"
        "  -p, --port <port>              SSH port (overrides ~/.ssh/config)\n"
        "  -i, --identity <key_file>      SSH private key path\n"
        "  -F <ssh_config>                OpenSSH config file ('none' to disable)\n"
        "  -f, --frontend <name>          auto | dokan | projfs | winfsp\n"
        "                                 (default auto: Dokany > ProjFS driverless fallback > WinFsp;\n"
        "                                  drive letter: Dokany > WinFsp > ProjFS auto-drive;\n"
        "                                  writable --rw: Dokany > WinFsp)\n"
        "  -o, --opt <k=v[,k2=v2...]>     OpenSSH/PlyFS options (rw, ro, StrictHostKeyChecking, UserKnownHostsFile,\n"
        "                                 IdentityFile, pool_size, meta_ttl_sec, block_kb, cache_mb, ...)\n"
        "  --plugins-dir <dir>            Custom plugins directory\n"
        "  --dry-run                      Print resolved URI, mode, and frontend without mounting\n"
        "  -V, --version                  Print version\n"
        "  -h, --help                     Show this help\n\n"
        "Examples:\n"
        "  %s devbox:/srv/app D:\\mnt\\dev\n"
        "  %s --rw devbox:/srv/app X:\n"
        "  %s ubuntu@10.0.0.5:/var/log D:\\mnt\\logs -i %%USERPROFILE%%\\.ssh\\id_ed25519\n"
        "  %s sftp://alice@host:2222/data X:\n",
        prog, prog, prog, prog, prog, prog, prog);
}

} // namespace plyfs_cli
