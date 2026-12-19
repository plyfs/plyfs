#pragma once

#include <cstdio>
#include <filesystem>
#include <sstream>
#include <string>
#include <vector>

namespace plyfs_cli {
namespace smoke {

struct CheckItem {
    std::string name;
    bool ok = false;
    std::string detail;
};

struct SmokeOptions {
    bool force_fail = false;
    std::string force_fail_reason;
};

struct SmokeReport {
    bool ok = true;
    std::string version;
    std::vector<CheckItem> checks;
};

inline std::string json_escape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

/**
 * Lightweight, zero-driver, zero-service startup & sanity self-check.
 * Intended for post-upgrade verification (e.g. installer `ssPostInstall`
 * rollback gate) and CI smoke checks.
 */
inline SmokeReport run_smoke_checks(
    const std::filesystem::path &exe_path,
    const std::string &version,
    const SmokeOptions &opts = {}) {
    SmokeReport rep;
    rep.version = version;
    rep.ok = true;

    auto add_check = [&](const std::string &name, bool ok, const std::string &detail) {
        rep.checks.push_back(CheckItem{name, ok, detail});
        if (!ok) {
            rep.ok = false;
        }
    };

    // 1. Executable path exists and is a regular file.
    {
        std::error_code ec;
        const bool non_empty = !exe_path.empty();
        const bool exists = non_empty && std::filesystem::exists(exe_path, ec) && !ec;
        const bool is_file = exists && std::filesystem::is_regular_file(exe_path, ec) && !ec;
        if (is_file) {
            add_check("executable_path", true, exe_path.u8string());
        } else {
            add_check("executable_path", false,
                      non_empty ? ("missing or not a regular file: " + exe_path.u8string())
                                : "empty executable path");
        }
    }

    // 2. Version metadata is populated.
    if (!version.empty()) {
        add_check("version_metadata", true, version);
    } else {
        add_check("version_metadata", false, "empty version string");
    }

    // 3. Runtime temp directory is resolvable and exists as a directory.
    {
        std::error_code ec;
        const std::filesystem::path tmp = std::filesystem::temp_directory_path(ec);
        const bool ok = !ec && !tmp.empty() && std::filesystem::is_directory(tmp, ec) && !ec;
        if (ok) {
            add_check("runtime_temp_dir", true, tmp.u8string());
        } else {
            add_check("runtime_temp_dir", false, "temp directory unavailable");
        }
    }

    // 4. Optional synthetic failure hook (unit testing only).
    if (opts.force_fail) {
        add_check("self_check", false,
                  opts.force_fail_reason.empty() ? "forced failure" : opts.force_fail_reason);
    } else {
        add_check("self_check", true, "zero-driver startup ok");
    }

    return rep;
}

inline std::string format_smoke_json(const SmokeReport &rep) {
    std::ostringstream oss;
    oss << "{\"ok\":" << (rep.ok ? "true" : "false")
        << ",\"command\":\"doctor\",\"smoke\":true"
        << ",\"version\":\"" << json_escape(rep.version) << "\""
        << ",\"checks\":[";
    for (size_t i = 0; i < rep.checks.size(); ++i) {
        const auto &c = rep.checks[i];
        if (i > 0) oss << ",";
        oss << "{\"name\":\"" << json_escape(c.name) << "\""
            << ",\"ok\":" << (c.ok ? "true" : "false")
            << ",\"detail\":\"" << json_escape(c.detail) << "\"}";
    }
    oss << "]}";
    return oss.str();
}

inline std::string format_smoke_text(const SmokeReport &rep, bool zh) {
    std::ostringstream oss;
    oss << (zh ? "plyfs doctor --smoke（零驱动启动自检）"
               : "plyfs doctor --smoke (zero-driver startup check)")
        << "\n";
    oss << "version: " << rep.version << "\n";
    for (const auto &c : rep.checks) {
        oss << (c.ok ? "[PASS] " : "[FAIL] ") << c.name << ": " << c.detail << "\n";
    }
    oss << "status: "
        << (rep.ok ? (zh ? "ok" : "ok") : (zh ? "failed" : "failed"))
        << "\n";
    return oss.str();
}

}  // namespace smoke
}  // namespace plyfs_cli
