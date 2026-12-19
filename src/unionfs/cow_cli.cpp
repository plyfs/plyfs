#include "unionfs/cow_cli.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace plyfs::cow_cli {
namespace {

namespace fs = std::filesystem;

std::string wstring_to_utf8(const std::wstring &w) {
    if (w.empty()) return {};
#ifdef _WIN32
    int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                                  nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                        out.data(), len, nullptr, nullptr);
    return out;
#else
    std::string out;
    out.reserve(w.size());
    for (wchar_t wc : w) {
        uint32_t cp = static_cast<uint32_t>(wc);
        if (cp < 0x80u) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800u) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp < 0x10000u) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }
    return out;
#endif
}

std::string json_escape(const std::string &s) {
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
                if (c < 0x20u) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

bool ends_with_ci(const std::wstring &s, const std::wstring &suffix) {
    if (s.size() < suffix.size()) return false;
    const size_t off = s.size() - suffix.size();
    for (size_t i = 0; i < suffix.size(); ++i) {
        if (std::towlower(s[off + i]) != std::towlower(suffix[i])) return false;
    }
    return true;
}

bool starts_with_ci(const std::wstring &s, const std::wstring &prefix) {
    if (s.size() < prefix.size()) return false;
    for (size_t i = 0; i < prefix.size(); ++i) {
        if (std::towlower(s[i]) != std::towlower(prefix[i])) return false;
    }
    return true;
}

bool is_internal_lock_name(const std::wstring &name) {
    return name == L".plyfs-cow.lock" || name == L"upper.slab.lock" ||
           ends_with_ci(name, L".slab.lock");
}

bool is_opaque_marker(const std::wstring &name) {
    return name == L".wh..wh..opq" || name == L".opaque";
}

bool is_whiteout_marker(const std::wstring &name, std::wstring *target_name_out) {
    if (is_opaque_marker(name)) return false;
    if (starts_with_ci(name, L".wh.") && name.size() > 4) {
        if (target_name_out) *target_name_out = name.substr(4);
        return true;
    }
    if (ends_with_ci(name, L".wh") && name.size() > 3) {
        if (target_name_out) *target_name_out = name.substr(0, name.size() - 3);
        return true;
    }
    return false;
}

bool detect_slab_target(const std::wstring &cow_path, bool *exists_out) {
    std::error_code ec;
    fs::path p(cow_path);
    const bool is_reg = fs::is_regular_file(p, ec);
    const bool is_dir = fs::is_directory(p, ec);
    if (exists_out) *exists_out = (is_reg || is_dir);
    if (ends_with_ci(cow_path, L".slab")) {
        return true;
    }
    if (is_dir) {
        fs::path inner = p / L"upper.slab";
        if (fs::is_regular_file(inner, ec)) {
            return true;
        }
    }
    return false;
}

std::string normalize_rel_utf8(const std::wstring &rel) {
    std::string u8 = wstring_to_utf8(rel);
    std::replace(u8.begin(), u8.end(), '\\', '/');
    return u8;
}

void walk_slab_recursive(Backend *b,
                         const std::wstring &rel_dir,
                         CowOverlaySummary *summary,
                         std::vector<CowEntry> *entries) {
    std::vector<DirEntry> items;
    if (b->readdir(rel_dir, &items) != 0) return;
    std::sort(items.begin(), items.end(), [](const DirEntry &a, const DirEntry &c) {
        return a.name < c.name;
    });
    for (const auto &it : items) {
        if (it.name == L"." || it.name == L".." || is_internal_lock_name(it.name)) continue;
        const std::wstring child_rel = rel_dir.empty() ? it.name : (rel_dir + L"\\" + it.name);
        const bool is_dir = (it.attributes & kSlabAttrDirectory) != 0;

        if (!is_dir && is_opaque_marker(it.name)) {
            if (summary) ++summary->opaque_dirs;
            if (entries) entries->push_back({normalize_rel_utf8(rel_dir), "opaque", 0});
            continue;
        }
        std::wstring wh_target;
        if (!is_dir && is_whiteout_marker(it.name, &wh_target)) {
            const std::wstring wh_rel = rel_dir.empty() ? wh_target : (rel_dir + L"\\" + wh_target);
            if (summary) ++summary->whiteouts;
            if (entries) entries->push_back({normalize_rel_utf8(wh_rel), "whiteout", 0});
            continue;
        }
        if (is_dir) {
            if (summary) ++summary->dirs;
            if (entries) entries->push_back({normalize_rel_utf8(child_rel), "dir", 0});
            walk_slab_recursive(b, child_rel, summary, entries);
        } else {
            if (summary) {
                ++summary->files;
                summary->total_bytes += it.file_size;
            }
            if (entries) entries->push_back({normalize_rel_utf8(child_rel), "file", it.file_size});
        }
    }
}

void salvage_slab_recursive(Backend *b,
                            const std::wstring &rel_dir,
                            const fs::path &out_root,
                            CowSalvageReport *report,
                            std::vector<std::string> *exported_list,
                            std::vector<std::string> *whiteout_list) {
    std::vector<DirEntry> items;
    if (b->readdir(rel_dir, &items) != 0) {
        report->failed_files.push_back(normalize_rel_utf8(rel_dir) + " (readdir failed)");
        return;
    }
    std::sort(items.begin(), items.end(), [](const DirEntry &a, const DirEntry &c) {
        return a.name < c.name;
    });
    std::vector<char> buf(256u * 1024u);

    for (const auto &it : items) {
        if (it.name == L"." || it.name == L".." || is_internal_lock_name(it.name)) continue;
        const std::wstring child_rel = rel_dir.empty() ? it.name : (rel_dir + L"\\" + it.name);
        const std::string child_u8 = normalize_rel_utf8(child_rel);
        const bool is_dir = (it.attributes & kSlabAttrDirectory) != 0;

        if (!is_dir && is_opaque_marker(it.name)) {
            ++report->whiteouts_recorded;
            whiteout_list->push_back("[opaque] " + normalize_rel_utf8(rel_dir));
            continue;
        }
        std::wstring wh_target;
        if (!is_dir && is_whiteout_marker(it.name, &wh_target)) {
            const std::wstring wh_rel = rel_dir.empty() ? wh_target : (rel_dir + L"\\" + wh_target);
            ++report->whiteouts_recorded;
            whiteout_list->push_back(normalize_rel_utf8(wh_rel));
            continue;
        }

        fs::path dst = out_root;
        if (!rel_dir.empty()) {
            std::wstring rel_native = rel_dir;
            std::replace(rel_native.begin(), rel_native.end(), L'\\', L'/');
            dst /= fs::path(rel_native);
        }
        dst /= fs::path(it.name);

        if (is_dir) {
            std::error_code ec;
            fs::create_directories(dst, ec);
            if (ec) {
                report->failed_files.push_back(child_u8 + " (mkdir failed: " + ec.message() + ")");
                continue;
            }
            ++report->dirs_created;
            salvage_slab_recursive(b, child_rel, out_root, report, exported_list, whiteout_list);
            continue;
        }

        std::error_code ec;
        fs::create_directories(dst.parent_path(), ec);

        FileHandle fh = nullptr;
        int rc = b->open(child_rel, &fh, false);
        if (rc != 0 || !fh) {
            report->failed_files.push_back(child_u8 + " (open errno=" + std::to_string(rc) + ")");
            continue;
        }

        std::ofstream ofs(dst, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            b->close(fh);
            report->failed_files.push_back(child_u8 + " (cannot create output file)");
            continue;
        }

        uint64_t offset = 0;
        bool ok = true;
        while (offset < it.file_size) {
            const size_t chunk = static_cast<size_t>(
                std::min<uint64_t>(buf.size(), it.file_size - offset));
            size_t got = 0;
            rc = b->read(fh, buf.data(), chunk, offset, &got);
            if (rc != 0) {
                ok = false;
                report->failed_files.push_back(
                    child_u8 + " (read errno=" + std::to_string(rc) +
                    " at offset=" + std::to_string(offset) + ")");
                break;
            }
            if (got == 0) break;
            ofs.write(buf.data(), static_cast<std::streamsize>(got));
            if (!ofs) {
                ok = false;
                report->failed_files.push_back(child_u8 + " (disk write failed)");
                break;
            }
            offset += got;
        }
        b->close(fh);
        ofs.close();

        if (ok) {
            ++report->files_exported;
            report->bytes_exported += offset;
            exported_list->push_back(child_u8);
        }
    }
}

void write_salvage_manifest(const fs::path &manifest_path,
                            const CowSalvageReport &report,
                            const std::vector<std::string> &exported_list,
                            const std::vector<std::string> &whiteout_list) {
    std::ofstream mf(manifest_path, std::ios::binary | std::ios::trunc);
    if (!mf) return;
    mf << "PlyFS CoW Overlay Salvage Manifest\n";
    mf << "==================================\n";
    mf << "Mode           : " << report.mode << "\n";
    mf << "Source Overlay : " << report.cow_path << "\n";
    mf << "Output Dir     : " << report.output_dir << "\n";
    mf << "Files Exported : " << report.files_exported << "\n";
    mf << "Dirs Created   : " << report.dirs_created << "\n";
    mf << "Bytes Exported : " << report.bytes_exported << "\n";
    mf << "Whiteouts      : " << report.whiteouts_recorded << "\n";
    mf << "Failed Files   : " << report.failed_files.size() << "\n";
    if (report.has_scrub) {
        mf << "\nPLYSLAB3 ECC Scrub Summary\n";
        mf << "  Healthy            : " << (report.scrub.healthy ? "yes" : "NO") << "\n";
        mf << "  Stripes Checked    : " << report.scrub.stripes_checked << "\n";
        mf << "  Pages Checked      : " << report.scrub.pages_checked << "\n";
        mf << "  Corrupted Pages    : " << report.scrub.corrupted_pages << "\n";
        mf << "  Repaired Pages     : " << report.scrub.repaired_pages << "\n";
        mf << "  Unrecoverable Pages: " << report.scrub.unrecoverable_pages << "\n";
        mf << "  Superblock Repaired: " << (report.scrub.superblock_repaired ? "yes" : "no") << "\n";
    }
    if (!report.failed_files.empty()) {
        mf << "\nFailed / Corrupted Entries:\n";
        for (const auto &f : report.failed_files) {
            mf << "  [FAIL] " << f << "\n";
        }
    }
    if (!whiteout_list.empty()) {
        mf << "\nRecorded Deletions (Whiteouts):\n";
        for (const auto &w : whiteout_list) {
            mf << "  [DEL]  " << w << "\n";
        }
    }
    if (!exported_list.empty()) {
        mf << "\nExported Files:\n";
        for (const auto &e : exported_list) {
            mf << "  [OK]   " << e << "\n";
        }
    }
}

fs::path get_unmount_history_path() {
#ifdef _WIN32
    wchar_t buf[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        return fs::path(std::wstring(buf, n)) / L"PlyFS" / L"unmount-history.jsonl";
    }
    return {};
#else
    const char *xdg = std::getenv("XDG_STATE_HOME");
    if (xdg && *xdg) {
        return fs::path(xdg) / "plyfs" / "unmount-history.jsonl";
    }
    const char *home = std::getenv("HOME");
    if (home && *home) {
        return fs::path(home) / ".local" / "state" / "plyfs" / "unmount-history.jsonl";
    }
    return {};
#endif
}

void print_cow_usage(const char *cli_name) {
    std::printf(
        "Usage: %s cow <subcommand> [options]\n\n"
        "Driver-free CoW overlay inspection, salvage, and unmount history:\n"
        "  status  <cow_path> [--json]\n"
        "      Inspect a local CoW directory or PLYSLAB3 (.slab) overlay without drivers.\n"
        "  diff    <cow_path> [--json]   (alias: list)\n"
        "      List all added/modified files and whiteout deletions in the overlay.\n"
        "  salvage <cow_path> -o <out_dir> [--repair] [--json]\n"
        "      Driver-free emergency export of all live files + SALVAGE_MANIFEST.txt.\n"
        "      Pass --repair to run PLYSLAB3 ECC self-healing before exporting.\n"
        "  history [--limit N] [--json]\n"
        "      Show recent unmount/remove records with one-line recovery commands.\n",
        cli_name);
}

} // namespace

bool inspect_cow_overlay(const std::wstring &cow_path,
                         CowOverlaySummary *summary_out,
                         std::vector<CowEntry> *entries_out,
                         std::string *err_out) {
    if (cow_path.empty()) {
        if (err_out) *err_out = "cow_path is empty";
        return false;
    }
    bool exists = false;
    const bool is_slab = detect_slab_target(cow_path, &exists);
    if (!exists) {
        if (err_out) *err_out = "overlay path does not exist: " + wstring_to_utf8(cow_path);
        return false;
    }

    CowOverlaySummary summary;
    summary.mode = is_slab ? "slab" : "local";
    summary.cow_path = wstring_to_utf8(cow_path);

    if (entries_out) entries_out->clear();

    if (is_slab) {
        auto backend = make_slab_backend_readonly(cow_path);
        if (!backend) {
            if (err_out) *err_out = "failed to open PLYSLAB3 overlay read-only: " + summary.cow_path;
            return false;
        }
        SlabStats st{};
        if (slab_backend_stats(backend.get(), &st)) {
            summary.has_slab_stats = true;
            summary.slab_stats = st;
        }
        walk_slab_recursive(backend.get(), L"", &summary, entries_out);
    } else {
        std::error_code ec;
        fs::path root(cow_path);
        if (!fs::is_directory(root, ec)) {
            if (err_out) *err_out = "local overlay path is not a directory: " + summary.cow_path;
            return false;
        }
        for (auto it = fs::recursive_directory_iterator(
                 root, fs::directory_options::skip_permission_denied, ec);
             !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
            const fs::path p = it->path();
            const std::wstring fname = p.filename().wstring();
            if (is_internal_lock_name(fname)) continue;

            std::error_code rel_ec;
            const fs::path rel = fs::relative(p, root, rel_ec);
            if (rel_ec) continue;
            const std::wstring rel_w = rel.wstring();
            const std::wstring parent_rel_w = rel.has_parent_path() ? rel.parent_path().wstring() : L"";

            const bool is_dir = it->is_directory(rel_ec);
            if (!is_dir && is_opaque_marker(fname)) {
                ++summary.opaque_dirs;
                if (entries_out) entries_out->push_back({normalize_rel_utf8(parent_rel_w), "opaque", 0});
                continue;
            }
            std::wstring wh_target;
            if (!is_dir && is_whiteout_marker(fname, &wh_target)) {
                const std::wstring wh_rel =
                    parent_rel_w.empty() ? wh_target : (parent_rel_w + L"\\" + wh_target);
                ++summary.whiteouts;
                if (entries_out) entries_out->push_back({normalize_rel_utf8(wh_rel), "whiteout", 0});
                continue;
            }
            if (is_dir) {
                ++summary.dirs;
                if (entries_out) entries_out->push_back({normalize_rel_utf8(rel_w), "dir", 0});
            } else if (it->is_regular_file(rel_ec)) {
                const uint64_t sz = it->file_size(rel_ec);
                ++summary.files;
                summary.total_bytes += sz;
                if (entries_out) entries_out->push_back({normalize_rel_utf8(rel_w), "file", sz});
            }
        }
        if (entries_out) {
            std::sort(entries_out->begin(), entries_out->end(),
                      [](const CowEntry &a, const CowEntry &b) { return a.rel_path < b.rel_path; });
        }
    }

    if (summary_out) *summary_out = std::move(summary);
    return true;
}

bool salvage_cow_overlay(const std::wstring &cow_path,
                         const std::wstring &out_dir,
                         bool repair_ecc,
                         CowSalvageReport *report_out,
                         std::string *err_out) {
    if (cow_path.empty() || out_dir.empty()) {
        if (err_out) *err_out = "cow_path and out_dir are required";
        return false;
    }
    bool exists = false;
    const bool is_slab = detect_slab_target(cow_path, &exists);
    if (!exists) {
        if (err_out) *err_out = "overlay path does not exist: " + wstring_to_utf8(cow_path);
        return false;
    }

    fs::path out_root(out_dir);
    std::error_code ec;
    fs::create_directories(out_root, ec);
    if (ec) {
        if (err_out) *err_out = "failed to create output directory: " + ec.message();
        return false;
    }

    CowSalvageReport report;
    report.mode = is_slab ? "slab" : "local";
    report.cow_path = wstring_to_utf8(cow_path);
    report.output_dir = wstring_to_utf8(out_dir);
    const fs::path manifest_path = out_root / L"SALVAGE_MANIFEST.txt";
    report.manifest_path = wstring_to_utf8(manifest_path.wstring());

    std::vector<std::string> exported_list;
    std::vector<std::string> whiteout_list;

    if (is_slab) {
        std::unique_ptr<Backend> backend =
            repair_ecc ? make_slab_backend(cow_path) : make_slab_backend_readonly(cow_path);
        if (!backend) {
            if (err_out) *err_out = "failed to open PLYSLAB3 overlay: " + report.cow_path;
            return false;
        }
        SlabScrubReport scrub{};
        if (slab_backend_scrub_and_repair(backend.get(), &scrub, repair_ecc)) {
            report.has_scrub = true;
            report.scrub = scrub;
        }
        salvage_slab_recursive(backend.get(), L"", out_root, &report, &exported_list, &whiteout_list);
    } else {
        fs::path root(cow_path);
        if (!fs::is_directory(root, ec)) {
            if (err_out) *err_out = "local overlay path is not a directory: " + report.cow_path;
            return false;
        }
        for (auto it = fs::recursive_directory_iterator(
                 root, fs::directory_options::skip_permission_denied, ec);
             !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
            const fs::path src = it->path();
            const std::wstring fname = src.filename().wstring();
            if (is_internal_lock_name(fname)) continue;

            std::error_code rel_ec;
            const fs::path rel = fs::relative(src, root, rel_ec);
            if (rel_ec) continue;
            const std::string rel_u8 = normalize_rel_utf8(rel.wstring());
            const std::wstring parent_rel_w = rel.has_parent_path() ? rel.parent_path().wstring() : L"";

            const bool is_dir = it->is_directory(rel_ec);
            if (!is_dir && is_opaque_marker(fname)) {
                ++report.whiteouts_recorded;
                whiteout_list.push_back("[opaque] " + normalize_rel_utf8(parent_rel_w));
                continue;
            }
            std::wstring wh_target;
            if (!is_dir && is_whiteout_marker(fname, &wh_target)) {
                const std::wstring wh_rel =
                    parent_rel_w.empty() ? wh_target : (parent_rel_w + L"\\" + wh_target);
                ++report.whiteouts_recorded;
                whiteout_list.push_back(normalize_rel_utf8(wh_rel));
                continue;
            }

            const fs::path dst = out_root / rel;
            if (is_dir) {
                fs::create_directories(dst, rel_ec);
                if (!rel_ec) ++report.dirs_created;
            } else if (it->is_regular_file(rel_ec)) {
                fs::create_directories(dst.parent_path(), rel_ec);
                fs::copy_file(src, dst, fs::copy_options::overwrite_existing, rel_ec);
                if (rel_ec) {
                    report.failed_files.push_back(rel_u8 + " (" + rel_ec.message() + ")");
                } else {
                    const uint64_t sz = it->file_size(rel_ec);
                    ++report.files_exported;
                    report.bytes_exported += sz;
                    exported_list.push_back(rel_u8);
                }
            }
        }
    }

    write_salvage_manifest(manifest_path, report, exported_list, whiteout_list);
    if (report_out) *report_out = std::move(report);
    return true;
}

int run_cow_subcommand(const std::vector<std::wstring> &args, const char *cli_name) {
    if (args.empty() || args[0] == L"-h" || args[0] == L"--help" || args[0] == L"help") {
        print_cow_usage(cli_name);
        return 0;
    }

    const std::wstring &sub = args[0];
    bool as_json = false;
    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == L"--json") as_json = true;
    }

    if (sub == L"history") {
        size_t limit = 20;
        for (size_t i = 1; i < args.size(); ++i) {
            if ((args[i] == L"--limit" || args[i] == L"-n") && i + 1 < args.size()) {
                limit = static_cast<size_t>(std::max(1, std::atoi(wstring_to_utf8(args[++i]).c_str())));
            }
        }
        const fs::path hist_path = get_unmount_history_path();
        std::vector<std::string> lines;
        if (!hist_path.empty()) {
            std::ifstream ifs(hist_path);
            std::string line;
            while (std::getline(ifs, line)) {
                if (!line.empty()) lines.push_back(line);
            }
        }
        if (lines.size() > limit) {
            lines.erase(lines.begin(), lines.begin() + static_cast<std::ptrdiff_t>(lines.size() - limit));
        }
        if (as_json) {
            std::printf("{\"ok\":true,\"path\":\"%s\",\"entries\":[",
                        json_escape(wstring_to_utf8(hist_path.wstring())).c_str());
            for (size_t i = 0; i < lines.size(); ++i) {
                if (i > 0) std::printf(",");
                std::printf("%s", lines[i].c_str());
            }
            std::printf("]}\n");
            return 0;
        }
        if (lines.empty()) {
            std::printf("No unmount history recorded yet (%s).\n",
                        wstring_to_utf8(hist_path.wstring()).c_str());
            return 0;
        }
        std::printf("Recent unmount history (%zu entries, %s):\n",
                    lines.size(), wstring_to_utf8(hist_path.wstring()).c_str());
        for (size_t i = lines.size(); i-- > 0;) {
            std::printf("  %s\n", lines[i].c_str());
        }
        return 0;
    }

    if (sub == L"status" || sub == L"diff" || sub == L"list") {
        std::wstring cow_path;
        for (size_t i = 1; i < args.size(); ++i) {
            if (args[i] == L"--json") continue;
            if (args[i] == L"-h" || args[i] == L"--help") {
                print_cow_usage(cli_name);
                return 0;
            }
            if (cow_path.empty()) cow_path = args[i];
        }
        if (cow_path.empty()) {
            std::fprintf(stderr, "%s cow %s: missing <cow_path>\n",
                         cli_name, wstring_to_utf8(sub).c_str());
            return 2;
        }

        CowOverlaySummary summary;
        std::vector<CowEntry> entries;
        std::string err;
        const bool want_entries = (sub == L"diff" || sub == L"list");
        if (!inspect_cow_overlay(cow_path, &summary, want_entries ? &entries : nullptr, &err)) {
            if (as_json) {
                std::printf("{\"ok\":false,\"error\":\"%s\"}\n", json_escape(err).c_str());
            } else {
                std::fprintf(stderr, "%s cow %s: %s\n",
                             cli_name, wstring_to_utf8(sub).c_str(), err.c_str());
            }
            return 1;
        }

        if (as_json) {
            std::printf(
                "{\"ok\":true,\"mode\":\"%s\",\"cow_path\":\"%s\","
                "\"files\":%llu,\"dirs\":%llu,\"whiteouts\":%llu,\"opaque_dirs\":%llu,\"total_bytes\":%llu",
                summary.mode.c_str(), json_escape(summary.cow_path).c_str(),
                static_cast<unsigned long long>(summary.files),
                static_cast<unsigned long long>(summary.dirs),
                static_cast<unsigned long long>(summary.whiteouts),
                static_cast<unsigned long long>(summary.opaque_dirs),
                static_cast<unsigned long long>(summary.total_bytes));
            if (summary.has_slab_stats) {
                std::printf(
                    ",\"slab\":{\"format_version\":%u,\"slab_bytes\":%llu,\"live_bytes\":%llu,"
                    "\"external_blobs\":%llu,\"ecc_stripes\":%llu,\"ecc_repaired_pages\":%llu}",
                    summary.slab_stats.format_version,
                    static_cast<unsigned long long>(summary.slab_stats.slab_bytes),
                    static_cast<unsigned long long>(summary.slab_stats.live_bytes),
                    static_cast<unsigned long long>(summary.slab_stats.external_blob_count),
                    static_cast<unsigned long long>(summary.slab_stats.ecc_stripes),
                    static_cast<unsigned long long>(summary.slab_stats.ecc_repaired_pages));
            }
            if (want_entries) {
                std::printf(",\"entries\":[");
                for (size_t i = 0; i < entries.size(); ++i) {
                    if (i > 0) std::printf(",");
                    std::printf("{\"path\":\"%s\",\"kind\":\"%s\",\"size\":%llu}",
                                json_escape(entries[i].rel_path).c_str(),
                                entries[i].kind.c_str(),
                                static_cast<unsigned long long>(entries[i].size));
                }
                std::printf("]");
            }
            std::printf("}\n");
            return 0;
        }

        std::printf("Overlay : %s (%s)\n", summary.cow_path.c_str(), summary.mode.c_str());
        std::printf("Summary : files=%llu dirs=%llu whiteouts=%llu opaque=%llu bytes=%llu\n",
                    static_cast<unsigned long long>(summary.files),
                    static_cast<unsigned long long>(summary.dirs),
                    static_cast<unsigned long long>(summary.whiteouts),
                    static_cast<unsigned long long>(summary.opaque_dirs),
                    static_cast<unsigned long long>(summary.total_bytes));
        if (summary.has_slab_stats) {
            std::printf("PLYSLAB : v%u slab_bytes=%llu live_bytes=%llu blobs=%llu ecc_stripes=%llu repaired_pages=%llu\n",
                        summary.slab_stats.format_version,
                        static_cast<unsigned long long>(summary.slab_stats.slab_bytes),
                        static_cast<unsigned long long>(summary.slab_stats.live_bytes),
                        static_cast<unsigned long long>(summary.slab_stats.external_blob_count),
                        static_cast<unsigned long long>(summary.slab_stats.ecc_stripes),
                        static_cast<unsigned long long>(summary.slab_stats.ecc_repaired_pages));
        }
        if (want_entries) {
            for (const auto &e : entries) {
                if (e.kind == "whiteout") {
                    std::printf("  D  %s\n", e.rel_path.c_str());
                } else if (e.kind == "opaque") {
                    std::printf("  O  %s/\n", e.rel_path.c_str());
                } else if (e.kind == "dir") {
                    std::printf("  +  %s/\n", e.rel_path.c_str());
                } else {
                    std::printf("  M  %s (%llu B)\n", e.rel_path.c_str(),
                                static_cast<unsigned long long>(e.size));
                }
            }
        }
        return 0;
    }

    if (sub == L"salvage") {
        std::wstring cow_path;
        std::wstring out_dir;
        bool repair_ecc = false;
        for (size_t i = 1; i < args.size(); ++i) {
            if (args[i] == L"--json") continue;
            if (args[i] == L"--repair") {
                repair_ecc = true;
            } else if ((args[i] == L"-o" || args[i] == L"--out" || args[i] == L"--output") &&
                       i + 1 < args.size()) {
                out_dir = args[++i];
            } else if (cow_path.empty()) {
                cow_path = args[i];
            }
        }
        if (cow_path.empty() || out_dir.empty()) {
            std::fprintf(stderr, "%s cow salvage: requires <cow_path> -o <out_dir>\n", cli_name);
            return 2;
        }
        CowSalvageReport report;
        std::string err;
        if (!salvage_cow_overlay(cow_path, out_dir, repair_ecc, &report, &err)) {
            if (as_json) {
                std::printf("{\"ok\":false,\"error\":\"%s\"}\n", json_escape(err).c_str());
            } else {
                std::fprintf(stderr, "%s cow salvage: %s\n", cli_name, err.c_str());
            }
            return 1;
        }
        if (as_json) {
            std::printf(
                "{\"ok\":true,\"mode\":\"%s\",\"output_dir\":\"%s\",\"manifest\":\"%s\","
                "\"files_exported\":%llu,\"dirs_created\":%llu,\"bytes_exported\":%llu,"
                "\"whiteouts\":%llu,\"failed_count\":%zu}\n",
                report.mode.c_str(), json_escape(report.output_dir).c_str(),
                json_escape(report.manifest_path).c_str(),
                static_cast<unsigned long long>(report.files_exported),
                static_cast<unsigned long long>(report.dirs_created),
                static_cast<unsigned long long>(report.bytes_exported),
                static_cast<unsigned long long>(report.whiteouts_recorded),
                report.failed_files.size());
            return report.failed_files.empty() ? 0 : 1;
        }
        std::printf("Salvage complete (%s): files=%llu dirs=%llu bytes=%llu whiteouts=%llu failed=%zu\n",
                    report.mode.c_str(),
                    static_cast<unsigned long long>(report.files_exported),
                    static_cast<unsigned long long>(report.dirs_created),
                    static_cast<unsigned long long>(report.bytes_exported),
                    static_cast<unsigned long long>(report.whiteouts_recorded),
                    report.failed_files.size());
        std::printf("Manifest: %s\n", report.manifest_path.c_str());
        return report.failed_files.empty() ? 0 : 1;
    }

    std::fprintf(stderr, "%s cow: unknown subcommand '%s'\n",
                 cli_name, wstring_to_utf8(sub).c_str());
    print_cow_usage(cli_name);
    return 2;
}

} // namespace plyfs::cow_cli
