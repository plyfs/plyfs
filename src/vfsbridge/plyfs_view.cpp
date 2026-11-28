#include "plyfs_view.h"

#include <algorithm>
#include <unordered_map>

namespace plyfs {

namespace {

bool is_valid_entry_name(const std::string &name) {
    if (name.empty() || name == "." || name == "..") {
        return false;
    }
    for (unsigned char ch : name) {
        if (ch == '\0' || ch == '/' || ch == '\\') {
            return false;
        }
    }
    return true;
}

std::string fold_entry_key(const std::string &name, CasePolicy effective_case) {
    if (effective_case != CasePolicy::Insensitive) {
        return name;
    }
    std::string folded = name;
    for (char &ch : folded) {
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<char>(ch - 'A' + 'a');
        }
    }
    return folded;
}

bool compare_unsigned_bytes(const std::string &a, const std::string &b) {
    const std::size_t common = (std::min)(a.size(), b.size());
    for (std::size_t i = 0; i < common; ++i) {
        const unsigned char ua = static_cast<unsigned char>(a[i]);
        const unsigned char ub = static_cast<unsigned char>(b[i]);
        if (ua != ub) {
            return ua < ub;
        }
    }
    return a.size() < b.size();
}

} // namespace

Error merge_directory_layers(
    const std::vector<ViewLayerSnapshot> &layers_bottom_to_top,
    const OverlayMergeOptions &options, MergeDirectoryResult *out) {
    if (!out) {
        return Error::InvalidArgument;
    }
    out->entries.clear();
    out->filtered_other_count = 0;
    out->conflict_directory_wins_count = 0;
    out->shadowed_count = 0;

    CasePolicy effective_case = CasePolicy::Sensitive;
    const Error case_err = resolve_case_policy(
        options.case_policy, options.host_platform, &effective_case);
    if (case_err != Error::Ok) {
        return case_err;
    }

    std::unordered_map<std::string, ViewEntry> merged;

    for (const auto &layer : layers_bottom_to_top) {
        if (!options.enable_candidate_whiteout_opaque &&
            (layer.opaque || !layer.whiteouts.empty())) {
            return Error::Unsupported;
        }

        if (options.enable_candidate_whiteout_opaque && layer.opaque) {
            out->shadowed_count += merged.size();
            merged.clear();
        }

        if (options.enable_candidate_whiteout_opaque) {
            for (const auto &wh_name : layer.whiteouts) {
                if (!is_valid_entry_name(wh_name)) {
                    return Error::InvalidPath;
                }
                const std::string key = fold_entry_key(wh_name, effective_case);
                if (merged.erase(key) > 0) {
                    ++out->shadowed_count;
                }
            }
        }

        for (const auto &entry : layer.entries) {
            if (!is_valid_entry_name(entry.name)) {
                return Error::InvalidPath;
            }
            if (entry.is_whiteout) {
                if (!options.enable_candidate_whiteout_opaque) {
                    return Error::Unsupported;
                }
                const std::string key =
                    fold_entry_key(entry.name, effective_case);
                if (merged.erase(key) > 0) {
                    ++out->shadowed_count;
                }
                continue;
            }
            if (options.filter_other_kinds &&
                entry.kind == ViewEntryKind::Other) {
                ++out->filtered_other_count;
                continue;
            }

            const std::string key = fold_entry_key(entry.name, effective_case);
            auto it = merged.find(key);
            if (it == merged.end()) {
                merged.emplace(key, entry);
                continue;
            }

            const ViewEntryKind existing_kind = it->second.kind;
            const ViewEntryKind incoming_kind = entry.kind;
            if (existing_kind == ViewEntryKind::Directory &&
                incoming_kind != ViewEntryKind::Directory) {
                // Directory-wins rule (U-03 / V-OVL-002): lower directory stays.
                ++out->conflict_directory_wins_count;
                continue;
            }
            if (existing_kind != ViewEntryKind::Directory &&
                incoming_kind == ViewEntryKind::Directory) {
                ++out->conflict_directory_wins_count;
                it->second = entry;
                continue;
            }

            ++out->shadowed_count;
            it->second = entry;
        }
    }

    out->entries.reserve(merged.size());
    for (auto &kv : merged) {
        out->entries.push_back(std::move(kv.second));
    }
    std::sort(out->entries.begin(), out->entries.end(),
              [](const ViewEntry &a, const ViewEntry &b) {
                  return compare_unsigned_bytes(a.name, b.name);
              });
    return Error::Ok;
}

Error validate_readonly_view_write(bool is_readonly_view) {
    return is_readonly_view ? Error::Unsupported : Error::Ok;
}

Error read_view_entry_bytes(const ViewEntry &entry, std::uint64_t offset,
                            std::size_t length,
                            std::vector<std::uint8_t> *out_bytes) {
    if (!out_bytes) {
        return Error::InvalidArgument;
    }
    out_bytes->clear();
    if (entry.kind != ViewEntryKind::File) {
        return Error::Unsupported;
    }
    if (length == 0 || offset >= entry.size) {
        return Error::Ok;
    }

    const std::uint64_t remaining = entry.size - offset;
    const std::size_t to_read = static_cast<std::size_t>(
        (std::min)(static_cast<std::uint64_t>(length), remaining));
    out_bytes->assign(to_read, 0u);

    if (entry.has_data && offset < entry.data.size()) {
        const std::size_t data_avail = static_cast<std::size_t>(
            (std::min)(static_cast<std::uint64_t>(to_read),
                       static_cast<std::uint64_t>(entry.data.size()) - offset));
        std::copy_n(entry.data.data() + static_cast<std::size_t>(offset),
                    data_avail, out_bytes->data());
    }
    return Error::Ok;
}

Error read_view_entry_symlink(const ViewEntry &entry,
                              std::string *out_target) {
    if (!out_target) {
        return Error::InvalidArgument;
    }
    if (entry.kind != ViewEntryKind::Symlink) {
        return Error::InvalidArgument;
    }
    if (entry.link_target.empty()) {
        return Error::Corrupt;
    }
    *out_target = entry.link_target;
    return Error::Ok;
}

DiagnosticError make_diagnostic_error(Error code, std::int64_t platform_code,
                                      const char *message) {
    DiagnosticError diag;
    diag.code = code;
    diag.platform_code = platform_code;
    if (message) {
        diag.message = message;
    }
    return diag;
}

DiagnosticError make_win32_diagnostic_error(std::uint32_t win32_err,
                                            const char *message) {
    return make_diagnostic_error(map_win32_error(win32_err),
                                 static_cast<std::int64_t>(win32_err),
                                 message);
}

DiagnosticError make_posix_diagnostic_error(int posix_errno,
                                            const char *message) {
    return make_diagnostic_error(map_posix_errno(posix_errno),
                                 static_cast<std::int64_t>(posix_errno),
                                 message);
}

} // namespace plyfs
