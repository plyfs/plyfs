#include "view_mutation_plan.h"
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <algorithm>
#include <climits>
#include <map>
#include <set>
#include <utility>

namespace gitfs {
namespace {
bool known_mode(std::string_view mode) {
    return mode == "100644" || mode == "100755" || mode == "120000" ||
           mode == "160000" || mode == "040000";
}
bool hex_oid(std::string_view oid) {
    return (oid.size() == 40 || oid.size() == 64) &&
        std::all_of(oid.begin(), oid.end(), [](unsigned char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                   (c >= 'A' && c <= 'F');
        });
}
StageSnapshotResult parse_error(size_t record) {
    return {MutationPlanError::MalformedSnapshot,
            "无效stage-z记录：" + std::to_string(record), {}};
}
MutationPlanResult failure(MutationPlanError error, const char *detail) {
    return {error, detail, {}};
}
bool to_wide(std::string_view raw, std::wstring &wide) {
    if (raw.empty() || raw.size() > INT_MAX) return false;
    const int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        raw.data(), static_cast<int>(raw.size()), nullptr, 0);
    if (!length) return false;
    wide.resize(length);
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        raw.data(), static_cast<int>(raw.size()), wide.data(), length) == length;
}
bool to_utf8(const std::wstring &wide, std::string &raw) {
    if (wide.empty() || wide.size() > INT_MAX) return false;
    const int length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (!length) return false;
    raw.resize(length);
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        wide.data(), static_cast<int>(wide.size()), raw.data(), length, nullptr, nullptr) == length;
}
int ordinal(const std::wstring &a, const std::wstring &b) {
    return CompareStringOrdinal(a.data(), static_cast<int>(a.size()),
        b.data(), static_cast<int>(b.size()), TRUE);
}
bool same_name(const std::wstring &a, const std::wstring &b) {
    return ordinal(a, b) == CSTR_EQUAL;
}
bool device_name(const std::wstring &component) {
    const auto stem = component.substr(0, component.find(L'.'));
    for (const auto *name : {L"CON", L"PRN", L"AUX", L"NUL", L"CONIN$", L"CONOUT$"})
        if (same_name(stem, name)) return true;
    if (stem.size() == 4 && (same_name(stem.substr(0, 3), L"COM") ||
                            same_name(stem.substr(0, 3), L"LPT"))) {
        const auto digit = stem.back();
        return (digit >= L'1' && digit <= L'9') || digit == L'\u00b9' ||
               digit == L'\u00b2' || digit == L'\u00b3';
    }
    return false;
}
bool valid_windows_path(const std::wstring &path) {
    if (path.empty() || path.size() > INT_MAX) return false;
    size_t begin = 0;
    while (begin < path.size()) {
        const auto end = path.find(L'/', begin);
        const auto component = path.substr(begin, end == std::wstring::npos ? end : end - begin);
        if (component.empty() || component == L"." || component == L".." ||
            component.back() == L'.' || component.back() == L' ' || device_name(component)) return false;
        for (wchar_t c : component)
            if (c < 32 || std::wstring_view(L"\\:*?\"<>|").find(c) != std::wstring_view::npos) return false;
        if (end == std::wstring::npos) return true;
        begin = end + 1;
    }
    return false; // 不接受末尾分隔符，也不折叠空组件。
}
bool normalize_event_path(const std::wstring &input, std::wstring &wide, std::string &raw) {
    wide = input;
    std::replace(wide.begin(), wide.end(), L'\\', L'/');
    return valid_windows_path(wide) && to_utf8(wide, raw);
}
bool below_or_equal(const std::wstring &path, const std::wstring &root) {
    return path.size() >= root.size() &&
        (path.size() == root.size() || path[root.size()] == L'/') &&
        same_name(path.substr(0, root.size()), root);
}
bool control_path(const std::wstring &path, const std::vector<std::wstring> &controls) {
    size_t begin = 0;
    while (begin < path.size()) {
        const auto end = path.find(L'/', begin);
        if (same_name(path.substr(begin, end == std::wstring::npos ? end : end - begin), L".git")) return true;
        if (end == std::wstring::npos) break;
        begin = end + 1;
    }
    return std::any_of(controls.begin(), controls.end(), [&](const auto &root) {
        return below_or_equal(path, root);
    });
}
struct CaseLess {
    bool operator()(const std::wstring &a, const std::wstring &b) const {
        return ordinal(a, b) == CSTR_LESS_THAN;
    }
};
struct ByteLess {
    bool operator()(const std::string &a, const std::string &b) const {
        return std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end(),
            [](unsigned char x, unsigned char y) { return x < y; });
    }
};
struct Prefix {
    std::wstring spelling;
    bool file = false;
};
using Prefixes = std::map<std::wstring, Prefix, CaseLess>;
// 同时检查目录前缀；Dir/a和dir/b也不能被当成一个无歧义的Windows目录。
bool insert_prefixes(const std::wstring &path, Prefixes &prefixes) {
    size_t end = 0;
    while (true) {
        end = path.find(L'/', end);
        const bool file = end == std::wstring::npos;
        const auto prefix = path.substr(0, end);
        auto [it, inserted] = prefixes.emplace(prefix, Prefix{prefix, file});
        if (!inserted && (it->second.spelling != prefix || it->second.file || file)) return false;
        if (file) return true;
        ++end;
    }
}
MutationPlanError event_conflict(const std::wstring &path, ViewMutationScope scope,
                                 const Prefixes &prefixes) {
    size_t end = 0;
    while (true) {
        end = path.find(L'/', end);
        const auto prefix = path.substr(0, end);
        const auto found = prefixes.find(prefix);
        if (found != prefixes.end()) {
            if (found->second.spelling != prefix) return MutationPlanError::PathAlias;
            // index是旧状态；不把文件/目录替换历史猜成无候选成功。
            const bool final = end == std::wstring::npos;
            if ((found->second.file && !final) || (final && found->second.file &&
                scope == ViewMutationScope::Subtree) || (final && !found->second.file &&
                scope == ViewMutationScope::Path))
                return MutationPlanError::UnplannableMutation;
        }
        if (end == std::wstring::npos) return MutationPlanError::None;
        ++end;
    }
}
bool valid_scope(ViewMutationScope scope) {
    return scope == ViewMutationScope::Path || scope == ViewMutationScope::Subtree;
}
struct Endpoint {
    std::wstring wide;
    std::string raw;
    ViewMutationScope scope;
};
} // namespace

StageSnapshotResult parse_stage_z(std::string_view bytes) {
    StageSnapshotResult result;
    std::set<std::pair<std::string, unsigned>> seen;
    size_t offset = 0, oid_length = 0;
    while (offset < bytes.size()) {
        const auto record_number = result.entries.size();
        const auto end = bytes.find('\0', offset);
        if (end == std::string_view::npos) return parse_error(record_number);
        const auto record = bytes.substr(offset, end - offset);
        const auto tab = record.find('\t');
        if (tab == std::string_view::npos || tab + 1 == record.size()) return parse_error(record_number);
        const auto header = record.substr(0, tab);
        const auto first_space = header.find(' ');
        if (first_space != 6) return parse_error(record_number);
        const auto second_space = header.find(' ', first_space + 1);
        if (second_space == std::string_view::npos || second_space + 2 != header.size()) return parse_error(record_number);
        const auto mode = header.substr(0, first_space);
        const auto oid = header.substr(first_space + 1, second_space - first_space - 1);
        const char stage = header.back();
        if (!known_mode(mode) || !hex_oid(oid) || stage < '0' || stage > '3' ||
            (oid_length && oid_length != oid.size())) return parse_error(record_number);
        oid_length = oid.size();
        StageEntry entry{std::string(mode), std::string(oid), static_cast<unsigned>(stage - '0'), std::string(record.substr(tab + 1))};
        if (!seen.emplace(entry.path, entry.stage).second) return parse_error(record_number);
        result.entries.push_back(std::move(entry));
        offset = end + 1;
    }
    return result;
}

MutationPlanResult plan_view_mutations(const MutationPlanBinding &binding,
                                      std::string_view stage_z,
                                      const std::vector<ViewMutation> &events) {
    const auto parsed = parse_stage_z(stage_z);
    if (!parsed) return {parsed.error, parsed.detail, {}};
    std::vector<std::wstring> controls;
    for (const auto &input : binding.control_paths) {
        std::wstring wide;
        std::string raw;
        if (!normalize_event_path(input, wide, raw)) return failure(MutationPlanError::InvalidBinding, "无效控制路径绑定");
        controls.push_back(std::move(wide));
    }

    Prefixes prefixes;
    std::vector<bool> internal;
    for (const auto &entry : parsed.entries) {
        if (entry.stage != 0 || (entry.mode != "100644" && entry.mode != "100755" && entry.mode != "120000"))
            return failure(MutationPlanError::UnplannableSnapshot, "首期不规划冲突stage、gitlink或sparse-directory");
        std::wstring wide;
        if (!to_wide(entry.path, wide) || !valid_windows_path(wide))
            return failure(MutationPlanError::UnplannableSnapshot, "跟踪路径无法无歧义表示为Windows路径");
        if (!insert_prefixes(wide, prefixes))
            return failure(MutationPlanError::PathAlias, "跟踪路径或目录前缀存在别名或文件目录冲突");
        internal.push_back(control_path(wide, controls));
    }

    std::vector<Endpoint> endpoints;
    for (const auto &event : events) {
        const bool rename = event.kind == ViewMutationKind::Renamed;
        if ((!rename && event.kind != ViewMutationKind::Changed && event.kind != ViewMutationKind::Deleted) ||
            !valid_scope(event.scope) || (rename && !valid_scope(event.destination_scope)) ||
            (!rename && !event.destination_path.empty()))
            return failure(MutationPlanError::InvalidMutation, "无效完成事件类型、范围或目标");
        Endpoint source{{}, {}, event.scope}, destination{{}, {}, event.destination_scope};
        if (!normalize_event_path(event.relative_path, source.wide, source.raw) ||
            (rename && !normalize_event_path(event.destination_path, destination.wide, destination.raw)))
            return failure(MutationPlanError::InvalidMutation, "完成事件路径无效");
        const bool source_control = control_path(source.wide, controls);
        const bool destination_control = rename && control_path(destination.wide, controls);
        if (rename && source_control != destination_control)
            return failure(MutationPlanError::ControlBoundary, "改名跨越控制路径边界");
        if (source_control) continue;
        for (const auto *endpoint : {&source, &destination}) {
            if (endpoint == &destination && !rename) break;
            const auto error = event_conflict(endpoint->wide, endpoint->scope, prefixes);
            if (error != MutationPlanError::None)
                return failure(error, "事件与跟踪路径的拼写或文件目录形态冲突");
        }
        endpoints.push_back(std::move(source));
        if (rename) endpoints.push_back(std::move(destination));
    }

    // 验证全部输入后才收集候选；失败结果不携带任何可应用路径。
    std::set<std::string, ByteLess> candidates;
    for (const auto &endpoint : endpoints) {
        for (size_t i = 0; i < parsed.entries.size(); ++i) {
            if (internal[i]) continue;
            const auto &path = parsed.entries[i].path;
            const bool match = endpoint.scope == ViewMutationScope::Path ? path == endpoint.raw :
                path.size() > endpoint.raw.size() && path.compare(0, endpoint.raw.size(), endpoint.raw) == 0 &&
                path[endpoint.raw.size()] == '/';
            if (match) candidates.insert(path);
        }
    }
    return {MutationPlanError::None, {}, {candidates.begin(), candidates.end()}};
}

} // namespace gitfs
