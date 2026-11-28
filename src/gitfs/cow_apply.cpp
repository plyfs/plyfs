// SL-4.17：检查每项应用结果；失败不销毁未消费材料，也不进入恢复后段。
#include "cow_apply.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <filesystem>
#include <utility>

namespace gitfs {
namespace {
namespace fs = std::filesystem;
using Section = RestoreApplySection;
using Operation = RestoreApplyOperation;

#ifdef FASTGIT_COW_APPLY_TESTING
struct Fault {
    Section section; Operation operation; std::wstring path;
    uint32_t error; uint64_t after_moved_files;
};
Fault fault{Section::Validate, Operation::None, {}, 0, 0};
#endif

std::string utf8(const std::wstring &s) {
    if (s.empty()) return {};
    const auto n = WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    std::string bytes(n, '\0');
    if (n) WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), bytes.data(), n, nullptr, nullptr);
    return bytes;
}
bool same_path(const fs::path &a, const fs::path &b) {
    return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_EQUAL;
}
bool within(const fs::path &child, const fs::path &parent) {
    const auto a = child.native(), b = parent.native();
    return same_path(child, parent) || (a.size() > b.size() &&
        CompareStringOrdinal(a.data(), static_cast<int>(b.size()), b.c_str(), -1, TRUE) == CSTR_EQUAL &&
        (b.back() == L'\\' || a[b.size()] == L'\\'));
}
bool same_file(const BY_HANDLE_FILE_INFORMATION &a, const BY_HANDLE_FILE_INFORMATION &b) {
    return a.dwVolumeSerialNumber == b.dwVolumeSerialNumber &&
        a.nFileIndexHigh == b.nFileIndexHigh && a.nFileIndexLow == b.nFileIndexLow;
}
bool absent(DWORD code) { return code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND; }
const char *section_name(Section v) {
    switch (v) { case Section::Cow: return "cow"; case Section::DeletedRecords: return "meta/deleted"; default: return "validate"; }
}
const char *operation_name(Operation v) {
    switch (v) {
    case Operation::Inspect: return "inspect";
    case Operation::EnumerateBegin: return "FindFirstFileW";
    case Operation::EnumerateNext: return "FindNextFileW";
    case Operation::MakeDirectory: return "CreateDirectoryW";
    case Operation::TransferFile: return "MoveFileExW";
    case Operation::DeleteTarget: return "DeleteFileW(target)";
    case Operation::ConsumeWhiteout: return "DeleteFileW(whiteout)";
    case Operation::EraseDirectory: return "RemoveDirectoryW";
    default: return "none";
    }
}
struct Info { bool exists = false; BY_HANDLE_FILE_INFORMATION file{}; fs::path physical; };
struct Search {
    HANDLE handle = INVALID_HANDLE_VALUE;
    ~Search() { if (handle != INVALID_HANDLE_VALUE) FindClose(handle); }
};
struct Apply {
    RestoreApplyResult result;
    fs::path data_root, worktree, git_control;
    fs::path data_physical, repo_physical, git_physical;

    bool fail(Section section, Operation op, DWORD error, const fs::path &source, const fs::path &target = {}) {
        result.section = section; result.operation = op; result.error = error;
        result.source = source.native(); result.target = target.native();
        result.failure_path = (op == Operation::DeleteTarget || op == Operation::MakeDirectory ? target : source).native();
        return false;
    }
    bool failed_pair(const fs::path &source, const fs::path &target) {
        if (result.target.empty()) { result.source = source.native(); result.target = target.native(); }
        return false;
    }
    DWORD injected(Section section, Operation op, const fs::path &path) const {
#ifdef FASTGIT_COW_APPLY_TESTING
        if (fault.error && fault.section == section && fault.operation == op &&
            same_path(path, fs::path(fault.path)) && result.files_moved >= fault.after_moved_files) return fault.error;
#endif
        return 0;
    }
    bool normalize(const std::wstring &text, fs::path &path) {
        path = fs::path(text).lexically_normal().make_preferred();
        while (path != path.root_path() && path.filename().empty()) path = path.parent_path();
        if (text.find(L'\0') != std::wstring::npos || !path.is_absolute())
            return fail(Section::Validate, Operation::Inspect, ERROR_INVALID_NAME, path);
        return true;
    }
    // 逐组件读取本体；拒绝reparse及Win32会折叠的尾点 / 尾空格，不越过其边界。
    bool inspect(Section section, const fs::path &path, bool missing_ok, Info &leaf) {
        fs::path part = path.root_path();
        bool missing = false;
        auto query = [&](const fs::path &p, bool directory) {
            HANDLE h = CreateFileW(p.c_str(), FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (h == INVALID_HANDLE_VALUE) {
                const auto code = GetLastError();
                if (missing_ok && absent(code) && !leaf.physical.empty()) {
                    leaf.exists = false; leaf.physical /= p.filename(); missing = true;
                    return true;
                }
                return fail(section, Operation::Inspect, code, p);
            }
            BY_HANDLE_FILE_INFORMATION info{};
            bool ok = GetFileInformationByHandle(h, &info) != FALSE;
            auto code = ok ? ERROR_SUCCESS : GetLastError();
            std::wstring physical;
            if (ok && !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                const auto size = GetFinalPathNameByHandleW(h, nullptr, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
                if (!size) { ok = false; code = GetLastError(); }
                else {
                    physical.resize(size);
                    const auto used = GetFinalPathNameByHandleW(h, physical.data(), size, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
                    if (!used) { ok = false; code = GetLastError(); }
                    else if (used >= size) { ok = false; code = ERROR_INSUFFICIENT_BUFFER; }
                    else physical.resize(used);
                }
            }
            CloseHandle(h);
            if (!ok) return fail(section, Operation::Inspect, code, p);
            if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
                return fail(section, Operation::Inspect, ERROR_NOT_SUPPORTED, p);
            if (directory && !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
                return fail(section, Operation::Inspect, ERROR_DIRECTORY, p);
            leaf = {true, info, fs::path(physical)};
            return true;
        };
        if (!query(part, true) || !leaf.exists) return result.complete();
        for (const auto &name : path.relative_path()) {
            const auto text = name.native();
            if (text.empty() || text == L"." || text == L".." || text.back() == L'.' || text.back() == L' ' || text.find(L':') != std::wstring::npos)
                return fail(section, Operation::Inspect, ERROR_INVALID_NAME, path);
            part /= name;
            if (missing) { leaf.physical /= name; continue; }
            if (!query(part, !same_path(part, path))) return false;
        }
        return true;
    }
    bool directory(Section section, const fs::path &path, bool optional, Info &info) {
        if (!inspect(section, path, optional, info)) return false;
        if (info.exists && !(info.file.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
            return fail(section, Operation::Inspect, ERROR_DIRECTORY, path);
        return true;
    }
    bool mapped_target(Section section, const fs::path &source, const fs::path &target) {
        Info info;
        if (!inspect(section, target, true, info)) return failed_pair(source, target);
        // HANDLE的规范路径统一8.3等目录别名；缺席叶子从最近既有父目录拼接。
        if (!within(info.physical, repo_physical) || within(info.physical, data_physical) ||
            within(data_physical, info.physical) || within(info.physical, git_physical))
            return fail(section, Operation::Inspect, ERROR_INVALID_PARAMETER, source, target);
        return true;
    }
    bool delete_target(Section section, const fs::path &source, const fs::path &target) {
        Info info;
        if (!mapped_target(section, source, target) || !inspect(section, target, true, info)) return failed_pair(source, target);
        if (!info.exists) return true;
        if (info.file.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            return fail(section, Operation::DeleteTarget, ERROR_DIRECTORY, source, target);
        auto code = injected(section, Operation::DeleteTarget, target);
        if (!code && !DeleteFileW(target.c_str())) code = GetLastError();
        if (code) return fail(section, Operation::DeleteTarget, code, source, target);
        ++result.targets_deleted;
        return true;
    }
    bool apply_entry(Section section, const fs::path &source, const fs::path &target_dir, const std::wstring &name) {
        const bool whiteout = section == Section::Cow && name.size() > 3 && name.compare(name.size()-3, 3, L".wh") == 0;
        const fs::path target = target_dir / (whiteout ? name.substr(0, name.size()-3) : name);
        Info source_info;
        if (!inspect(section, source, false, source_info)) return failed_pair(source, target);
        const bool directory_entry = (source_info.file.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (!mapped_target(section, source, target)) return false;
        if (whiteout) {
            if (directory_entry) return fail(section, Operation::ConsumeWhiteout, ERROR_DIRECTORY, source, target);
            if (!delete_target(section, source, target)) return false;
            auto code = injected(section, Operation::ConsumeWhiteout, source);
            if (!code && !DeleteFileW(source.c_str())) code = GetLastError();
            if (code) return fail(section, Operation::ConsumeWhiteout, code, source, target);
            ++result.whiteouts_consumed;
            return true;
        }
        if (directory_entry) {
            if (section == Section::Cow) {
                Info target_info;
                if (!directory(section, target, true, target_info)) return failed_pair(source, target);
                if (!target_info.exists) {
                    auto code = injected(section, Operation::MakeDirectory, target);
                    if (!code && !CreateDirectoryW(target.c_str(), nullptr)) code = GetLastError();
                    if (code) return fail(section, Operation::MakeDirectory, code, source, target);
                    ++result.directories_created;
                }
            }
            if (!walk(section, source, target, false)) return false;
            if (section == Section::Cow) {
                auto code = injected(section, Operation::EraseDirectory, source);
                if (!code && !RemoveDirectoryW(source.c_str())) code = GetLastError();
                if (code) return fail(section, Operation::EraseDirectory, code, source, target);
                ++result.directories_removed;
            }
            return true;
        }
        if (section == Section::DeletedRecords) {
            if (!delete_target(section, source, target)) return false;
            ++result.deletion_records_applied; // 记录文件不提前删除，最终由成功收尾回收。
            return true;
        }
        Info target_info;
        if (!inspect(section, target, true, target_info)) return failed_pair(source, target);
        if (target_info.exists && same_file(source_info.file, target_info.file))
            return fail(section, Operation::TransferFile, ERROR_INVALID_PARAMETER, source, target);
        auto code = injected(section, Operation::TransferFile, source);
        if (!code && !MoveFileExW(source.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) code = GetLastError();
        if (code) return fail(section, Operation::TransferFile, code, source, target);
        ++result.files_moved;
        return true;
    }
    bool walk(Section section, const fs::path &source, const fs::path &target, bool optional) {
        Info info;
        if (!directory(section, source, optional, info)) return failed_pair(source, target);
        if (!info.exists) return true;
        WIN32_FIND_DATAW entry{};
        Search search;
        auto code = injected(section, Operation::EnumerateBegin, source);
        if (!code) {
            search.handle = FindFirstFileW((source / L"*").c_str(), &entry);
            if (search.handle == INVALID_HANDLE_VALUE) code = GetLastError();
        }
        if (code) {
            if (code == ERROR_FILE_NOT_FOUND) return true; // 已确认既有目录的空枚举。
            return fail(section, Operation::EnumerateBegin, code, source, target);
        }
        while (true) {
            if (wcscmp(entry.cFileName, L".") && wcscmp(entry.cFileName, L"..") &&
                !apply_entry(section, source / entry.cFileName, target, entry.cFileName)) return false;
            code = injected(section, Operation::EnumerateNext, source);
            if (!code && !FindNextFileW(search.handle, &entry)) code = GetLastError();
            if (code == ERROR_NO_MORE_FILES) return true;
            if (code) return fail(section, Operation::EnumerateNext, code, source, target);
        }
    }
    bool run(const std::wstring &data, const std::wstring &repo) {
        if (!normalize(data, data_root) || !normalize(repo, worktree)) return false;
        git_control = worktree / L".git";
        Info data_info, repo_info, git_info;
        if (!directory(Section::Validate, data_root, false, data_info) ||
            !directory(Section::Validate, worktree, false, repo_info) ||
            !inspect(Section::Validate, git_control, true, git_info)) return false;
        data_physical = data_info.physical; repo_physical = repo_info.physical; git_physical = git_info.physical;
        if (within(repo_physical, data_physical) || same_file(data_info.file, repo_info.file))
            return fail(Section::Validate, Operation::Inspect, ERROR_INVALID_PARAMETER, data_root, worktree);
        return walk(Section::Cow, data_root/L"cow", worktree, true) &&
            walk(Section::DeletedRecords, data_root/L"meta"/L"deleted", worktree, true);
    }
};
} // namespace

int materialize_restore_files(const std::wstring &data_root, const std::wstring &worktree,
    const std::function<int()> &finalizer, RestoreApplyResult *out, std::string *err) {
    if (err) err->clear();
    Apply apply;
    const bool complete = finalizer ? apply.run(data_root, worktree) :
        apply.fail(Section::Validate, Operation::Inspect, ERROR_INVALID_PARAMETER, fs::path(data_root), fs::path(worktree));
    if (out) *out = apply.result;
    if (!complete) {
        const auto &r = apply.result;
        if (err) *err = "恢复文件应用失败，保留未完成材料及数据根；已应用部分不回滚: " +
            std::string(section_name(r.section)) + "/" + operation_name(r.operation) + " (" + std::to_string(r.error) +
            ") source=" + utf8(r.source) + " target=" + utf8(r.target) + " path=" + utf8(r.failure_path) + " moved=" + std::to_string(r.files_moved) +
            " deleted=" + std::to_string(r.targets_deleted) + " whiteouts=" + std::to_string(r.whiteouts_consumed) +
            " records=" + std::to_string(r.deletion_records_applied) + " created_dirs=" + std::to_string(r.directories_created) +
            " removed_dirs=" + std::to_string(r.directories_removed);
        return -1;
    }
    return finalizer(); // 唯一成功门；stop原有后段仅从这里进入，结果原样回传。
}
#ifdef FASTGIT_COW_APPLY_TESTING
void cow_apply_test_fault(Section section, Operation operation, const std::wstring &path, uint32_t error, uint64_t after_moved_files) {
    fs::path normalized = fs::path(path).lexically_normal().make_preferred();
    fault = {section, operation, normalized.native(), error, after_moved_files};
}
void cow_apply_test_clear_fault() { fault = {Section::Validate, Operation::None, {}, 0, 0}; }
#endif
} // namespace gitfs
