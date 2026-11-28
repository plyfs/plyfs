// SL-4.17：只在全新自有夹具运行文件应用器；不调用Git、挂载或完整stop。
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>
#include "gitfs/cow_apply.h"
#include <cstring>
#include <filesystem>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
using Section = gitfs::RestoreApplySection;
using Op = gitfs::RestoreApplyOperation;
static int checks = 0, cases = 0;
static void check(bool ok, const std::string &label) {
    std::cout << (ok ? "PASS: " : "FAIL: ") << label << std::endl;
    if (!ok) throw std::runtime_error(label);
    ++checks;
}
static std::string utf8(const std::wstring &s) {
    const auto n = WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    std::string b(n, '\0');
    if (n) WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), b.data(), n, nullptr, nullptr);
    return b;
}
struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    ~Handle() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
static void put(const fs::path &p, const std::string &bytes) {
    fs::create_directories(p.parent_path());
    Handle h{CreateFileW(p.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
    check(h.value != INVALID_HANDLE_VALUE, "独占创建 " + utf8(p.filename().native()));
    DWORD written = 0;
    check(WriteFile(h.value, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) && written == bytes.size(), "写入自有样本");
}
static std::string get(const fs::path &p) {
    Handle h{CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
    if (h.value == INVALID_HANDLE_VALUE) throw std::runtime_error("读取自有样本失败");
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(h.value, &size) || size.QuadPart > 65536) throw std::runtime_error("样本大小异常");
    std::string bytes(static_cast<size_t>(size.QuadPart), '\0'); DWORD got = 0;
    if (!ReadFile(h.value, bytes.data(), static_cast<DWORD>(bytes.size()), &got, nullptr) || got != bytes.size()) throw std::runtime_error("读取样本失败");
    return bytes;
}
static std::string identity(const fs::path &p) {
    Handle h{CreateFileW(p.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    BY_HANDLE_FILE_INFORMATION info{};
    if (h.value == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(h.value, &info)) throw std::runtime_error("读取文件身份失败");
    return std::to_string(info.dwVolumeSerialNumber) + ":" + std::to_string(info.nFileIndexHigh) + ":" + std::to_string(info.nFileIndexLow);
}
static bool present(const fs::path &p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }
static void snapshot_walk(const fs::path &p, const fs::path &base, std::string &out) {
    const auto attr = GetFileAttributesW(p.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) throw std::runtime_error("快照属性读取失败");
    out += utf8(p.lexically_relative(base).native()) + "|" + std::to_string(attr) + "|" + identity(p);
    if (attr & FILE_ATTRIBUTE_REPARSE_POINT) { out += "|REPARSE_NOT_FOLLOWED\n"; return; }
    if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        static const char hex[] = "0123456789abcdef";
        out += "|";
        for (const unsigned char c : get(p)) { out += hex[c >> 4]; out += hex[c & 15]; }
        out += "\n"; return;
    }
    out += "\n";
    WIN32_FIND_DATAW e{}; HANDLE h = FindFirstFileW((p / L"*").c_str(), &e);
    if (h == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_FILE_NOT_FOUND) return;
        throw std::runtime_error("快照枚举失败");
    }
    do {
        if (wcscmp(e.cFileName, L".") && wcscmp(e.cFileName, L"..")) snapshot_walk(p / e.cFileName, base, out);
    } while (FindNextFileW(h, &e));
    const auto code = GetLastError(); FindClose(h);
    if (code != ERROR_NO_MORE_FILES) throw std::runtime_error("快照枚举结束错误");
}
struct Case {
    std::string name; fs::path base, data, repo, sentinel;
    gitfs::RestoreApplyResult result; std::string error; int calls = 0, rc = 0;
    Case(const fs::path &fixture, const char *label, bool w = false) : name(label), base(fixture / label), repo(base / L"worktree"), sentinel(base / L"finalized.txt") {
        std::cout << "CASE " << name << std::endl;
        check(!present(base), "新用例目录不存在");
        data = w ? repo / L".git" / L"fastgit" : base / L"data";
        fs::create_directories(data / L"meta"); fs::create_directories(repo);
        put(data / L"meta" / L"state.txt", "state");
        put(data / L".git" / L"keep.txt", "stored-git");
        put(data / L"repair.sh", "repair"); put(repo / L".git" / L"keep.txt", "project-git");
        gitfs::cow_apply_test_clear_fault();
    }
    fs::path cow(const wchar_t *p) const { return data / L"cow" / p; }
    fs::path deleted(const wchar_t *p) const { return data / L"meta" / L"deleted" / p; }
    void snapshot(const char *suffix) {
        std::string bytes; snapshot_walk(base, base, bytes);
        put(base.parent_path() / (name + suffix), bytes);
    }
    void run(const std::function<void()> &scene = {}, int final_rc = 0) {
        snapshot("-before.txt");
        rc = gitfs::materialize_restore_files(data.native(), repo.native(), [&] {
            ++calls;
            if (scene) scene();
            put(sentinel, "owned-finalizer");
            if (final_rc) error = "finalizer-owned-error";
            return final_rc;
        }, &result, &error);
        snapshot("-after.txt");
        put(base.parent_path() / (name + "-result.txt"), "rc=" + std::to_string(rc) + " calls=" + std::to_string(calls) +
            " section=" + std::to_string(static_cast<int>(result.section)) + " operation=" + std::to_string(static_cast<int>(result.operation)) +
            " error=" + std::to_string(result.error) + " moved=" + std::to_string(result.files_moved) + " deleted=" + std::to_string(result.targets_deleted) +
            " whiteouts=" + std::to_string(result.whiteouts_consumed) + " records=" + std::to_string(result.deletion_records_applied) +
            " created_dirs=" + std::to_string(result.directories_created) + " removed_dirs=" + std::to_string(result.directories_removed) +
            "\nsource=" + utf8(result.source) + "\ntarget=" + utf8(result.target) + "\nfailure_path=" + utf8(result.failure_path) + "\n" + error + "\n");
        check(get(data / L"meta" / L"state.txt") == "state" && get(data / L".git" / L"keep.txt") == "stored-git" &&
            get(data / L"repair.sh") == "repair" && get(repo / L".git" / L"keep.txt") == "project-git", "控制材料保持原字节");
        ++cases;
    }
    void failed(Section section, Op op, DWORD code) {
        check(rc == -1 && !result.complete(), "失败向调用者传播");
        check(result.section == section && result.operation == op && result.error == code, "保留首个操作及Win32错误");
        check(calls == 0 && !present(sentinel), "失败不进入实际成功门finalizer");
        check(!error.empty() && !result.source.empty() && !result.target.empty() && !result.failure_path.empty(), "错误包含双路径及实际失败位置");
    }
    void paths(const fs::path &source, const fs::path &target, const fs::path &failure) {
        auto same = [](const std::wstring &a, const fs::path &b) {
            const auto normalized = fs::path(b).lexically_normal().make_preferred().native();
            return CompareStringOrdinal(a.c_str(), -1, normalized.c_str(), -1, TRUE) == CSTR_EQUAL;
        };
        check(same(result.source, source) && same(result.target, target) && same(result.failure_path, failure), "首错源、目标和实际失败组件精确匹配");
    }
    void success() { check(rc == 0 && result.complete() && error.empty() && calls == 1 && get(sentinel) == "owned-finalizer", "应用成功后只收尾一次"); }
};
static Handle lock_delete(const fs::path &p) {
    Handle h{CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
    check(h.value != INVALID_HANDLE_VALUE, "持有真实目标拒绝删除共享句柄");
    // C++17保证返回值消除；只关闭本用例的锁，不清理任何文件。
    return Handle{h.value == INVALID_HANDLE_VALUE ? INVALID_HANDLE_VALUE : std::exchange(h.value, INVALID_HANDLE_VALUE)};
}
static void junction(const fs::path &link, const fs::path &target) {
    check(fs::create_directory(link), "独占建立自有junction载体");
    const auto substitute = L"\\??\\" + target.native();
    struct Header { DWORD tag; WORD length, reserved, sub_offset, sub_length, print_offset, print_length; };
    static_assert(sizeof(Header) == 16);
    const auto path_bytes = (substitute.size() + 2) * sizeof(wchar_t);
    Header head{IO_REPARSE_TAG_MOUNT_POINT, static_cast<WORD>(sizeof(Header) - 8 + path_bytes), 0, 0,
        static_cast<WORD>(substitute.size() * sizeof(wchar_t)), static_cast<WORD>((substitute.size() + 1) * sizeof(wchar_t)), 0};
    std::vector<unsigned char> bytes(sizeof(head) + path_bytes, 0);
    memcpy(bytes.data(), &head, sizeof(head)); memcpy(bytes.data() + sizeof(head), substitute.data(), substitute.size() * sizeof(wchar_t));
    Handle h{CreateFileW(link.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    DWORD returned = 0;
    check(h.value != INVALID_HANDLE_VALUE && DeviceIoControl(h.value, FSCTL_SET_REPARSE_POINT, bytes.data(), static_cast<DWORD>(bytes.size()), nullptr, 0, &returned, nullptr), "创建仅指向本用例目录的junction");
}
int wmain(int argc, wchar_t **argv) {
    try {
        check(argc == 2 || (argc == 3 && wcscmp(argv[2], L"remaining-only") == 0), "夹具与可选七项补验模式");
        const bool remaining_only = argc == 3;
        const fs::path fixture = fs::path(argv[1]).make_preferred();
        const wchar_t *fixture_name = remaining_only ? L"fixture-recheck" : L"fixture";
        check(fixture.is_absolute() && fixture == fs::current_path() / fixture_name && !present(fixture), "固定全新自有夹具门禁");
        std::cout << "MODE " << (remaining_only ? "remaining-only" : "full") << std::endl;
        check(fs::create_directory(fixture), "独占创建夹具；保留全部结果");
        // SL-4.18补验跳过首轮已通过的九项；保留默认完整模式供未来独立新夹具使用。
        if (!remaining_only) {
            {
                Case c(fixture, "move-target-lock"); put(c.cow(L"file"), "source"); put(c.repo / L"file", "old-target");
                const auto src_id = identity(c.cow(L"file")), dst_id = identity(c.repo / L"file");
                { Handle deletable{CreateFileW(c.cow(L"file").c_str(), DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr)};
                  check(deletable.value != INVALID_HANDLE_VALUE, "失败移动的源本来可删除，回归覆盖旧丢源路径"); }
                auto lock = lock_delete(c.repo / L"file"); c.run();
                check(c.result.error == ERROR_SHARING_VIOLATION || c.result.error == ERROR_ACCESS_DENIED, "实际移动返回共享或访问错误");
                c.failed(Section::Cow, Op::TransferFile, c.result.error); c.paths(c.cow(L"file"), c.repo / L"file", c.cow(L"file"));
                check(get(c.cow(L"file")) == "source" && get(c.repo / L"file") == "old-target" && identity(c.cow(L"file")) == src_id && identity(c.repo / L"file") == dst_id, "失败移动保留源和目标原身份及字节");
            }
            {
                Case c(fixture, "whiteout-victim-lock"); put(c.cow(L"file.wh"), "marker"); put(c.repo / L"file", "victim");
                const auto id = identity(c.cow(L"file.wh")); auto lock = lock_delete(c.repo / L"file"); c.run();
                c.failed(Section::Cow, Op::DeleteTarget, ERROR_SHARING_VIOLATION); c.paths(c.cow(L"file.wh"), c.repo / L"file", c.repo / L"file");
                check(get(c.cow(L"file.wh")) == "marker" && identity(c.cow(L"file.wh")) == id && get(c.repo / L"file") == "victim" && c.result.whiteouts_consumed == 0, "目标删除失败保留whiteout");
            }
            {
                Case c(fixture, "whiteout-marker-lock"); put(c.cow(L"file.wh"), "marker"); put(c.repo / L"file", "victim");
                const auto id = identity(c.cow(L"file.wh")); auto lock = lock_delete(c.cow(L"file.wh")); c.run();
                c.failed(Section::Cow, Op::ConsumeWhiteout, ERROR_SHARING_VIOLATION); c.paths(c.cow(L"file.wh"), c.repo / L"file", c.cow(L"file.wh"));
                check(!present(c.repo / L"file") && get(c.cow(L"file.wh")) == "marker" && identity(c.cow(L"file.wh")) == id && c.result.targets_deleted == 1 && c.result.whiteouts_consumed == 0, "标记消费失败保留标记和已删除计数");
            }
            {
                Case c(fixture, "target-directory-conflict"); put(c.cow(L"sub/file"), "source"); put(c.repo / L"sub", "ordinary-file"); c.run();
                c.failed(Section::Cow, Op::Inspect, ERROR_DIRECTORY); c.paths(c.cow(L"sub"), c.repo / L"sub", c.repo / L"sub");
                check(get(c.cow(L"sub/file")) == "source" && get(c.repo / L"sub") == "ordinary-file", "目录冲突不继续递归");
            }
            {
                Case c(fixture, "enumerate-next-partial"); put(c.cow(L"a"), "a"); put(c.cow(L"b"), "b");
                gitfs::cow_apply_test_fault(Section::Cow, Op::EnumerateNext, (c.data / L"cow").native(), ERROR_READ_FAULT, 1); c.run();
                c.failed(Section::Cow, Op::EnumerateNext, ERROR_READ_FAULT); c.paths(c.data / L"cow", c.repo, c.data / L"cow");
                check(c.result.files_moved == 1 && (present(c.repo / L"a") != present(c.repo / L"b")) &&
                    (present(c.cow(L"a")) != present(c.cow(L"b"))) && present(c.repo / L"a") == !present(c.cow(L"a")) &&
                    present(c.repo / L"b") == !present(c.cow(L"b")), "枚举中断保留一项成功和一项未应用，不依赖枚举顺序");
            }
            {
                Case c(fixture, "deleted-victim-lock-after-cow"); put(c.cow(L"moved"), "source"); put(c.deleted(L"victim"), "record"); put(c.repo / L"victim", "victim");
                auto lock = lock_delete(c.repo / L"victim"); c.run(); c.failed(Section::DeletedRecords, Op::DeleteTarget, ERROR_SHARING_VIOLATION); c.paths(c.deleted(L"victim"), c.repo / L"victim", c.repo / L"victim");
                check(c.result.files_moved == 1 && c.result.deletion_records_applied == 0 && get(c.repo / L"moved") == "source" && get(c.deleted(L"victim")) == "record" && get(c.repo / L"victim") == "victim", "删除记录失败保留记录及先前COW成果");
            }
            {
                Case c(fixture, "cow-enumeration-denied"); fs::create_directory(c.data / L"cow");
                gitfs::cow_apply_test_fault(Section::Cow, Op::EnumerateBegin, (c.data / L"cow").native(), ERROR_ACCESS_DENIED); c.run();
                c.failed(Section::Cow, Op::EnumerateBegin, ERROR_ACCESS_DENIED); c.paths(c.data / L"cow", c.repo, c.data / L"cow");
            }
            {
                Case c(fixture, "deleted-enumeration-after-cow"); put(c.cow(L"file"), "source"); fs::create_directory(c.data / L"meta" / L"deleted");
                gitfs::cow_apply_test_fault(Section::DeletedRecords, Op::EnumerateNext, (c.data / L"meta" / L"deleted").native(), ERROR_READ_FAULT); c.run();
                c.failed(Section::DeletedRecords, Op::EnumerateNext, ERROR_READ_FAULT); c.paths(c.data / L"meta" / L"deleted", c.repo, c.data / L"meta" / L"deleted");
                check(c.result.files_moved == 1 && get(c.repo / L"file") == "source", "删除记录枚举错误也阻断后段");
            }
            {
                Case c(fixture, "remove-directory-failure"); fs::create_directories(c.cow(L"empty"));
                gitfs::cow_apply_test_fault(Section::Cow, Op::EraseDirectory, c.cow(L"empty").native(), ERROR_ACCESS_DENIED); c.run();
                c.failed(Section::Cow, Op::EraseDirectory, ERROR_ACCESS_DENIED); c.paths(c.cow(L"empty"), c.repo / L"empty", c.cow(L"empty"));
                check(present(c.cow(L"empty")) && present(c.repo / L"empty") && c.result.directories_created == 1 && c.result.directories_removed == 0, "源目录移除错误保留双方和部分计数");
            }
        }
        {
            Case c(fixture, "success-mix"); put(c.cow(L"file"), std::string("new\0bytes", 9)); put(c.repo / L"file", "old");
            put(c.cow(L"nested/中文"), "nested"); fs::create_directory(c.cow(L"empty"));
            put(c.cow(L"victim.wh"), "marker"); put(c.repo / L"victim", "victim"); put(c.cow(L"absent.wh"), "marker");
            put(c.deleted(L"gone"), "record"); put(c.repo / L"gone", "gone"); put(c.deleted(L"absent"), "record");
            put(c.deleted(L"nested/gone"), "record"); put(c.repo / L"nested" / L"gone", "gone");
            c.run([&] {
                check(get(c.repo / L"file") == std::string("new\0bytes", 9) && get(c.repo / L"nested" / L"中文") == "nested" && present(c.repo / L"empty"), "finalizer看到覆盖、嵌套和空目录已完成");
                check(!present(c.repo / L"victim") && !present(c.repo / L"gone") && !present(c.repo / L"nested" / L"gone") && !present(c.cow(L"victim.wh")) && !present(c.cow(L"absent.wh")), "finalizer看到whiteout和删除已完成");
                check(get(c.deleted(L"gone")) == "record" && get(c.deleted(L"absent")) == "record" && get(c.deleted(L"nested/gone")) == "record", "删除记录保留到后段");
            }); c.success();
            check(c.result.files_moved == 2 && c.result.targets_deleted == 3 && c.result.whiteouts_consumed == 2 && c.result.deletion_records_applied == 3 && c.result.directories_created == 1 && c.result.directories_removed == 2, "成功应用各项计数准确");
        }
        { Case c(fixture, "optional-missing"); c.run(); c.success(); }
        {
            Case c(fixture, "empty-finalizer-failure"); fs::create_directory(c.data / L"cow"); fs::create_directory(c.data / L"meta" / L"deleted"); c.run({}, -37);
            check(c.result.complete() && c.rc == -37 && c.error == "finalizer-owned-error" && c.calls == 1 && present(c.sentinel), "应用成功与后段失败区分，原结果回传且不重试");
        }
        { Case c(fixture, "w-layout-success", true); put(c.cow(L"file"), "source"); c.run(); c.success(); check(get(c.repo / L"file") == "source", "W布局允许数据根位于工作树内部"); }
        {
            Case c(fixture, "w-protected-control", true); put(c.cow(L".git.wh"), "marker"); c.run(); c.failed(Section::Cow, Op::Inspect, ERROR_INVALID_PARAMETER); c.paths(c.cow(L".git.wh"), c.repo / L".git", c.cow(L".git.wh"));
            check(get(c.cow(L".git.wh")) == "marker", "拒绝映射覆盖项目控制目录及数据根祖先");
        }
        {
            Case c(fixture, "hardlink-alias"); put(c.cow(L"file"), "same-file");
            check(CreateHardLinkW((c.repo / L"file").c_str(), c.cow(L"file").c_str(), nullptr), "建立仅在自有夹具内的硬链接");
            const auto id = identity(c.cow(L"file")); check(identity(c.repo / L"file") == id, "源目标确为同一文件"); c.run();
            c.failed(Section::Cow, Op::TransferFile, ERROR_INVALID_PARAMETER); c.paths(c.cow(L"file"), c.repo / L"file", c.cow(L"file"));
            check(get(c.cow(L"file")) == "same-file" && get(c.repo / L"file") == "same-file" && identity(c.cow(L"file")) == id && identity(c.repo / L"file") == id, "拒绝同实体移动并保留双方");
        }
        {
            Case c(fixture, "reparse-target"); put(c.cow(L"folder/file"), "source"); put(c.base / L"outside" / L"file", "outside");
            junction(c.repo / L"folder", c.base / L"outside"); c.run(); c.failed(Section::Cow, Op::Inspect, ERROR_NOT_SUPPORTED); c.paths(c.cow(L"folder"), c.repo / L"folder", c.repo / L"folder");
            check(get(c.cow(L"folder/file")) == "source" && get(c.base / L"outside" / L"file") == "outside", "拒绝reparse目标且未跟随写入");
        }
        check(cases == (remaining_only ? 7 : 16), "模式执行场景数量准确");
        std::cout << "RESULT cases=" << cases << " PASS=" << checks << " FAIL=0; all fixtures retained" << std::endl;
        return 0;
    } catch (const std::exception &e) {
        std::cout << "STOP: " << e.what() << "; later cases unrun; preserve fixture; PASS=" << checks << " completed_cases=" << cases << std::endl;
        return 1;
    }
}
