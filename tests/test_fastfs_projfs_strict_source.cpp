/** 真实 SquashFS lower 到严格 ViewGenerationProvider 的无驱动专项。 */
#include "backends/squashfs_backend.h"
#include "frontends/projfs/projfs_view_source.h"
#include "runtime/view_generation/view_generation.h"

#include <windows.h>
#include <cstring>
#include <cstdio>
#include <memory>
#include <string>

using fastfs::view_generation::Status;
using fastfs::view_generation::ViewGenerationProvider;

namespace {
int failures = 0;
#define CHECK(ok, message) do { if (!(ok)) { std::printf("FAIL: %s\n", message); ++failures; } else std::printf("PASS: %s\n", message); } while (0)

std::wstring fixture() {
    std::wstring path;
    const char *utf8 = UNIONFS_REAL_SOURCE_DIR "/tests/fixtures/archive-random/test.squashfs";
    int count = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, nullptr, 0);
    path.resize(count ? count : 0);
    if (count) {
        MultiByteToWideChar(CP_UTF8, 0, utf8, -1, path.data(), count);
        path.pop_back();
    }
    return path;
}

bool all_complete_and_safe(const std::vector<ViewEntry> &entries) {
    if (entries.empty()) return false;
    for (const auto &entry : entries) {
        if (entry.kind == ViewEntryKind::Passthrough || entry.opaque ||
            entry.completeness != DirectoryCompleteness::Complete ||
            (entry.stat.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            return false;
    }
    return true;
}

bool empty_nonreparse_root(const std::wstring &path) {
    DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        return false;
    WIN32_FIND_DATAW data{};
    HANDLE find = FindFirstFileW((path + L"\\*").c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return false;
    bool empty = true;
    do {
        if (wcscmp(data.cFileName, L".") != 0 && wcscmp(data.cFileName, L"..") != 0) {
            empty = false;
            break;
        }
    } while (FindNextFileW(find, &data));
    FindClose(find);
    return empty;
}

} // namespace

int main() {
    const std::wstring source_copy = L"strict-squash-source-" +
        std::to_wstring(GetCurrentProcessId()) + L".squashfs";
    CHECK(CopyFileW(fixture().c_str(), source_copy.c_str(), FALSE) != FALSE,
          "真实 SquashFS fixture 已复制到隔离测试工作目录");
    SquashFSBackend backend(source_copy);
    CHECK(backend.is_loaded(), "真实 SquashFS fixture 可由长期 reader 打开");
    BackendSnapshotEvidence evidence{};
    CHECK(backend.snapshot_evidence(&evidence) == 0 && evidence.valid(),
          "同一 SquashFS reader 返回有效 mount-local evidence");
    BackendSnapshotEvidence repeat{};
    CHECK(backend.snapshot_evidence(&repeat) == 0 && repeat == evidence,
          "evidence 在无可见变更时稳定");
    HANDLE denied = CreateFileW(source_copy.c_str(), GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(denied == INVALID_HANDLE_VALUE, "长期 reader keeper 拒绝外部写打开");
    if (denied != INVALID_HANDLE_VALUE) CloseHandle(denied);
    CHECK(DeleteFileW(source_copy.c_str()) == FALSE,
          "长期 reader keeper 拒绝删除 source object");
    const std::wstring replacement = L"strict-squash-replacement-" +
        std::to_wstring(GetCurrentProcessId()) + L".squashfs";
    CHECK(CopyFileW(fixture().c_str(), replacement.c_str(), FALSE) != FALSE,
          "替换候选也位于隔离测试工作目录");
    CHECK(MoveFileExW(replacement.c_str(), source_copy.c_str(),
                      MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) == FALSE,
          "长期 reader keeper 拒绝替换 source object");

    std::wstring visible_root = L"strict-projfs-visible-root-" +
                                std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(visible_root.c_str(), nullptr);
    auto source = std::make_shared<ProjFsViewSource>(&backend, evidence,
        [visible_root] { return empty_nonreparse_root(visible_root); });
    VectorViewSnapshotSink snapshot;
    ViewSnapshotProvenance provenance{};
    CHECK(source->build_verified_snapshot(snapshot, &provenance) == 0 &&
          provenance.valid() && all_complete_and_safe(snapshot.entries()),
          "严格 source 只发布 Complete 且无 Passthrough/reparse 的条目");
    const ViewEntry *hello = nullptr;
    for (const auto &entry : snapshot.entries()) {
        if (entry.relative_path == L"hello.txt") {
            hello = &entry;
            break;
        }
    }
    char content[64]{};
    size_t bytes_read = 0;
    CHECK(hello != nullptr &&
          source->read_content(hello->content_id, content, sizeof(content) - 1,
                               0, &bytes_read) == 0 &&
          bytes_read >= 15 && std::memcmp(content, "Hello SquashFS!", 15) == 0,
          "严格 SHA-256 ContentId 可从同一真实 reader 读回 fixture 内容");

    std::wstring nonempty_root = L"strict-projfs-nonempty-root-" +
                                 std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(nonempty_root.c_str(), nullptr);
    HANDLE marker = CreateFileW((nonempty_root + L"\\marker").c_str(), GENERIC_WRITE,
                                0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (marker != INVALID_HANDLE_VALUE) CloseHandle(marker);
    ProjFsViewSource rejected_nonempty(&backend, evidence,
        [nonempty_root] { return empty_nonreparse_root(nonempty_root); });
    VectorViewSnapshotSink nonempty_snapshot;
    ViewSnapshotProvenance nonempty_provenance{};
    CHECK(rejected_nonempty.build_verified_snapshot(nonempty_snapshot, &nonempty_provenance) != 0,
          "非空 application-visible root 被严格 source 拒绝");

    std::wstring root = L"strict-projfs-provider-" +
                        std::to_wstring(GetCurrentProcessId());
    ViewGenerationProvider provider(source, root);
    std::string error;
    CHECK(provider.build(&error) == Status::Ok,
          "真实严格 source 可发布 provider generation 与 locator");
    ViewGenerationProvider::Lease lease;
    CHECK(provider.pin_current(&lease, &error) == Status::Ok && lease.valid(),
          "真实 provider current 可 pin");

    source->notify_external_change({ViewChangeKind::Global, L"", 0});
    VectorViewSnapshotSink after_mutation;
    ViewSnapshotProvenance rejected{};
    CHECK(source->build_verified_snapshot(after_mutation, &rejected) != 0,
          "任一可见 mutation 会粘性禁用严格 build");
    CHECK(provider.build(&error) != Status::Ok,
          "失效后 provider 不会继续发布 current");

    return failures == 0 ? 0 : 1;
}
