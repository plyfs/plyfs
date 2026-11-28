// FA06.16：终态决策腿的 Manager 级门禁。
//
// 证明"占用只在证据齐全时才被退役"：投影不可得、revision 不可比对、epoch 不一致、
// 终态不是 REMOVED、Worker 未精确死亡、owner/claim 未释放、目录不再被 identity 保护
// ——任何一项缺失都保留占用，不写终态处置事实。
// 只读隔离 fixture：无 Service/Worker/真实挂载，投影由专项注入。
#include "runtime/manager/manager_host.h"
#include "runtime/manager/manager_mount_request_journal.h"
#include "runtime/manager/manager_open_mount_codec.h"
#include "runtime/service/persistent_mount_catalog.h"

#include <aclapi.h>
#include <sddl.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <iterator>
#include <string>
#include <vector>

namespace fm = fastfs::manager;
using Decision = fm::ManagerMountRequestAuthorityDecision;
namespace {
int passed = 0, failed = 0;
void check(const char *label, bool ok)
{
    std::printf("%s %s (win32=%lu)\n", ok ? "PASS" : "FAIL", label, GetLastError());
    std::fflush(stdout); ok ? ++passed : ++failed;
}
fastfs_runtime_id id(uint8_t seed)
{
    fastfs_runtime_id out; fastfs_runtime_id_init(&out); out.bytes[0] = seed; return out;
}
fastfs_request_key key(uint8_t seed)
{
    fastfs_request_key out; fastfs_manager_open_key_init(&out);
    out.client_id = id(seed); out.request_id = id(seed + 1); return out;
}
fm::ManagerRuntimePaths paths(const std::wstring &root)
{
    return {root, root + L"\\sessions", root + L"\\manager.json"};
}
std::string utf8(const std::wstring &text)
{
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(),
        static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    std::string out(size, 0);
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(),
        static_cast<int>(text.size()), out.data(), size, nullptr, nullptr);
    return out;
}
std::wstring unique(const wchar_t *tag)
{
    static LONG counter = 0;
    return std::wstring(tag) + L"-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64()) + L"-" +
        std::to_wstring(InterlockedIncrement(&counter));
}
struct Environment final {
    std::wstring old; bool present;
    explicit Environment(const std::wstring &value)
    {
        wchar_t buffer[32768]{}; SetLastError(0);
        const DWORD size = GetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", buffer, 32768);
        present = size != 0 || GetLastError() != ERROR_ENVVAR_NOT_FOUND;
        if (size < 32768) old.assign(buffer, size);
        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", value.c_str());
    }
    ~Environment() { SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", present ? old.c_str() : nullptr); }
};
struct Descriptor final {
    PSECURITY_DESCRIPTOR value = nullptr;
    Descriptor(const fm::UserSessionIdentity &identity, bool private_file)
    {
        const auto text = L"O:" + identity.user_sid_text + L"D:P(A;" +
            std::wstring(private_file ? L"" : L"OICI") + L";FA;;;" + identity.user_sid_text + L")" +
            (private_file ? L"" : L"(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        ConvertStringSecurityDescriptorToSecurityDescriptorW(text.c_str(), SDDL_REVISION_1, &value, nullptr);
    }
    ~Descriptor() { if (value) LocalFree(value); }
};
bool directory(const std::wstring &path, const fm::UserSessionIdentity &identity, bool private_directory = false)
{
    Descriptor sd(identity, private_directory);
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd.value, FALSE};
    return sd.value && CreateDirectoryW(path.c_str(), &sa);
}
std::vector<uint8_t> read_bytes(const std::wstring &path)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return {};
    LARGE_INTEGER size{}; GetFileSizeEx(file, &size);
    if (size.QuadPart < 0 || size.QuadPart > static_cast<LONGLONG>(fm::kManagerMountRetirementMaxBytes))
    { CloseHandle(file); return {}; }
    std::vector<uint8_t> bytes(static_cast<size_t>(size.QuadPart)); DWORD count = 0;
    if (!ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) || count != bytes.size())
        bytes.clear();
    CloseHandle(file); return bytes;
}
std::vector<uint8_t> mount_payload(const fastfs_request_key &request_key, const fastfs_mount_id &mount,
                                   const std::string &source, const std::string &mount_point)
{
    fastfs_manager_mount_request request; fastfs_manager_mount_request_init(&request);
    request.request_key = request_key; request.frontend = FASTFS_FRONTEND_PROJFS;
    request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT; request.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    request.required_capabilities = 0;
    request.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY;
    fastfs_wire_span_init(&request.source, sizeof(request), source.size());
    fastfs_wire_span_init(&request.mount_point, sizeof(request) + source.size(), mount_point.size());
    std::vector<uint8_t> bytes(sizeof(request) + source.size() + mount_point.size());
    std::memcpy(bytes.data(), &request, sizeof(request));
    std::memcpy(bytes.data() + request.source.offset, source.data(), source.size());
    std::memcpy(bytes.data() + request.mount_point.offset, mount_point.data(), mount_point.size());
    return bytes;
}
bool reserve(const std::wstring &runtime, const std::wstring &source,
             const fm::UserSessionIdentity &identity, uint8_t seed,
             fm::ManagerMountRequestRecord *out, fastfs_mount_id *mount)
{
    fm::MountPointLeaseRegistry registry(identity); bool replayed = false; std::string error;
    const auto request_key = key(seed);
    return fastfs::service::temporary_mount_id(request_key, mount) &&
        registry.reserve_automatic({runtime, runtime + L"\\mounts-v1", true}, *mount, request_key,
            {source}, &out->lease, &replayed, &error) == FASTFS_STATUS_OK && !replayed;
}
// 给载体目录追加一条给 Everyone 的写 ACE：破坏 carrier 审计，使"目录仍被保护"不成立。
bool loosen_carrier_acl(const std::wstring &path)
{
    PSECURITY_DESCRIPTOR sd = nullptr;
    PACL acl = nullptr;
    if (GetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION, nullptr, nullptr, &acl, nullptr, &sd) != ERROR_SUCCESS) {
        return false;
    }
    EXPLICIT_ACCESSW entry{};
    entry.grfAccessPermissions = FILE_WRITE_DATA;
    entry.grfAccessMode = GRANT_ACCESS;
    entry.grfInheritance = NO_INHERITANCE;
    entry.Trustee.TrusteeForm = TRUSTEE_IS_NAME;
    entry.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
    entry.Trustee.ptstrName = const_cast<LPWSTR>(L"Everyone");
    PACL new_acl = nullptr;
    bool ok = SetEntriesInAclW(1, &entry, acl, &new_acl) == ERROR_SUCCESS && new_acl != nullptr;
    if (ok) {
        ok = SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION, nullptr, nullptr, new_acl, nullptr) == ERROR_SUCCESS;
    }
    if (new_acl) LocalFree(new_acl);
    /* GetNamedSecurityInfo 的 DACL 指向 SD 内部，只释放 SD。 */
    if (sd) LocalFree(sd);
    return ok;
}
// 一份"全部成立"的终态投影。
fastfs_service_persistent_mount_operation_terminal_reply complete_projection()
{
    fastfs_service_persistent_mount_operation_terminal_reply reply;
    fastfs_service_persistent_mount_operation_terminal_reply_init(&reply);
    reply.terminal_state = FASTFS_OPERATION_TERMINAL_REMOVED;
    reply.worker_observation = FASTFS_OPERATION_WORKER_EXACT_DEAD;
    reply.owner_released = 1;
    reply.claim_released = 1;
    reply.record_revision = 42;
    reply.record_service_epoch = 7;
    reply.current_service_epoch = 7;
    return reply;
}
} // namespace

int main()
{
    fm::UserSessionIdentity identity;
    if (!fm::capture_current_user_session(&identity)) return 1;
    wchar_t module[32768]{}; GetModuleFileNameW(nullptr, module, 32768);
    const std::wstring image(module), build = image.substr(0, image.find_last_of(L"\\/"));
    const std::wstring root = build + L"\\test-work\\fa06-terminal-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    std::printf("TEST_ROOT=%ls\n", root.c_str());
    const std::wstring source = root + L"\\合成源";
    check("唯一 fixture 显式当前用户 owner", directory(root, identity) && directory(source, identity));
    if (failed) return 1;

    { // P1：投影不可得（没有 Service）→ 保留占用，不写终态事实。
        const std::wstring runtime = root + L"\\p1-runtime";
        check("P1 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord record; fastfs_mount_id mount{}; bool replayed = false;
        std::string error;
        check("P1 预留 carrier leaf", reserve(runtime, source, identity, 10, &record, &mount));
        record.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
        record.original_payload = mount_payload(key(10), mount, utf8(source), utf8(record.lease.path));
        fm::ManagerMountRequestRecord loaded;
        check("P1 入账记录无覆盖发布",
              fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) ==
                  FASTFS_STATUS_OK && !replayed);
        const std::wstring suffix = unique(L"fa06term-p1");
        fm::ManagerHost host(L"\\\\.\\pipe\\fastfs-fa06-terminal-missing-" + unique(L"svc"),
                             FASTFS_MANAGER_CAPABILITIES, suffix);
        const bool started = host.start();
        check("P1 起点安装 1 条占用", started && host.mount_request_lease_count() == 1);
        std::string reason;
        check("P1 投影不可得时保留占用",
              started && !host.try_retire_mount_request_if_terminal(key(10), nullptr, 0, &reason) &&
              host.mount_request_lease_count() == 1 && host.mount_request_retirement_count() == 0);
        check("P1 投影不可得的原因可读",
              reason.find("registration-unavailable") != std::string::npos ||
              reason.find("projection-unavailable") != std::string::npos);
        check("P1 占用仍在权威判定中",
              host.mount_request_authority_decision_for_test(
                  FASTFS_MANAGER_MESSAGE_MOUNT, key(10), record.lease.path,
                  record.original_payload) == Decision::Replay);
        host.stop();
    }

    { // P2：没有受理事实 → revision 不可比对 → 保留占用。
        const std::wstring runtime = root + L"\\p2-runtime";
        check("P2 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord record; fastfs_mount_id mount{}; bool replayed = false;
        std::string error;
        check("P2 预留 carrier leaf", reserve(runtime, source, identity, 20, &record, &mount));
        record.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
        record.original_payload = mount_payload(key(20), mount, utf8(source), utf8(record.lease.path));
        fm::ManagerMountRequestRecord loaded;
        check("P2 入账记录无覆盖发布",
              fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) ==
                  FASTFS_STATUS_OK && !replayed);
        const std::wstring suffix = unique(L"fa06term-p2");
        fm::ManagerHost host(L"\\\\.\\pipe\\fastfs-fa06-terminal-missing-" + unique(L"svc"),
                             FASTFS_MANAGER_CAPABILITIES, suffix);
        const bool started = host.start();
        const auto projection = complete_projection();
        std::string reason;
        check("P2 revision 不可比对时保留占用",
              started && !host.try_retire_mount_request_if_terminal(key(20), &projection, 0, &reason) &&
              reason == "revision-mismatch" && host.mount_request_lease_count() == 1 &&
              host.mount_request_retirement_count() == 0);
        host.stop();
    }

    { // P3：受理事实与投影一致 → 退役占用并落盘终态事实。
        const std::wstring runtime = root + L"\\p3-runtime";
        check("P3 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord record; fastfs_mount_id mount{}; bool replayed = false;
        std::string error;
        check("P3 预留 carrier leaf", reserve(runtime, source, identity, 30, &record, &mount));
        record.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
        record.original_payload = mount_payload(key(30), mount, utf8(source), utf8(record.lease.path));
        fm::ManagerMountRequestRecord loaded;
        check("P3 入账记录无覆盖发布",
              fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) ==
                  FASTFS_STATUS_OK && !replayed);
        const std::wstring suffix = unique(L"fa06term-p3");
        fm::ManagerHost host(L"\\\\.\\pipe\\fastfs-fa06-terminal-missing-" + unique(L"svc"),
                             FASTFS_MANAGER_CAPABILITIES, suffix);
        const bool started = host.start();
        host.record_admitted_operation_for_test(key(30), 42, 7);
        const auto projection = complete_projection();
        std::string reason;
        check("P3 证据齐全时退役占用",
              started && host.try_retire_mount_request_if_terminal(key(30), &projection, 0, &reason) &&
              host.mount_request_retirement_count() == 1 && host.mount_request_lease_count() == 0);
        check("P3 终态事实已落盘",
              !read_bytes(fm::manager_mount_retirement_path(p, key(30))).empty());
        check("P3 已退役的 key 在权威判定中变为占用终态",
              host.mount_request_authority_decision_for_test(
                  FASTFS_MANAGER_MESSAGE_MOUNT, key(30), record.lease.path,
                  record.original_payload) == Decision::Busy);
        check("P3 同一 key 不得重复退役",
              !host.try_retire_mount_request_if_terminal(key(30), &projection, 0, &reason));
        host.stop();
        {
            fm::ManagerHost restarted(L"\\\\.\\pipe\\fastfs-fa06-terminal-missing-" + unique(L"svc"),
                                      FASTFS_MANAGER_CAPABILITIES, suffix);
            const bool restarted_ok = restarted.start();
            check("P3 重启后占用不再恢复、终态事实仍交付",
                  restarted_ok && restarted.mount_request_retirement_count() == 1 &&
                  restarted.mount_request_lease_count() == 0);
            restarted.stop();
        }
    }

    { // P4：各类不合格证据逐一保留占用。
        const std::wstring runtime = root + L"\\p4-runtime";
        check("P4 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        struct Case final { uint8_t seed; const wchar_t *label; };
        const Case cases[] = {
            {40, L"epoch 不一致"},
            {41, L"终态不是 REMOVED"},
            {42, L"Worker 未精确死亡"},
            {43, L"owner 未释放"},
            {44, L"claim 未释放"},
        };
        std::vector<fm::ManagerMountRequestRecord> records;
        for (const auto &item : cases) {
            fm::ManagerMountRequestRecord record; fastfs_mount_id mount{}; bool replayed = false;
            std::string error;
            if (!reserve(runtime, source, identity, item.seed, &record, &mount)) {
                check("P4 预留 carrier leaf", false);
                continue;
            }
            record.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
            record.original_payload = mount_payload(key(item.seed), mount, utf8(source),
                utf8(record.lease.path));
            fm::ManagerMountRequestRecord loaded;
            if (fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed,
                    &error) != FASTFS_STATUS_OK) {
                check("P4 入账记录无覆盖发布", false);
                continue;
            }
            records.push_back(record);
        }
        check("P4 五条占用全部入账", records.size() == std::size(cases));
        const std::wstring suffix = unique(L"fa06term-p4");
        fm::ManagerHost host(L"\\\\.\\pipe\\fastfs-fa06-terminal-missing-" + unique(L"svc"),
                             FASTFS_MANAGER_CAPABILITIES, suffix);
        const bool started = host.start();
        check("P4 起点安装 5 条占用", started && host.mount_request_lease_count() == records.size());
        for (const auto &item : cases) host.record_admitted_operation_for_test(key(item.seed), 42, 7);
        const auto base = complete_projection();
        std::string reason;
        {
            auto projection = base;
            projection.record_service_epoch = 6;
            check("P4 epoch 不一致 → 保留占用",
                  !host.try_retire_mount_request_if_terminal(key(40), &projection, 0, &reason) &&
                  reason == "stale-epoch");
        }
        {
            auto projection = base;
            projection.terminal_state = FASTFS_OPERATION_TERMINAL_REMOVING;
            check("P4 终态不是 REMOVED → 保留占用",
                  !host.try_retire_mount_request_if_terminal(key(41), &projection, 0, &reason) &&
                  reason == "not-terminal");
        }
        {
            auto projection = base;
            projection.worker_observation = FASTFS_OPERATION_WORKER_EXACT_ALIVE;
            check("P4 Worker 未精确死亡 → 保留占用",
                  !host.try_retire_mount_request_if_terminal(key(42), &projection, 0, &reason) &&
                  reason == "proof-incomplete");
        }
        {
            auto projection = base;
            projection.owner_released = 0;
            check("P4 owner 未释放 → 保留占用",
                  !host.try_retire_mount_request_if_terminal(key(43), &projection, 0, &reason) &&
                  reason == "proof-incomplete");
        }
        {
            auto projection = base;
            projection.claim_released = 0;
            check("P4 claim 未释放 → 保留占用",
                  !host.try_retire_mount_request_if_terminal(key(44), &projection, 0, &reason) &&
                  reason == "proof-incomplete");
        }
        check("P4 五条占用全部保留、未写终态事实",
              host.mount_request_lease_count() == records.size() &&
              host.mount_request_retirement_count() == 0);
        host.stop();
    }

    { // P5：占用目录被替换 → 目录不再被 identity 保护 → 保留占用。
        const std::wstring runtime = root + L"\\p5-runtime";
        check("P5 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord record; fastfs_mount_id mount{}; bool replayed = false;
        std::string error;
        check("P5 预留 carrier leaf", reserve(runtime, source, identity, 50, &record, &mount));
        record.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
        record.original_payload = mount_payload(key(50), mount, utf8(source), utf8(record.lease.path));
        fm::ManagerMountRequestRecord loaded;
        check("P5 入账记录无覆盖发布",
              fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) ==
                  FASTFS_STATUS_OK && !replayed);
        const std::wstring leaf = record.lease.path;
        const std::wstring suffix = unique(L"fa06term-p5");
        fm::ManagerHost host(L"\\\\.\\pipe\\fastfs-fa06-terminal-missing-" + unique(L"svc"),
                             FASTFS_MANAGER_CAPABILITIES, suffix);
        const bool started = host.start();
        check("P5 起点安装 1 条占用", started && host.mount_request_lease_count() == 1);
        /* 目录在 Host 起来之后被破坏：恢复门禁已经过，破坏只能由终态腿发现。 */
        check("P5 占用目录的保护被破坏", loosen_carrier_acl(leaf));
        host.record_admitted_operation_for_test(key(50), 42, 7);
        const auto projection = complete_projection();
        std::string reason;
        check("P5 目录被替换时保留占用",
              started && !host.try_retire_mount_request_if_terminal(key(50), &projection, 0, &reason) &&
              reason == "proof-incomplete" && host.mount_request_lease_count() == 1 &&
              host.mount_request_retirement_count() == 0);
        host.stop();
    }

    { // P6：从未受理路径 —— Service 不可达时保留占用，不写终态事实。
        const std::wstring runtime = root + L"\\p6-runtime";
        check("P6 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord record; fastfs_mount_id mount{}; bool replayed = false;
        std::string error;
        check("P6 预留 carrier leaf", reserve(runtime, source, identity, 60, &record, &mount));
        record.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
        record.original_payload = mount_payload(key(60), mount, utf8(source), utf8(record.lease.path));
        fm::ManagerMountRequestRecord loaded;
        check("P6 入账记录无覆盖发布",
              fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) ==
                  FASTFS_STATUS_OK && !replayed);
        const std::wstring suffix = unique(L"fa06term-p6");
        fm::ManagerHost host(L"\\\\.\\pipe\\fastfs-fa06-terminal-missing-" + unique(L"svc"),
                             FASTFS_MANAGER_CAPABILITIES, suffix);
        const bool started = host.start();
        std::string reason;
        check("P6 Service 不可达时保留占用",
              started && !host.retire_unaccepted_mount_request(key(60), &reason) &&
              host.mount_request_lease_count() == 1 && host.mount_request_retirement_count() == 0);
        host.stop();
    }

    std::printf("RESULT %d passed %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
