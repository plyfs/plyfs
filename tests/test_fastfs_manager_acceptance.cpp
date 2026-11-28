// FA06.17：受理事实（acceptance）门禁。
//
// 证明"受理事实可持久、可读回、不可变、必须与入账记录绑定"，并且它确实能补上
// Manager 重启后丢失的准入期 revision 基线（终态决策腿因此仍能退役占用）。
// 只读隔离 fixture：无 Service/Worker/真实挂载。
#include "runtime/manager/manager_host.h"
#include "runtime/manager/manager_mount_request_journal.h"
#include "runtime/manager/manager_open_mount_codec.h"
#include "runtime/service/persistent_mount_catalog.h"

#include <aclapi.h>
#include <sddl.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace fm = fastfs::manager;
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
    if (size.QuadPart < 0 || size.QuadPart > static_cast<LONGLONG>(fm::kManagerMountAcceptanceMaxBytes))
    { CloseHandle(file); return {}; }
    std::vector<uint8_t> bytes(static_cast<size_t>(size.QuadPart)); DWORD count = 0;
    if (!ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) || count != bytes.size())
        bytes.clear();
    CloseHandle(file); return bytes;
}
bool overwrite(const std::wstring &path, const std::vector<uint8_t> &bytes)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, TRUNCATE_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD count = 0;
    const bool ok = WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) &&
        count == bytes.size() && FlushFileBuffers(file); CloseHandle(file); return ok;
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
fm::MountRequestAcceptance acceptance_of(const fm::ManagerMountRequestRecord &record,
                                          fm::MountRequestAcceptanceDisposition disposition,
                                          uint64_t revision, uint64_t epoch)
{
    fm::MountRequestAcceptance acceptance;
    acceptance.request_key = record.lease.request_key;
    acceptance.mount_id = record.lease.mount_id;
    acceptance.path = record.lease.path;
    acceptance.directory = record.lease.directory;
    acceptance.disposition = disposition;
    acceptance.accepted_revision = revision;
    acceptance.service_epoch = epoch;
    return acceptance;
}
fastfs_service_persistent_mount_operation_terminal_reply complete_projection(uint64_t revision)
{
    fastfs_service_persistent_mount_operation_terminal_reply reply;
    fastfs_service_persistent_mount_operation_terminal_reply_init(&reply);
    reply.terminal_state = FASTFS_OPERATION_TERMINAL_REMOVED;
    reply.worker_observation = FASTFS_OPERATION_WORKER_EXACT_DEAD;
    reply.owner_released = 1;
    reply.claim_released = 1;
    reply.record_revision = revision;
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
    const std::wstring root = build + L"\\test-work\\fa06-acceptance-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    std::printf("TEST_ROOT=%ls\n", root.c_str());
    const std::wstring source = root + L"\\合成源";
    check("唯一 fixture 显式当前用户 owner", directory(root, identity) && directory(source, identity));
    if (failed) return 1;

    { // P1：受理事实的发布、读回、重放与不可变语义。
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
        const auto acceptance = acceptance_of(record, fm::MountRequestAcceptanceDisposition::Accepted, 42, 7);
        fm::MountRequestAcceptance published;
        check("P1 受理事实无覆盖发布",
              fm::publish_manager_mount_acceptance(p, identity, acceptance, &published, &replayed, &error) ==
                  FASTFS_STATUS_OK && !replayed);
        check("P1 受理事实文件已落盘",
              !read_bytes(fm::manager_mount_acceptance_path(p, key(10))).empty());
        fm::MountRequestAcceptance reread;
        check("P1 受理事实可读回且事实一致",
              fm::load_manager_mount_acceptance(p, identity, key(10), &reread, &error) == FASTFS_STATUS_OK &&
              reread.accepted_revision == 42 && reread.service_epoch == 7 &&
              reread.disposition == fm::MountRequestAcceptanceDisposition::Accepted &&
              fastfs_runtime_id_equal(&reread.mount_id, &mount));
        check("P1 同一事实重放被接受",
              fm::publish_manager_mount_acceptance(p, identity, acceptance, &published, &replayed, &error) ==
                  FASTFS_STATUS_OK && replayed);
        auto conflicting = acceptance;
        conflicting.accepted_revision = 43;
        check("P1 同 key 不同事实不可覆盖",
              fm::publish_manager_mount_acceptance(p, identity, conflicting, &published, &replayed, &error) ==
                  FASTFS_STATUS_ALREADY_EXISTS);
        const auto final_path = fm::manager_mount_acceptance_path(p, key(10));
        auto bytes = read_bytes(final_path);
        const bool tampered = !bytes.empty() && (bytes[bytes.size() / 2] ^= 0xff) != 0;
        check("P1 篡改后拒绝读回", tampered && overwrite(final_path, bytes) &&
              fm::load_manager_mount_acceptance(p, identity, key(10), &reread, &error) ==
                  FASTFS_STATUS_INVALID_ARGUMENT);
        check("P1 篡改现场保留", read_bytes(final_path) == bytes);
    }

    { // P2：受理事实的语义边界 —— Accepted 必须带 revision，Rejected 不得声称受理过。
        const std::wstring runtime = root + L"\\p2-runtime";
        check("P2 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord record; fastfs_mount_id mount{}; bool replayed = false;
        std::string error;
        check("P2 预留 carrier leaf", reserve(runtime, source, identity, 20, &record, &mount));
        auto accepted = acceptance_of(record, fm::MountRequestAcceptanceDisposition::Accepted, 0, 7);
        std::vector<uint8_t> bytes;
        check("P2 Accepted 缺 revision 拒绝编码",
              fm::encode_manager_mount_acceptance(identity, accepted, &bytes, &error) ==
                  FASTFS_STATUS_INVALID_ARGUMENT);
        auto rejected = acceptance_of(record, fm::MountRequestAcceptanceDisposition::Rejected, 42, 7);
        check("P2 Rejected 带 revision 拒绝编码",
              fm::encode_manager_mount_acceptance(identity, rejected, &bytes, &error) ==
                  FASTFS_STATUS_INVALID_ARGUMENT);
        auto no_epoch = acceptance_of(record, fm::MountRequestAcceptanceDisposition::Accepted, 42, 0);
        check("P2 epoch 不明拒绝编码",
              fm::encode_manager_mount_acceptance(identity, no_epoch, &bytes, &error) ==
                  FASTFS_STATUS_INVALID_ARGUMENT);
        /* Rejected（从未受理）同样要能落盘并读回：revision 为 0 是合法语义。 */
        auto rejected_fact = acceptance_of(record, fm::MountRequestAcceptanceDisposition::Rejected, 0, 7);
        fm::MountRequestAcceptance rejected_published; bool rejected_replayed = false;
        check("P2 Rejected 受理事实可发布",
              fm::publish_manager_mount_acceptance(p, identity, rejected_fact, &rejected_published,
                  &rejected_replayed, &error) == FASTFS_STATUS_OK && !rejected_replayed);
        fm::MountRequestAcceptance reread;
        check("P2 Rejected 受理事实可读回",
              fm::load_manager_mount_acceptance(p, identity, key(20), &reread, &error) == FASTFS_STATUS_OK &&
              reread.disposition == fm::MountRequestAcceptanceDisposition::Rejected &&
              reread.accepted_revision == 0 && reread.service_epoch == 7);
    }

    { // P3：受理事实必须与入账记录绑定 —— 孤儿或不一致都让整表 fail closed。
        const std::wstring runtime = root + L"\\p3-runtime";
        check("P3 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord record; fastfs_mount_id mount{}; bool replayed = false;
        std::string error;
        check("P3 预留 carrier leaf", reserve(runtime, source, identity, 30, &record, &mount));
        record.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
        record.original_payload = mount_payload(key(30), mount, utf8(source), utf8(record.lease.path));
        const auto acceptance = acceptance_of(record, fm::MountRequestAcceptanceDisposition::Accepted, 42, 7);
        fm::MountRequestAcceptance published;
        check("P3 受理事实无覆盖发布（尚无入账记录）",
              fm::publish_manager_mount_acceptance(p, identity, acceptance, &published, &replayed, &error) ==
                  FASTFS_STATUS_OK);
        fm::ManagerMountRequestRecovery recovered;
        check("P3 孤儿受理事实使整表门禁失败",
              fm::recover_all_manager_mount_request_records(p, identity, &recovered, &error) !=
                  FASTFS_STATUS_OK && recovered.records.empty());
        fm::ManagerMountRequestRecord loaded;
        check("P3 入账记录无覆盖发布",
              fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) ==
                  FASTFS_STATUS_OK && !replayed);
        check("P3 入账与受理一致时整表恢复成功",
              fm::recover_all_manager_mount_request_records(p, identity, &recovered, &error) ==
                  FASTFS_STATUS_OK && recovered.records.size() == 1 &&
              recovered.acceptances.size() == 1 && recovered.leases != nullptr);
    }

    { // P4：受理事实补上重启后丢失的准入期 revision 基线。
        const std::wstring runtime = root + L"\\p4-runtime";
        check("P4 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord record; fastfs_mount_id mount{}; bool replayed = false;
        std::string error;
        check("P4 预留 carrier leaf", reserve(runtime, source, identity, 40, &record, &mount));
        record.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
        record.original_payload = mount_payload(key(40), mount, utf8(source), utf8(record.lease.path));
        fm::ManagerMountRequestRecord loaded;
        check("P4 入账记录无覆盖发布",
              fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) ==
                  FASTFS_STATUS_OK && !replayed);
        const auto acceptance = acceptance_of(record, fm::MountRequestAcceptanceDisposition::Accepted, 42, 7);
        fm::MountRequestAcceptance published;
        check("P4 受理事实无覆盖发布",
              fm::publish_manager_mount_acceptance(p, identity, acceptance, &published, &replayed, &error) ==
                  FASTFS_STATUS_OK);
        const std::wstring suffix = unique(L"fa06acc-p4");
        fm::ManagerHost host(L"\\\\.\\pipe\\fastfs-fa06-acceptance-missing-" + unique(L"svc"),
                             FASTFS_MANAGER_CAPABILITIES, suffix);
        const bool started = host.start();
        check("P4 重启后起点安装 1 条占用", started && host.mount_request_lease_count() == 1);
        /* 投影 revision 42 恰好等于准入基线：应当可退役（重启后基线来自磁盘事实）。 */
        const auto projection = complete_projection(42);
        std::string reason;
        check("P4 重启后仍可用磁盘受理事实退役占用",
              started && host.try_retire_mount_request_if_terminal(key(40), &projection, 0, &reason) &&
              host.mount_request_retirement_count() == 1 && host.mount_request_lease_count() == 0);
        host.stop();
    }

    { // P5：没有受理事实时，重启后的占用不可比对 revision → 保留占用。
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
        const std::wstring suffix = unique(L"fa06acc-p5");
        fm::ManagerHost host(L"\\\\.\\pipe\\fastfs-fa06-acceptance-missing-" + unique(L"svc"),
                             FASTFS_MANAGER_CAPABILITIES, suffix);
        const bool started = host.start();
        const auto projection = complete_projection(48);
        std::string reason;
        check("P5 无受理事实时保留占用",
              started && !host.try_retire_mount_request_if_terminal(key(50), &projection, 0, &reason) &&
              reason == "revision-mismatch" && host.mount_request_lease_count() == 1 &&
              host.mount_request_retirement_count() == 0);
        host.stop();
    }

    std::printf("RESULT %d passed %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
