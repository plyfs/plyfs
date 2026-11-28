// FA06.06：独立原始 OPEN 请求/整表 Reserved 恢复；无 pipe/Service/Worker/挂载或删除。
#include "runtime/manager/manager_mount_request_journal.h"
#include "runtime/manager/manager_open_mount_codec.h"
#include "runtime/service/persistent_mount_catalog.h"
#include <sddl.h>
#include <shlobj.h>
#include <bcrypt.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <thread>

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
fm::ManagerRuntimePaths paths(const std::wstring &root) { return {root, root + L"\\sessions", root + L"\\manager.json"}; }
std::string utf8(const std::wstring &text)
{
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    std::string out(size, 0);
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), out.data(), size, nullptr, nullptr);
    return out;
}
std::wstring wide(const char *text)
{
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, nullptr, 0);
    if (size <= 0) return {};
    std::wstring out(size, 0); MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, out.data(), size); out.pop_back(); return out;
}
struct Environment final {
    std::wstring old; bool present; const wchar_t *name;
    explicit Environment(const std::wstring &value, const wchar_t *variable = L"FASTFS_MANAGER_RUNTIME_ROOT") : name(variable)
    {
        wchar_t buffer[32768]{}; SetLastError(0);
        const DWORD size = GetEnvironmentVariableW(name, buffer, 32768);
        present = size != 0 || GetLastError() != ERROR_ENVVAR_NOT_FOUND;
        if (size < 32768) old.assign(buffer, size);
        SetEnvironmentVariableW(name, value.c_str());
    }
    ~Environment() { SetEnvironmentVariableW(name, present ? old.c_str() : nullptr); }
};
void check_runtime_root_resolution()
{
    std::string error;
    std::wstring expected;
    check("journal root 空输出拒绝", fm::resolve_manager_journal_runtime_root(nullptr, &error) == FASTFS_STATUS_INVALID_ARGUMENT);
    // 只查询文本，不打开/创建以下路径；对照 v1 规则，并独立断言预期结果。
    const std::vector<std::wstring> inputs{L"C:\\FA07.13-query\\runtime", L"C:/FA07.13-query/runtime///",
        L"", L"relative", L"C:\\root\\..\\escape", L"\\\\server\\share", L"C:\\root\\NUL",
        L"C:\\root~1", L"C:\\", L"C:\\" + std::wstring(32000, L'x')};
    for (size_t i = 0; i < inputs.size(); ++i) {
        Environment env(inputs[i]);
        fm::ManagerMountRootPaths legacy;
        const auto old_status = fm::resolve_manager_mount_root(&legacy, &error);
        expected = L"stale";
        const auto status = fm::resolve_manager_journal_runtime_root(&expected, &error);
        check(("journal root 保留 v1 显式根规则 " + std::to_string(i)).c_str(),
            status == old_status && (i < 2 ? status == FASTFS_STATUS_OK && legacy.isolated &&
                expected == L"C:\\FA07.13-query\\runtime" && expected == legacy.anchor :
                status == FASTFS_STATUS_INVALID_ARGUMENT && expected.empty()));
    }
    {
        Environment env(L"unused");
        Environment app(L"Z:\\FA07.13-query-only", L"LOCALAPPDATA");
        check("只读 Known Folder 分支取消显式根", SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", nullptr) != FALSE);
        PWSTR known = nullptr; std::wstring normalized;
        const HRESULT result = SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DONT_VERIFY, nullptr, &known);
        const bool ok = SUCCEEDED(result) && known && fm::normalize_manager_mount_path(known, &normalized);
        CoTaskMemFree(known);
        fm::ManagerMountRootPaths legacy;
        check("journal 预期 runtime 使用 Known Folder 且忽略 LOCALAPPDATA 文本", ok &&
            fm::resolve_manager_journal_runtime_root(&expected, &error) == FASTFS_STATUS_OK &&
            expected == normalized + L"\\PlyFS\\runtime" &&
            fm::resolve_manager_mount_root(&legacy, &error) == FASTFS_STATUS_OK && !legacy.isolated &&
            expected == legacy.anchor + L"\\PlyFS\\runtime");
        fm::ManagerRuntimePaths runtime;
        check("普通 runtime resolver 保持原 LOCALAPPDATA 行为", fm::resolve_manager_runtime_paths(&runtime, &error) &&
            runtime.root == L"Z:\\FA07.13-query-only\\PlyFS\\runtime");
    }
}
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
bool write_new(const std::wstring &path, const std::vector<uint8_t> &bytes, const fm::UserSessionIdentity &identity)
{
    Descriptor sd(identity, true); SECURITY_ATTRIBUTES sa{sizeof(sa), sd.value, FALSE};
    if (!sd.value) return false;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD count = 0;
    const bool ok = WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) &&
        count == bytes.size() && FlushFileBuffers(file); CloseHandle(file); return ok;
}
std::vector<uint8_t> read_bytes(const std::wstring &path)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return {};
    LARGE_INTEGER size{}; GetFileSizeEx(file, &size);
    if (size.QuadPart < 0 || size.QuadPart > static_cast<LONGLONG>(fm::kManagerMountRequestRecordMaxBytes)) { CloseHandle(file); return {}; }
    std::vector<uint8_t> bytes(static_cast<size_t>(size.QuadPart)); DWORD count = 0;
    if (!ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) || count != bytes.size()) bytes.clear();
    CloseHandle(file); return bytes;
}
std::vector<uint8_t> legacy_payload(const fm::MountPointLeaseSnapshot &lease, const std::wstring &source)
{
    fastfs_manager_mount_request request; fastfs_manager_mount_request_init(&request);
    request.request_key = lease.request_key; request.frontend = FASTFS_FRONTEND_PROJFS;
    request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT; request.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    request.required_capabilities = FASTFS_RUNTIME_CAP_PROCESS_PLAN;
    request.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT; request.persistent_mount_id = lease.mount_id;
    const auto s = utf8(source), m = utf8(lease.path);
    fastfs_wire_span_init(&request.source, sizeof(request), s.size());
    fastfs_wire_span_init(&request.mount_point, sizeof(request) + s.size(), m.size());
    std::vector<uint8_t> bytes(sizeof(request) + s.size() + m.size());
    std::memcpy(bytes.data(), &request, sizeof(request));
    std::memcpy(bytes.data() + request.source.offset, s.data(), s.size());
    std::memcpy(bytes.data() + request.mount_point.offset, m.data(), m.size()); return bytes;
}
bool reserve(const std::wstring &runtime, const std::wstring &source, const fm::UserSessionIdentity &identity,
             uint8_t seed, fm::ManagerMountRequestRecord *out)
{
    fm::MountPointLeaseRegistry registry(identity); bool replayed = false; std::string error;
    out->request_kind = FASTFS_MANAGER_MESSAGE_OPEN_MOUNT;
    const auto request_key = key(seed); fastfs_mount_id mount;
    return fastfs::service::temporary_mount_id(request_key, &mount) &&
        registry.reserve_automatic({runtime, runtime + L"\\mounts-v1", true}, mount, request_key,
            {source}, &out->lease, &replayed, &error) == FASTFS_STATUS_OK && !replayed &&
        fm::encode_open_mount_request(request_key, utf8(source), &out->original_payload);
}
void rehash(std::vector<uint8_t> &bytes)
{
    BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size() - 32), bytes.data() + bytes.size() - 32, 32);
}
bool empty(const fm::ManagerMountRequestRecovery &result) { return result.records.empty() && !result.leases; }
bool child(const std::wstring &image, const std::wstring &runtime)
{
    std::wstring command = L"\"" + image + L"\" --recover-all-child \"" + runtime + L"\"";
    STARTUPINFOW startup{}; startup.cb = sizeof(startup); PROCESS_INFORMATION process{};
    if (!CreateProcessW(image.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process)) return false;
    const DWORD wait = WaitForSingleObject(process.hProcess, 10000);
    if (wait != WAIT_OBJECT_0) { TerminateProcess(process.hProcess, 99); WaitForSingleObject(process.hProcess, 3000); }
    DWORD code = 99; GetExitCodeProcess(process.hProcess, &code); CloseHandle(process.hThread); CloseHandle(process.hProcess);
    return wait == WAIT_OBJECT_0 && code == 0;
}
} // namespace

int main(int argc, char **argv)
{
    fm::UserSessionIdentity identity;
    if (!fm::capture_current_user_session(&identity)) return 1;
    wchar_t module[32768]{}; GetModuleFileNameW(nullptr, module, 32768);
    const std::wstring image(module), build = image.substr(0, image.find_last_of(L"\\/"));
    std::string error;
    fm::ManagerMountRequestRecovery recovered;
    if (argc == 3 && std::strcmp(argv[1], "--recover-all-child") == 0) {
        const auto runtime = wide(argv[2]);
        if (runtime.rfind(build + L"\\test-work\\fa06-open-journal-", 0) != 0 ||
            runtime.find(L"..") != std::wstring::npos || runtime.size() < 8 || runtime.substr(runtime.size() - 8) != L"\\runtime") return 2;
        Environment env(runtime);
        if (fm::recover_all_manager_mount_request_records(paths(runtime), identity, &recovered, &error) != FASTFS_STATUS_OK ||
            !recovered.leases || recovered.records.size() != 4) return 3;
        unsigned open = 0, legacy = 0;
        for (const auto &record : recovered.records) {
            open += record.request_kind == FASTFS_MANAGER_MESSAGE_OPEN_MOUNT;
            legacy += record.request_kind == FASTFS_MANAGER_MESSAGE_MOUNT;
            if (record.lease.state != fm::MountPointLeaseState::Reserved ||
                recovered.leases->revalidate(record.lease.mount_id, record.lease.request_key, &error) != FASTFS_STATUS_OK) return 4;
        }
        return open && legacy ? 0 : 5;
    }
    if (argc != 1) return 2;
    check_runtime_root_resolution();
    if (failed) return 1;
    const auto root = build + L"\\test-work\\fa06-open-journal-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    const auto runtime = root + L"\\runtime", source = root + L"\\合成源😀";
    std::printf("TEST_ROOT=%ls\n", root.c_str());
    uint8_t admin_sid[SECURITY_MAX_SID_SIZE]{}; DWORD admin_size = sizeof(admin_sid); BOOL admin = FALSE;
    CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admin_sid, &admin_size);
    CheckTokenMembership(nullptr, admin_sid, &admin);
    std::printf("ENABLED_ADMIN=%s\n", admin ? "true" : "false");
    check("唯一 fixture 显式当前用户 owner", directory(root, identity) && directory(runtime, identity) && directory(source, identity));
    if (failed) return 1;
    Environment env(runtime); const auto p = paths(runtime);
    const auto journal = runtime + L"\\mount-request-journal-v1";
    check("无 journal 整表恢复成功空 registry，不创建目录",
          fm::recover_all_manager_mount_request_records(p, identity, &recovered, &error) == FASTFS_STATUS_OK &&
          recovered.records.empty() && recovered.leases && GetFileAttributesW(journal.c_str()) == INVALID_FILE_ATTRIBUTES);
    recovered = {};
    fm::ManagerMountRequestRecord record, loaded; bool replayed = false;
    check("以 FA10 key-derived ID 分配默认叶，并构造原始 OPEN", reserve(runtime, source, identity, 10, &record));
    std::vector<uint8_t> bytes;
    check("OPEN 独立 envelope v2/kind17 codec", fm::encode_manager_mount_request_record(identity, record, &bytes, &error) == FASTFS_STATUS_OK && bytes[8] == 2 && bytes[104] == 17);
    const auto encoded = bytes;
    check("OPEN 原始 Unicode source/key/path/identity 精确保留",
          fm::decode_manager_mount_request_record(identity, key(10), bytes, &loaded, &error) == FASTFS_STATUS_OK &&
          loaded.request_kind == 17 && loaded.original_payload == record.original_payload && loaded.lease.directory == record.lease.directory);
    for (int mutation = 0; mutation < 7; ++mutation) {
        bytes = encoded;
        switch (mutation) {
        case 0: bytes[8] = 1; break;
        case 1: bytes[104] = 10; break;
        case 2: bytes[104] = 99; break;
        case 3: bytes[32] ^= 1; break;
        case 4: bytes[48] ^= 1; break;
        case 5: bytes[bytes.size() - 33] = 0; break;
        case 6: bytes.push_back(0); break;
        }
        rehash(bytes);
        check("重算 digest 不能混淆版本/kind/key/mount/原始请求",
              fm::decode_manager_mount_request_record(identity, key(10), bytes, &loaded, &error) == FASTFS_STATUS_INVALID_ARGUMENT && loaded.original_payload.empty());
    }
    auto changed = record;
    changed.original_payload.push_back(0);
    check("OPEN 未知尾部不写入账本", fm::encode_manager_mount_request_record(identity, changed, &bytes, &error) == FASTFS_STATUS_INVALID_ARGUMENT);
    changed = record; changed.lease.mount_id = id(98);
    check("OPEN 不允许自行随机 mount ID", fm::encode_manager_mount_request_record(identity, changed, &bytes, &error) == FASTFS_STATUS_INVALID_ARGUMENT);
    changed = record; changed.lease.path = runtime + L"\\other\\" + record.lease.path.substr(record.lease.path.find_last_of(L'\\') + 1);
    check("OPEN 不允许冒充显式任意目录", fm::encode_manager_mount_request_record(identity, changed, &bytes, &error) == FASTFS_STATUS_INVALID_ARGUMENT);
    changed = record; changed.lease.path = root + record.lease.path.substr(runtime.size());
    check("尾部正确也不能越过精确隔离根；无 journal 写入",
          fm::publish_manager_mount_request_record(p, identity, changed, &loaded, &replayed, &error) == FASTFS_STATUS_ACCESS_DENIED &&
          GetFileAttributesW(journal.c_str()) == INVALID_FILE_ATTRIBUTES);
    check("OPEN 第一次无覆盖发布", fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) == FASTFS_STATUS_OK && !replayed);
    const auto final = fm::manager_mount_request_record_path(p, key(10));
    const auto before = read_bytes(final);
    check("OPEN 读盘有 kind 与完整原始字节", fm::load_manager_mount_request_record(p, identity, key(10), &loaded, &error) == FASTFS_STATUS_OK &&
          loaded.request_kind == 17 && loaded.original_payload == record.original_payload);
    check("OPEN exact replay 不改 final", fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) == FASTFS_STATUS_OK && replayed && read_bytes(final) == before);
    {
        const auto wrong = root + L"\\other-runtime-not-created";
        Environment mismatch(wrong);
        check("合法但不匹配的 runtime 根整表拒绝，不交付部分表",
            fm::recover_all_manager_mount_request_records(p, identity, &recovered, &error) == FASTFS_STATUS_ACCESS_DENIED && empty(recovered));
        check("不匹配根拒绝读取 OPEN 且原始账本保持", fm::load_manager_mount_request_record(p, identity,
            key(10), &loaded, &error) == FASTFS_STATUS_ACCESS_DENIED && loaded.original_payload.empty() &&
            read_bytes(final) == before && GetFileAttributesW(wrong.c_str()) == INVALID_FILE_ATTRIBUTES);
    }
    changed = record;
    fm::encode_open_mount_request(key(10), utf8(source) + "\\other.dwarfs", &changed.original_payload);
    check("OPEN 同 key 不同原始 source 冲突", fm::publish_manager_mount_request_record(p, identity, changed, &loaded, &replayed, &error) == FASTFS_STATUS_ALREADY_EXISTS && !replayed && read_bytes(final) == before);
    changed = record; changed.request_kind = 10; changed.original_payload = legacy_payload(changed.lease, source);
    check("OPEN 已绑定 key 不能由 MOUNT 覆盖", fm::publish_manager_mount_request_record(p, identity, changed, &loaded, &replayed, &error) == FASTFS_STATUS_ALREADY_EXISTS && read_bytes(final) == before);
    fm::ManagerMountRequestRecord legacy;
    check("第二 key 的真实目录准备", reserve(runtime, source, identity, 20, &legacy));
    const auto legacy_open = legacy;
    legacy.request_kind = 10; legacy.original_payload = legacy_payload(legacy.lease, source);
    check("旧 MOUNT 保留 envelope v1/kind10 字节布局", fm::encode_manager_mount_request_record(identity, legacy, &bytes, &error) == FASTFS_STATUS_OK && bytes[8] == 1 && bytes[104] == 10);
    check("旧 MOUNT 可与 OPEN 同目录域发布", fm::publish_manager_mount_request_record(p, identity, legacy, &loaded, &replayed, &error) == FASTFS_STATUS_OK && !replayed);
    check("MOUNT 已绑定 key 不能由 OPEN 覆盖", fm::publish_manager_mount_request_record(p, identity, legacy_open, &loaded, &replayed, &error) == FASTFS_STATUS_ALREADY_EXISTS);
    fm::ManagerMountRequestRecord third;
    check("第三 OPEN 发布准备", reserve(runtime, source, identity, 30, &third) &&
          fm::publish_manager_mount_request_record(p, identity, third, &loaded, &replayed, &error) == FASTFS_STATUS_OK && !replayed);
    fm::ManagerMountRequestRecord race;
    check("跨类型首次竞争独立 fixture", reserve(runtime, source, identity, 40, &race));
    auto race_legacy = race; race_legacy.request_kind = 10; race_legacy.original_payload = legacy_payload(race.lease, source);
    fm::ManagerMountRequestRecord a, b; bool ra = false, rb = false; std::string ea, eb;
    fastfs_status_t sa = FASTFS_STATUS_INTERNAL, sb = FASTFS_STATUS_INTERNAL;
    std::thread ta([&] { sa = fm::publish_manager_mount_request_record(p, identity, race, &a, &ra, &ea); });
    std::thread tb([&] { sb = fm::publish_manager_mount_request_record(p, identity, race_legacy, &b, &rb, &eb); });
    ta.join(); tb.join();
    const bool one_created = unsigned(sa == FASTFS_STATUS_OK && !ra) + unsigned(sb == FASTFS_STATUS_OK && !rb) == 1;
    check("跨类型竞争恰好一份 created，另一方仅冲突/BUSY", one_created &&
          (sa == FASTFS_STATUS_OK || sa == FASTFS_STATUS_BUSY || sa == FASTFS_STATUS_ALREADY_EXISTS) &&
          (sb == FASTFS_STATUS_OK || sb == FASTFS_STATUS_BUSY || sb == FASTFS_STATUS_ALREADY_EXISTS));
    const auto &winner = sa == FASTFS_STATUS_OK ? race : race_legacy;
    const auto &loser = sa == FASTFS_STATUS_OK ? race_legacy : race;
    check("竞争结果精确回放，失败方仍不可覆盖", fm::publish_manager_mount_request_record(p, identity, winner, &loaded, &replayed, &error) == FASTFS_STATUS_OK && replayed &&
          fm::publish_manager_mount_request_record(p, identity, loser, &loaded, &replayed, &error) == FASTFS_STATUS_ALREADY_EXISTS);
    check("混合整表恢复为同一 Reserved registry", fm::recover_all_manager_mount_request_records(p, identity, &recovered, &error) == FASTFS_STATUS_OK &&
          recovered.records.size() == 4 && recovered.leases);
    bool verified = recovered.records.size() == 4;
    for (const auto &saved : recovered.records) verified = verified && saved.lease.state == fm::MountPointLeaseState::Reserved &&
        recovered.leases->revalidate(saved.lease.mount_id, saved.lease.request_key, &error) == FASTFS_STATUS_OK;
    check("整表逐项 HANDLE identity 重验，无 READY", verified);
    fm::MountPointLeaseSnapshot conflict;
    check("显式/自动入口共用恢复表，别的 key 不抢 identity", recovered.leases &&
          recovered.leases->bind_existing(record.lease.path, id(90), key(80), &conflict, &replayed, &error) == FASTFS_STATUS_ALREADY_EXISTS);
    check("真正新进程从混合 final/原始 OPEN 恢复占用", child(image, runtime));
    fm::ManagerMountRequestRecoveryLimits limits;
    limits.max_records = 3;
    check("final 条数超限清空旧结果/registry", fm::recover_all_manager_mount_request_records(p, identity, &recovered, &error, limits) == FASTFS_STATUS_BUSY && empty(recovered));
    limits = {}; limits.max_bytes = 1;
    check("总字节预算在读入前拒绝，不交付部分表", fm::recover_all_manager_mount_request_records(p, identity, &recovered, &error, limits) == FASTFS_STATUS_BUSY && empty(recovered));
    size_t aggregate = 0;
    for (const auto &saved : {record, legacy, third, winner}) aggregate += read_bytes(fm::manager_mount_request_record_path(p, saved.lease.request_key)).size();
    limits = {}; limits.max_bytes = aggregate; limits.max_records = 4;
    check("总字节/条数精确边界可恢复", fm::recover_all_manager_mount_request_records(p, identity, &recovered, &error, limits) == FASTFS_STATUS_OK && recovered.records.size() == 4);
    limits.max_bytes = aggregate - 1;
    check("总字节差一个字节拒绝且撤销整个输出", fm::recover_all_manager_mount_request_records(p, identity, &recovered, &error, limits) == FASTFS_STATUS_BUSY && empty(recovered));
    limits = {}; limits.max_records = FASTFS_MANAGER_MAX_MOUNTS + 1;
    check("调用方不能放大硬上限", fm::recover_all_manager_mount_request_records(p, identity, &recovered, &error, limits) == FASTFS_STATUS_INVALID_ARGUMENT && empty(recovered));
    check("canonical 发布前 partial 只留现场不读内容", write_new(journal + L"\\.partial-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", {1, 2, 3}, identity) &&
          fm::recover_all_manager_mount_request_records(p, identity, &recovered, &error) == FASTFS_STATUS_OK && recovered.records.size() == 4);
    limits = {}; limits.max_entries = 4;
    check("partial 也消耗目录项预算", fm::recover_all_manager_mount_request_records(p, identity, &recovered, &error, limits) == FASTFS_STATUS_BUSY && empty(recovered));

    // 每个损坏向量使用不同的已验证 owned runtime，既有成功 final 从不改写/删除。
    for (int mutation = 0; mutation < (admin ? 7 : 6); ++mutation) {
        const auto bad_runtime = root + L"\\bad-runtime-" + std::to_wstring(mutation);
        const auto bad_directory = bad_runtime + L"\\mount-request-journal-v1";
        check("独立负向 runtime/私有目录创建", directory(bad_runtime, identity) && directory(bad_directory, identity, true));
        Environment bad_env(bad_runtime); const auto bad_paths = paths(bad_runtime);
        auto good = legacy;
        good.lease.request_key = key(50); good.original_payload = legacy_payload(good.lease, source);
        fm::encode_manager_mount_request_record(identity, good, &bytes, &error);
        check("负向整表先有一条合法 MOUNT，不伪装空目录", write_new(fm::manager_mount_request_record_path(bad_paths, good.lease.request_key), bytes, identity));
        bool prepared = false; fastfs_status_t expected = FASTFS_STATUS_INVALID_DATA;
        if (mutation == 0) prepared = write_new(bad_directory + L"\\unknown.txt", {1}, identity);
        if (mutation == 1) prepared = write_new(bad_directory + L"\\.partial-unknown", {1}, identity);
        if (mutation == 2) { prepared = directory(bad_directory + L"\\subdirectory", identity); expected = FASTFS_STATUS_ACCESS_DENIED; }
        if (mutation == 3) {
            auto bad = good; bad.lease.request_key = key(60); bad.original_payload = legacy_payload(bad.lease, source);
            fm::encode_manager_mount_request_record(identity, bad, &bytes, &error); bytes.back() ^= 1;
            prepared = write_new(fm::manager_mount_request_record_path(bad_paths, bad.lease.request_key), bytes, identity);
            expected = FASTFS_STATUS_INVALID_ARGUMENT;
        }
        if (mutation == 4) {
            auto duplicate = good; duplicate.lease.request_key = key(60); duplicate.lease.mount_id = id(95);
            duplicate.original_payload = legacy_payload(duplicate.lease, source);
            fm::encode_manager_mount_request_record(identity, duplicate, &bytes, &error);
            prepared = write_new(fm::manager_mount_request_record_path(bad_paths, duplicate.lease.request_key), bytes, identity);
            expected = FASTFS_STATUS_ALREADY_EXISTS;
        }
        if (mutation == 5) {
            // envelope/payload key 与 canonical 文件名必须一致。
            prepared = write_new(fm::manager_mount_request_record_path(bad_paths, key(60)), bytes, identity);
            expected = FASTFS_STATUS_INVALID_ARGUMENT;
        }
        if (mutation == 6) {
            // 名字像 canonical partial 的 reparse 也不能被当普通残留静默忽略。
            prepared = CreateSymbolicLinkW((bad_directory + L"\\.partial-cccccccccccccccccccccccccccccccc").c_str(),
                source.c_str(), SYMBOLIC_LINK_FLAG_DIRECTORY) != FALSE;
            expected = FASTFS_STATUS_ACCESS_DENIED;
        }
        check("负向额外项构造成功", prepared);
        check("未知/损坏/重名 identity/key 不交付部分恢复表",
              prepared && fm::recover_all_manager_mount_request_records(bad_paths, identity, &recovered, &error) == expected && empty(recovered));
        if (mutation == 4) {
            check("整表 identity 冲突后全部私有 pin 已释放，仅移动精确 owned leaf",
                  MoveFileW(legacy.lease.path.c_str(), (legacy.lease.path + L"-retained-after-collision").c_str()) != FALSE);
        }
    }
    {
        const auto replaced_runtime = root + L"\\identity-runtime";
        check("目录替换独立 runtime", directory(replaced_runtime, identity));
        Environment replaced_env(replaced_runtime); fm::ManagerMountRequestRecord original;
        check("目录替换前原始 OPEN 发布", reserve(replaced_runtime, source, identity, 70, &original) &&
              fm::publish_manager_mount_request_record(paths(replaced_runtime), identity, original, &loaded, &replayed, &error) == FASTFS_STATUS_OK);
        check("仅移动精确 owned leaf，旧 identity 现场保留", MoveFileW(original.lease.path.c_str(), (original.lease.path + L"-retained-old").c_str()) != FALSE);
        fm::ManagerMountRequestRecord replacement;
        check("原路径重新分配为不同 identity", reserve(replaced_runtime, source, identity, 70, &replacement) && !(replacement.lease.directory == original.lease.directory));
        check("整表遇到替换目录返回 BUSY，不恢复旧授权", fm::recover_all_manager_mount_request_records(paths(replaced_runtime), identity, &recovered, &error) == FASTFS_STATUS_BUSY && empty(recovered));
    }
    check("成功 final 始终未被其他向量覆盖", read_bytes(final) == before);
    std::printf("SUMMARY %d PASS / %d FAIL; fixtures retained; no Service/Worker/pipe\n", passed, failed);
    return failed ? 1 : 0;
}
