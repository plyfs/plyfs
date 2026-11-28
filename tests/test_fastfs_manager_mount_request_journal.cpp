// FA06.04：仅唯一 build-tree 合成目录/进程；不挂载、不连接 pipe/SCM、不删除。
#include "runtime/manager/manager_mount_request_journal.h"
#include "runtime/service/persistent_mount_catalog.h"
#include <aclapi.h>
#include <sddl.h>
#include <bcrypt.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <thread>

namespace fm = fastfs::manager;
namespace {
unsigned total = 0, failures = 0;
void check(const char *name, bool ok)
{
    ++total; if (!ok) ++failures;
    std::printf("%s: %s (win32=%lu)\n", ok ? "PASS" : "FAIL", name, GetLastError()); std::fflush(stdout);
}
fastfs_runtime_id id(uint8_t seed)
{
    fastfs_runtime_id result; fastfs_runtime_id_init(&result); result.bytes[0] = seed; return result;
}
fastfs_request_key key(uint8_t seed)
{
    fastfs_request_key result{}; result.struct_size = sizeof(result); result.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    result.client_id = id(seed); result.request_id = id(seed + 1); return result;
}
fm::ManagerRuntimePaths paths(const std::wstring &root) { return {root, root + L"\\sessions", root + L"\\manager.json"}; }
std::string utf8(const std::wstring &input)
{
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, input.data(), static_cast<int>(input.size()), nullptr, 0, nullptr, nullptr);
    std::string text(size, 0);
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, input.data(), static_cast<int>(input.size()), text.data(), size, nullptr, nullptr);
    return text;
}
std::wstring wide(const char *input)
{
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input, -1, nullptr, 0);
    if (size <= 0) return {};
    std::wstring text(size, 0); MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input, -1, text.data(), size); text.pop_back(); return text;
}
struct Environment final {
    std::wstring name, old; bool present;
    Environment(const wchar_t *variable, const wchar_t *value) : name(variable)
    {
        wchar_t buffer[32768]{}; SetLastError(ERROR_SUCCESS);
        const DWORD size = GetEnvironmentVariableW(variable, buffer, 32768);
        present = size != 0 || GetLastError() != ERROR_ENVVAR_NOT_FOUND;
        if (size < 32768) old.assign(buffer, size);
        SetEnvironmentVariableW(variable, value);
    }
    ~Environment() { SetEnvironmentVariableW(name.c_str(), present ? old.c_str() : nullptr); }
};
bool create_directory(const std::wstring &path, const fm::UserSessionIdentity &identity, bool user_only = false)
{
    PSECURITY_DESCRIPTOR sd = nullptr;
    const auto sddl = L"O:" + identity.user_sid_text + L"D:P(A;" + std::wstring(user_only ? L"" : L"OICI") +
        L";FA;;;" + identity.user_sid_text + L")" + (user_only ? L"" : L"(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) return false;
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), sd, FALSE};
    const bool ok = CreateDirectoryW(path.c_str(), &attributes) != FALSE; LocalFree(sd); return ok;
}
std::vector<uint8_t> payload(const fm::MountPointLeaseSnapshot &lease, const std::wstring &source, bool temporary = false)
{
    fastfs_manager_mount_request request; fastfs_manager_mount_request_init(&request);
    request.request_key = lease.request_key; request.frontend = FASTFS_FRONTEND_PROJFS;
    request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT; request.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    request.required_capabilities = FASTFS_RUNTIME_CAP_PROCESS_PLAN;
    request.lifetime_mode = temporary ? FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY : FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT;
    if (!temporary) request.persistent_mount_id = lease.mount_id;
    const auto source_text = utf8(source), mount_text = utf8(lease.path);
    fastfs_wire_span_init(&request.source, sizeof(request), source_text.size());
    fastfs_wire_span_init(&request.mount_point, sizeof(request) + source_text.size(), mount_text.size());
    std::vector<uint8_t> bytes(sizeof(request) + source_text.size() + mount_text.size(), 0);
    std::memcpy(bytes.data(), &request, sizeof(request));
    std::memcpy(bytes.data() + request.source.offset, source_text.data(), source_text.size());
    std::memcpy(bytes.data() + request.mount_point.offset, mount_text.data(), mount_text.size()); return bytes;
}
bool write_fixture_file(const std::wstring &path, const std::vector<uint8_t> &bytes, const fm::UserSessionIdentity &identity)
{
    PSECURITY_DESCRIPTOR sd = nullptr;
    const auto text = L"O:" + identity.user_sid_text + L"D:P(A;;FA;;;" + identity.user_sid_text + L")";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(text.c_str(), SDDL_REVISION_1, &sd, nullptr)) return false;
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), sd, FALSE};
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, &attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    LocalFree(sd); if (file == INVALID_HANDLE_VALUE) return false;
    DWORD count = 0; const bool ok = WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) &&
        count == bytes.size() && FlushFileBuffers(file); CloseHandle(file); return ok;
}
std::vector<uint8_t> read_bytes(const std::wstring &path)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return {};
    LARGE_INTEGER size{}; GetFileSizeEx(file, &size);
    std::vector<uint8_t> bytes(static_cast<size_t>(size.QuadPart)); DWORD count = 0;
    if (!ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) || count != bytes.size()) bytes.clear();
    CloseHandle(file); return bytes;
}
std::wstring security_text(const std::wstring &path)
{
    PSECURITY_DESCRIPTOR sd = nullptr; LPWSTR text = nullptr;
    if (GetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        nullptr, nullptr, nullptr, nullptr, &sd) != ERROR_SUCCESS) return {};
    std::wstring result;
    if (ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &text, nullptr)) { result = text; LocalFree(text); }
    LocalFree(sd); return result;
}
void rehash(std::vector<uint8_t> &bytes)
{
    BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size() - 32), bytes.data() + bytes.size() - 32, 32);
}
bool child(const std::wstring &image, const std::wstring &runtime, const wchar_t *mode)
{
    std::wstring command = L"\"" + image + L"\" " + mode + L" \"" + runtime + L"\"";
    STARTUPINFOW startup{}; startup.cb = sizeof(startup); PROCESS_INFORMATION process{};
    if (!CreateProcessW(image.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process)) return false;
    const DWORD wait = WaitForSingleObject(process.hProcess, 10000);
    if (wait != WAIT_OBJECT_0) { TerminateProcess(process.hProcess, 99); WaitForSingleObject(process.hProcess, 3000); }
    DWORD code = 99; GetExitCodeProcess(process.hProcess, &code); CloseHandle(process.hThread); CloseHandle(process.hProcess);
    return wait == WAIT_OBJECT_0 && code == 0;
}
bool change_dacl(const std::wstring &path, const std::wstring &sddl)
{
    PSECURITY_DESCRIPTOR sd = nullptr; PACL acl = nullptr; BOOL present = FALSE, defaulted = FALSE;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) return false;
    const bool ok = GetSecurityDescriptorDacl(sd, &present, &acl, &defaulted) && present &&
        SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, acl, nullptr) == ERROR_SUCCESS;
    LocalFree(sd); return ok;
}
}

int main(int argc, char **argv)
{
    fm::UserSessionIdentity identity;
    if (!fm::capture_current_user_session(&identity)) return 1;
    wchar_t module[32768]{}; GetModuleFileNameW(nullptr, module, 32768);
    const std::wstring image(module), build = image.substr(0, image.find_last_of(L"\\/"));
    std::string error; fm::ManagerMountRequestRecord decoded; bool replayed = false;
    if (argc == 3) {
        const auto runtime = wide(argv[2]);
        const auto prefix = build + L"\\test-work\\fa06-request-journal-";
        if (runtime.rfind(prefix, 0) != 0 || runtime.find(L"..") != std::wstring::npos || runtime.size() < 8 ||
            runtime.substr(runtime.size() - 8) != L"\\runtime") return 2;
        Environment env(L"FASTFS_MANAGER_RUNTIME_ROOT", runtime.c_str());
        if (std::strcmp(argv[1], "--recover-child") == 0) {
            fm::MountPointLeaseRegistry restored(identity);
            const auto status = fm::recover_manager_mount_request_record(paths(runtime), identity, key(10), restored, &decoded, &replayed, &error);
            return status == FASTFS_STATUS_OK && !replayed && decoded.lease.state == fm::MountPointLeaseState::Reserved &&
                restored.revalidate(decoded.lease.mount_id, decoded.lease.request_key, &error) == FASTFS_STATUS_OK ? 0 : 3;
        }
        if (std::strcmp(argv[1], "--incomplete-child") == 0) {
            // 模拟发布前退出：只留下合成 partial；没有 final 文件即没有受理事实。
            const auto directory = runtime + L"\\mount-request-journal-v1";
            return create_directory(directory, identity, true) &&
                write_fixture_file(directory + L"\\.partial-interrupted-fixture", {1, 2, 3}, identity) ? 0 : 4;
        }
        return 2;
    }
    if (argc != 1) return 2;
    const auto root = build + L"\\test-work\\fa06-request-journal-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    const auto runtime = root + L"\\runtime", source = root + L"\\source", cache = root + L"\\cache";
    std::printf("TEST_ROOT=%ls\n", root.c_str());
    uint8_t administrators[SECURITY_MAX_SID_SIZE]{}; DWORD admin_size = sizeof(administrators); BOOL enabled_admin = FALSE;
    CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, administrators, &admin_size);
    CheckTokenMembership(nullptr, administrators, &enabled_admin);
    std::printf("ENABLED_ADMIN=%s\n", enabled_admin ? "true" : "false");
    check("唯一 build-tree fixture，显式当前用户 owner", create_directory(root, identity) && create_directory(runtime, identity) &&
        create_directory(source, identity) && create_directory(cache, identity));
    if (failures) return 1;
    Environment env(L"FASTFS_MANAGER_RUNTIME_ROOT", runtime.c_str());
    const auto p = paths(runtime);
    const auto directory = runtime + L"\\mount-request-journal-v1";
    check("load 缺失记录 NOT_FOUND，不创建 journal", fm::load_manager_mount_request_record(p, identity, key(10), &decoded, &error) == FASTFS_STATUS_NOT_FOUND &&
        decoded.original_payload.empty() && GetFileAttributesW(directory.c_str()) == INVALID_FILE_ATTRIBUTES);
    fm::ManagerMountRequestRecord record;
    {
        fm::MountPointLeaseRegistry allocator(identity);
        check("真实目录租约分配，只用于元数据专项", allocator.reserve_automatic({runtime, runtime + L"\\mounts-v1", true}, id(50), key(10),
            {source, cache}, &record.lease, &replayed, &error) == FASTFS_STATUS_OK && !replayed);
    }
    if (failures) return 1;
    record.original_payload = payload(record.lease, source);
    std::vector<uint8_t> encoded;
    check("原始 explicit MOUNT + Reserved identity 编码", fm::encode_manager_mount_request_record(identity, record, &encoded, &error) == FASTFS_STATUS_OK);
    check("完整字节解码，key/path/128-bit identity 保留", fm::decode_manager_mount_request_record(identity, key(10), encoded, &decoded, &error) == FASTFS_STATUS_OK &&
        decoded.original_payload == record.original_payload && decoded.lease.path == record.lease.path && decoded.lease.directory == record.lease.directory);
    {
        auto unicode = record; unicode.original_payload = payload(unicode.lease, source + L"\\中文源");
        std::vector<uint8_t> bytes;
        check("合法 UTF-8 原始请求逐字节保留，不读取 source", fm::encode_manager_mount_request_record(identity, unicode, &bytes, &error) == FASTFS_STATUS_OK &&
            fm::decode_manager_mount_request_record(identity, key(10), bytes, &decoded, &error) == FASTFS_STATUS_OK && decoded.original_payload == unicode.original_payload);
        unicode.original_payload[sizeof(fastfs_manager_mount_request)] = 0xff;
        check("原始 source 非法 UTF-8 拒绝", fm::encode_manager_mount_request_record(identity, unicode, &bytes, &error) == FASTFS_STATUS_INVALID_ARGUMENT);
        bytes.assign(fm::kManagerMountRequestRecordMaxBytes + 1, 0);
        check("超长文件字节有界拒绝", fm::decode_manager_mount_request_record(identity, key(10), bytes, &decoded, &error) == FASTFS_STATUS_INVALID_ARGUMENT);
    }
    for (size_t length : {size_t(0), size_t(107), encoded.size() - 1}) {
        auto bytes = encoded; bytes.resize(length);
        check("截断失败清空成功输出", fm::decode_manager_mount_request_record(identity, key(10), bytes, &decoded, &error) == FASTFS_STATUS_INVALID_ARGUMENT && decoded.lease.path.empty());
    }
    for (size_t offset : {size_t(0), size_t(8), size_t(12), size_t(16), size_t(20), size_t(24), size_t(28), size_t(104), encoded.size() - 1}) {
        auto bytes = encoded; bytes[offset] ^= 1;
        check("magic/schema/长度/SID/session/kind/digest 变更拒绝", fm::decode_manager_mount_request_record(identity, key(10), bytes, &decoded, &error) == FASTFS_STATUS_INVALID_ARGUMENT);
    }
    for (size_t offset : {size_t(32), size_t(48), size_t(64), size_t(88), size_t(108)}) {
        auto bytes = encoded; bytes[offset] ^= 1; rehash(bytes);
        const auto status = fm::decode_manager_mount_request_record(identity, key(10), bytes, &decoded, &error);
        if (offset == 88) check("digest 非授权：identity 变更可解码但仅是待重验的历史事实", status == FASTFS_STATUS_OK);
        else check("重算 digest 不能绕过 key/mount/SID 交叉校验", status == FASTFS_STATUS_INVALID_ARGUMENT);
    }
    {
        auto bytes = encoded; bytes.push_back(0);
        check("未知尾部不忽略", fm::decode_manager_mount_request_record(identity, key(10), bytes, &decoded, &error) == FASTFS_STATUS_INVALID_ARGUMENT);
    }
    auto changed = record; changed.original_payload.back() = 0;
    check("payload NUL 不可持久化", fm::encode_manager_mount_request_record(identity, changed, &encoded, &error) == FASTFS_STATUS_INVALID_ARGUMENT && encoded.empty());
    changed = record; changed.original_payload.push_back(0);
    check("原始请求未知尾部不可持久化", fm::encode_manager_mount_request_record(identity, changed, &encoded, &error) == FASTFS_STATUS_INVALID_ARGUMENT);
    changed = record; changed.lease.state = fm::MountPointLeaseState::Ready;
    check("READY 不写入 immutable 恢复记录", fm::encode_manager_mount_request_record(identity, changed, &encoded, &error) == FASTFS_STATUS_INVALID_ARGUMENT);
    changed = record; changed.lease.directory.file_id.fill(0);
    check("零 file identity 拒绝", fm::encode_manager_mount_request_record(identity, changed, &encoded, &error) == FASTFS_STATUS_INVALID_ARGUMENT);
    changed = record; changed.lease.mount_id = id(51);
    check("persistent mount ID 交叉绑定", fm::encode_manager_mount_request_record(identity, changed, &encoded, &error) == FASTFS_STATUS_INVALID_ARGUMENT);
    changed = record; changed.original_payload = payload(changed.lease, source, true);
    check("临时 mount ID 不允许独立随机值", fm::encode_manager_mount_request_record(identity, changed, &encoded, &error) == FASTFS_STATUS_INVALID_ARGUMENT);
    fastfs::service::temporary_mount_id(changed.lease.request_key, &changed.lease.mount_id);
    changed.original_payload = payload(changed.lease, source, true);
    check("临时 FA10 key-derived mount ID codec 兼容", fm::encode_manager_mount_request_record(identity, changed, &encoded, &error) == FASTFS_STATUS_OK);
    auto foreign = identity; ++foreign.session_id;
    check("错误 session 发布无副作用", fm::publish_manager_mount_request_record(p, foreign, record, &decoded, &replayed, &error) == FASTFS_STATUS_ACCESS_DENIED &&
        GetFileAttributesW(directory.c_str()) == INVALID_FILE_ATTRIBUTES);
    {
        auto outsider = identity; DWORD size = SECURITY_MAX_SID_SIZE; outsider.user_sid.resize(size);
        CreateWellKnownSid(WinWorldSid, nullptr, outsider.user_sid.data(), &size); outsider.user_sid.resize(size); outsider.user_sid_text = L"S-1-1-0";
        check("其他 SID 不能发布 caller 记录", fm::publish_manager_mount_request_record(p, outsider, record, &decoded, &replayed, &error) == FASTFS_STATUS_ACCESS_DENIED &&
            GetFileAttributesW(directory.c_str()) == INVALID_FILE_ATTRIBUTES);
    }
    changed = record; changed.lease.directory.file_id[0] ^= 1;
    check("自报 identity 发布前 HANDLE 重验拒绝，无 journal", fm::publish_manager_mount_request_record(p, identity, changed, &decoded, &replayed, &error) == FASTFS_STATUS_BUSY &&
        GetFileAttributesW(directory.c_str()) == INVALID_FILE_ATTRIBUTES);
    check("第一次完整 flush + 无覆盖发布", fm::publish_manager_mount_request_record(p, identity, record, &decoded, &replayed, &error) == FASTFS_STATUS_OK && !replayed &&
        decoded.original_payload == record.original_payload);
    const auto final = fm::manager_mount_request_record_path(p, record.lease.request_key);
    const auto before = read_bytes(final);
    const auto acl = security_text(final);
    check("文件/目录 protected user-only ACL，owner 为当前用户", !acl.empty() && acl.find(identity.user_sid_text) != std::wstring::npos &&
        acl.find(L"D:P") != std::wstring::npos && security_text(directory).find(L"D:P") != std::wstring::npos);
    check("同 key exact replay 原字节/ACL 不变", fm::publish_manager_mount_request_record(p, identity, record, &decoded, &replayed, &error) == FASTFS_STATUS_OK && replayed &&
        read_bytes(final) == before && security_text(final) == acl);
    {
        const bool impersonated = ImpersonateSelf(SecurityImpersonation) != FALSE;
        const auto status = impersonated ? fm::load_manager_mount_request_record(p, identity, key(10), &decoded, &error) : FASTFS_STATUS_INTERNAL;
        const bool reverted = RevertToSelf() != FALSE;
        check("线程 impersonation 拒绝并恢复上下文", impersonated && reverted && status == FASTFS_STATUS_ACCESS_DENIED && decoded.original_payload.empty());
    }
    changed = record; changed.original_payload = payload(changed.lease, cache);
    check("同 key 不同完整请求冲突，无覆盖", fm::publish_manager_mount_request_record(p, identity, changed, &decoded, &replayed, &error) == FASTFS_STATUS_ALREADY_EXISTS &&
        decoded.original_payload.empty() && !replayed && read_bytes(final) == before);
    check("真正新进程读盘恢复只得到 Reserved", child(image, runtime, L"--recover-child"));
    {
        fm::MountPointLeaseRegistry recovered(identity);
        check("新 registry 重读重开真实 identity", fm::recover_manager_mount_request_record(p, identity, key(10), recovered, &decoded, &replayed, &error) == FASTFS_STATUS_OK && !replayed &&
            decoded.lease.state == fm::MountPointLeaseState::Reserved);
        check("同进程重复恢复 exact replay", fm::recover_manager_mount_request_record(p, identity, key(10), recovered, &decoded, &replayed, &error) == FASTFS_STATUS_OK && replayed);
        check("恢复没有 READY/释放权限", recovered.transition(record.lease.mount_id, key(10), fm::MountPointLeaseState::Ready, &error) == FASTFS_STATUS_INVALID_ARGUMENT &&
            recovered.release_retained(record.lease.mount_id, key(10), {true, true, true, true, true}, &error) == FASTFS_STATUS_BUSY);
        fm::MountPointLeaseSnapshot conflict;
        check("不同 key/显式入口同 identity 冲突", recovered.bind_existing(record.lease.path, id(52), key(20), &conflict, &replayed, &error) == FASTFS_STATUS_ALREADY_EXISTS);
    }
    {
        auto bad_paths = p; bad_paths.sessions_root += L"-wrong";
        check("伪造派生路径拒绝", fm::load_manager_mount_request_record(bad_paths, identity, key(10), &decoded, &error) == FASTFS_STATUS_INVALID_ARGUMENT);
        Environment bad(L"FASTFS_MANAGER_RUNTIME_ROOT", L"");
        check("空隔离根不回退生产路径", fm::load_manager_mount_request_record(p, identity, key(10), &decoded, &error) == FASTFS_STATUS_INVALID_ARGUMENT);
    }
    {
        check("错误 key 不取得其他请求", fm::load_manager_mount_request_record(p, identity, key(12), &decoded, &error) == FASTFS_STATUS_NOT_FOUND);
        HANDLE held = CreateFileW(final.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        check("不可确认文件共享占用返回 BUSY，输出为空", held != INVALID_HANDLE_VALUE &&
            fm::load_manager_mount_request_record(p, identity, key(10), &decoded, &error) == FASTFS_STATUS_BUSY && decoded.original_payload.empty());
        if (held != INVALID_HANDLE_VALUE) CloseHandle(held);
    }
    {
        fm::ManagerMountRequestRecord concurrent;
        fm::MountPointLeaseRegistry allocator(identity);
        check("首次并发发布 fixture 创建", allocator.reserve_automatic({runtime, runtime + L"\\mounts-v1", true}, id(60), key(30),
            {source, cache}, &concurrent.lease, &replayed, &error) == FASTFS_STATUS_OK);
        concurrent.original_payload = payload(concurrent.lease, source);
        fm::ManagerMountRequestRecord a, b; bool ra = false, rb = false; std::string ea, eb;
        fastfs_status_t sa = FASTFS_STATUS_INTERNAL, sb = FASTFS_STATUS_INTERNAL;
        std::thread ta([&] { sa = fm::publish_manager_mount_request_record(p, identity, concurrent, &a, &ra, &ea); });
        std::thread tb([&] { sb = fm::publish_manager_mount_request_record(p, identity, concurrent, &b, &rb, &eb); });
        ta.join(); tb.join();
        const unsigned created = unsigned(sa == FASTFS_STATUS_OK && !ra) + unsigned(sb == FASTFS_STATUS_OK && !rb);
        const bool safe = (sa == FASTFS_STATUS_OK || sa == FASTFS_STATUS_BUSY) && (sb == FASTFS_STATUS_OK || sb == FASTFS_STATUS_BUSY);
        check("首次并发恰好一次 created，竞争者仅 replay/BUSY", created == 1 && safe);
        check("并发结束同 key 必可 exact replay", fm::publish_manager_mount_request_record(p, identity, concurrent, &decoded, &replayed, &error) == FASTFS_STATUS_OK && replayed &&
            decoded.original_payload == concurrent.original_payload);
    }
    {
        fm::ManagerMountRequestRecord a, b; bool ra = false, rb = false; std::string ea, eb;
        fastfs_status_t sa = FASTFS_STATUS_INTERNAL, sb = FASTFS_STATUS_INTERNAL;
        std::thread ta([&] { sa = fm::publish_manager_mount_request_record(p, identity, record, &a, &ra, &ea); });
        std::thread tb([&] { sb = fm::publish_manager_mount_request_record(p, identity, record, &b, &rb, &eb); });
        ta.join(); tb.join();
        check("并发 exact replay 不创建新记录", sa == FASTFS_STATUS_OK && sb == FASTFS_STATUS_OK && ra && rb && read_bytes(final) == before);
    }
    {
        auto corrupted = record; corrupted.lease.request_key = key(40); corrupted.original_payload = payload(corrupted.lease, source);
        std::vector<uint8_t> bytes;
        fm::encode_manager_mount_request_record(identity, corrupted, &bytes, &error); bytes.back() ^= 1;
        const auto corrupt_path = fm::manager_mount_request_record_path(p, key(40));
        check("精确合成损坏文件创建", write_fixture_file(corrupt_path, bytes, identity));
        const auto security_before = security_text(corrupt_path);
        check("损坏 final 拒绝，load 不修复或删除", fm::load_manager_mount_request_record(p, identity, key(40), &decoded, &error) == FASTFS_STATUS_INVALID_ARGUMENT &&
            read_bytes(corrupt_path) == bytes && security_text(corrupt_path) == security_before);
        check("已有损坏 final publish 也不覆盖", fm::publish_manager_mount_request_record(p, identity, corrupted, &decoded, &replayed, &error) == FASTFS_STATUS_INVALID_ARGUMENT &&
            read_bytes(corrupt_path) == bytes && security_text(corrupt_path) == security_before);
        auto bad_acl = record; bad_acl.lease.request_key = key(42); bad_acl.original_payload = payload(bad_acl.lease, source);
        fm::encode_manager_mount_request_record(identity, bad_acl, &bytes, &error);
        const auto bad_path = fm::manager_mount_request_record_path(p, key(42));
        check("只在本轮文件加入未知写者负向 ACL", write_fixture_file(bad_path, bytes, identity) &&
            change_dacl(bad_path, L"D:P(A;;FA;;;" + identity.user_sid_text + L")(A;;FW;;;WD)"));
        const auto altered_acl = security_text(bad_path);
        check("非 user-only ACL 拒绝，绝不修复未知写者", fm::load_manager_mount_request_record(p, identity, key(42), &decoded, &error) == FASTFS_STATUS_ACCESS_DENIED &&
            security_text(bad_path) == altered_acl && read_bytes(bad_path) == bytes);
        auto linked_record = record; linked_record.lease.request_key = key(44); linked_record.original_payload = payload(linked_record.lease, source);
        fm::encode_manager_mount_request_record(identity, linked_record, &bytes, &error);
        const auto linked_path = fm::manager_mount_request_record_path(p, key(44));
        check("hardlink 前合法单链接 final 可读", write_fixture_file(linked_path, bytes, identity) &&
            fm::load_manager_mount_request_record(p, identity, key(44), &decoded, &error) == FASTFS_STATUS_OK);
        check("仅新增本轮 hardlink 别名，原 ACL/字节保持", CreateHardLinkW((directory + L"\\.hardlink-fixture").c_str(), linked_path.c_str(), nullptr) != FALSE);
        check("hardlink 恢复文件拒绝", fm::load_manager_mount_request_record(p, identity, key(44), &decoded, &error) == FASTFS_STATUS_ACCESS_DENIED);
        const auto symlink_path = fm::manager_mount_request_record_path(p, key(46));
        const bool symbolic = CreateSymbolicLinkW(symlink_path.c_str(), final.c_str(), SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE) != FALSE;
        const DWORD symlink_error = GetLastError();
        if (symbolic) check("symlink final 不跟随", fm::load_manager_mount_request_record(p, identity, key(46), &decoded, &error) == FASTFS_STATUS_ACCESS_DENIED);
        else if (!enabled_admin && symlink_error == ERROR_PRIVILEGE_NOT_HELD)
            std::printf("SKIP: Medium symlink construction privilege=1314; High acceptance required\n");
        else check("symlink fixture 构造", false);
        if (enabled_admin) {
            auto owner_record = record; owner_record.lease.request_key = key(48); owner_record.original_payload = payload(owner_record.lease, source);
            fm::encode_manager_mount_request_record(identity, owner_record, &bytes, &error);
            const auto owner_path = fm::manager_mount_request_record_path(p, key(48));
            check("High 仅在 owned 文件创建错误 owner fixture", write_fixture_file(owner_path, bytes, identity) &&
                SetNamedSecurityInfoW(const_cast<LPWSTR>(owner_path.c_str()), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                    administrators, nullptr, nullptr, nullptr) == ERROR_SUCCESS);
            const auto wrong_owner = security_text(owner_path);
            check("错误 owner 拒绝且不修复", fm::load_manager_mount_request_record(p, identity, key(48), &decoded, &error) == FASTFS_STATUS_ACCESS_DENIED &&
                security_text(owner_path) == wrong_owner);
        }
    }
    {
        check("HANDLE pin 不改变恢复记录/目录", read_bytes(final) == before && security_text(final) == acl);
        const auto retained = record.lease.path + L"-retained-old";
        // 无覆盖移动精确的本轮 fixture；无删除，旧/新目录均保留。
        check("释放所有 guard 后仅移动精确 owned leaf", GetFileAttributesW(retained.c_str()) == INVALID_FILE_ATTRIBUTES && MoveFileExW(record.lease.path.c_str(), retained.c_str(), 0));
        fm::MountPointLeaseRegistry replacement(identity); fm::MountPointLeaseSnapshot substituted;
        check("同路径新目录身份不同", replacement.reserve_automatic({runtime, runtime + L"\\mounts-v1", true}, record.lease.mount_id, key(10),
            {source, cache}, &substituted, &replayed, &error) == FASTFS_STATUS_OK && !(substituted.directory == record.lease.directory));
        fm::MountPointLeaseRegistry stale(identity);
        check("过期原路径恢复 BUSY，不接管替换目录", fm::recover_manager_mount_request_record(p, identity, key(10), stale, &decoded, &replayed, &error) == FASTFS_STATUS_BUSY &&
            decoded.lease.path.empty() && read_bytes(final) == before);
    }
    {
        const auto crash_root = root + L"\\interrupted", crash_runtime = crash_root + L"\\runtime";
        check("发布前退出 fixture 创建", create_directory(crash_root, identity) && create_directory(crash_runtime, identity));
        check("真实子进程退出，仅留下未完成 partial", child(image, crash_runtime, L"--incomplete-child"));
        Environment crash(L"FASTFS_MANAGER_RUNTIME_ROOT", crash_runtime.c_str());
        check("未发布 partial 不作为受理记录，保留现场", fm::load_manager_mount_request_record(paths(crash_runtime), identity, key(10), &decoded, &error) == FASTFS_STATUS_NOT_FOUND &&
            GetFileAttributesW((crash_runtime + L"\\mount-request-journal-v1\\.partial-interrupted-fixture").c_str()) != INVALID_FILE_ATTRIBUTES);
    }
    std::printf("%u/%u PASS; %u FAIL; fixture retained; no Service/Worker/pipe\n", total - failures, total, failures);
    return failures ? 1 : 0;
}
