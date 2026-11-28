/**
 * FA10 SHARE-50 caller-owned immutable persistent MOUNT outbox tests.
 *
 * This test uses a unique build-tree runtime root and only local filesystem
 * operations. It does not connect to Service, SCM, Manager, Worker, or helper.
 */

#include "runtime/manager/caller_mount_outbox.h"
#include "runtime/manager/manager_protocol.h"

#include <windows.h>
#include <aclapi.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

int g_tests = 0;
int g_failures = 0;

#define CHECK(name, expression) do {                                      \
    ++g_tests;                                                            \
    if (expression) {                                                     \
        std::printf("  PASS: %s\n", name);                              \
    } else {                                                              \
        std::printf("  FAIL: %s\n", name);                              \
        ++g_failures;                                                     \
    }                                                                     \
    std::fflush(stdout);                                                  \
} while (0)

void make_id(fastfs_runtime_id *out, uint8_t seed)
{
    fastfs_runtime_id_init(out);
    for (size_t index = 0; index < sizeof(out->bytes); ++index) {
        out->bytes[index] = static_cast<uint8_t>(seed + index + 1);
    }
}

void make_request_key(fastfs_request_key *out,
                      uint8_t client_seed,
                      uint8_t request_seed)
{
    std::memset(out, 0, sizeof(*out));
    out->struct_size = static_cast<uint32_t>(sizeof(*out));
    out->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&out->client_id, client_seed);
    make_id(&out->request_id, request_seed);
}

std::vector<uint8_t> make_payload(const fastfs_request_key &key,
                                 const std::string &source,
                                 const std::string &mount_point)
{
    fastfs_manager_mount_request request{};
    fastfs_manager_mount_request_init(&request);
    request.request_key = key;
    request.frontend = FASTFS_FRONTEND_PROJFS;
    request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    request.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    request.required_capabilities = FASTFS_RUNTIME_CAP_PROCESS_PLAN;
    request.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT;
    const size_t source_offset = sizeof(request);
    const size_t mount_offset = source_offset + source.size();
    fastfs_wire_span_init(&request.source, source_offset, source.size());
    fastfs_wire_span_init(&request.mount_point, mount_offset, mount_point.size());
    fastfs_wire_span_init(&request.upper_path, 0, 0);
    std::vector<uint8_t> payload(mount_offset + mount_point.size(), 0);
    std::memcpy(payload.data(), &request, sizeof(request));
    std::memcpy(payload.data() + source_offset, source.data(), source.size());
    std::memcpy(payload.data() + mount_offset,
                mount_point.data(), mount_point.size());
    return payload;
}

std::vector<uint8_t> make_intent(const std::vector<uint8_t> &payload)
{
    std::vector<uint8_t> intent = payload;
    const size_t key_offset = offsetof(fastfs_manager_mount_request, request_key);
    std::memset(intent.data() + key_offset +
                    offsetof(fastfs_request_key, client_id),
                0, sizeof(fastfs_runtime_id));
    std::memset(intent.data() + key_offset +
                    offsetof(fastfs_request_key, request_id),
                0, sizeof(fastfs_runtime_id));
    std::memset(intent.data() +
                    offsetof(fastfs_manager_mount_request,
                             persistent_mount_id),
                0, sizeof(fastfs_mount_id));
    return intent;
}

std::vector<uint8_t> with_mount_id(const std::vector<uint8_t> &payload,
                                   const fastfs_mount_id &mount_id)
{
    std::vector<uint8_t> result = payload;
    std::memcpy(result.data() +
                    offsetof(fastfs_manager_mount_request,
                             persistent_mount_id),
                &mount_id, sizeof(mount_id));
    return result;
}

bool ensure_directory(const std::wstring &path)
{
    if (CreateDirectoryW(path.c_str(), nullptr) != FALSE) return true;
    if (GetLastError() != ERROR_ALREADY_EXISTS) return false;
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

class ScopedEnvironment final {
public:
    ScopedEnvironment(const wchar_t *name, const std::wstring &value)
        : name_(name == nullptr ? L"" : name)
    {
        wchar_t buffer[32768] = {};
        const DWORD length = GetEnvironmentVariableW(
            name_.c_str(), buffer,
            static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
        had_value_ = length != 0 &&
                     length < sizeof(buffer) / sizeof(buffer[0]);
        if (had_value_) old_value_.assign(buffer, length);
        changed_ = !name_.empty() &&
                   SetEnvironmentVariableW(name_.c_str(), value.c_str()) != FALSE;
    }

    ~ScopedEnvironment()
    {
        if (!changed_) return;
        SetEnvironmentVariableW(name_.c_str(),
                                had_value_ ? old_value_.c_str() : nullptr);
    }

    bool changed() const noexcept { return changed_; }

private:
    std::wstring name_;
    std::wstring old_value_;
    bool had_value_ = false;
    bool changed_ = false;
};

bool dacl_is_protected_user_only(const std::wstring &path,
                                 const fastfs::manager::UserSessionIdentity &identity,
                                 bool directory)
{
    HANDLE handle = CreateFileW(
        path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT |
            (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0),
        nullptr);
    if (handle == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const DWORD query = GetSecurityInfo(
        handle, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, nullptr, &dacl, nullptr, &descriptor);
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    const bool result = query == ERROR_SUCCESS && descriptor != nullptr &&
        GetFileInformationByHandle(handle, &info) != FALSE &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
        (((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) == directory) &&
        owner != nullptr && EqualSid(owner,
            const_cast<uint8_t *>(identity.user_sid.data())) != FALSE &&
        dacl != nullptr && dacl->AceCount == 1 &&
        GetSecurityDescriptorControl(descriptor, &control, &revision) != FALSE &&
        (control & SE_DACL_PROTECTED) != 0;
    if (descriptor != nullptr) LocalFree(descriptor);
    CloseHandle(handle);
    return result;
}

bool corrupt_last_byte(const std::wstring &path)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                              OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER end{};
    bool ok = GetFileSizeEx(file, &end) != FALSE && end.QuadPart > 0;
    if (ok) {
        LARGE_INTEGER position{};
        position.QuadPart = -1;
        ok = SetFilePointerEx(file, position, nullptr, FILE_END) != FALSE;
    }
    uint8_t changed = 0;
    DWORD received = 0;
    if (ok) ok = ReadFile(file, &changed, sizeof(changed), &received, nullptr) != FALSE &&
                 received == sizeof(changed);
    changed ^= 0x01;
    if (ok) {
        LARGE_INTEGER position{};
        position.QuadPart = -1;
        ok = SetFilePointerEx(file, position, nullptr, FILE_END) != FALSE;
    }
    DWORD written = 0;
    if (ok) ok = WriteFile(file, &changed, sizeof(changed), &written, nullptr) != FALSE &&
                 written == sizeof(changed) && FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    return ok;
}

bool clear_dacl(const std::wstring &path)
{
    HANDLE file = CreateFileW(path.c_str(), READ_CONTROL | WRITE_DAC,
                              FILE_SHARE_READ | FILE_SHARE_WRITE |
                                  FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    const DWORD status = SetSecurityInfo(file, SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION, nullptr, nullptr, nullptr, nullptr);
    CloseHandle(file);
    return status == ERROR_SUCCESS;
}

struct ConcurrentCall final {
    HANDLE start_event = nullptr;
    fastfs::manager::ManagerRuntimePaths paths;
    fastfs::manager::UserSessionIdentity identity;
    fastfs_runtime_id operation_id{};
    fastfs_request_key key{};
    std::vector<uint8_t> intent;
    std::vector<uint8_t> payload;
    fastfs::manager::CallerMountOutboxPrepareStatus status =
        fastfs::manager::CallerMountOutboxPrepareStatus::Failed;
    fastfs::manager::CallerMountOutboxEntry entry;
    std::string error;
};

DWORD WINAPI concurrent_prepare(LPVOID parameter)
{
    auto *call = static_cast<ConcurrentCall *>(parameter);
    WaitForSingleObject(call->start_event, INFINITE);
    call->status = fastfs::manager::prepare_caller_mount_outbox(
        call->paths, call->identity, call->operation_id, call->key,
        call->intent, call->payload, &call->entry, &call->error);
    return 0;
}

} // namespace

int main()
{
    std::printf("==== FA10 SHARE-50 caller MOUNT outbox ====" "\n");
    wchar_t module[32768] = {};
    const DWORD length = GetModuleFileNameW(
        nullptr, module, static_cast<DWORD>(sizeof(module) / sizeof(module[0])));
    const std::wstring executable(module, length);
    const size_t slash = executable.find_last_of(L"\\/");
    const std::wstring module_dir = slash == std::wstring::npos
        ? std::wstring() : executable.substr(0, slash);
    const std::wstring root = module_dir + L"\\test-work\\fa10-caller-outbox-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    std::printf("TEST_ROOT=%ls\n", root.c_str());
    CHECK("唯一隔离 runtime 根可创建", ensure_directory(root));
    ScopedEnvironment runtime_root(L"FASTFS_MANAGER_RUNTIME_ROOT", root);
    CHECK("测试使用隔离 runtime 根", runtime_root.changed());

    fastfs::manager::UserSessionIdentity identity;
    CHECK("捕获当前用户 SID/session",
          fastfs::manager::capture_current_user_session(&identity) &&
              identity.is_valid());
    // High token 的默认 owner 是 Administrators；fixture 必须模拟当前用户私有根。
    CHECK("只为本轮唯一 fixture 根显式设置当前用户 owner",
          identity.is_valid() && SetNamedSecurityInfoW(const_cast<LPWSTR>(root.c_str()),
              SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
              identity.user_sid.data(), nullptr, nullptr, nullptr) == ERROR_SUCCESS);
    fastfs::manager::ManagerRuntimePaths paths;
    std::string error;
    CHECK("解析并创建隔离 Manager runtime/session",
          fastfs::manager::resolve_manager_runtime_paths(&paths, &error) &&
              fastfs::manager::ensure_manager_runtime_paths(paths, &error));

    fastfs_runtime_id operation_id{};
    CHECK("解析 32 位 operation ID",
          fastfs::manager::parse_caller_mount_operation_id(
              "00112233445566778899aabbccddeeff", &operation_id, &error));
    CHECK("operation ID 输出 canonical lowercase",
          fastfs::manager::caller_mount_operation_id_hex(operation_id) ==
              "00112233445566778899aabbccddeeff");
    const std::wstring outbox = paths.root + L"\\caller-mount-outbox";
    fastfs::manager::CallerMountOutboxEntry absent_entry;
    CHECK("STATUS load 在 outbox 缺失时只读失败且不创建目录",
          !fastfs::manager::load_caller_mount_outbox(
              paths, identity, operation_id, &absent_entry, &error) &&
              GetFileAttributesW(outbox.c_str()) == INVALID_FILE_ATTRIBUTES);
    fastfs::manager::ManagerRuntimePaths missing_root_paths;
    missing_root_paths.root = paths.root + L"-missing-read-only-root";
    missing_root_paths.sessions_root =
        missing_root_paths.root + L"\\sessions";
    missing_root_paths.manager_state_path =
        missing_root_paths.root + L"\\manager.json";
    CHECK("STATUS load 在 runtime root 缺失时只读失败且不创建根目录",
          !fastfs::manager::load_caller_mount_outbox(
              missing_root_paths, identity, operation_id,
              &absent_entry, &error) &&
              GetFileAttributesW(missing_root_paths.root.c_str()) ==
                  INVALID_FILE_ATTRIBUTES);
    fastfs_runtime_id invalid_id{};
    CHECK("拒绝零值 operation ID",
          !fastfs::manager::parse_caller_mount_operation_id(
              "00000000000000000000000000000000", &invalid_id, &error));
    CHECK("拒绝非十六进制 operation ID",
          !fastfs::manager::parse_caller_mount_operation_id(
              "00112233445566778899aabbccddeefg", &invalid_id, &error));

    fastfs_request_key key{};
    make_request_key(&key, 21, 41);
    const auto payload = make_payload(key, "C:/fa10/source.dwarfs",
                                      "C:/fa10/mount");
    const auto intent = make_intent(payload);
    fastfs::manager::CallerMountOutboxEntry created;
    const auto created_status = fastfs::manager::prepare_caller_mount_outbox(
        paths, identity, operation_id, key, intent, payload, &created, &error);
    const auto exact_created_payload =
        with_mount_id(payload, created.persistent_mount_id);
    CHECK("首次 prepare 原子创建并返回原始 request key",
          created_status ==
              fastfs::manager::CallerMountOutboxPrepareStatus::Created &&
              fastfs_request_key_equal(&created.request_key, &key) &&
              !fastfs_runtime_id_is_zero(&created.persistent_mount_id) &&
              !fastfs_runtime_id_equal(&created.persistent_mount_id,
                                       &operation_id) &&
              created.expected_catalog_revision == 0 &&
              created.mount_payload == exact_created_payload &&
              fastfs_manager_mount_request_is_valid(
                  reinterpret_cast<const fastfs_manager_mount_request *>(
                      created.mount_payload.data()),
                  created.mount_payload.size()) &&
              created.immutable_intent == intent);

    fastfs::manager::CallerMountOutboxEntry reopened;
    CHECK("独立 load 可重读完整 intent/payload/key",
          fastfs::manager::load_caller_mount_outbox(
              paths, identity, operation_id, &reopened, &error) &&
              fastfs_request_key_equal(&reopened.request_key, &key) &&
              fastfs_runtime_id_equal(&reopened.persistent_mount_id,
                                      &created.persistent_mount_id) &&
              reopened.expected_catalog_revision == 0 &&
              reopened.mount_payload == exact_created_payload &&
              reopened.immutable_intent == intent);
    fastfs::manager::CallerMountOutboxEntry created_by_mount;
    const bool created_loaded_by_mount =
        fastfs::manager::load_caller_mount_outbox_by_mount_id(
            paths, identity, created.persistent_mount_id,
            &created_by_mount, &error);
    CHECK("caller outbox 可按 persistent mount ID 唯一解析 request key",
          created_loaded_by_mount &&
              fastfs_request_key_equal(&created_by_mount.request_key, &key) &&
              fastfs_runtime_id_equal(&created_by_mount.persistent_mount_id,
                                      &created.persistent_mount_id));

    fastfs_request_key replacement_key{};
    make_request_key(&replacement_key, 101, 121);
    const auto replacement_payload = make_payload(
        replacement_key, "C:/fa10/source.dwarfs", "C:/fa10/mount");
    fastfs::manager::CallerMountOutboxEntry replayed;
    const auto replay_status = fastfs::manager::prepare_caller_mount_outbox(
        paths, identity, operation_id, replacement_key, intent,
        replacement_payload, &replayed, &error);
    CHECK("同 operation ID + 同 intent 忽略新候选 key 并原样重放旧记录",
          replay_status ==
              fastfs::manager::CallerMountOutboxPrepareStatus::Replayed &&
              fastfs_request_key_equal(&replayed.request_key, &key) &&
              fastfs_runtime_id_equal(&replayed.persistent_mount_id,
                                      &created.persistent_mount_id) &&
              replayed.mount_payload == exact_created_payload);

    const auto different_intent_payload = make_payload(
        replacement_key, "C:/fa10/other.dwarfs", "C:/fa10/mount");
    const auto different_intent = make_intent(different_intent_payload);
    fastfs::manager::CallerMountOutboxEntry conflict;
    CHECK("同 operation ID + 不同 intent 返回冲突",
          fastfs::manager::prepare_caller_mount_outbox(
              paths, identity, operation_id, replacement_key,
              different_intent, different_intent_payload,
              &conflict, &error) ==
              fastfs::manager::CallerMountOutboxPrepareStatus::Conflict);

    const std::string operation_hex =
        fastfs::manager::caller_mount_operation_id_hex(operation_id);
    const std::wstring operation_wide(operation_hex.begin(), operation_hex.end());
    const std::wstring record_path = outbox + L"\\" + operation_wide + L".fmo";
    CHECK("outbox 目录 DACL protected 且仅含当前用户 ACE",
          dacl_is_protected_user_only(outbox, identity, true));
    CHECK("持久记录 owner/DACL protected 且仅含当前用户 ACE",
          dacl_is_protected_user_only(record_path, identity, false));

    fastfs::manager::UserSessionIdentity different_identity = identity;
    different_identity.user_sid.back() ^= 1;
    fastfs::manager::CallerMountOutboxEntry foreign_entry;
    CHECK("SID 不匹配不能读取同一 outbox",
          !fastfs::manager::load_caller_mount_outbox(
              paths, different_identity, operation_id, &foreign_entry, &error));

    fastfs_runtime_id corrupt_id{};
    make_id(&corrupt_id, 151);
    fastfs_request_key corrupt_key{};
    make_request_key(&corrupt_key, 11, 31);
    const auto corrupt_payload = make_payload(
        corrupt_key, "C:/fa10/corrupt.dwarfs", "C:/fa10/corrupt-mount");
    const auto corrupt_intent = make_intent(corrupt_payload);
    fastfs::manager::CallerMountOutboxEntry corrupt_entry;
    const auto corrupt_created = fastfs::manager::prepare_caller_mount_outbox(
        paths, identity, corrupt_id, corrupt_key, corrupt_intent,
        corrupt_payload, &corrupt_entry, &error);
    const std::string corrupt_hex_text =
        fastfs::manager::caller_mount_operation_id_hex(corrupt_id);
    const std::wstring corrupt_hex(corrupt_hex_text.begin(), corrupt_hex_text.end());
    const std::wstring corrupt_path = outbox + L"\\" + corrupt_hex + L".fmo";
    CHECK("checksum 篡改后的 outbox 记录 fail closed",
          corrupt_created ==
              fastfs::manager::CallerMountOutboxPrepareStatus::Created &&
              corrupt_last_byte(corrupt_path) &&
              !fastfs::manager::load_caller_mount_outbox(
                  paths, identity, corrupt_id, &foreign_entry, &error));

    fastfs_runtime_id acl_id{};
    make_id(&acl_id, 181);
    fastfs_request_key acl_key{};
    make_request_key(&acl_key, 14, 34);
    const auto acl_payload = make_payload(
        acl_key, "C:/fa10/acl.dwarfs", "C:/fa10/acl-mount");
    const auto acl_intent = make_intent(acl_payload);
    fastfs::manager::CallerMountOutboxEntry acl_entry;
    const auto acl_created = fastfs::manager::prepare_caller_mount_outbox(
        paths, identity, acl_id, acl_key, acl_intent, acl_payload,
        &acl_entry, &error);
    const std::string acl_hex_text =
        fastfs::manager::caller_mount_operation_id_hex(acl_id);
    const std::wstring acl_hex(acl_hex_text.begin(), acl_hex_text.end());
    const std::wstring acl_path = outbox + L"\\" + acl_hex + L".fmo";
    CHECK("放宽记录 DACL 后 load 拒绝该权威文件",
          acl_created ==
              fastfs::manager::CallerMountOutboxPrepareStatus::Created &&
              clear_dacl(acl_path) &&
              !fastfs::manager::load_caller_mount_outbox(
                  paths, identity, acl_id, &foreign_entry, &error));

    fastfs_runtime_id concurrent_id{};
    make_id(&concurrent_id, 201);
    HANDLE start = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    ConcurrentCall calls[2];
    for (size_t index = 0; index < 2; ++index) {
        calls[index].start_event = start;
        calls[index].paths = paths;
        calls[index].identity = identity;
        calls[index].operation_id = concurrent_id;
        make_request_key(&calls[index].key,
                         static_cast<uint8_t>(51 + index * 20),
                         static_cast<uint8_t>(71 + index * 20));
        calls[index].payload = make_payload(
            calls[index].key, "C:/fa10/concurrent.dwarfs",
            "C:/fa10/concurrent-mount");
        calls[index].intent = make_intent(calls[index].payload);
    }
    HANDLE threads[2] = { nullptr, nullptr };
    if (start != nullptr) {
        threads[0] = CreateThread(nullptr, 0, concurrent_prepare,
                                  &calls[0], 0, nullptr);
        threads[1] = CreateThread(nullptr, 0, concurrent_prepare,
                                  &calls[1], 0, nullptr);
        SetEvent(start);
    }
    const bool thread_setup = start != nullptr &&
        threads[0] != nullptr && threads[1] != nullptr;
    DWORD wait_result = WAIT_FAILED;
    if (thread_setup) {
        wait_result = WaitForMultipleObjects(2, threads, TRUE, 10000);
        if (wait_result != WAIT_OBJECT_0) {
            /* Keep stack-backed thread state alive until both workers exit. */
            WaitForSingleObject(threads[0], INFINITE);
            WaitForSingleObject(threads[1], INFINITE);
        }
    } else {
        if (threads[0] != nullptr) WaitForSingleObject(threads[0], INFINITE);
        if (threads[1] != nullptr) WaitForSingleObject(threads[1], INFINITE);
    }
    const bool exactly_one_created =
        (calls[0].status == fastfs::manager::CallerMountOutboxPrepareStatus::Created &&
         calls[1].status == fastfs::manager::CallerMountOutboxPrepareStatus::Replayed) ||
        (calls[1].status == fastfs::manager::CallerMountOutboxPrepareStatus::Created &&
         calls[0].status == fastfs::manager::CallerMountOutboxPrepareStatus::Replayed);
    if (!exactly_one_created) {
        for (size_t index = 0; index < 2; ++index)
            std::printf("CONCURRENT index=%zu status=%u error=%s\n", index,
                static_cast<unsigned>(calls[index].status), calls[index].error.c_str());
    }
    CHECK("并发同 ID 同 intent 串行发布一次并返回同一 key",
          thread_setup && wait_result == WAIT_OBJECT_0 && exactly_one_created &&
          fastfs_request_key_equal(&calls[0].entry.request_key,
                                   &calls[1].entry.request_key) &&
          calls[0].entry.mount_payload == calls[1].entry.mount_payload);
    if (threads[0] != nullptr) CloseHandle(threads[0]);
    if (threads[1] != nullptr) CloseHandle(threads[1]);
    if (start != nullptr) CloseHandle(start);

    fastfs_runtime_id product_operation_id{};
    fastfs_runtime_id product_client_id{};
    make_id(&product_operation_id, 241);
    make_id(&product_client_id, 251);
    fastfs::manager::CallerMountOutboxEntry product_entry;
    const auto product_created =
        fastfs::manager::prepare_caller_persistent_mount_outbox(
            paths, identity, product_operation_id, product_client_id,
            "C:/fa10/product.dwarfs", "C:/fa10/product-mount",
            FASTFS_RUNTIME_CAP_PROCESS_PLAN, &product_entry, &error);
    fastfs_manager_mount_request product_request{};
    if (product_entry.mount_payload.size() >= sizeof(product_request)) {
        std::memcpy(&product_request, product_entry.mount_payload.data(),
                    sizeof(product_request));
    }
    CHECK("产品 readonly persistent MOUNT helper 原子保存 operation/request/mount ID 与完整 wire",
          product_created ==
              fastfs::manager::CallerMountOutboxPrepareStatus::Created &&
              !fastfs_runtime_id_is_zero(&product_entry.operation_id) &&
              fastfs_runtime_id_equal(&product_entry.operation_id,
                                      &product_operation_id) &&
              product_request.lifetime_mode ==
                  FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT &&
              product_request.frontend == FASTFS_FRONTEND_PROJFS &&
              product_request.exposure_mode == FASTFS_EXPOSURE_NORMAL_MOUNT &&
              product_request.flags == FASTFS_MOUNT_FLAG_READ_ONLY &&
              fastfs_runtime_id_equal(&product_request.persistent_mount_id,
                                      &product_entry.persistent_mount_id) &&
              fastfs_request_key_equal(&product_request.request_key,
                                       &product_entry.request_key) &&
              fastfs_manager_mount_request_is_valid(
                  &product_request, product_entry.mount_payload.size()));
    fastfs_runtime_id replacement_client_id{};
    make_id(&replacement_client_id, 17);
    fastfs::manager::CallerMountOutboxEntry product_replay;
    const auto product_replayed =
        fastfs::manager::prepare_caller_persistent_mount_outbox(
            paths, identity, product_operation_id, replacement_client_id,
            "C:/fa10/product.dwarfs", "C:/fa10/product-mount",
            FASTFS_RUNTIME_CAP_PROCESS_PLAN, &product_replay, &error);
    CHECK("产品 helper 用同 operation ID 重启重试时仅重放原 request key 和精确 payload",
          product_replayed ==
              fastfs::manager::CallerMountOutboxPrepareStatus::Replayed &&
              fastfs_request_key_equal(&product_entry.request_key,
                                       &product_replay.request_key) &&
              product_entry.mount_payload == product_replay.mount_payload &&
              product_entry.immutable_intent == product_replay.immutable_intent);
    fastfs::manager::CallerMountOutboxEntry product_conflict;
    const auto product_conflicted =
        fastfs::manager::prepare_caller_persistent_mount_outbox(
            paths, identity, product_operation_id, replacement_client_id,
            "C:/fa10/product.dwarfs", "C:/fa10/changed-mount",
            FASTFS_RUNTIME_CAP_PROCESS_PLAN, &product_conflict, &error);
    CHECK("产品 helper 拒绝同 operation ID 的不同 mount intent",
          product_conflicted ==
              fastfs::manager::CallerMountOutboxPrepareStatus::Conflict);

    std::printf("RESULT: %d passed, %d failed\n", g_tests - g_failures,
                g_failures);
    return g_failures == 0 ? 0 : 1;
}
