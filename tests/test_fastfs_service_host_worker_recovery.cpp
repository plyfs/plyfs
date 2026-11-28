/**
 * FA10 SHARE-98/106：隔离 ServiceHost operation recovery、Accepted 首启与 STOP fence E2E。
 * 当前 SID、FastFS.Test pipe、测试 EXE child 和临时 ProgramData；不连接 SCM。
 */

#include "runtime/service/service_host.h"
#include "runtime/manager/manager_service_client.h"
#include "runtime/security/readonly_mount_root.h"
#include "runtime/service/persistent_mount_catalog.h"
#include "runtime/service/persistent_mount_worker_plan.h"
#include "runtime/service/service_lifecycle.h"
#include "runtime/service/service_pipe_server.h"
#include "runtime/service/service_protocol.h"
#include "runtime/service/service_worker_supervisor.h"
#include "runtime/worker/mount_plan_codec.h"
#include "runtime/worker/mount_worker_protocol.h"
#include "runtime/resources/shared_content_store/machine_store_root.h"
#include "runtime/resources/shared_content_store/owner_pin_journal.h"
#include "runtime/resources/shared_content_store/service_store_client.h"
#include "runtime/resources/shared_content_store/shared_content_store.h"

#include <aclapi.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace fastfs::service;

unsigned g_passed = 0;
unsigned g_failed = 0;

void check(const char *label, bool passed)
{
    std::printf("%s %s\n", passed ? "PASS" : "FAIL", label);
    if (passed) ++g_passed;
    else ++g_failed;
}

class ScopedHandle final {
public:
    ScopedHandle() = default;
    explicit ScopedHandle(HANDLE value) : value_(value) {}
    ~ScopedHandle() { reset(); }
    ScopedHandle(const ScopedHandle &) = delete;
    ScopedHandle &operator=(const ScopedHandle &) = delete;
    ScopedHandle(ScopedHandle &&other) noexcept : value_(other.release()) {}
    ScopedHandle &operator=(ScopedHandle &&other) noexcept
    {
        if (this != &other) {
            reset();
            value_ = other.release();
        }
        return *this;
    }
    HANDLE get() const noexcept { return value_; }
    HANDLE release() noexcept
    {
        const HANDLE value = value_;
        value_ = nullptr;
        return value;
    }
    void reset(HANDLE value = nullptr) noexcept
    {
        if (value_ != nullptr && value_ != INVALID_HANDLE_VALUE)
            CloseHandle(value_);
        value_ = value;
    }

private:
    HANDLE value_ = nullptr;
};

fastfs_runtime_id test_id(uint8_t seed)
{
    fastfs_runtime_id value;
    fastfs_runtime_id_init(&value);
    for (size_t index = 0; index != sizeof(value.bytes); ++index)
        value.bytes[index] = static_cast<uint8_t>(seed + index);
    return value;
}

bool current_user_sid(std::vector<uint8_t> *out)
{
    if (out == nullptr) return false;
    out->clear();
    HANDLE raw_token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token) == FALSE)
        return false;
    ScopedHandle token(raw_token);
    DWORD size = 0;
    GetTokenInformation(token.get(), TokenUser, nullptr, 0, &size);
    if (size == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER) return false;
    std::vector<uint8_t> buffer(size);
    if (GetTokenInformation(token.get(), TokenUser, buffer.data(), size,
                            &size) == FALSE) return false;
    const auto *user = reinterpret_cast<const TOKEN_USER *>(buffer.data());
    const DWORD sid_size = GetLengthSid(user->User.Sid);
    try { out->resize(sid_size); }
    catch (...) { return false; }
    return CopySid(sid_size, out->data(), user->User.Sid) != FALSE;
}

bool make_directory(const std::wstring &path)
{
    return CreateDirectoryW(path.c_str(), nullptr) != FALSE ||
           GetLastError() == ERROR_ALREADY_EXISTS;
}

bool make_readonly_carrier(const std::wstring &path)
{
    fastfs::security::ReadonlyMountRoot carrier;
    std::string error;
    const bool ok = carrier.open(path, true, false, &error);
    if (!ok) std::printf("CARRIER_ERROR=%s\n", error.c_str());
    return ok;
}

bool provider_test_identity_available()
{
    // 隔离 real Worker 使用测试进程的同一令牌。管理员可维护原生只读根；
    // 普通用户不是 provider，不能靠为测试重新授予用户数据写权限通过。
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID sid = nullptr;
    BOOL member = FALSE;
    if (!AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID,
        DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &sid)) return false;
    const bool checked = CheckTokenMembership(nullptr, sid, &member) != FALSE;
    FreeSid(sid);
    return checked && member;
}

bool write_test_file(const std::wstring &path, const std::string &value)
{
    ScopedHandle file(CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                                  CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (file.get() == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    return WriteFile(file.get(), value.data(),
                     static_cast<DWORD>(value.size()), &written, nullptr) &&
           written == value.size() && FlushFileBuffers(file.get());
}

bool file_matches(const std::wstring &path, const std::string &expected)
{
    ScopedHandle file(CreateFileW(path.c_str(), GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE |
                                      FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING,
                                  FILE_ATTRIBUTE_NORMAL, nullptr));
    if (file.get() == INVALID_HANDLE_VALUE) return false;
    std::vector<char> bytes(expected.size());
    DWORD read = 0;
    return ReadFile(file.get(), bytes.data(), static_cast<DWORD>(bytes.size()),
                    &read, nullptr) &&
           read == bytes.size() &&
           std::string(bytes.begin(), bytes.end()) == expected;
}

void append_fixture_u32(std::vector<uint8_t> *bytes, uint32_t value)
{
    for (unsigned shift = 0; shift != 32; shift += 8)
        bytes->push_back(static_cast<uint8_t>(value >> shift));
}

void append_fixture_u64(std::vector<uint8_t> *bytes, uint64_t value)
{
    for (unsigned shift = 0; shift != 64; shift += 8)
        bytes->push_back(static_cast<uint8_t>(value >> shift));
}

void append_fixture_id(std::vector<uint8_t> *bytes,
                       const fastfs_runtime_id &value)
{
    const auto *begin = reinterpret_cast<const uint8_t *>(&value);
    bytes->insert(bytes->end(), begin, begin + sizeof(value));
}

bool fixture_sha256(const std::vector<uint8_t> &bytes,
                    std::array<uint8_t, 32> *digest)
{
    if (digest == nullptr || bytes.size() > MAXDWORD) return false;
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD digest_size = 0;
    DWORD returned = 0;
    bool ok = BCryptOpenAlgorithmProvider(&algorithm,
                                          BCRYPT_SHA256_ALGORITHM,
                                          nullptr, 0) == 0 &&
        BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH,
                          reinterpret_cast<PUCHAR>(&digest_size),
                          sizeof(digest_size), &returned, 0) == 0 &&
        digest_size == digest->size() &&
        BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) == 0;
    if (ok && !bytes.empty())
        ok = BCryptHashData(hash, const_cast<PUCHAR>(bytes.data()),
                            static_cast<ULONG>(bytes.size()), 0) == 0;
    if (ok)
        ok = BCryptFinishHash(hash, digest->data(), digest_size, 0) == 0;
    if (hash != nullptr) BCryptDestroyHash(hash);
    if (algorithm != nullptr) BCryptCloseAlgorithmProvider(algorithm, 0);
    return ok;
}

/* Independently encode a valid v4 operation record for Host recovery tests. */
bool build_job_pinned_v4_fixture(
    const PersistentMountOperationRecord &record,
    std::vector<uint8_t> *out)
{
    if (out == nullptr || record.subject_sid.size() > UINT32_MAX ||
        record.worker_control_pipe.size() > UINT32_MAX) return false;
    std::vector<uint8_t> definition;
    if (!encode_persistent_mount_definition(record.target_definition,
                                            &definition) ||
        definition.size() > UINT32_MAX) return false;

    static constexpr uint8_t magic[] = {
        'F', 'F', 'M', 'O', 'P', 'R', '0', '1'};
    std::vector<uint8_t> bytes;
    try {
        bytes.insert(bytes.end(), std::begin(magic), std::end(magic));
        append_fixture_u32(&bytes, 4);
        append_fixture_u32(&bytes, 0);
        append_fixture_u64(&bytes, record.record_revision);
        append_fixture_u64(&bytes, record.service_epoch);
        append_fixture_id(&bytes, record.request_key.client_id);
        append_fixture_id(&bytes, record.request_key.request_id);
        bytes.insert(bytes.end(), record.intent_digest.begin(),
                     record.intent_digest.end());
        append_fixture_id(&bytes, record.worker_id);
        append_fixture_u64(&bytes, record.expected_catalog_revision);
        append_fixture_u32(&bytes, record.launch_attempts);
        append_fixture_u32(&bytes, static_cast<uint32_t>(record.phase));
        append_fixture_u32(
            &bytes, static_cast<uint32_t>(record.launch_protocol));
        append_fixture_u32(
            &bytes, static_cast<uint32_t>(record.owner_disposition));
        append_fixture_u32(&bytes, record.worker_pid);
        append_fixture_u64(&bytes, record.worker_creation_time);
        append_fixture_u64(&bytes, record.committed_catalog_revision);
        append_fixture_u32(&bytes,
                           static_cast<uint32_t>(record.subject_sid.size()));
        append_fixture_u32(&bytes, static_cast<uint32_t>(definition.size()));
        append_fixture_u32(
            &bytes, static_cast<uint32_t>(record.worker_control_pipe.size()));
        bytes.insert(bytes.end(), record.subject_sid.begin(),
                     record.subject_sid.end());
        bytes.insert(bytes.end(), definition.begin(), definition.end());
        bytes.insert(bytes.end(), record.worker_control_pipe.begin(),
                     record.worker_control_pipe.end());
        if (bytes.size() > UINT32_MAX - 32) return false;
        const uint32_t total = static_cast<uint32_t>(bytes.size() + 32);
        for (unsigned index = 0; index != 4; ++index)
            bytes[12 + index] = static_cast<uint8_t>(total >> (index * 8));
        std::array<uint8_t, 32> digest{};
        if (!fixture_sha256(bytes, &digest)) return false;
        bytes.insert(bytes.end(), digest.begin(), digest.end());
    } catch (...) {
        return false;
    }
    out->swap(bytes);
    return true;
}

std::wstring first_operation_record_path(const std::wstring &root)
{
    WIN32_FIND_DATAW item{};
    const std::wstring pattern = root + L"\\*.fmo";
    HANDLE find = FindFirstFileW(pattern.c_str(), &item);
    if (find == INVALID_HANDLE_VALUE) return {};
    const std::wstring path = root + L"\\" + item.cFileName;
    FindClose(find);
    return path;
}

bool replace_file_bytes(const std::wstring &path,
                        const std::vector<uint8_t> &bytes)
{
    if (path.empty() || bytes.empty() || bytes.size() > MAXDWORD) return false;
    ScopedHandle file(CreateFileW(
        path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (file.get() == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER beginning{};
    if (SetFilePointerEx(file.get(), beginning, nullptr, FILE_BEGIN) == FALSE ||
        SetEndOfFile(file.get()) == FALSE) return false;
    DWORD written = 0;
    return WriteFile(file.get(), bytes.data(),
                     static_cast<DWORD>(bytes.size()), &written, nullptr) &&
        written == bytes.size() && FlushFileBuffers(file.get()) != FALSE;
}

bool read_file_bytes(const std::wstring &path,
                     std::vector<uint8_t> *out)
{
    if (out == nullptr) return false;
    out->clear();
    ScopedHandle file(CreateFileW(
        path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (file.get() == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER length{};
    if (GetFileSizeEx(file.get(), &length) == FALSE || length.QuadPart < 0 ||
        static_cast<ULONGLONG>(length.QuadPart) > MAXDWORD) return false;
    try {
        out->resize(static_cast<size_t>(length.QuadPart));
    } catch (...) {
        return false;
    }
    DWORD read = 0;
    return ReadFile(file.get(), out->data(),
                    static_cast<DWORD>(out->size()), &read, nullptr) != FALSE &&
        read == out->size();
}

std::wstring sibling_worker_executable(
    const wchar_t *file_name = L"plyfs-worker.exe")
{
    std::array<wchar_t, 32768> image{};
    const DWORD length = GetModuleFileNameW(
        nullptr, image.data(), static_cast<DWORD>(image.size()));
    if (length == 0 || length >= image.size()) return {};
    std::wstring path(image.data(), length);
    const std::wstring::size_type slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return {};
    path.resize(slash + 1);
    if (file_name == nullptr || *file_name == L'\0') return {};
    path += file_name;
    return path;
}

std::wstring current_test_executable()
{
    std::array<wchar_t, 32768> image{};
    const DWORD length = GetModuleFileNameW(
        nullptr, image.data(), static_cast<DWORD>(image.size()));
    return length == 0 || length >= image.size()
        ? std::wstring{} : std::wstring(image.data(), length);
}

bool process_matches_image(HANDLE process, const std::wstring &expected)
{
    if (process == nullptr || process == INVALID_HANDLE_VALUE ||
        expected.empty()) return false;
    std::array<wchar_t, 32768> image{};
    DWORD length = static_cast<DWORD>(image.size());
    return QueryFullProcessImageNameW(process, 0, image.data(), &length) &&
        CompareStringOrdinal(image.data(), static_cast<int>(length),
                             expected.c_str(), -1, TRUE) == CSTR_EQUAL;
}

std::wstring test_program_data_root()
{
    std::array<wchar_t, MAX_PATH> temp{};
    const DWORD length = GetTempPathW(
        static_cast<DWORD>(temp.size()), temp.data());
    if (length == 0 || length >= temp.size()) return {};
    std::wstring root(temp.data(), length);
    while (!root.empty() && (root.back() == L'\\' || root.back() == L'/'))
        root.pop_back();
    root += L"\\fastfs-share98-recovery-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    return root;
}

std::wstring isolated_pipe_name(const wchar_t *suffix)
{
    return std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64()) + L"." + suffix;
}

bool set_service_parent_acl(const std::wstring &path,
                            const std::vector<uint8_t> &broker_sid)
{
    std::vector<uint8_t> system(SECURITY_MAX_SID_SIZE);
    std::vector<uint8_t> administrators(SECURITY_MAX_SID_SIZE);
    DWORD system_size = static_cast<DWORD>(system.size());
    DWORD administrators_size = static_cast<DWORD>(administrators.size());
    if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system.data(),
                            &system_size) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr,
                            administrators.data(), &administrators_size)) {
        return false;
    }
    system.resize(system_size);
    administrators.resize(administrators_size);
    PSID principals[] = {system.data(), administrators.data(),
                         const_cast<uint8_t *>(broker_sid.data())};
    EXPLICIT_ACCESSW entries[3]{};
    for (size_t index = 0; index != 3; ++index) {
        entries[index].grfAccessPermissions = FILE_ALL_ACCESS;
        entries[index].grfAccessMode = SET_ACCESS;
        entries[index].grfInheritance =
            SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        entries[index].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[index].Trustee.TrusteeType = TRUSTEE_IS_USER;
        entries[index].Trustee.ptstrName =
            reinterpret_cast<LPWSTR>(principals[index]);
    }
    PACL dacl = nullptr;
    if (SetEntriesInAclW(3, entries, nullptr, &dacl) != ERROR_SUCCESS ||
        dacl == nullptr) return false;
    const DWORD result = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, dacl, nullptr);
    LocalFree(dacl);
    return result == ERROR_SUCCESS;
}

bool wide_to_utf8(const std::wstring &value, std::string *out)
{
    if (out == nullptr || value.empty()) return false;
    const int required = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, value.c_str(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (required <= 0) return false;
    try { out->resize(static_cast<size_t>(required)); }
    catch (...) { return false; }
    return WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, value.c_str(),
        static_cast<int>(value.size()), out->data(), required,
        nullptr, nullptr) == required;
}

std::wstring quote_argument(const std::wstring &value)
{
    std::wstring result(1, L'"');
    size_t backslashes = 0;
    for (wchar_t character : value) {
        if (character == L'\\') {
            ++backslashes;
        } else if (character == L'"') {
            result.append(backslashes * 2 + 1, L'\\');
            result.push_back(L'"');
            backslashes = 0;
        } else {
            result.append(backslashes, L'\\');
            backslashes = 0;
            result.push_back(character);
        }
    }
    result.append(backslashes * 2, L'\\');
    result.push_back(L'"');
    return result;
}

bool write_exact(HANDLE pipe, const void *data, size_t size)
{
    const auto *bytes = static_cast<const uint8_t *>(data);
    size_t offset = 0;
    while (offset != size) {
        DWORD written = 0;
        const DWORD count = static_cast<DWORD>(std::min<size_t>(
            size - offset, static_cast<size_t>(MAXDWORD)));
        if (WriteFile(pipe, bytes + offset, count, &written, nullptr) == FALSE ||
            written == 0) return false;
        offset += written;
    }
    return true;
}

bool read_exact(HANDLE pipe, void *data, size_t size)
{
    auto *bytes = static_cast<uint8_t *>(data);
    size_t offset = 0;
    while (offset != size) {
        DWORD received = 0;
        const DWORD count = static_cast<DWORD>(std::min<size_t>(
            size - offset, static_cast<size_t>(MAXDWORD)));
        if (ReadFile(pipe, bytes + offset, count, &received, nullptr) == FALSE ||
            received == 0) return false;
        offset += received;
    }
    return true;
}

bool write_frame(HANDLE pipe,
                 uint32_t type,
                 uint32_t flags,
                 const fastfs_request_id &request_id,
                 const void *payload,
                 size_t payload_size)
{
    fastfs_ipc_frame_header header;
    fastfs_ipc_frame_header_init(&header);
    header.message_type = type;
    header.flags = flags;
    header.payload_size = payload_size;
    header.request_id = request_id;
    return write_exact(pipe, &header, sizeof(header)) &&
        (payload_size == 0 || write_exact(pipe, payload, payload_size));
}

bool read_frame(HANDLE pipe,
                fastfs_ipc_frame_header *header,
                std::vector<uint8_t> *payload)
{
    if (header == nullptr || payload == nullptr ||
        !read_exact(pipe, header, sizeof(*header)) ||
        header->header_size != sizeof(*header) ||
        header->payload_size > FASTFS_SERVICE_MAX_PAYLOAD ||
        !fastfs_ipc_frame_is_valid(
            header, sizeof(*header) + header->payload_size,
            FASTFS_SERVICE_MAX_PAYLOAD)) return false;
    try { payload->assign(static_cast<size_t>(header->payload_size), 0); }
    catch (...) { return false; }
    return payload->empty() || read_exact(pipe, payload->data(), payload->size());
}

bool transact_registration(
    HANDLE pipe,
    uint32_t type,
    const fastfs_service_registration_request &request,
    uint8_t request_seed,
    fastfs_service_registration_reply *reply)
{
    if (reply == nullptr) return false;
    const fastfs_request_id request_id = test_id(request_seed);
    if (!write_frame(pipe, type, FASTFS_IPC_FRAME_FLAG_REQUEST,
                     request_id, &request, sizeof(request))) return false;
    fastfs_ipc_frame_header response{};
    std::vector<uint8_t> payload;
    if (!read_frame(pipe, &response, &payload) ||
        response.message_type != type ||
        response.flags != FASTFS_IPC_FRAME_FLAG_RESPONSE ||
        !fastfs_runtime_id_equal(&response.request_id, &request_id) ||
        payload.size() != sizeof(*reply)) return false;
    std::memcpy(reply, payload.data(), sizeof(*reply));
    return fastfs_service_registration_reply_is_valid(reply) != FALSE;
}

HANDLE connect_service_pipe(const std::wstring &pipe_name,
                            ULONGLONG deadline)
{
    while (GetTickCount64() < deadline) {
        HANDLE pipe = CreateFileW(
            pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
            OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
            nullptr);
        if (pipe != INVALID_HANDLE_VALUE) return pipe;
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PIPE_BUSY)
            return INVALID_HANDLE_VALUE;
        if (error == ERROR_PIPE_BUSY) WaitNamedPipeW(pipe_name.c_str(), 50);
        Sleep(20);
    }
    SetLastError(ERROR_TIMEOUT);
    return INVALID_HANDLE_VALUE;
}

bool register_worker_on_service(
    const std::wstring &service_pipe,
    const fastfs_worker_id &worker_id,
    uint64_t previous_epoch,
    const fastfs_runtime_id &previous_token,
    uint64_t *out_epoch,
    fastfs_runtime_id *out_token,
    int *failure_stage = nullptr)
{
    auto fail = [failure_stage](int stage) {
        if (failure_stage != nullptr) *failure_stage = stage;
        return false;
    };
    if (failure_stage != nullptr) *failure_stage = 0;
    if (out_epoch == nullptr || out_token == nullptr) return false;
    *out_epoch = 0;
    fastfs_runtime_id_init(out_token);
    const ULONGLONG deadline = GetTickCount64() + 8000;

    if (previous_epoch != 0 &&
        !fastfs_runtime_id_is_zero(&previous_token)) {
        ScopedHandle pipe(connect_service_pipe(service_pipe, deadline));
        if (pipe.get() == INVALID_HANDLE_VALUE) return fail(1);
        fastfs_service_worker_reconnect_request reconnect;
        fastfs_service_worker_reconnect_request_init(&reconnect);
        reconnect.client_id = worker_id;
        reconnect.service_epoch = previous_epoch;
        reconnect.previous_registration_token = previous_token;
        const fastfs_request_id request_id = test_id(0xd1);
        if (!write_frame(pipe.get(), FASTFS_SERVICE_MESSAGE_RECONNECT_WORKER,
                         FASTFS_IPC_FRAME_FLAG_REQUEST, request_id,
                         &reconnect, sizeof(reconnect))) return fail(2);
        fastfs_ipc_frame_header response{};
        std::vector<uint8_t> payload;
        fastfs_service_registration_reply reconnect_reply{};
        if (!read_frame(pipe.get(), &response, &payload) ||
            response.message_type != FASTFS_SERVICE_MESSAGE_RECONNECT_WORKER ||
            (response.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
            !fastfs_runtime_id_equal(&response.request_id, &request_id) ||
            payload.size() != sizeof(reconnect_reply)) return fail(3);
        std::memcpy(&reconnect_reply, payload.data(), sizeof(reconnect_reply));
        if (!fastfs_service_registration_reply_is_valid(&reconnect_reply) ||
            reconnect_reply.status != FASTFS_STATUS_ACCESS_DENIED) {
            return fail(4);
        }
    }

    ScopedHandle pipe(connect_service_pipe(service_pipe, deadline));
    if (pipe.get() == INVALID_HANDLE_VALUE) return fail(5);
    fastfs_service_registration_request request;
    fastfs_service_registration_request_init(&request);
    request.role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    request.client_id = worker_id;
    fastfs_service_registration_reply challenge{};
    if (!transact_registration(
            pipe.get(), FASTFS_SERVICE_MESSAGE_REGISTER_WORKER,
            request, 0xd2, &challenge)) return fail(6);
    if (
        challenge.status != FASTFS_STATUS_OK ||
        challenge.role != FASTFS_SERVICE_REGISTRATION_ROLE_WORKER ||
        challenge.service_epoch == 0 ||
        fastfs_runtime_id_is_zero(&challenge.challenge) ||
        !fastfs_runtime_id_is_zero(&challenge.registration_token)) return fail(7);

    request.service_epoch = challenge.service_epoch;
    request.challenge = challenge.challenge;
    fastfs_service_registration_reply lease{};
    if (!transact_registration(
            pipe.get(), FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION,
            request, 0xd3, &lease)) return fail(8);
    if (
        lease.status != FASTFS_STATUS_OK ||
        lease.role != FASTFS_SERVICE_REGISTRATION_ROLE_WORKER ||
        lease.service_epoch != challenge.service_epoch ||
        fastfs_runtime_id_is_zero(&lease.registration_token) ||
        !fastfs_runtime_id_is_zero(&lease.challenge)) return fail(9);
    *out_epoch = lease.service_epoch;
    *out_token = lease.registration_token;
    return true;
}

bool send_worker_status(HANDLE control_pipe,
                        const fastfs_worker_status &status,
                        uint8_t request_seed)
{
    return fastfs_worker_status_is_valid(&status) != FALSE &&
        write_frame(control_pipe, FASTFS_WORKER_MESSAGE_STATUS,
                    FASTFS_IPC_FRAME_FLAG_RESPONSE, test_id(request_seed),
                    &status, sizeof(status));
}

uint64_t current_process_creation_time()
{
    FILETIME created{}, exited{}, kernel{}, user{};
    if (GetProcessTimes(GetCurrentProcess(), &created, &exited,
                        &kernel, &user) == FALSE) return 0;
    ULARGE_INTEGER result{};
    result.LowPart = created.dwLowDateTime;
    result.HighPart = created.dwHighDateTime;
    return result.QuadPart;
}

bool send_initial_ready_statuses(HANDLE control_pipe,
                                 const fastfs_mount_id &mount_id,
                                 const fastfs_worker_id &worker_id,
                                 uint64_t service_epoch,
                                 const fastfs_runtime_id &registration_token)
{
    (void)mount_id;
    const uint64_t creation_time = current_process_creation_time();
    if (service_epoch == 0 || creation_time == 0 ||
        fastfs_runtime_id_is_zero(&registration_token)) return false;
    for (size_t index = 0; index != 6; ++index) {
        fastfs_worker_status status;
        fastfs_worker_status_init(&status);
        status.worker_id = worker_id;
        status.process_id = GetCurrentProcessId();
        status.process_creation_time = creation_time;
        switch (index) {
        case 0:
            status.state = FASTFS_WORKER_STATE_PLAN_ACCEPTED;
            status.phase = FASTFS_WORKER_PHASE_PLAN;
            break;
        case 1:
            status.state = FASTFS_WORKER_STATE_REGISTERING;
            status.phase = FASTFS_WORKER_PHASE_SERVICE;
            break;
        case 2:
            status.state = FASTFS_WORKER_STATE_REGISTERED;
            status.phase = FASTFS_WORKER_PHASE_SERVICE;
            break;
        case 3:
            status.state = FASTFS_WORKER_STATE_REGISTERED;
            status.phase = FASTFS_WORKER_PHASE_BACKEND;
            break;
        case 4:
            status.state = FASTFS_WORKER_STATE_REGISTERED;
            status.phase = FASTFS_WORKER_PHASE_FRONTEND;
            break;
        default:
            status.state = FASTFS_WORKER_STATE_READY;
            status.phase = FASTFS_WORKER_PHASE_FRONTEND;
            status.ready = 1;
            break;
        }
        if (index >= 2) {
            status.service_epoch = service_epoch;
            status.registration_valid = 1;
            status.registration_token = registration_token;
        }
        if (!send_worker_status(control_pipe, status,
                                static_cast<uint8_t>(0x21 + index))) return false;
    }
    return true;
}

fastfs::shared_content_store::BuildKey shared_recovery_build_key(
    const fastfs_runtime_id &domain)
{
    fastfs::shared_content_store::BuildKey key;
    key.cache_domain_id = domain;
    key.object_domain = fastfs::shared_content_store::ObjectDomain::RawFile;
    key.producer = "fa10.share156/shared-recovery";
    key.reader_compat_version = 1;
    key.source_identity = {0x15, 0x6a, 0x10, 0x01};
    key.logical_selector = "shared-recovery/image.dwarfs";
    for (size_t index = 0; index != key.options_digest.size(); ++index)
        key.options_digest[index] = static_cast<uint8_t>(0x60 + index);
    key.logical_size = 26;
    return key;
}

bool publish_shared_recovery_object(
    fastfs::shared_content_store::Store *store,
    const fastfs_runtime_id &domain,
    fastfs::shared_content_store::ObjectDescriptor *descriptor,
    std::string *error)
{
    using fastfs::shared_content_store::BuildKey;
    using fastfs::shared_content_store::Publisher;
    if (store == nullptr || descriptor == nullptr || error == nullptr)
        return false;
    const BuildKey key = shared_recovery_build_key(domain);
    static constexpr char kBytes[] = "shared-recovery-object-156";
    std::unique_ptr<Publisher> publisher;
    return store->begin_publish(key, &publisher, error) == FASTFS_STATUS_OK &&
        publisher != nullptr &&
        publisher->write(kBytes, sizeof(kBytes) - 1, error) == FASTFS_STATUS_OK &&
        publisher->finish(descriptor, error) == FASTFS_STATUS_OK &&
        descriptor->object_domain ==
            fastfs::shared_content_store::ObjectDomain::RawFile &&
        fastfs_runtime_id_equal(&descriptor->cache_domain_id, &domain) &&
        store->verify_object(*descriptor, nullptr, error) == FASTFS_STATUS_OK;
}

bool open_and_pin_shared_plan(
    const std::wstring &plan_path,
    const std::wstring &service_pipe,
    const fastfs_worker_id &worker_id,
    uint64_t service_epoch,
    const fastfs_runtime_id &registration_token,
    std::unique_ptr<fastfs::shared_content_store::ServiceStoreClient> *out,
    fastfs::shared_content_store::PinLease *out_proof,
    std::string *error)
{
    using fastfs::shared_content_store::ObjectDescriptor;
    using fastfs::shared_content_store::ServiceStoreClient;
    using fastfs::shared_content_store::ServiceStoreClientOptions;
    using fastfs::shared_content_store::ServiceStoreBuilderLeaseResult;
    using fastfs::shared_content_store::ServiceStoreOperationResult;
    using fastfs::shared_content_store::ServiceStorePinResult;
    using fastfs::shared_content_store::ServiceStoreReserveResult;
    if (out == nullptr || out_proof == nullptr || error == nullptr || plan_path.empty() ||
        service_pipe.empty() || service_epoch == 0 ||
        fastfs_runtime_id_is_zero(&registration_token)) return false;
    out->reset();
    *out_proof = fastfs::shared_content_store::PinLease{};

    fastfs::worker::MountWorkerPlan plan;
    fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
    if (!fastfs::worker::read_mount_worker_plan(
            plan_path, &plan, &plan_status, error) ||
        plan_status != FASTFS_STATUS_OK) {
        return false;
    }
    /* Existing recovery E2E uses the same synthetic child for non-shared
     * plans; reading the plan remains a bounded integrity check, but there is
     * no Store client to attach or pin in that mode. */
    if (!plan.shared_base_section) return true;
    if (plan.shared_object_descriptor.empty() ||
        !fastfs_runtime_id_equal(&plan.worker_id, &worker_id)) {
        return false;
    }
    ObjectDescriptor descriptor;
    if (!fastfs::shared_content_store::decode_object_descriptor(
            plan.shared_object_descriptor.data(),
            plan.shared_object_descriptor.size(), &descriptor, error) ||
        !descriptor.valid(error) ||
        !fastfs_runtime_id_equal(&descriptor.cache_domain_id,
                                 &plan.shared_cache_domain_id)) {
        return false;
    }

    ServiceStoreClientOptions options;
    options.service_pipe_name = service_pipe;
    options.client_id = worker_id;
    options.cache_domain_id = plan.shared_cache_domain_id;
    options.timeout_ms = 5000;
    fastfs_service_store_identity identity;
    fastfs_service_store_identity_init(&identity);
    identity.client_id = worker_id;
    identity.cache_domain_id = plan.shared_cache_domain_id;
    identity.service_epoch = service_epoch;
    identity.registration_token = registration_token;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::unique_ptr<ServiceStoreClient> client =
        ServiceStoreClient::attach_worker_registration(
            options, identity, &status, error);
    if (!client || status != FASTFS_STATUS_OK) return false;

    /* 仅为这个隔离 recovery fixture 建立一次可审计的 object reservation。
     * Worker 仍须通过当前 registration 和 descriptor 才能 PIN；这里不把
     * BuildKey 变成访问凭据。
     *
     * BuildKey 必须与 plan 携带的 descriptor 一致：Store 的 commit 会用
     * descriptor_compatible() 比对 cache domain / object domain / producer /
     * reader compat / logical size。固定合成 BuildKey（fa10.share156/
     * shared-recovery，size 26）只适用于"合成对象由合成 key 发布"的旧夹具；
     * 当 plan 携带的是真实 RawFile descriptor 时必须按 descriptor 派生，
     * 否则 commit 会被判 ACCESS_DENIED，OwnerPin proof 永远写不出来。 */
    fastfs::shared_content_store::BuildKey build_key =
        shared_recovery_build_key(plan.shared_cache_domain_id);
    build_key.object_domain = descriptor.object_domain;
    build_key.producer = descriptor.producer;
    build_key.reader_compat_version = descriptor.reader_compat_version;
    build_key.logical_size = descriptor.logical_size;

    const fastfs_runtime_id bind_request_id = plan.shared_unpin_request_id;
    ServiceStoreReserveResult reservation;
    if (!client->reserve(build_key, bind_request_id, &reservation, error) ||
        reservation.status != FASTFS_STATUS_OK ||
        fastfs_runtime_id_is_zero(&reservation.reservation_id)) {
        return false;
    }
    ServiceStoreBuilderLeaseResult builder;
    if (!client->acquire_builder(
            reservation.reservation_id, build_key,
            bind_request_id, 1000, 600000, &builder, error) ||
        builder.status != FASTFS_STATUS_OK || !builder.lease.valid()) {
        return false;
    }
    ServiceStoreOperationResult committed;
    if (!client->commit(
            builder.lease, build_key,
            1001, descriptor, &committed, error) ||
        committed.status != FASTFS_STATUS_OK) {
        return false;
    }

    ServiceStorePinResult pin;
    for (unsigned attempt = 0; attempt != 60; ++attempt) {
        if (client->pin_view(
                plan.shared_view_id, plan.shared_generation_id,
                plan.shared_pin_request_id, plan.shared_unpin_request_id,
                plan.mount_id, descriptor, &pin, error) &&
            pin.status == FASTFS_STATUS_OK && pin.lease.valid()) {
            *out_proof = pin.lease;
            *out = std::move(client);
            return true;
        }
        if (pin.status != FASTFS_STATUS_ACCESS_DENIED &&
            pin.status != FASTFS_STATUS_BUSY &&
            pin.status != FASTFS_STATUS_NOT_FOUND) {
            return false;
        }
        Sleep(50);
    }
    return false;
}

bool send_control_stop_status(HANDLE control_pipe,
                              const fastfs_worker_id &worker_id,
                              uint64_t service_epoch,
                              const fastfs_runtime_id &registration_token,
                              uint32_t state,
                              bool registered,
                              bool ready,
                              uint8_t request_seed)
{
    fastfs_worker_status status;
    fastfs_worker_status_init(&status);
    status.worker_id = worker_id;
    status.process_id = GetCurrentProcessId();
    status.process_creation_time = current_process_creation_time();
    status.state = state;
    status.status = FASTFS_STATUS_OK;
    status.phase = FASTFS_WORKER_PHASE_CONTROL;
    status.ready = ready ? 1u : 0u;
    status.registration_valid = registered ? 1u : 0u;
    if (registered) {
        status.service_epoch = service_epoch;
        status.registration_token = registration_token;
    }
    return send_worker_status(control_pipe, status, request_seed);
}

bool send_reconnect_hello_and_ack(
    HANDLE control_pipe,
    const fastfs_mount_id &mount_id,
    const fastfs_worker_id &worker_id,
    uint64_t creation_time)
{
    fastfs_worker_reconnect_hello hello;
    fastfs_worker_reconnect_hello_init(&hello);
    hello.mount_id = mount_id;
    hello.worker_id = worker_id;
    hello.process_creation_time = creation_time;
    hello.nonce = test_id(0x71);
    const fastfs_request_id hello_id = test_id(0x81);
    if (!write_frame(control_pipe, FASTFS_WORKER_MESSAGE_RECONNECT_HELLO,
                     FASTFS_IPC_FRAME_FLAG_REQUEST, hello_id,
                     &hello, sizeof(hello))) return false;

    fastfs_ipc_frame_header header{};
    std::vector<uint8_t> payload;
    if (!read_frame(control_pipe, &header, &payload) ||
        header.message_type != FASTFS_WORKER_MESSAGE_RECONNECT_CHALLENGE ||
        header.flags != FASTFS_IPC_FRAME_FLAG_RESPONSE ||
        !fastfs_runtime_id_equal(&header.request_id, &hello_id) ||
        payload.size() != sizeof(fastfs_worker_reconnect_challenge)) return false;
    fastfs_worker_reconnect_challenge challenge{};
    std::memcpy(&challenge, payload.data(), sizeof(challenge));
    if (!fastfs_worker_reconnect_challenge_is_valid(&challenge) ||
        challenge.status != FASTFS_STATUS_OK ||
        !fastfs_runtime_id_equal(&challenge.mount_id, &mount_id) ||
        !fastfs_runtime_id_equal(&challenge.worker_id, &worker_id) ||
        !fastfs_runtime_id_equal(&challenge.nonce, &hello.nonce)) return false;

    fastfs_worker_reconnect_complete complete;
    fastfs_worker_reconnect_complete_init(&complete);
    complete.mount_id = mount_id;
    complete.worker_id = worker_id;
    complete.nonce = hello.nonce;
    complete.challenge = challenge.challenge;
    const fastfs_request_id complete_id = test_id(0x91);
    if (!write_frame(control_pipe,
                     FASTFS_WORKER_MESSAGE_RECONNECT_COMPLETE,
                     FASTFS_IPC_FRAME_FLAG_REQUEST, complete_id,
                     &complete, sizeof(complete)) ||
        !read_frame(control_pipe, &header, &payload) ||
        header.message_type != FASTFS_WORKER_MESSAGE_RECONNECT_COMPLETE ||
        header.flags != FASTFS_IPC_FRAME_FLAG_RESPONSE ||
        !fastfs_runtime_id_equal(&header.request_id, &complete_id) ||
        payload.size() != sizeof(fastfs_worker_reconnect_challenge)) return false;
    fastfs_worker_reconnect_challenge acknowledgement{};
    std::memcpy(&acknowledgement, payload.data(), sizeof(acknowledgement));
    return fastfs_worker_reconnect_challenge_is_valid(&acknowledgement) &&
        acknowledgement.status == FASTFS_STATUS_OK &&
        fastfs_runtime_id_equal(&acknowledgement.mount_id, &mount_id) &&
        fastfs_runtime_id_equal(&acknowledgement.worker_id, &worker_id) &&
        fastfs_runtime_id_equal(&acknowledgement.nonce, &hello.nonce) &&
        fastfs_runtime_id_equal(&acknowledgement.challenge,
                                &challenge.challenge);
}

bool send_reconnected_ready_statuses(
    HANDLE control_pipe,
    const fastfs_worker_id &worker_id,
    uint64_t service_epoch,
    const fastfs_runtime_id &registration_token)
{
    const uint64_t creation_time = current_process_creation_time();
    if (service_epoch == 0 || creation_time == 0 ||
        fastfs_runtime_id_is_zero(&registration_token)) return false;
    for (size_t index = 0; index != 3; ++index) {
        fastfs_worker_status status;
        fastfs_worker_status_init(&status);
        status.phase = FASTFS_WORKER_PHASE_SERVICE;
        status.worker_id = worker_id;
        status.process_id = GetCurrentProcessId();
        status.process_creation_time = creation_time;
        if (index < 2) {
            status.state = FASTFS_WORKER_STATE_REGISTERING;
        } else {
            status.state = FASTFS_WORKER_STATE_READY;
            status.service_epoch = service_epoch;
            status.registration_token = registration_token;
            status.registration_valid = 1;
            status.ready = 1;
        }
        if (!send_worker_status(control_pipe, status,
                                static_cast<uint8_t>(0xa1 + index))) return false;
    }
    return true;
}

bool pipe_disconnected(HANDLE pipe)
{
    DWORD available = 0;
    if (PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr) != FALSE)
        return false;
    const DWORD error = GetLastError();
    return error == ERROR_BROKEN_PIPE || error == ERROR_NO_DATA ||
           error == ERROR_PIPE_NOT_CONNECTED;
}

bool wait_for_control_disconnect(HANDLE control_pipe)
{
    uint8_t unexpected = 0;
    DWORD received = 0;
    if (ReadFile(control_pipe, &unexpected, sizeof(unexpected),
                 &received, nullptr) != FALSE && received != 0) return false;
    const DWORD error = GetLastError();
    return error == ERROR_BROKEN_PIPE || error == ERROR_NO_DATA ||
           error == ERROR_PIPE_NOT_CONNECTED;
}

bool connect_control_pipe(const std::wstring &pipe_name,
                          HANDLE exit_event,
                          ScopedHandle *out)
{
    if (out == nullptr) return false;
    out->reset();
    while (WaitForSingleObject(exit_event, 25) == WAIT_TIMEOUT) {
        HANDLE pipe = CreateFileW(pipe_name.c_str(),
            GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr);
        if (pipe != INVALID_HANDLE_VALUE) {
            out->reset(pipe);
            return true;
        }
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PIPE_BUSY) return false;
        if (error == ERROR_PIPE_BUSY) WaitNamedPipeW(pipe_name.c_str(), 50);
        Sleep(25);
    }
    return false;
}

int recovery_worker_child(const std::wstring &control_pipe,
                          const std::wstring &service_pipe,
                          const std::wstring &exit_event_name,
                          const std::wstring &ready_gate_event_name,
                          const std::wstring &plan_path,
                          const fastfs_mount_id &mount_id,
                          const fastfs_worker_id &worker_id,
                          bool exit_after_unpin)
{
    int diagnostic = 0;
    ScopedHandle exit_event(OpenEventW(SYNCHRONIZE, FALSE,
                                       exit_event_name.c_str()));
    if (exit_event.get() == nullptr) return 41;
    uint64_t service_epoch = 0;
    fastfs_runtime_id registration_token{};
    if (!register_worker_on_service(service_pipe, worker_id, 0,
                                    fastfs_runtime_id{}, &service_epoch,
                                    &registration_token, &diagnostic))
        return 40 + diagnostic;

    ScopedHandle initial_control;
    if (!connect_control_pipe(control_pipe, exit_event.get(), &initial_control))
        return 43;
    ScopedHandle ready_gate;
    if (!ready_gate_event_name.empty()) {
        ready_gate.reset(OpenEventW(SYNCHRONIZE, FALSE,
                                    ready_gate_event_name.c_str()));
        if (ready_gate.get() == nullptr ||
            WaitForSingleObject(ready_gate.get(), 15000) != WAIT_OBJECT_0)
            return 64;
    }
    if (!send_initial_ready_statuses(
            initial_control.get(), mount_id, worker_id, service_epoch,
            registration_token)) return 44;

    std::unique_ptr<fastfs::shared_content_store::ServiceStoreClient>
        shared_store_client;
    fastfs::shared_content_store::PinLease shared_pin_proof;
    fastfs::worker::MountWorkerPlan shared_plan;
    /*
     * 两个事实要分开：
     * - plan_readable：plan 本身能读且通过有界完整性检查（shared 与非 shared 都要求）；
     * - shared_plan_ready：这是 shared-base plan，可挂 Store client 并 pin。
     *
     * 非 shared 的 plan 不挂 Store，但**必须**让合成 Worker 继续活着：Service 在
     * 读完 6 帧初始状态后还要复核进程仍存活，Worker 提前退出即判 PROCESS_ABORTED。
     * open_and_pin_shared_plan() 对非 shared plan 返回 true 正是这个约定。
     */
    bool plan_readable = false;
    bool shared_plan_ready = false;
    if (!plan_path.empty()) {
        std::string pin_error;
        fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
        plan_readable = fastfs::worker::read_mount_worker_plan(
            plan_path, &shared_plan, &plan_status, &pin_error) &&
            plan_status == FASTFS_STATUS_OK;
        shared_plan_ready = plan_readable && shared_plan.shared_base_section;
        if (!open_and_pin_shared_plan(
            plan_path, service_pipe, worker_id, service_epoch,
                registration_token, &shared_store_client, &shared_pin_proof,
                &pin_error) || !plan_readable) {
            return 65;
        }
    }

    for (;;) {
        /* Both shared and non-shared synthetic Workers obey the same explicit
         * STOP control contract.  A disconnected control channel still means
         * the recovery/reconnect path used by the older scenarios. */
        fastfs_ipc_frame_header command{};
        std::vector<uint8_t> payload;
        if (read_frame(initial_control.get(), &command, &payload)) {
            if (command.message_type == FASTFS_WORKER_MESSAGE_STOP &&
                command.flags == FASTFS_IPC_FRAME_FLAG_REQUEST &&
                payload.empty()) {
                if (!send_control_stop_status(
                        initial_control.get(), worker_id, service_epoch,
                        registration_token, FASTFS_WORKER_STATE_DRAINING,
                        true, false, 0xe1)) return 66;
                if (shared_store_client != nullptr && shared_plan_ready) {
                    fastfs_status_t unpin_status = FASTFS_STATUS_INTERNAL;
                    if (!shared_store_client->unpin_view(
                            shared_plan.shared_view_id, shared_pin_proof,
                            &unpin_status, nullptr) ||
                        unpin_status != FASTFS_STATUS_OK) return 68;
                    if (exit_after_unpin) return 0;
                }
                if (!send_control_stop_status(
                        initial_control.get(), worker_id, service_epoch,
                        registration_token, FASTFS_WORKER_STATE_STOPPED,
                        false, false, 0xe2)) return 66;
                shared_store_client.reset();
                return 0;
            }
            return 67;
        }
        if (!pipe_disconnected(initial_control.get())) return 63;
        initial_control.reset();

        bool reconnected = false;
        while (WaitForSingleObject(exit_event.get(), 25) == WAIT_TIMEOUT) {
            ScopedHandle control;
            if (!connect_control_pipe(control_pipe, exit_event.get(), &control))
                return WaitForSingleObject(exit_event.get(), 0) == WAIT_OBJECT_0
                    ? diagnostic : 45;
            const uint64_t creation_time = current_process_creation_time();
            if (creation_time == 0 ||
                !send_reconnect_hello_and_ack(control.get(), mount_id,
                                              worker_id, creation_time)) {
                diagnostic = 61;
                if (pipe_disconnected(control.get())) {
                    Sleep(25);
                    continue;
                }
                continue;
            }
            fastfs_ipc_frame_header command{};
            std::vector<uint8_t> payload;
            if (!read_frame(control.get(), &command, &payload) ||
                command.message_type != FASTFS_WORKER_MESSAGE_RECONNECT ||
                command.flags != FASTFS_IPC_FRAME_FLAG_REQUEST ||
                !payload.empty()) {
                diagnostic = 62;
                continue;
            }

            uint64_t next_epoch = 0;
            fastfs_runtime_id next_token{};
            int registration_failure = 0;
            if (!register_worker_on_service(
                    service_pipe, worker_id, service_epoch,
                    registration_token, &next_epoch, &next_token,
                    &registration_failure)) {
                diagnostic = 100 + registration_failure;
                continue;
            }
            if (next_epoch == service_epoch) {
                diagnostic = 120;
                continue;
            }
            if (shared_plan_ready) {
                fastfs::shared_content_store::ServiceStoreClientOptions options;
                options.service_pipe_name = service_pipe;
                options.client_id = worker_id;
                options.cache_domain_id = shared_plan.shared_cache_domain_id;
                options.timeout_ms = 5000;
                fastfs_service_store_identity identity;
                fastfs_service_store_identity_init(&identity);
                identity.client_id = worker_id;
                identity.service_epoch = next_epoch;
                identity.registration_token = next_token;
                identity.cache_domain_id = shared_plan.shared_cache_domain_id;
                fastfs_status_t reconcile_status = FASTFS_STATUS_INTERNAL;
                std::string reconcile_error;
                std::unique_ptr<fastfs::shared_content_store::ServiceStoreClient>
                    reconnected_client =
                        fastfs::shared_content_store::ServiceStoreClient::
                            attach_worker_registration(
                                options, identity, &reconcile_status,
                                &reconcile_error);
                fastfs::shared_content_store::ServiceStorePinResult reconciled;
                if (reconnected_client == nullptr ||
                    reconcile_status != FASTFS_STATUS_OK ||
                    !reconnected_client->reconcile_view(
                        shared_plan.shared_view_id,
                        shared_plan.shared_generation_id, shared_pin_proof,
                        &reconciled, &reconcile_error) ||
                    reconciled.status != FASTFS_STATUS_OK ||
                    !reconciled.lease.valid()) {
                    diagnostic = 121;
                    continue;
                }
                shared_pin_proof = reconciled.lease;
                shared_store_client = std::move(reconnected_client);
            }
            if (!send_reconnected_ready_statuses(
                    control.get(), worker_id, next_epoch, next_token)) {
                diagnostic = 120;
                continue;
            }
            service_epoch = next_epoch;
            registration_token = next_token;
            initial_control = std::move(control);
            reconnected = true;
            break;
        }
        if (!reconnected) return diagnostic;
        /* Reconnected control pipe 也必须消费 STOP；此前这里只等待测试
         * event，导致 Host Removing coordinator 发出的 STOP 永远无人读取，
         * synthetic Worker 只能走失败清理。用 PeekNamedPipe 保留 event
         * teardown，同时不把阻塞读放在 event 之前。 */
        for (;;) {
            if (WaitForSingleObject(exit_event.get(), 25) == WAIT_OBJECT_0)
                break;
            DWORD available = 0;
            if (PeekNamedPipe(initial_control.get(), nullptr, 0, nullptr,
                              &available, nullptr) == FALSE) {
                diagnostic = pipe_disconnected(initial_control.get()) ? 0 : 63;
                break;
            }
            if (available == 0) continue;
            fastfs_ipc_frame_header command{};
            std::vector<uint8_t> payload;
            if (!read_frame(initial_control.get(), &command, &payload)) {
                diagnostic = 67;
                break;
            }
            if (command.message_type != FASTFS_WORKER_MESSAGE_STOP ||
                command.flags != FASTFS_IPC_FRAME_FLAG_REQUEST ||
                !payload.empty()) {
                diagnostic = 67;
                break;
            }
            if (!send_control_stop_status(
                    initial_control.get(), worker_id, service_epoch,
                    registration_token, FASTFS_WORKER_STATE_DRAINING,
                    true, false, 0xf1)) {
                diagnostic = 66;
                break;
            }
            if (shared_store_client != nullptr && shared_plan_ready) {
                fastfs_status_t unpin_status = FASTFS_STATUS_INTERNAL;
                if (!shared_store_client->unpin_view(
                        shared_plan.shared_view_id, shared_pin_proof,
                        &unpin_status, nullptr) ||
                    unpin_status != FASTFS_STATUS_OK) {
                    diagnostic = 68;
                    break;
                }
                if (exit_after_unpin) return 0;
            }
            if (!send_control_stop_status(
                    initial_control.get(), worker_id, service_epoch,
                    registration_token, FASTFS_WORKER_STATE_STOPPED,
                    false, false, 0xf2)) {
                diagnostic = 66;
                break;
            }
            shared_store_client.reset();
            return 0;
        }
        if (shared_store_client != nullptr && shared_plan_ready) {
            fastfs_status_t unpin_status = FASTFS_STATUS_INTERNAL;
            if (!shared_store_client->unpin_view(
                    shared_plan.shared_view_id, shared_pin_proof,
                    &unpin_status, nullptr) ||
                unpin_status != FASTFS_STATUS_OK) {
                diagnostic = 68;
            } else if (exit_after_unpin) {
                return 0;
            }
        }
        shared_store_client.reset();
        return diagnostic;
    }
}

bool parse_runtime_id(const wchar_t *text, fastfs_runtime_id *out)
{
    if (text == nullptr || out == nullptr || std::wcslen(text) != 32)
        return false;
    fastfs_runtime_id_init(out);
    auto nibble = [](wchar_t value, uint8_t *result) {
        if (value >= L'0' && value <= L'9') *result = value - L'0';
        else if (value >= L'a' && value <= L'f') *result = value - L'a' + 10;
        else if (value >= L'A' && value <= L'F') *result = value - L'A' + 10;
        else return false;
        return true;
    };
    for (size_t index = 0; index != 16; ++index) {
        uint8_t high = 0, low = 0;
        if (!nibble(text[index * 2], &high) ||
            !nibble(text[index * 2 + 1], &low)) return false;
        out->bytes[index] = static_cast<uint8_t>((high << 4) | low);
    }
    return fastfs_runtime_id_is_valid(out) != FALSE &&
           fastfs_runtime_id_is_zero(out) == FALSE;
}

std::wstring runtime_id_text(const fastfs_runtime_id &value)
{
    static constexpr wchar_t hex[] = L"0123456789abcdef";
    std::wstring result;
    result.reserve(32);
    for (uint8_t byte : value.bytes) {
        result.push_back(hex[byte >> 4]);
        result.push_back(hex[byte & 0x0f]);
    }
    return result;
}

bool parse_inherited_handle(const wchar_t *text, HANDLE *out)
{
    if (text == nullptr || out == nullptr || *text == L'\0') return false;
    uintptr_t value = 0;
    for (const wchar_t *cursor = text; *cursor != L'\0'; ++cursor) {
        if (*cursor < L'0' || *cursor > L'9') return false;
        const uintptr_t digit = static_cast<uintptr_t>(*cursor - L'0');
        if (value > (UINTPTR_MAX - digit) / static_cast<uintptr_t>(10))
            return false;
        value = value * static_cast<uintptr_t>(10) + digit;
    }
    if (value == 0) return false;
    *out = reinterpret_cast<HANDLE>(value);
    DWORD flags = 0;
    return GetHandleInformation(*out, &flags) != FALSE &&
           SetHandleInformation(*out, HANDLE_FLAG_INHERIT, 0) != FALSE;
}

int child_mode(int argc, wchar_t **argv)
{
    std::wstring control_pipe;
    std::wstring service_pipe;
    std::wstring exit_event;
    std::wstring ready_gate_event;
    std::wstring plan_path;
    HANDLE start_gate = nullptr;
    HANDLE job_pin = nullptr;
    fastfs_mount_id mount_id{};
    fastfs_worker_id worker_id{};
    bool service_owned = false;
    bool exit_after_unpin = false;
    for (int index = 1; index < argc; ++index) {
        if (std::wcscmp(argv[index], L"--service-owned") == 0) {
            service_owned = true;
        } else if (std::wcscmp(argv[index], L"--exit-after-unpin") == 0) {
            exit_after_unpin = true;
        } else if (std::wcscmp(argv[index], L"--host-recovery-child") == 0) {
            continue;
        } else if (std::wcscmp(argv[index], L"--control-pipe") == 0 &&
                   index + 1 < argc) {
            control_pipe = argv[++index];
        } else if (std::wcscmp(argv[index], L"--service-pipe") == 0 &&
                   index + 1 < argc) {
            service_pipe = argv[++index];
        } else if (std::wcscmp(argv[index], L"--exit-event") == 0 &&
                   index + 1 < argc) {
            exit_event = argv[++index];
        } else if (std::wcscmp(argv[index], L"--ready-gate-event") == 0 &&
                   index + 1 < argc) {
            ready_gate_event = argv[++index];
        } else if (std::wcscmp(argv[index], L"--start-gate-handle") == 0 &&
                   index + 1 < argc) {
            if (!parse_inherited_handle(argv[++index], &start_gate)) return 48;
        } else if (std::wcscmp(argv[index], L"--job-pin-handle") == 0 &&
                   index + 1 < argc) {
            if (!parse_inherited_handle(argv[++index], &job_pin)) return 48;
        } else if (std::wcscmp(argv[index], L"--timeout-ms") == 0 &&
                   index + 1 < argc) {
            ++index;
        } else if (std::wcscmp(argv[index], L"--mount-id") == 0 &&
                   index + 1 < argc) {
            if (!parse_runtime_id(argv[++index], &mount_id)) return 46;
        } else if (std::wcscmp(argv[index], L"--worker-id") == 0 &&
                   index + 1 < argc) {
            if (!parse_runtime_id(argv[++index], &worker_id)) return 47;
        } else if (std::wcscmp(argv[index], L"--plan") == 0 &&
                   index + 1 < argc) {
            plan_path = argv[++index];
        } else {
            return 48;
        }
    }
    std::array<wchar_t, 32768> actual_path{};
    std::array<wchar_t, 32768> system_path{};
    const DWORD actual_length = GetEnvironmentVariableW(
        L"PATH", actual_path.data(), static_cast<DWORD>(actual_path.size()));
    const UINT system_length = GetSystemDirectoryW(
        system_path.data(), static_cast<UINT>(system_path.size()));
    if (!service_owned || (start_gate == nullptr) != (job_pin == nullptr) ||
        control_pipe.empty() || service_pipe.empty() ||
        exit_event.empty() || actual_length == 0 ||
        actual_length >= actual_path.size() || system_length == 0 ||
        system_length >= system_path.size() ||
        CompareStringOrdinal(actual_path.data(), -1,
                             system_path.data(), -1, TRUE) != CSTR_EQUAL) {
        if (start_gate != nullptr) CloseHandle(start_gate);
        if (job_pin != nullptr) CloseHandle(job_pin);
        return 49;
    }
    ScopedHandle start_gate_guard(start_gate);
    ScopedHandle job_pin_guard(job_pin);
    if (start_gate != nullptr) {
        if (WaitForSingleObject(start_gate, 30000) != WAIT_OBJECT_0)
            return 50;
        start_gate_guard.reset();
    }
    return recovery_worker_child(control_pipe, service_pipe, exit_event,
                                 ready_gate_event, plan_path, mount_id,
                                 worker_id, exit_after_unpin);
}

bool process_identity(PROCESS_INFORMATION &process,
                      uint64_t *creation_time,
                      PeerIdentity *identity)
{
    if (creation_time == nullptr || identity == nullptr ||
        process.hProcess == nullptr || process.dwProcessId == 0) return false;
    FILETIME created{}, exited{}, kernel{}, user{};
    if (GetProcessTimes(process.hProcess, &created, &exited,
                        &kernel, &user) == FALSE ||
        !capture_process_identity_from_handle(process.hProcess, identity)) {
        return false;
    }
    ULARGE_INTEGER value{};
    value.LowPart = created.dwLowDateTime;
    value.HighPart = created.dwHighDateTime;
    *creation_time = value.QuadPart;
    return *creation_time != 0 && identity->process_id == process.dwProcessId &&
           identity->process_creation_time == *creation_time;
}

bool seed_ready_operation(
    PersistentMountOperationJournal &journal,
    const uint64_t epoch,
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &sid,
    const PersistentMountDefinition &definition,
    const std::wstring &private_pipe,
    const ServiceOwnedWorker &worker,
    const RegistrationLease &registration,
    PersistentMountOperationRecord *ready_out,
    std::string *error,
    PersistentMountOperationPhase seeded_phase =
        PersistentMountOperationPhase::Ready,
    bool corrupt_worker_creation_time = false)
{
    if (ready_out == nullptr || error == nullptr) return false;
    PersistentMountOperationRecord accepted{};
    const auto accepted_result = journal.accept(
        epoch, request_key, sid, definition, 0, &accepted, error);
    if (accepted_result != PersistentMountOperationJournalResult::Created)
        return false;

    PersistentMountOperationRecoveryEvidence evidence;
    evidence.current_service_epoch = epoch;
    evidence.worker = PersistentMountOperationWorkerObservation::None;
    evidence.catalog =
        PersistentMountOperationCatalogObservation::AtExpectedRevision;
    evidence.observed_catalog_revision = 0;
    std::wstring plan_path;
    PersistentMountOperationRecord armed{};
    const std::string private_pipe_utf8(
        private_pipe.begin(), private_pipe.end());
    if (journal.arm_launch_with_worker_plan(
            epoch, request_key, sid, accepted.record_revision, evidence,
            private_pipe_utf8, &plan_path, &armed, error) !=
        PersistentMountOperationJournalResult::Updated || plan_path.empty()) {
        return false;
    }
    if (seeded_phase == PersistentMountOperationPhase::LaunchArmed) {
        *ready_out = std::move(armed);
        return ready_out->phase == seeded_phase;
    }

    PersistentMountOperationRecord identified{};
    const uint64_t journal_worker_creation_time =
        corrupt_worker_creation_time
            ? worker.process_creation_time() + 1
            : worker.process_creation_time();
    if (journal.record_worker_identity(
            epoch, request_key, armed.record_revision, worker.process_id(),
            journal_worker_creation_time, &identified, error) !=
        PersistentMountOperationJournalResult::Updated) return false;
    if (seeded_phase == PersistentMountOperationPhase::WorkerIdentified) {
        *ready_out = std::move(identified);
        return ready_out->phase == seeded_phase;
    }

    evidence = PersistentMountOperationRecoveryEvidence{};
    evidence.current_service_epoch = epoch;
    evidence.worker = PersistentMountOperationWorkerObservation::ExactAlive;
    evidence.observed_worker_id = identified.worker_id;
    evidence.observed_worker_pid = identified.worker_pid;
    evidence.observed_worker_creation_time = identified.worker_creation_time;
    evidence.worker_registration_matches = registration.is_valid() &&
        registration.service_epoch == epoch &&
        identity_matches_exact_peer(registration.peer, worker.identity());
    evidence.registration_epoch = registration.service_epoch;
    evidence.worker_control_ready =
        worker.control_ready_for_epoch(epoch);
    evidence.catalog =
        PersistentMountOperationCatalogObservation::AtExpectedRevision;
    evidence.observed_catalog_revision =
        identified.expected_catalog_revision;
    if (!evidence.worker_registration_matches ||
        !evidence.worker_control_ready ||
        journal.publish_ready_worker_mount_target(
            epoch, request_key, identified.record_revision, evidence,
            &identified, error) !=
            PersistentMountOperationJournalResult::CatalogPublished) {
        return false;
    }

    evidence.catalog =
        PersistentMountOperationCatalogObservation::ExactTargetCommitted;
    evidence.observed_catalog_revision =
        identified.target_definition.revision;
    PersistentMountOperationRecord committed{};
    if (journal.record_catalog_commit(
            epoch, request_key, identified.record_revision, evidence,
            &committed, error) !=
        PersistentMountOperationJournalResult::Updated) return false;
    if (seeded_phase == PersistentMountOperationPhase::CatalogCommitted) {
        *ready_out = std::move(committed);
        return ready_out->phase == seeded_phase;
    }
    return journal.confirm_ready(
               epoch, request_key, committed.record_revision, evidence,
               ready_out, error) ==
               PersistentMountOperationJournalResult::Updated &&
           ready_out->phase == PersistentMountOperationPhase::Ready;
}

bool run_recovery_e2e(
    PersistentMountOperationPhase seeded_phase =
        PersistentMountOperationPhase::Ready,
    bool corrupt_worker_creation_time = false,
    bool conflict_catalog_target = false,
    bool gated_launch_protocol_fixture = false,
    bool committed_target_worker_fixture = false)
{
    const unsigned passed_before = g_passed;
    const unsigned failed_before = g_failed;
    const bool leave_catalog_committed =
        seeded_phase == PersistentMountOperationPhase::CatalogCommitted;
    const bool leave_worker_identified =
        seeded_phase == PersistentMountOperationPhase::WorkerIdentified;
    const bool leave_launch_armed =
        seeded_phase == PersistentMountOperationPhase::LaunchArmed;
    const bool committed_target_fixture =
        committed_target_worker_fixture &&
        (leave_worker_identified || leave_launch_armed);
    const bool leave_committed_target_worker =
        leave_worker_identified && committed_target_fixture;
    const bool reject_bad_worker_identity = corrupt_worker_creation_time;
    const bool reject_catalog_conflict = conflict_catalog_target;
    const bool reject_gated_launch_protocol = gated_launch_protocol_fixture;
    const bool expect_recovery_rejection =
        leave_launch_armed || reject_bad_worker_identity ||
        reject_catalog_conflict || reject_gated_launch_protocol;
    std::vector<uint8_t> sid;
    const std::wstring root = test_program_data_root();
    const std::wstring fastfs_root = root + L"\\FastFS";
    const std::wstring service_root = fastfs_root + L"\\service";
    const std::wstring catalog_root = service_root + L"\\mount-catalog";
    const std::wstring source = root + L"\\source";
    const std::wstring mount_point = root + L"\\mount-point";
    std::string error;
    check("当前测试身份与隔离 Service 根准备",
          current_user_sid(&sid) && !root.empty() &&
              make_directory(root) && make_directory(fastfs_root) &&
              make_directory(service_root) &&
              set_service_parent_acl(service_root, sid) &&
              make_directory(source) && make_directory(mount_point) &&
              configure_test_program_data_root(root, &error));
    if (g_failed != 0) return false;

    PersistentMountCatalog catalog(catalog_root);
    const bool catalog_ready = catalog.initialize(sid, &error);
    check("隔离 catalog 使用当前 SID 的受保护 Service 根", catalog_ready);
    if (!catalog_ready) return false;
    PersistentMountOperationJournal journal(catalog);

    const fastfs_mount_id mount_id = test_id(
        leave_catalog_committed ? 0x32
        : (reject_bad_worker_identity ? 0x34
           : (reject_catalog_conflict ? 0x35
                 : (leave_launch_armed ? (committed_target_fixture ? 0x38 : 0x36)
                 : (leave_committed_target_worker ? 0x37
                    : (leave_worker_identified ? 0x33 : 0x31))))));
    fastfs_worker_id worker_id{};
    const bool stable_id_ready = persistent_mount_worker_id(mount_id, &worker_id);
    check("持久挂载得到确定性 Worker ID", stable_id_ready);
    if (!stable_id_ready) return false;

    std::string source_utf8, mount_utf8;
    check("测试 source 与挂载路径可规范编码",
          wide_to_utf8(source, &source_utf8) &&
              wide_to_utf8(mount_point, &mount_utf8));
    if (g_failed != 0) return false;

    PersistentMountDefinition definition{};
    definition.mount_id = mount_id;
    definition.frontend = FASTFS_FRONTEND_PROJFS;
    definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    definition.maximum_recovery_attempts = 3;
    definition.source = source_utf8;
    definition.mount_point = mount_utf8;
    fastfs_request_key request_key{};
    request_key.struct_size = static_cast<uint32_t>(sizeof(request_key));
    request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    request_key.client_id = test_id(leave_catalog_committed ? 0x42
        : (reject_bad_worker_identity ? 0x44
           : (reject_catalog_conflict ? 0x45
                 : (leave_launch_armed ? (committed_target_fixture ? 0x48 : 0x46)
                 : (leave_committed_target_worker ? 0x47
                    : (leave_worker_identified ? 0x43 : 0x41))))));
    request_key.request_id = test_id(leave_catalog_committed ? 0x52
        : (reject_bad_worker_identity ? 0x54
           : (reject_catalog_conflict ? 0x55
                 : (leave_launch_armed ? (committed_target_fixture ? 0x58 : 0x56)
                 : (leave_committed_target_worker ? 0x57
                    : (leave_worker_identified ? 0x53 : 0x51))))));

    const std::wstring recovery_service_pipe = isolated_pipe_name(
        reject_gated_launch_protocol ? L"restart-gated-worker-identified"
        : (leave_catalog_committed ? L"restart-catalog-committed"
        : (reject_bad_worker_identity ? L"restart-worker-bad-time"
        : (reject_catalog_conflict ? L"restart-catalog-conflict"
        : (leave_launch_armed
        ? (committed_target_fixture ? L"restart-launch-armed-committed"
                                     : L"restart-launch-armed")
        : (leave_committed_target_worker ? L"restart-worker-identified-committed"
        : (leave_worker_identified ? L"restart-worker-identified"
                                   : L"restart-ready")))))));
    const std::wstring exit_event_name = std::wstring(
        reject_gated_launch_protocol
        ? L"Local\\FastFS.Test.SHARE108.GatedWorkerIdentified."
        : (leave_catalog_committed ? L"Local\\FastFS.Test.SHARE101.CatalogCommitted."
        : (reject_bad_worker_identity ? L"Local\\FastFS.Test.SHARE103.BadWorkerTime."
        : (reject_catalog_conflict ? L"Local\\FastFS.Test.SHARE104.CatalogConflict."
         : (leave_launch_armed
         ? (committed_target_fixture
         ? L"Local\\FastFS.Test.SHARE125.LaunchArmedCommitted."
         : L"Local\\FastFS.Test.SHARE106.LaunchArmed.")
         : (leave_committed_target_worker
         ? L"Local\\FastFS.Test.SHARE125.WorkerIdentifiedCommitted."
         : (leave_worker_identified ? L"Local\\FastFS.Test.SHARE102.WorkerIdentified."
                                    : L"Local\\FastFS.Test.SHARE98.Ready."))))))) +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    ScopedHandle exit_event(CreateEventW(nullptr, TRUE, FALSE,
                                         exit_event_name.c_str()));
    check("旧/新 Service 共用唯一隔离 pipe，child exit event 也隔离",
          !recovery_service_pipe.empty() &&
              recovery_service_pipe.find(FASTFS_SERVICE_TEST_PIPE_PREFIX) == 0 &&
              exit_event.get() != nullptr);
    if (exit_event.get() == nullptr) return false;

    ServiceLifecycle old_lifecycle;
    ServicePipeServer old_server(old_lifecycle, recovery_service_pipe);
    const uint64_t old_epoch = old_server.service_epoch();
    check("旧隔离 Service 生成非零 epoch", old_epoch != 0);
    if (old_epoch == 0) return false;

    ServiceWorkerSupervisor old_supervisor;
    DWORD supervisor_error = ERROR_SUCCESS;
    check("旧隔离 supervisor 使用当前测试 SID",
          old_supervisor.initialize_for_test(sid, &supervisor_error));
    std::wstring private_pipe;
    check("生成持久 journal 指定的 protected Worker pipe",
          ServiceWorkerSupervisor::generate_control_pipe_name(
              &private_pipe, &supervisor_error));
    if (private_pipe.empty()) return false;

    old_server.bind_persistent_mount_catalog(&catalog);
    old_server.bind_persistent_mount_operation_journal(&journal);
    const bool old_service_started = old_lifecycle.start() &&
        old_server.start() && old_server.wait_until_listening(5000, nullptr);
    check("旧隔离 Service 在唯一 pipe 开始监听", old_service_started);
    if (!old_service_started) return false;

    const std::string private_pipe_utf8(private_pipe.begin(), private_pipe.end());
    ServiceOwnedWorker old_worker;
    ScopedHandle launch_process_probe;
    bool old_worker_admitted = false;
    const bool old_worker_launched = old_supervisor.launch_worker(
        {L"--host-recovery-child",
         L"--service-pipe", recovery_service_pipe,
         L"--exit-event", exit_event_name,
         L"--mount-id", runtime_id_text(mount_id),
         L"--worker-id", runtime_id_text(worker_id)},
        private_pipe, old_lifecycle.stop_event(), 10000,
        [&](HANDLE process, const PeerIdentity &identity, DWORD *failure) {
            HANDLE duplicate = nullptr;
            if (DuplicateHandle(GetCurrentProcess(), process,
                                GetCurrentProcess(), &duplicate,
                                PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                                FALSE, 0) != FALSE) {
                launch_process_probe.reset(duplicate);
            }
            old_worker_admitted = old_server.admit_service_owned_worker_process(
                worker_id, process, identity, failure);
            return old_worker_admitted;
        },
        [&](const PeerIdentity &identity) {
            (void)old_server.rollback_service_owned_worker_process_admission(
                worker_id, identity);
        },
        &old_worker, &supervisor_error);
    if (!old_worker_launched) {
        DWORD child_code = UINT32_MAX;
        if (launch_process_probe.get() != nullptr &&
            WaitForSingleObject(launch_process_probe.get(), 0) == WAIT_OBJECT_0) {
            GetExitCodeProcess(launch_process_probe.get(), &child_code);
        }
        std::printf("Worker launch detail: error=%lu last-error=%lu\n",
                    static_cast<unsigned long>(supervisor_error),
                    static_cast<unsigned long>(GetLastError()));
        std::printf("Worker child probe: pid=%lu wait=%lu exit=%lu admitted=%d\n",
                    static_cast<unsigned long>(GetProcessId(
                        launch_process_probe.get())),
                    static_cast<unsigned long>(WaitForSingleObject(
                        launch_process_probe.get(), 0)),
                    static_cast<unsigned long>(child_code),
                    old_worker_admitted ? 1 : 0);
    }
    check("旧 Service 精确 admission 后启动并接入同一子进程",
          old_worker_launched && old_worker_admitted && old_worker.valid());
    if (!old_worker_launched || !old_worker.valid()) {
        SetEvent(exit_event.get());
        if (old_worker.needs_cleanup() &&
            old_worker.process_handle() != nullptr &&
            WaitForSingleObject(old_worker.process_handle(), 0) == WAIT_TIMEOUT) {
            TerminateProcess(old_worker.process_handle(), ERROR_CANCELLED);
            WaitForSingleObject(old_worker.process_handle(), 5000);
        }
        old_lifecycle.request_stop();
        old_server.stop();
        return false;
    }

    const fastfs_worker_descriptor_ref no_descriptor{};
    const bool initial_ready = old_worker.observe_initial_ready(
        mount_id, worker_id, old_epoch, no_descriptor,
        old_lifecycle.stop_event(), 10000, &supervisor_error);
    RegistrationLease old_registration;
    const bool old_registration_active = initial_ready &&
        old_worker.copy_ready_registration_lease(&old_registration) &&
        old_registration.service_epoch == old_epoch &&
        old_server.is_service_owned_worker_registration_active(old_registration);
    check("旧 Service 收到真实 Worker 两阶段 registration 与精确 READY token",
          initial_ready && old_registration_active);
    if (!old_registration_active) {
        SetEvent(exit_event.get());
        if (old_worker.process_handle() != nullptr)
            TerminateProcess(old_worker.process_handle(), ERROR_CANCELLED);
        old_lifecycle.request_stop();
        old_server.stop();
        return false;
    }

    PersistentMountOperationRecord ready_operation{};
    const bool journal_ready = seed_ready_operation(
        journal, old_epoch, request_key, sid, definition, private_pipe,
        old_worker, old_registration, &ready_operation, &error,
        seeded_phase, corrupt_worker_creation_time);
    const bool seeded_process_identity_matches = leave_launch_armed
        ? ready_operation.worker_pid == 0 &&
            ready_operation.worker_creation_time == 0
        : ready_operation.worker_pid == old_worker.process_id() &&
            ready_operation.worker_creation_time ==
                old_worker.process_creation_time() +
                    (corrupt_worker_creation_time ? 1 : 0);
    check(leave_launch_armed
              ? "活 Worker child 存在，但 durable operation 仍是无 PID LaunchArmed"
              : (leave_catalog_committed
              ? "精确 live HANDLE/READY 与 .fpm CAS 留在 .fmo CatalogCommitted"
              : (leave_worker_identified
                     ? "精确 PID/create-time 落盘为 .fmo WorkerIdentified"
                     : "按精确 live HANDLE、当前 registration 和 .fpm CAS 写入 .fmo Ready")),
          journal_ready && ready_operation.phase == seeded_phase &&
              seeded_process_identity_matches &&
              ready_operation.worker_control_pipe == private_pipe_utf8);
    if (!journal_ready) {
        SetEvent(exit_event.get());
        if (old_worker.process_handle() != nullptr)
            TerminateProcess(old_worker.process_handle(), ERROR_CANCELLED);
        old_lifecycle.request_stop();
        old_server.stop();
        return false;
    }

    std::vector<uint8_t> committed_target_fixture_bytes;
    std::wstring committed_target_fixture_path;
    bool committed_target_fixture_valid = !committed_target_fixture;
    if (committed_target_fixture) {
        uint64_t published_revision = 0;
        PersistentMountOperationRecord committed_worker = ready_operation;
        const bool target_published =
            catalog.save_next_revision(committed_worker.target_definition,
                                       committed_worker.expected_catalog_revision,
                                       &published_revision, &error) ==
                FASTFS_STATUS_OK &&
            published_revision == committed_worker.target_definition.revision;
        committed_worker.committed_catalog_revision =
            committed_worker.target_definition.revision;
        committed_target_fixture_path = first_operation_record_path(catalog_root);
        const bool fixture_written = target_published &&
            !committed_target_fixture_path.empty() &&
            build_job_pinned_v4_fixture(committed_worker,
                                         &committed_target_fixture_bytes) &&
            replace_file_bytes(committed_target_fixture_path,
                               committed_target_fixture_bytes);
        PersistentMountOperationRecord decoded_committed_worker{};
        const bool fixture_round_trip = fixture_written &&
            journal.lookup(request_key, sid, &decoded_committed_worker, &error) ==
                PersistentMountOperationJournalResult::Found &&
            decoded_committed_worker.phase == seeded_phase &&
            decoded_committed_worker.committed_catalog_revision ==
                decoded_committed_worker.target_definition.revision &&
            decoded_committed_worker.worker_pid ==
                (leave_launch_armed ? 0 : old_worker.process_id()) &&
            decoded_committed_worker.worker_creation_time ==
                (leave_launch_armed ? 0 : old_worker.process_creation_time());
        committed_target_fixture_valid = fixture_round_trip;
        if (fixture_round_trip) ready_operation = std::move(decoded_committed_worker);
        check("SHARE-125 retry-origin WorkerIdentified + exact committed target fixture 可重读",
              committed_target_fixture_valid);
        if (!committed_target_fixture_valid) {
            SetEvent(exit_event.get());
            if (old_worker.process_handle() != nullptr)
                TerminateProcess(old_worker.process_handle(), ERROR_CANCELLED);
            old_lifecycle.request_stop();
            old_server.stop();
            return false;
        }
    }

    bool gated_fixture_valid = !reject_gated_launch_protocol;
    std::vector<uint8_t> gated_fixture_bytes;
    std::wstring gated_fixture_path;
    if (reject_gated_launch_protocol) {
        PersistentMountOperationRecord gated_operation = ready_operation;
        gated_operation.launch_protocol =
            PersistentMountLaunchProtocol::JobPinnedGateV1;
        gated_fixture_path = first_operation_record_path(catalog_root);
        const bool fixture_written =
            leave_worker_identified &&
            gated_operation.owner_disposition ==
                PersistentMountOwnerDisposition::NoOwner &&
            build_job_pinned_v4_fixture(gated_operation,
                                        &gated_fixture_bytes) &&
            replace_file_bytes(gated_fixture_path, gated_fixture_bytes);
        PersistentMountOperationRecord decoded{};
        const bool fixture_round_trip = fixture_written &&
            journal.lookup(request_key, sid, &decoded, &error) ==
                PersistentMountOperationJournalResult::Found &&
            decoded.phase == PersistentMountOperationPhase::WorkerIdentified &&
            decoded.launch_protocol ==
                PersistentMountLaunchProtocol::JobPinnedGateV1 &&
            decoded.owner_disposition ==
                PersistentMountOwnerDisposition::NoOwner &&
            decoded.worker_pid == old_worker.process_id() &&
            decoded.worker_creation_time == old_worker.process_creation_time() &&
            decoded.worker_control_pipe == private_pipe_utf8;
        if (fixture_round_trip) ready_operation = std::move(decoded);
        gated_fixture_valid = fixture_round_trip;
        check("独立编码的合法 .fmo v4 JobPinnedGateV1/WorkerIdentified fixture 可重读",
              gated_fixture_valid);
        if (!gated_fixture_valid) {
            SetEvent(exit_event.get());
            WaitForSingleObject(old_worker.process_handle(), 5000);
            old_lifecycle.request_stop();
            old_server.stop();
            return false;
        }
    }

    PROCESS_INFORMATION child_identity{};
    child_identity.dwProcessId = old_worker.process_id();
    if (DuplicateHandle(GetCurrentProcess(), old_worker.process_handle(),
                        GetCurrentProcess(), &child_identity.hProcess,
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE |
                            SYNCHRONIZE,
                        FALSE, 0) == FALSE) {
        SetEvent(exit_event.get());
        old_lifecycle.request_stop();
        old_server.stop();
        old_worker = ServiceOwnedWorker{};
        return false;
    }
    uint64_t child_creation_time = 0;
    PeerIdentity child_peer;
    const bool child_identity_exact =
        process_identity(child_identity, &child_creation_time, &child_peer) &&
        child_creation_time == old_worker.process_creation_time() &&
        (leave_launch_armed || child_peer.process_id == ready_operation.worker_pid);
    check(leave_launch_armed
              ? "测试 child 的 OS 身份可精确查询，但尚未写进 LaunchArmed journal"
              : (reject_bad_worker_identity
                     ? "负向测试保留真实 child，但 journal create-time 与其不匹配"
                     : "journal PID/create-time 与仍存活 child 的 OS 身份完全相同"),
          child_identity_exact &&
              (leave_launch_armed
                   ? ready_operation.worker_pid == 0 &&
                       ready_operation.worker_creation_time == 0
                   : (reject_bad_worker_identity
                          ? ready_operation.worker_creation_time != child_creation_time
                          : ready_operation.worker_creation_time == child_creation_time)));
    if (reject_catalog_conflict) {
        PersistentMountDefinition conflict = definition;
        conflict.revision = ready_operation.target_definition.revision;
        conflict.source += "-conflict";
        const bool conflict_saved = catalog.save(conflict, &error);
        check("负向测试在同一 mount ID 注入 revision 相同但 source 冲突的 .fpm",
              conflict_saved && conflict.revision ==
                  ready_operation.target_definition.revision &&
                  conflict.source != ready_operation.target_definition.source);
        if (!conflict_saved) {
            SetEvent(exit_event.get());
            WaitForSingleObject(child_identity.hProcess, 5000);
            old_lifecycle.request_stop();
            old_server.stop();
            CloseHandle(child_identity.hProcess);
            return false;
        }
    }

    /* 停掉旧测试 Service 并关闭旧 private pipe server handle；不结束 Worker。 */
    old_lifecycle.request_stop();
    old_server.stop();
    old_worker = ServiceOwnedWorker{};
    old_lifecycle.finish();
    const DWORD still_alive = WaitForSingleObject(child_identity.hProcess, 0);
    check("旧 Service 关闭后原 Worker PID 仍存活，具备被新 Host 接回的前提",
          still_alive == WAIT_TIMEOUT);
    if (still_alive != WAIT_TIMEOUT) {
        CloseHandle(child_identity.hProcess);
        SetEvent(exit_event.get());
        return false;
    }

    ServiceHost host(recovery_service_pipe);
    const bool host_configured =
        host.configure_test_persistent_mount_catalog_broker_sid(sid, &error) &&
        host.configure_test_persistent_worker_supervisor(&error);
    check("新 Host 只启用隔离 catalog 与当前 SID supervisor test hooks",
          host_configured);
    const bool recovered = host_configured && host.start();
    if (!recovered) {
        std::printf("Host recovery detail: state=%u error=%lu epoch=%llu\n",
                    static_cast<unsigned>(host.state()),
                    static_cast<unsigned long>(host.last_platform_error()),
                    static_cast<unsigned long long>(host.service_epoch()));
    }
    PersistentMountCatalog verify_catalog(catalog_root);
    std::string verify_error;
    const bool verify_catalog_ready = verify_catalog.initialize(sid, &verify_error);
    if (expect_recovery_rejection) {
        PersistentMountOperationRecord after_rejection{};
        std::vector<PersistentMountDefinition> definitions_after_rejection;
        const bool journal_unchanged = verify_catalog_ready &&
            PersistentMountOperationJournal(verify_catalog).lookup(
                request_key, sid, &after_rejection, &verify_error) ==
                PersistentMountOperationJournalResult::Found &&
            after_rejection.phase == seeded_phase &&
            after_rejection.record_revision == ready_operation.record_revision &&
            after_rejection.worker_pid ==
                (leave_launch_armed ? 0 : child_identity.dwProcessId) &&
            (leave_launch_armed
                 ? after_rejection.worker_creation_time == 0
                 : (reject_bad_worker_identity
                 ? after_rejection.worker_creation_time != child_creation_time
                 : after_rejection.worker_creation_time == child_creation_time)) &&
            after_rejection.committed_catalog_revision ==
                (committed_target_fixture
                     ? after_rejection.target_definition.revision : 0) &&
            after_rejection.launch_protocol == ready_operation.launch_protocol &&
            after_rejection.owner_disposition == ready_operation.owner_disposition;
        const bool catalog_unchanged = verify_catalog_ready &&
            verify_catalog.load_all(&definitions_after_rejection, &verify_error) &&
            (committed_target_fixture
                 ? definitions_after_rejection.size() == 1 &&
                     fastfs_runtime_id_equal(
                         &definitions_after_rejection[0].mount_id, &mount_id) &&
                     definitions_after_rejection[0].revision ==
                         ready_operation.target_definition.revision &&
                     definitions_after_rejection[0].source ==
                         ready_operation.target_definition.source
                : (reject_catalog_conflict
                 ? definitions_after_rejection.size() == 1 &&
                     fastfs_runtime_id_equal(
                         &definitions_after_rejection[0].mount_id, &mount_id) &&
                    definitions_after_rejection[0].revision ==
                        ready_operation.target_definition.revision &&
                    definitions_after_rejection[0].source !=
                        ready_operation.target_definition.source
                 : definitions_after_rejection.empty()));
        const std::string expected_gated_bytes(
            gated_fixture_bytes.begin(), gated_fixture_bytes.end());
        const bool serialized_journal_unchanged =
            !reject_gated_launch_protocol ||
            file_matches(gated_fixture_path, expected_gated_bytes);
        const bool error_matches_protocol = !reject_gated_launch_protocol ||
            host.last_platform_error() == ERROR_NOT_SUPPORTED;
        check(reject_gated_launch_protocol
                  ? "JobPinnedGateV1 exact live Worker 在任何新 Host 接管前返回 ERROR_NOT_SUPPORTED"
                   : (leave_launch_armed
                  ? (committed_target_fixture
                       ? "retry-origin 无 PID LaunchArmed 保留 exact target 且拒绝新 Host 猜测"
                       : "无 PID LaunchArmed 拒绝新 Host 自动猜测或接管 Worker")
                  : (reject_catalog_conflict
                  ? "冲突 .fpm 令新 Host fail closed，不报告 Running"
                  : "错误 create-time 令新 Host fail closed，未进入 Running 或报告挂载")),
              host_configured && !recovered &&
                   host.state() == LifecycleState::Failed &&
                   host.persistent_mount_count() ==
                       ((reject_catalog_conflict || committed_target_fixture)
                            ? 1u : 0u) &&
                  error_matches_protocol);
        check(reject_gated_launch_protocol
                  ? "gated 拒绝保持精确旧 Worker 存活；无新 listener 或 Host recovery side effect"
                  : (leave_launch_armed
                   ? (committed_target_fixture
                       ? "拒绝 retry-origin LaunchArmed 未伪造 PID/create-time，且 exact target 未变"
                       : "拒绝 LaunchArmed 未伪造 PID/create-time，且 catalog 仍为空")
                  : (reject_catalog_conflict
                  ? "拒绝恢复未改写 journal，且保留原冲突 .fpm bytes/definition"
                  : "拒绝接管未改写 WorkerIdentified journal，且未发布 .fpm")),
              journal_unchanged && serialized_journal_unchanged &&
                  catalog_unchanged);
        if (reject_gated_launch_protocol) {
            check("Host protocol gate 之前未触碰活 Worker；原 PID 与创建时间仍精确存活",
                  WaitForSingleObject(child_identity.hProcess, 0) ==
                      WAIT_TIMEOUT &&
                  process_identity(child_identity, &child_creation_time,
                                   &child_peer) &&
                  child_creation_time == ready_operation.worker_creation_time &&
                  child_peer.process_id == ready_operation.worker_pid);
        }
        SetLastError(ERROR_SUCCESS);
        const BOOL pipe_instance_available =
            WaitNamedPipeW(recovery_service_pipe.c_str(), 0);
        const DWORD pipe_probe_error = GetLastError();
        check("recovery 失败后隔离 Service pipe 无可连接 listener",
              pipe_instance_available == FALSE &&
                  pipe_probe_error == ERROR_FILE_NOT_FOUND);

        SetEvent(exit_event.get());
        const DWORD child_exit_wait = WaitForSingleObject(child_identity.hProcess, 5000);
        DWORD child_exit_code = UINT32_MAX;
        const bool child_exit_code_read = child_exit_wait == WAIT_OBJECT_0 &&
            GetExitCodeProcess(child_identity.hProcess, &child_exit_code) != FALSE;
        check("被拒绝接管的隔离 Worker 仍由测试 event 正常退出",
              child_exit_code_read && child_exit_code == 0);
        host.stop();
        CloseHandle(child_identity.hProcess);
        const wchar_t *rejection_kind = reject_gated_launch_protocol
            ? L"job-pinned-gate-v4"
            : (leave_launch_armed ? L"launch-armed"
            : (reject_catalog_conflict ? L"catalog-conflict"
                                       : L"bad-worker-time"));
        std::printf("Worker recovery E2E result: kind=%ls %u/%u passed; root=%ls\n",
                    rejection_kind,
                    g_passed - passed_before,
                    (g_passed - passed_before) + (g_failed - failed_before),
                    root.c_str());
        return g_failed == failed_before;
    }
    /* SHARE-110：确认恢复成功的唯一 Host 已持有 Removing coordinator；
     * 使用不存在的 request key，只验证 Host-owned 接线，不触发真实卸载。 */
    fastfs_request_key removing_probe = request_key;
    removing_probe.request_id.bytes[0] ^= 0xa5;
    PersistentMountRemovalResult removing_probe_result{};
    std::string removing_probe_error;
    const bool removing_coordinator_wired = recovered &&
        host.run_test_persistent_mount_remove(
            removing_probe, sid, &removing_probe_result,
            &removing_probe_error) &&
        removing_probe_result.code == PersistentMountRemovalCode::NotFound;
    check("成功启动的 Host 已接入隔离 Removing coordinator（不存在 key 只返回 NotFound）",
          removing_coordinator_wired);
    check(leave_catalog_committed
              ? "新 Host 接管 CatalogCommitted Worker 并在开 wire 前收口 Ready"
              : (leave_worker_identified
                     ? "新 Host 接管 WorkerIdentified 并恢复 catalog/Ready receipt"
                     : "新 ServiceHost 在启动前完成同一 PID 的 private-pipe/READY/registration 接管"),
          recovered && host.state() == LifecycleState::Running &&
              host.service_epoch() != old_epoch &&
              host.persistent_mount_count() == 1);

    PersistentMountOperationRecord verify_record{};
    const bool ready_record_recovered = verify_catalog_ready &&
        PersistentMountOperationJournal(verify_catalog).lookup(
            request_key, sid, &verify_record, &verify_error) ==
            PersistentMountOperationJournalResult::Found &&
        verify_record.phase == PersistentMountOperationPhase::Ready &&
        verify_record.record_revision == ready_operation.record_revision +
            (leave_catalog_committed ? 1
             : (leave_worker_identified
                    ? (leave_committed_target_worker ? 1 : 2)
                    : 0)) &&
        (!(leave_catalog_committed || leave_worker_identified) ||
         verify_record.service_epoch == host.service_epoch()) &&
        verify_record.worker_pid == child_identity.dwProcessId &&
        verify_record.worker_creation_time == child_creation_time;
    check(leave_catalog_committed
              ? "Host 仅凭新 epoch exact READY/catalog evidence 单步收口 CatalogCommitted"
              : (leave_committed_target_worker
                     ? "Host 复用 retry-origin 的 exact committed target 直接收口 Ready"
                     : (leave_worker_identified
                            ? "Host 仅凭 current READY 恢复 catalog commit 并收口 Ready"
                            : "Host 接管不伪造或改写历史 .fmo Ready receipt")),
          ready_record_recovered);

    /* 仅在上述隔离 child 上发出测试退出 event；固定 Service/helper 均不触碰。 */
    SetEvent(exit_event.get());
    const DWORD child_exit_wait = WaitForSingleObject(child_identity.hProcess, 5000);
    DWORD child_exit_code = UINT32_MAX;
    const bool child_exit_code_read = child_exit_wait == WAIT_OBJECT_0 &&
        GetExitCodeProcess(child_identity.hProcess, &child_exit_code) != FALSE;
    const bool child_exited_cleanly = child_exit_code_read && child_exit_code == 0;
    std::printf("Worker child shutdown: wait=%lu exit=%lu\n",
                static_cast<unsigned long>(child_exit_wait),
                static_cast<unsigned long>(child_exit_code));
    check("isolated Worker child 按测试 event 正常退出", child_exited_cleanly);
    host.stop();
    if (!child_exited_cleanly && child_exit_wait != WAIT_OBJECT_0) {
        TerminateProcess(child_identity.hProcess, ERROR_CANCELLED);
        WaitForSingleObject(child_identity.hProcess, 5000);
    }
    CloseHandle(child_identity.hProcess);
    std::printf("Worker recovery E2E result: kind=%ls %u/%u passed; root=%ls\n",
                leave_catalog_committed ? L"catalog-committed"
                : (leave_worker_identified ? L"worker-identified" : L"ready"),
                g_passed - passed_before,
                (g_passed - passed_before) + (g_failed - failed_before),
                root.c_str());
    return g_failed == 0;
}

/* SHARE-156/160：只验证已有 shared-base Worker reconnect/reconcile 与
 * Removing 跨 epoch 合同接入 ServiceHost startup recovery。fixture 使用同一
 * 当前用户、隔离 machine Store 和 synthetic Worker；不开放 public shared wire，
 * 不测试新 PID takeover。 */
bool run_shared_owner_pin_cross_epoch_recovery_e2e(
    bool remove_via_coordinator = false,
    bool exit_after_unpin = false,
    bool restart_after_pending = false)
{
    const unsigned passed_before = g_passed;
    const unsigned failed_before = g_failed;
    std::vector<uint8_t> sid;
    const std::wstring root = test_program_data_root();
    const std::wstring fastfs_root = root + L"\\FastFS";
    const std::wstring service_root = fastfs_root + L"\\service";
    const std::wstring catalog_root = service_root + L"\\mount-catalog";
    const std::wstring machine_parent = service_root + L"\\share156-machine";
    const std::wstring mount_point = root + L"\\share156-mount";
    const std::wstring pipe = isolated_pipe_name(L"share156-shared-recovery");
    const std::wstring exit_event_name =
        L"Local\\FastFS.Test.SHARE156.SharedRecovery." +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    ScopedHandle exit_event(CreateEventW(
        nullptr, TRUE, FALSE, exit_event_name.c_str()));
    std::string error;
    const bool fixture_ready = current_user_sid(&sid) && !root.empty() &&
        !pipe.empty() &&
        pipe.find(FASTFS_SERVICE_TEST_PIPE_PREFIX) == 0 &&
        exit_event.get() != nullptr && make_directory(root) &&
        make_directory(fastfs_root) && make_directory(service_root) &&
        set_service_parent_acl(service_root, sid) &&
        make_directory(machine_parent) &&
        set_service_parent_acl(machine_parent, sid) &&
        make_directory(mount_point) &&
        configure_test_program_data_root(root, &error);
    check("SHARE-156 建立 shared recovery 隔离根、machine Store、pipe 与 event",
          fixture_ready);
    if (!fixture_ready) return false;

    PersistentMountCatalog catalog(catalog_root);
    PersistentMountOperationJournal journal(catalog);
    const bool catalog_ready = catalog.initialize(sid, &error);
    check("SHARE-156 初始化隔离 persistent catalog/journal", catalog_ready);
    if (!catalog_ready) return false;

    std::shared_ptr<fastfs::shared_content_store::MachineStoreRoot> store_root;
    try { store_root = std::make_shared<
        fastfs::shared_content_store::MachineStoreRoot>(); }
    catch (...) {}
    const bool store_root_ready = store_root != nullptr &&
        fastfs::shared_content_store::open_machine_store_root(
            machine_parent, sid.data(), store_root.get(), &error) &&
        store_root->validated();
    check("SHARE-156 打开受控 machine Store domain", store_root_ready);
    if (!store_root_ready) return false;

    fastfs_status_t store_status = FASTFS_STATUS_INTERNAL;
    std::unique_ptr<fastfs::shared_content_store::Store> store =
        fastfs::shared_content_store::Store::open(
            store_root->path, store_root->domain_id, &store_status, &error);
    fastfs::shared_content_store::ObjectDescriptor descriptor;
    const bool object_ready = store != nullptr &&
        store_status == FASTFS_STATUS_OK &&
        publish_shared_recovery_object(
            store.get(), store_root->domain_id, &descriptor, &error);
    check("SHARE-156 发布可重建的 immutable RawFile descriptor", object_ready);
    if (!object_ready) return false;

    const fastfs_mount_id mount_id = test_id(0x56);
    fastfs_worker_id worker_id{};
    std::string mount_utf8;
    const bool ids_ready = persistent_mount_worker_id(mount_id, &worker_id) &&
        wide_to_utf8(mount_point, &mount_utf8);
    check("SHARE-156 准备稳定 mount/Worker ID 与 mount root", ids_ready);
    if (!ids_ready) return false;

    PersistentMountDefinition definition{};
    definition.mount_id = mount_id;
    definition.frontend = FASTFS_FRONTEND_PROJFS;
    definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY |
        FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION;
    definition.required_capabilities = FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION;
    definition.maximum_recovery_attempts = 3;
    definition.mount_point = mount_utf8;
    definition.shared_base_section = true;
    definition.shared_cache_domain_id = store_root->domain_id;
    definition.shared_view_id = test_id(0x76);
    definition.shared_generation_id = test_id(0x96);
    const bool shared_ids_ready =
        !fastfs_runtime_id_equal(&definition.shared_view_id,
                                 &definition.shared_generation_id) &&
        fastfs::shared_content_store::encode_object_descriptor(
            descriptor, &definition.shared_object_descriptor, &error);
    check("SHARE-156 durable definition 固定 view/generation/descriptor",
          shared_ids_ready);
    if (!shared_ids_ready) return false;

    fastfs_request_key request_key{};
    request_key.struct_size = static_cast<uint32_t>(sizeof(request_key));
    request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    request_key.client_id = test_id(0xa6);
    request_key.request_id = test_id(0xb6);

    ServiceLifecycle old_lifecycle;
    ServicePipeServer old_server(old_lifecycle, pipe);
    const uint64_t old_epoch = old_server.service_epoch();
    ServiceWorkerSupervisor old_supervisor;
    DWORD supervisor_error = ERROR_SUCCESS;
    std::wstring private_pipe;
    const std::wstring store_ledger_path = service_root + L"\\store-ledger.fsl";
    const std::wstring store_domain_ledger_path =
        service_root + L"\\store-domain-ledger.fdl";
    const bool old_store_configured = old_epoch != 0 &&
        old_server.configure_test_machine_store_parent(machine_parent, &error);
    old_server.bind_persistent_mount_catalog(&catalog);
    old_server.bind_persistent_mount_operation_journal(&journal);
    const bool old_ledgers_ready = old_store_configured &&
        old_server.load_store_ledger(store_ledger_path, &error) &&
        old_server.load_store_domain_ledger(store_domain_ledger_path, &error);
    const bool supervisor_ready = old_ledgers_ready &&
        old_supervisor.initialize_for_test(
        sid, &supervisor_error) &&
        ServiceWorkerSupervisor::generate_control_pipe_name(
            &private_pipe, &supervisor_error);
    const bool old_service_started = old_store_configured && supervisor_ready &&
        old_lifecycle.start() && old_server.start() &&
        old_server.wait_until_listening(5000, nullptr);
    check("SHARE-156 旧隔离 Service 绑定 machine Store 并开始监听",
          old_service_started);
    if (!old_service_started) {
        old_server.stop();
        return false;
    }

    auto close_old_service = [&] {
        old_lifecycle.request_stop();
        old_server.stop();
        std::string ignored;
        (void)old_server.flush_store_ledger(&ignored);
        (void)old_server.flush_store_domain_ledger(&ignored);
        old_lifecycle.finish();
    };

    PersistentMountOperationRecord accepted{};
    PersistentMountOperationRecoveryEvidence evidence;
    evidence.current_service_epoch = old_epoch;
    evidence.worker = PersistentMountOperationWorkerObservation::None;
    evidence.catalog = PersistentMountOperationCatalogObservation::
        AtExpectedRevision;
    const bool accepted_ready =
        journal.accept(old_epoch, request_key, sid, definition, 0,
                       &accepted, &error) ==
            PersistentMountOperationJournalResult::Created;
    PersistentMountOperationRecord armed{};
    std::wstring plan_path;
    const std::string private_pipe_utf8(
        private_pipe.begin(), private_pipe.end());
    const bool armed_ready = accepted_ready &&
        journal.arm_launch_with_worker_plan(
            old_epoch, request_key, sid, accepted.record_revision, evidence,
            private_pipe_utf8, &plan_path, &armed, &error) ==
            PersistentMountOperationJournalResult::Updated &&
        armed.phase == PersistentMountOperationPhase::LaunchArmed &&
        !plan_path.empty();
    check("SHARE-156 shared Accepted operation 先落 plan/LaunchArmed",
          armed_ready);
    if (!armed_ready) {
        close_old_service();
        return false;
    }

    ServiceOwnedWorker old_worker;
    bool old_worker_admitted = false;
    const bool old_worker_launched = old_supervisor.launch_worker(
        [&] {
            std::vector<std::wstring> args{
                L"--host-recovery-child",
                L"--service-pipe", pipe,
                L"--exit-event", exit_event_name,
                L"--mount-id", runtime_id_text(mount_id),
                L"--worker-id", runtime_id_text(worker_id),
                L"--plan", plan_path};
            if (exit_after_unpin) args.push_back(L"--exit-after-unpin");
            return args;
        }(),
        private_pipe, old_lifecycle.stop_event(), 10000,
        [&](HANDLE process, const PeerIdentity &identity, DWORD *failure) {
            old_worker_admitted = old_server.admit_service_owned_worker_process(
                worker_id, process, identity, failure);
            return old_worker_admitted;
        },
        [&](const PeerIdentity &identity) {
            (void)old_server.rollback_service_owned_worker_process_admission(
                worker_id, identity);
        },
        &old_worker, &supervisor_error);
    check("SHARE-156 旧 Service admission 后启动 shared synthetic Worker",
          old_worker_launched && old_worker_admitted && old_worker.valid());
    if (!old_worker_launched || !old_worker.valid()) {
        SetEvent(exit_event.get());
        close_old_service();
        return false;
    }

    auto stop_child = [&] {
        SetEvent(exit_event.get());
        HANDLE process = old_worker.process_handle();
        if (process != nullptr) {
            if (WaitForSingleObject(process, 5000) == WAIT_TIMEOUT) {
                (void)TerminateProcess(process, ERROR_CANCELLED);
                (void)WaitForSingleObject(process, 5000);
            }
        }
    };

    DWORD ready_error = ERROR_SUCCESS;
    const bool initial_ready = old_worker.observe_initial_ready(
        mount_id, worker_id, old_epoch, fastfs_worker_descriptor_ref{},
        old_lifecycle.stop_event(), 10000, &ready_error);
    RegistrationLease old_registration;
    const bool registration_ready = initial_ready &&
        old_worker.copy_ready_registration_lease(&old_registration) &&
        old_registration.service_epoch == old_epoch &&
        old_server.is_service_owned_worker_registration_active(old_registration);
    check("SHARE-156 旧 shared Worker 完成精确 registration/READY",
          initial_ready && registration_ready);
    if (!registration_ready) {
        stop_child();
        close_old_service();
        return false;
    }

    PersistentMountOperationRecord identified{};
    const bool identity_recorded =
        journal.record_worker_identity(
            old_epoch, request_key, armed.record_revision,
            old_worker.process_id(), old_worker.process_creation_time(),
            &identified, &error) == PersistentMountOperationJournalResult::Updated &&
        identified.phase == PersistentMountOperationPhase::WorkerIdentified &&
        identified.owner_disposition ==
            PersistentMountOwnerDisposition::OwnerPinRequired;
    check("SHARE-156 精确 PID/create-time 推进 shared WorkerIdentified",
          identity_recorded);
    if (!identity_recorded) {
        stop_child();
        close_old_service();
        return false;
    }

    fastfs::worker::MountWorkerPlan plan;
    fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
    const bool plan_ready =
        build_persistent_mount_worker_plan(
            identified, &plan, &plan_status, &error) &&
        plan_status == FASTFS_STATUS_OK && plan.shared_base_section;
    fastfs::shared_content_store::OwnerPinJournal owner_journal(
        store_root, definition.shared_view_id);
    fastfs::shared_content_store::OwnerPinRecord owner_record;
    bool owner_proof_ready = false;
    const ULONGLONG proof_deadline = GetTickCount64() + 10000;
    while (plan_ready && GetTickCount64() < proof_deadline) {
        if (owner_journal.load(&owner_record, &error) &&
            owner_record.phase ==
                fastfs::shared_content_store::OwnerPinPhase::Proof &&
            owner_record.proof.valid() &&
            owner_record.proof.state ==
                fastfs::shared_content_store::PinState::Active) {
            owner_proof_ready = true;
            break;
        }
        Sleep(50);
    }
    check("SHARE-156 shared Worker 以当前精确身份完成 PIN/OwnerPin Proof",
          plan_ready && owner_proof_ready &&
              owner_record.proof.service_epoch == old_epoch);
    if (!owner_proof_ready) {
        stop_child();
        close_old_service();
        return false;
    }

    evidence = PersistentMountOperationRecoveryEvidence{};
    evidence.current_service_epoch = old_epoch;
    evidence.worker = PersistentMountOperationWorkerObservation::ExactAlive;
    evidence.observed_worker_id = identified.worker_id;
    evidence.observed_worker_pid = identified.worker_pid;
    evidence.observed_worker_creation_time = identified.worker_creation_time;
    evidence.worker_registration_matches = true;
    evidence.registration_epoch = old_registration.service_epoch;
    evidence.worker_control_ready = old_worker.control_ready_for_epoch(old_epoch);
    evidence.catalog = PersistentMountOperationCatalogObservation::
        AtExpectedRevision;
    evidence.observed_catalog_revision = identified.expected_catalog_revision;
    const bool catalog_published =
        evidence.worker_control_ready &&
        journal.publish_ready_worker_mount_target(
            old_epoch, request_key, identified.record_revision, evidence,
            &identified, &error) ==
            PersistentMountOperationJournalResult::CatalogPublished;
    evidence.catalog = PersistentMountOperationCatalogObservation::
        ExactTargetCommitted;
    evidence.observed_catalog_revision = identified.target_definition.revision;
    PersistentMountOperationRecord committed{};
    const bool catalog_committed = catalog_published &&
        journal.record_catalog_commit(
            old_epoch, request_key, identified.record_revision, evidence,
            &committed, &error) == PersistentMountOperationJournalResult::Updated;
    PersistentMountOperationRecord ready{};
    const bool ready_recorded = catalog_committed &&
        journal.confirm_ready(
            old_epoch, request_key, committed.record_revision, evidence,
            &ready, &error) == PersistentMountOperationJournalResult::Updated &&
        ready.phase == PersistentMountOperationPhase::Ready;
    check("SHARE-156 shared OwnerPin Proof 后提交 .fpm/CatalogCommitted/Ready",
          catalog_published && catalog_committed && ready_recorded);
    if (!ready_recorded) {
        stop_child();
        close_old_service();
        return false;
    }

    ScopedHandle child_process;
    HANDLE duplicated_process = nullptr;
    const bool duplicated = DuplicateHandle(
        GetCurrentProcess(), old_worker.process_handle(), GetCurrentProcess(),
        &duplicated_process, PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
        FALSE, 0) != FALSE;
    if (duplicated) child_process.reset(duplicated_process);
    const DWORD old_pid = old_worker.process_id();
    const uint64_t old_creation = old_worker.process_creation_time();
    check("SHARE-156 记录跨 epoch 前精确旧 Worker identity", duplicated &&
          old_pid == ready.worker_pid && old_creation == ready.worker_creation_time);
    if (!duplicated) {
        stop_child();
        close_old_service();
        return false;
    }

    close_old_service();
    old_worker = ServiceOwnedWorker{};
    const bool old_worker_survives =
        WaitForSingleObject(child_process.get(), 0) == WAIT_TIMEOUT;
    check("SHARE-156 旧 Service 退出后原 shared Worker 仍存活",
          old_worker_survives);
    if (!old_worker_survives) {
        stop_child();
        return false;
    }

    ServiceHost host(pipe);
    const bool host_configured =
        host.configure_test_machine_store_parent(machine_parent, &error) &&
        host.configure_test_persistent_mount_catalog_broker_sid(sid, &error) &&
        host.configure_test_persistent_worker_supervisor(&error);
    const bool recovered = host_configured && host.start();
    if (!recovered) {
        std::printf("SHARE-156 Host recovery detail: state=%u error=%lu epoch=%llu\n",
                    static_cast<unsigned>(host.state()),
                    static_cast<unsigned long>(host.last_platform_error()),
                    static_cast<unsigned long long>(host.service_epoch()));
    }
    check("SHARE-156 新 Host 允许 shared plan 以同 PID 跨 epoch reattach",
          host_configured && recovered &&
              host.state() == LifecycleState::Running &&
              host.service_epoch() != old_epoch &&
              host.persistent_mount_count() == 1);

    PersistentMountOperationRecord recovered_record{};
    const bool recovered_journal =
        PersistentMountOperationJournal(catalog).lookup(
            request_key, sid, &recovered_record, &error) ==
            PersistentMountOperationJournalResult::Found &&
        recovered_record.phase == PersistentMountOperationPhase::Ready &&
        recovered_record.worker_pid == old_pid &&
        recovered_record.worker_creation_time == old_creation;
    fastfs::shared_content_store::OwnerPinRecord reconciled_owner;
    const bool reconciled_owner_ready = owner_journal.load(
            &reconciled_owner, &error) &&
        reconciled_owner.phase ==
            fastfs::shared_content_store::OwnerPinPhase::Proof &&
        reconciled_owner.proof.valid() &&
        reconciled_owner.proof.state ==
            fastfs::shared_content_store::PinState::Active &&
        reconciled_owner.proof.service_epoch == host.service_epoch();
    check("SHARE-156 新 epoch OwnerPin proof 与原 PID/Ready receipt 同时收口",
          recovered_journal && reconciled_owner_ready &&
              WaitForSingleObject(child_process.get(), 0) == WAIT_TIMEOUT);

    if (remove_via_coordinator && exit_after_unpin) {
        PersistentMountRemovalResult first_removal{};
        std::string first_removal_error;
        const bool first_remove_hook = host.run_test_persistent_mount_remove(
            request_key, sid, &first_removal, &first_removal_error);
        PersistentMountOperationRecord pending_record{};
        PersistentMountOperationJournal pending_journal(catalog);
        const bool pending_record_ready =
            pending_journal.lookup(request_key, sid, &pending_record, &error) ==
                PersistentMountOperationJournalResult::Found &&
            pending_record.phase == PersistentMountOperationPhase::Removing &&
            pending_record.owner_disposition ==
                PersistentMountOwnerDisposition::OwnerPinRequired &&
            pending_record.worker_pid == old_pid &&
            pending_record.worker_creation_time == old_creation;
        std::vector<PersistentMountDefinition> retained_definitions;
        const bool catalog_retained = catalog.load_all(
            &retained_definitions, &error) && retained_definitions.size() == 1 &&
            fastfs_runtime_id_equal(
                &retained_definitions[0].mount_id, &definition.mount_id);
        const DWORD child_wait = WaitForSingleObject(child_process.get(), 10000);
        DWORD child_exit_code = UINT32_MAX;
        const bool child_exited_after_unpin = child_wait == WAIT_OBJECT_0 &&
            GetExitCodeProcess(child_process.get(), &child_exit_code) != FALSE &&
            child_exit_code == 0;
        fastfs::shared_content_store::OwnerPinRecord released_after_unpin;
        const bool owner_released_after_unpin = owner_journal.load(
            &released_after_unpin, &error) &&
            released_after_unpin.phase ==
                fastfs::shared_content_store::OwnerPinPhase::Released &&
            released_after_unpin.proof.state ==
                fastfs::shared_content_store::PinState::Released;
        check("SHARE-159 UNPIN 后 Worker 缺失 STOPPED 时首次 REMOVE 保留 Removing/Pending",
              first_remove_hook &&
                  first_removal.code == PersistentMountRemovalCode::Pending &&
                  first_removal.phase == PersistentMountOperationPhase::Removing &&
                  first_removal.stop_attempted &&
                  !first_removal.catalog_finalized && pending_record_ready &&
                  catalog_retained && child_exited_after_unpin &&
                  owner_released_after_unpin);

        if (restart_after_pending) {
            /* SHARE-160：第一次 REMOVE 已经把 operation 固化为 Removing，
             * 但 STOPPED 缺失。旧 Service 退出后，新 epoch 没有原始 Worker
             * HANDLE/registration，必须保留 Removing，不能把 NotTracked 猜成
             * ExactDead，也不能清理 catalog 或再次消费 OwnerPin。 */
            const uint64_t previous_service_epoch = host.service_epoch();
            host.stop();

            const std::wstring retry_pipe =
                isolated_pipe_name(L"share160-shared-removing");
            ServiceHost retry_host(retry_pipe);
            std::string retry_error;
            const bool retry_configured =
                !retry_pipe.empty() &&
                retry_host.configure_test_machine_store_parent(
                    machine_parent, &retry_error) &&
                retry_host.configure_test_persistent_mount_catalog_broker_sid(
                    sid, &retry_error) &&
                retry_host.configure_test_persistent_worker_supervisor(
                    &retry_error);
            const bool retry_started = retry_configured && retry_host.start();

            PersistentMountOperationRecord retained_after_restart{};
            PersistentMountOperationJournal retry_journal(catalog);
            const bool retry_epoch_loaded = retry_started &&
                retry_host.state() == LifecycleState::Running &&
                retry_host.service_epoch() != previous_service_epoch &&
                retry_host.persistent_mount_count() == 1 &&
                retry_journal.lookup(
                    request_key, sid, &retained_after_restart, &retry_error) ==
                    PersistentMountOperationJournalResult::Found &&
                retained_after_restart.phase ==
                    PersistentMountOperationPhase::Removing &&
                retained_after_restart.record_revision ==
                    pending_record.record_revision &&
                retained_after_restart.worker_pid == old_pid &&
                retained_after_restart.worker_creation_time == old_creation;
            std::vector<PersistentMountDefinition> retained_after_restart_catalog;
            const bool retry_catalog_retained =
                catalog.load_all(&retained_after_restart_catalog, &retry_error) &&
                retained_after_restart_catalog.size() == 1 &&
                fastfs_runtime_id_equal(
                    &retained_after_restart_catalog[0].mount_id,
                    &definition.mount_id) &&
                retained_after_restart_catalog[0].revision ==
                    pending_record.target_definition.revision;
            fastfs::shared_content_store::OwnerPinRecord owner_after_restart;
            const bool retry_owner_still_released = owner_journal.load(
                    &owner_after_restart, &retry_error) &&
                owner_after_restart.phase ==
                    fastfs::shared_content_store::OwnerPinPhase::Released &&
                owner_after_restart.proof.state ==
                    fastfs::shared_content_store::PinState::Released;
            check("SHARE-160 新 epoch 启动保留 shared Removing 与 catalog/.fpm",
                  retry_epoch_loaded && retry_catalog_retained &&
                      retry_owner_still_released);

            PersistentMountRemovalResult retry_removal{};
            const bool retry_remove_hook = retry_epoch_loaded &&
                retry_host.run_test_persistent_mount_remove(
                    request_key, sid, &retry_removal, &retry_error);
            PersistentMountOperationRecord after_retry{};
            const bool retry_record_unchanged = retry_remove_hook &&
                retry_journal.lookup(
                    request_key, sid, &after_retry, &retry_error) ==
                    PersistentMountOperationJournalResult::Found &&
                after_retry.phase == PersistentMountOperationPhase::Removing &&
                after_retry.record_revision ==
                    retained_after_restart.record_revision &&
                after_retry.worker_pid == old_pid &&
                after_retry.worker_creation_time == old_creation;
            std::vector<PersistentMountDefinition> catalog_after_retry;
            const bool retry_catalog_unchanged = retry_journal.lookup(
                    request_key, sid, &after_retry, &retry_error) ==
                    PersistentMountOperationJournalResult::Found &&
                catalog.load_all(&catalog_after_retry, &retry_error) &&
                catalog_after_retry.size() == 1 &&
                fastfs_runtime_id_equal(
                    &catalog_after_retry[0].mount_id, &definition.mount_id);
            fastfs::shared_content_store::OwnerPinRecord owner_after_retry;
            const bool retry_owner_unchanged = owner_journal.load(
                    &owner_after_retry, &retry_error) &&
                owner_after_retry.phase ==
                    fastfs::shared_content_store::OwnerPinPhase::Released &&
                owner_after_retry.proof.state ==
                    fastfs::shared_content_store::PinState::Released;
            const bool retry_failed_closed = retry_remove_hook &&
                retry_removal.code == PersistentMountRemovalCode::Pending &&
                retry_removal.phase ==
                    PersistentMountOperationPhase::Removing &&
                !retry_removal.stop_attempted &&
                !retry_removal.catalog_finalized &&
                retry_record_unchanged && retry_catalog_unchanged &&
                retry_owner_unchanged;
            check("SHARE-160 新 epoch 无 registration 时 REMOVE 继续 Pending/Removing",
                  retry_failed_closed);
            if (!retry_failed_closed) {
                std::printf(
                    "SHARE-160 detail: configured=%d started=%d loaded=%d retained_catalog=%d owner_released=%d hook=%d code=%u phase=%u stop=%d finalized=%d record=%d catalog=%d owner=%d error=%s\n",
                    retry_configured ? 1 : 0,
                    retry_started ? 1 : 0,
                    retry_epoch_loaded ? 1 : 0,
                    retry_catalog_retained ? 1 : 0,
                    retry_owner_still_released ? 1 : 0,
                    retry_remove_hook ? 1 : 0,
                    static_cast<unsigned>(retry_removal.code),
                    static_cast<unsigned>(retry_removal.phase),
                    retry_removal.stop_attempted ? 1 : 0,
                    retry_removal.catalog_finalized ? 1 : 0,
                    retry_record_unchanged ? 1 : 0,
                    retry_catalog_unchanged ? 1 : 0,
                    retry_owner_unchanged ? 1 : 0,
                    retry_error.c_str());
            }
            retry_host.stop();
            std::printf(
                "SHARE-160 shared Removing cross-epoch fail-closed result: %u/%u passed; root=%ls\n",
                g_passed - passed_before,
                (g_passed - passed_before) + (g_failed - failed_before),
                root.c_str());
            return g_failed == failed_before;
        }

        PersistentMountRemovalResult retry_removal{};
        std::string retry_removal_error;
        const bool retry_remove_hook = host.run_test_persistent_mount_remove(
            request_key, sid, &retry_removal, &retry_removal_error);
        PersistentMountOperationRecord removed_after_retry{};
        PersistentMountOperationJournal retry_journal(catalog);
        const bool removed_after_retry_ready =
            retry_journal.lookup(request_key, sid, &removed_after_retry, &error) ==
                PersistentMountOperationJournalResult::Found &&
            removed_after_retry.phase == PersistentMountOperationPhase::Removed &&
            removed_after_retry.worker_pid == old_pid &&
            removed_after_retry.worker_creation_time == old_creation;
        std::vector<PersistentMountDefinition> empty_after_retry;
        const bool catalog_empty_after_retry = catalog.load_all(
            &empty_after_retry, &error) && empty_after_retry.empty();
        fastfs::shared_content_store::OwnerPinRecord released_after_retry;
        const bool owner_released_after_retry = owner_journal.load(
            &released_after_retry, &error) &&
            released_after_retry.phase ==
                fastfs::shared_content_store::OwnerPinPhase::Released &&
            released_after_retry.proof.state ==
                fastfs::shared_content_store::PinState::Released;
        check("SHARE-159 第二次 REMOVE 复用 exact-dead/Released proof 完成 Removed",
              retry_remove_hook &&
                  retry_removal.code == PersistentMountRemovalCode::Removed &&
                  retry_removal.phase == PersistentMountOperationPhase::Removed &&
                  !retry_removal.stop_attempted &&
                  retry_removal.catalog_finalized && removed_after_retry_ready &&
                  catalog_empty_after_retry && owner_released_after_retry);
        if (!first_remove_hook ||
            first_removal.code != PersistentMountRemovalCode::Pending ||
            !retry_remove_hook ||
            retry_removal.code != PersistentMountRemovalCode::Removed) {
            std::printf(
                "SHARE-159 detail: first_hook=%d first_code=%u first_phase=%u first_stop=%d first_finalized=%d first_error=%s retry_hook=%d retry_code=%u retry_phase=%u retry_stop=%d retry_finalized=%d retry_error=%s exit=%lu\n",
                first_remove_hook ? 1 : 0,
                static_cast<unsigned>(first_removal.code),
                static_cast<unsigned>(first_removal.phase),
                first_removal.stop_attempted ? 1 : 0,
                first_removal.catalog_finalized ? 1 : 0,
                first_removal_error.c_str(), retry_remove_hook ? 1 : 0,
                static_cast<unsigned>(retry_removal.code),
                static_cast<unsigned>(retry_removal.phase),
                retry_removal.stop_attempted ? 1 : 0,
                retry_removal.catalog_finalized ? 1 : 0,
                retry_removal_error.c_str(),
                static_cast<unsigned long>(child_exit_code));
        }
        if (WaitForSingleObject(child_process.get(), 0) == WAIT_TIMEOUT) {
            (void)TerminateProcess(child_process.get(), ERROR_CANCELLED);
            (void)WaitForSingleObject(child_process.get(), 5000);
        }
        host.stop();
        std::printf("SHARE-159 shared OwnerPin UNPIN-before-STOPPED retry result: %u/%u passed; root=%ls\n",
                    g_passed - passed_before,
                    (g_passed - passed_before) + (g_failed - failed_before),
                    root.c_str());
        return g_failed == failed_before;
    }

    if (remove_via_coordinator) {
        PersistentMountRemovalResult removal{};
        std::string removal_error;
        const bool remove_hook = host.run_test_persistent_mount_remove(
            request_key, sid, &removal, &removal_error);
        PersistentMountOperationRecord removed_record{};
        PersistentMountOperationJournal verify_journal(catalog);
        const bool removed_record_ready =
            verify_journal.lookup(request_key, sid, &removed_record, &error) ==
                PersistentMountOperationJournalResult::Found &&
            removed_record.phase == PersistentMountOperationPhase::Removed &&
            removed_record.owner_disposition ==
                PersistentMountOwnerDisposition::OwnerPinRequired &&
            removed_record.worker_pid == old_pid &&
            removed_record.worker_creation_time == old_creation;
        std::vector<PersistentMountDefinition> remaining_definitions;
        const bool catalog_empty = catalog.load_all(
            &remaining_definitions, &error) && remaining_definitions.empty();
        const DWORD child_wait = WaitForSingleObject(child_process.get(), 10000);
        DWORD child_exit_code = UINT32_MAX;
        const bool child_clean_exit = child_wait == WAIT_OBJECT_0 &&
            GetExitCodeProcess(child_process.get(), &child_exit_code) != FALSE &&
            child_exit_code == 0;
        fastfs::shared_content_store::OwnerPinRecord released_owner;
        const bool owner_released = owner_journal.load(
            &released_owner, &error) &&
            released_owner.phase ==
                fastfs::shared_content_store::OwnerPinPhase::Released &&
            released_owner.proof.state ==
                fastfs::shared_content_store::PinState::Released;
        if (!remove_hook ||
            removal.code != PersistentMountRemovalCode::Removed ||
            removal.phase != PersistentMountOperationPhase::Removed ||
            !removal.stop_attempted || !removal.catalog_finalized ||
            !removed_record_ready || !catalog_empty || !child_clean_exit) {
            std::printf(
                "SHARE-158 detail: hook=%d code=%u phase=%u stop=%d finalized=%d record=%d catalog=%d child=%d exit=%lu error=%s\n",
                remove_hook ? 1 : 0,
                static_cast<unsigned>(removal.code),
                static_cast<unsigned>(removal.phase),
                removal.stop_attempted ? 1 : 0,
                removal.catalog_finalized ? 1 : 0,
                removed_record_ready ? 1 : 0,
                catalog_empty ? 1 : 0,
                child_clean_exit ? 1 : 0,
                static_cast<unsigned long>(child_exit_code),
                removal_error.c_str());
        }
        check("SHARE-158 ServiceHost Removing 完成 shared exact STOP/dead 与 Removed",
              remove_hook &&
                  removal.code == PersistentMountRemovalCode::Removed &&
                  removal.phase == PersistentMountOperationPhase::Removed &&
                  removal.stop_attempted && removal.catalog_finalized &&
                  removed_record_ready && catalog_empty && child_clean_exit);
        check("SHARE-158 shared OwnerPin release fence 后 journal 落 Released",
              owner_released);
        if (!child_clean_exit &&
            WaitForSingleObject(child_process.get(), 0) == WAIT_TIMEOUT) {
            (void)TerminateProcess(child_process.get(), ERROR_CANCELLED);
            (void)WaitForSingleObject(child_process.get(), 5000);
        }
        host.stop();
        std::printf("SHARE-158 shared OwnerPin Removing result: %u/%u passed; root=%ls; detail=%s\n",
                    g_passed - passed_before,
                    (g_passed - passed_before) + (g_failed - failed_before),
                    root.c_str(), removal_error.c_str());
        return g_failed == failed_before;
    }

    SetEvent(exit_event.get());
    const DWORD child_wait = WaitForSingleObject(child_process.get(), 10000);
    DWORD child_exit_code = UINT32_MAX;
    const bool child_clean_exit = child_wait == WAIT_OBJECT_0 &&
        GetExitCodeProcess(child_process.get(), &child_exit_code) != FALSE &&
        child_exit_code == 0;
    check("SHARE-156 恢复后的 shared Worker 释放 OwnerPin 后正常退出",
          child_clean_exit);
    bool released = false;
    if (child_clean_exit && owner_journal.load(&reconciled_owner, &error)) {
        released = reconciled_owner.phase ==
                fastfs::shared_content_store::OwnerPinPhase::Released &&
            reconciled_owner.proof.state ==
                fastfs::shared_content_store::PinState::Released;
    }
    check("SHARE-156 cleanup 后 OwnerPin journal 落 Released", released);
    host.stop();
    if (!child_clean_exit &&
        WaitForSingleObject(child_process.get(), 0) == WAIT_TIMEOUT) {
        (void)TerminateProcess(child_process.get(), ERROR_CANCELLED);
        (void)WaitForSingleObject(child_process.get(), 5000);
    }
    std::printf("SHARE-156 shared OwnerPin cross-epoch recovery result: %u/%u passed; root=%ls\n",
                g_passed - passed_before,
                (g_passed - passed_before) + (g_failed - failed_before),
                root.c_str());
    return g_failed == failed_before;
}

bool run_gated_cross_epoch_recovery_e2e()
{
    const unsigned passed_before = g_passed;
    const unsigned failed_before = g_failed;
    std::vector<uint8_t> sid;
    const std::wstring root = test_program_data_root();
    const std::wstring fastfs_root = root + L"\\FastFS";
    const std::wstring service_root = fastfs_root + L"\\service";
    const std::wstring catalog_root = service_root + L"\\mount-catalog";
    const std::wstring source = root + L"\\gated-recovery-source";
    const std::wstring mount_point = root + L"\\gated-recovery-mount";
    const std::wstring service_pipe =
        isolated_pipe_name(L"share116-gated-cross-epoch");
    const std::wstring exit_event_name =
        L"Local\\FastFS.Test.SHARE116.GatedCrossEpoch." +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    ScopedHandle exit_event(CreateEventW(
        nullptr, TRUE, FALSE, exit_event_name.c_str()));
    std::string error;
    const bool fixture_ready = current_user_sid(&sid) && !root.empty() &&
        exit_event.get() != nullptr && !service_pipe.empty() &&
        service_pipe.find(FASTFS_SERVICE_TEST_PIPE_PREFIX) == 0 &&
        make_directory(root) && make_directory(fastfs_root) &&
        make_directory(service_root) && set_service_parent_acl(service_root, sid) &&
        make_directory(source) && make_directory(mount_point) &&
        configure_test_program_data_root(root, &error);
    check("SHARE-116 建立独立 gated 跨 epoch fixture（测试 SID/目录/pipe/event）",
          fixture_ready);
    if (!fixture_ready) return false;

    PersistentMountCatalog catalog(catalog_root);
    const bool catalog_ready = catalog.initialize(sid, &error);
    PersistentMountOperationJournal journal(catalog);
    check("SHARE-116 受保护测试 catalog 初始化", catalog_ready);
    if (!catalog_ready) return false;

    const fastfs_mount_id mount_id = test_id(0xB6);
    fastfs_worker_id worker_id{};
    std::string source_utf8, mount_utf8;
    const bool ids_and_paths_ready =
        persistent_mount_worker_id(mount_id, &worker_id) &&
        wide_to_utf8(source, &source_utf8) &&
        wide_to_utf8(mount_point, &mount_utf8);
    PersistentMountDefinition definition{};
    definition.mount_id = mount_id;
    definition.frontend = FASTFS_FRONTEND_PROJFS;
    definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    definition.maximum_recovery_attempts = 3;
    definition.source = source_utf8;
    definition.mount_point = mount_utf8;
    fastfs_request_key request_key{};
    request_key.struct_size = static_cast<uint32_t>(sizeof(request_key));
    request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    request_key.client_id = test_id(0xC6);
    request_key.request_id = test_id(0xD6);
    check("SHARE-116 稳定 mount/Worker ID 与规范路径准备", ids_and_paths_ready);
    if (!ids_and_paths_ready) return false;

    ServiceLifecycle old_lifecycle;
    ServicePipeServer old_server(old_lifecycle, service_pipe);
    const uint64_t old_epoch = old_server.service_epoch();
    old_server.bind_persistent_mount_catalog(&catalog);
    old_server.bind_persistent_mount_operation_journal(&journal);
    const bool old_service_started = old_epoch != 0 &&
        old_lifecycle.start() && old_server.start() &&
        old_server.wait_until_listening(5000, nullptr);
    check("SHARE-116 旧隔离 Service pipe 开始监听并提供精确 admission",
          old_service_started);
    if (!old_service_started) return false;

    PersistentMountOperationRecord accepted{};
    PersistentMountOperationRecord armed{};
    PersistentMountOperationRecord identified{};
    std::wstring worker_plan_path;
    std::wstring private_pipe;
    DWORD supervisor_error = ERROR_SUCCESS;
    const bool private_pipe_ready =
        ServiceWorkerSupervisor::generate_control_pipe_name(
            &private_pipe, &supervisor_error);
    const std::string private_pipe_utf8(private_pipe.begin(), private_pipe.end());
    PersistentMountOperationRecoveryEvidence no_worker_evidence;
    no_worker_evidence.current_service_epoch = old_epoch;
    no_worker_evidence.worker =
        PersistentMountOperationWorkerObservation::None;
    no_worker_evidence.catalog =
        PersistentMountOperationCatalogObservation::AtExpectedRevision;
    const bool accepted_and_armed = private_pipe_ready &&
        journal.accept(old_epoch, request_key, sid, definition, 0,
                       &accepted, &error) ==
            PersistentMountOperationJournalResult::Created &&
        accepted.phase == PersistentMountOperationPhase::Accepted &&
        journal.arm_launch_with_worker_plan(
            old_epoch, request_key, sid, accepted.record_revision,
            no_worker_evidence, private_pipe_utf8, &worker_plan_path,
            &armed, &error,
            PersistentMountLaunchProtocol::JobPinnedGateV1) ==
            PersistentMountOperationJournalResult::Updated &&
        armed.phase == PersistentMountOperationPhase::LaunchArmed &&
        armed.launch_protocol == PersistentMountLaunchProtocol::JobPinnedGateV1 &&
        armed.worker_control_pipe == private_pipe_utf8 &&
        !worker_plan_path.empty();
    check("SHARE-116 旧 epoch 按 durable JobPinnedGateV1 协议写入 Accepted→LaunchArmed",
          accepted_and_armed);

    ServiceWorkerSupervisor old_supervisor;
    const std::wstring test_executable = current_test_executable();
    const bool supervisor_ready = accepted_and_armed &&
        old_supervisor.initialize_for_test(sid, &supervisor_error) &&
        !test_executable.empty() &&
        old_supervisor.set_worker_executable_for_test(
            test_executable, &supervisor_error);
    check("SHARE-116 旧 epoch Supervisor 仅使用当前隔离测试身份与本测试 EXE",
          supervisor_ready);

    ServiceOwnedWorker old_worker;
    ScopedHandle child;
    ScopedHandle gate_probe;
    ScopedHandle job_probe;
    bool old_worker_admitted = false;
    const auto cleanup_old_epoch = [&]() {
        if (exit_event.get() != nullptr) SetEvent(exit_event.get());
        if (gate_probe.get() != nullptr) SetEvent(gate_probe.get());
        HANDLE exact_process = child.get() != nullptr
            ? child.get() : old_worker.process_handle();
        if (exact_process != nullptr && exact_process != INVALID_HANDLE_VALUE &&
            WaitForSingleObject(exact_process, 0) == WAIT_TIMEOUT) {
            TerminateProcess(exact_process, ERROR_CANCELLED);
            WaitForSingleObject(exact_process, 5000);
        }
        old_worker = ServiceOwnedWorker{};
        old_lifecycle.request_stop();
        old_server.stop();
        old_lifecycle.finish();
    };

    bool old_worker_launched = false;
    if (supervisor_ready) {
        old_worker_launched = old_supervisor.create_admitted_gated_worker(
            {L"--host-recovery-child",
             L"--service-pipe", service_pipe,
             L"--exit-event", exit_event_name,
             L"--mount-id", runtime_id_text(mount_id),
             L"--worker-id", runtime_id_text(worker_id)},
            private_pipe,
            [&](HANDLE process, const PeerIdentity &identity, DWORD *failure) {
                old_worker_admitted =
                    old_server.admit_service_owned_worker_process(
                        worker_id, process, identity, failure);
                return old_worker_admitted;
            },
            [&](const PeerIdentity &identity) {
                (void)old_server.rollback_service_owned_worker_process_admission(
                    worker_id, identity);
            },
            &old_worker, &supervisor_error);
    }
    if (old_worker.process_handle() != nullptr) {
        HANDLE duplicate = nullptr;
        if (DuplicateHandle(
                GetCurrentProcess(), old_worker.process_handle(),
                GetCurrentProcess(), &duplicate,
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE |
                    SYNCHRONIZE,
                FALSE, 0) != FALSE) {
            child.reset(duplicate);
        }
    }
    check("SHARE-116 旧 Service admission 后创建 gated child，但尚无 control pipe/READY",
          old_worker_launched && old_worker_admitted &&
              old_worker.gated_launch_pending() &&
              old_worker.needs_cleanup() && child.get() != nullptr &&
              WaitForSingleObject(child.get(), 0) == WAIT_TIMEOUT);
    if (!old_worker_launched || !old_worker.gated_launch_pending() ||
        child.get() == nullptr) {
        cleanup_old_epoch();
        return false;
    }

    gate_probe.reset(OpenEventW(
        SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE,
        old_worker.launch_gate_name().c_str()));
    job_probe.reset(OpenJobObjectW(
        JOB_OBJECT_QUERY, FALSE, old_worker.launch_job_name().c_str()));
    const bool exact_identity = old_worker.process_id() ==
            GetProcessId(child.get()) &&
        old_worker.process_creation_time() != 0 &&
        WaitForSingleObject(child.get(), 0) == WAIT_TIMEOUT &&
        gate_probe.get() != nullptr && job_probe.get() != nullptr &&
        WaitForSingleObject(gate_probe.get(), 0) == WAIT_TIMEOUT;
    const bool identity_recorded = exact_identity &&
        journal.record_worker_identity(
            old_epoch, request_key, armed.record_revision,
            old_worker.process_id(), old_worker.process_creation_time(),
            &identified, &error) ==
            PersistentMountOperationJournalResult::Updated &&
        identified.phase == PersistentMountOperationPhase::WorkerIdentified &&
        identified.launch_protocol == PersistentMountLaunchProtocol::JobPinnedGateV1 &&
        identified.worker_pid == old_worker.process_id() &&
        identified.worker_creation_time == old_worker.process_creation_time();
    check("SHARE-116 原 PID/create-time 写入 WorkerIdentified，gate 仍关闭且 Job 存活",
          identity_recorded);
    if (!identity_recorded) {
        cleanup_old_epoch();
        return false;
    }

    /* 关闭旧 Service、Supervisor 和 pipe instance，不触发 gate；child 自带
     * Job pin 与 gate wait handle，新的 Host 必须靠 durable identity 重接。 */
    old_lifecycle.request_stop();
    old_server.stop();
    old_worker = ServiceOwnedWorker{};
    old_lifecycle.finish();
    const bool old_epoch_closed =
        WaitForSingleObject(child.get(), 0) == WAIT_TIMEOUT &&
        WaitForSingleObject(gate_probe.get(), 0) == WAIT_TIMEOUT &&
        job_probe.get() != nullptr;
    check("SHARE-116 旧 Service teardown 后同一 child 仍存活、gate 仍关闭、Job 仍可重开",
          old_epoch_closed);
    if (!old_epoch_closed) {
        cleanup_old_epoch();
        return false;
    }
    /* 先在 Host bootstrap 之外复核同一 durable 对象，区分命名 Job/进程
     * 证据本身失败与 ServiceHost 初始化时序失败；成功后立即释放 listener。 */
    ServiceWorkerSupervisor preflight_supervisor;
    ServiceOwnedWorker preflight_worker;
    DWORD preflight_error = ERROR_SUCCESS;
    const bool preflight_ready =
        preflight_supervisor.initialize_for_test(sid, &preflight_error);
    const bool preflight_reopen = preflight_ready &&
        preflight_supervisor.prepare_unreleased_gated_worker_for_recovery(
            private_pipe, identified.worker_pid,
            identified.worker_creation_time, &preflight_worker,
            &preflight_error);
    if (!preflight_reopen) {
        std::printf("SHARE-116 preflight prepare detail: ready=%d error=%lu last=%lu pid=%lu\n",
                    preflight_ready ? 1 : 0,
                    static_cast<unsigned long>(preflight_error),
                    static_cast<unsigned long>(GetLastError()),
                    static_cast<unsigned long>(identified.worker_pid));
    }
    check("SHARE-116 新 Host bootstrap 前可独立重开 exact Job/gate/listener",
          preflight_reopen && preflight_worker.gated_launch_pending());
    preflight_worker = ServiceOwnedWorker{};

    auto host = std::make_unique<ServiceHost>(service_pipe);
    const bool host_configured =
        host->configure_test_persistent_mount_catalog_broker_sid(sid, &error) &&
        host->configure_test_persistent_worker_supervisor(
            &error, exit_event_name, std::wstring{}, std::wstring{},
            std::wstring{}, true);
    check("SHARE-116 新 Host 启用仅供隔离测试的 gated 跨 epoch recovery seam",
          host_configured);
    const bool recovered = host_configured && host->start();
    if (!recovered) {
        std::printf("SHARE-116 gated recovery detail: state=%u error=%lu epoch=%llu message=%s\n",
                    static_cast<unsigned>(host->state()),
                    static_cast<unsigned long>(host->last_platform_error()),
                    static_cast<unsigned long long>(host->service_epoch()),
                    error.c_str());
    }
    PersistentMountCatalog verify_catalog(catalog_root);
    std::string verify_error;
    const bool verify_catalog_ready = verify_catalog.initialize(sid, &verify_error);
    PersistentMountOperationRecord recovered_record{};
    const bool ready_receipt = verify_catalog_ready &&
        PersistentMountOperationJournal(verify_catalog).lookup(
            request_key, sid, &recovered_record, &verify_error) ==
            PersistentMountOperationJournalResult::Found &&
        recovered_record.phase == PersistentMountOperationPhase::Ready &&
        recovered_record.launch_protocol ==
            PersistentMountLaunchProtocol::JobPinnedGateV1 &&
        recovered_record.service_epoch == host->service_epoch() &&
        recovered_record.record_revision == identified.record_revision + 2 &&
        recovered_record.worker_pid == identified.worker_pid &&
        recovered_record.worker_creation_time ==
            identified.worker_creation_time &&
        recovered_record.committed_catalog_revision ==
            recovered_record.target_definition.revision;
    std::vector<PersistentMountDefinition> recovered_definitions;
    std::vector<uint8_t> expected_definition_bytes;
    std::vector<uint8_t> recovered_definition_bytes;
    const bool exact_catalog = verify_catalog_ready &&
        verify_catalog.load_all(&recovered_definitions, &verify_error) &&
        recovered_definitions.size() == 1 &&
        fastfs_runtime_id_equal(&recovered_definitions[0].mount_id, &mount_id) &&
        recovered_definitions[0].revision ==
            recovered_record.target_definition.revision &&
        encode_persistent_mount_definition(
            recovered_record.target_definition, &expected_definition_bytes) &&
        encode_persistent_mount_definition(
            recovered_definitions[0], &recovered_definition_bytes) &&
        expected_definition_bytes == recovered_definition_bytes;
    FILETIME created{}, exited{}, kernel{}, user{};
    ULARGE_INTEGER child_creation{};
    const bool child_identity_retained =
        GetProcessTimes(child.get(), &created, &exited, &kernel, &user) != FALSE;
    if (child_identity_retained) {
        child_creation.LowPart = created.dwLowDateTime;
        child_creation.HighPart = created.dwHighDateTime;
    }
    const bool exact_original_process = child_identity_retained &&
        host->service_epoch() != old_epoch &&
        host->state() == LifecycleState::Running &&
        host->persistent_mount_count() == 1 &&
        recovered_record.worker_pid == GetProcessId(child.get()) &&
        recovered_record.worker_creation_time == child_creation.QuadPart &&
        WaitForSingleObject(child.get(), 0) == WAIT_TIMEOUT;
    check("SHARE-116 新 epoch 证明原 PID/create-time，释放 gate 并完成 initial READY",
          recovered && exact_original_process && ready_receipt &&
              WaitForSingleObject(gate_probe.get(), 0) == WAIT_OBJECT_0);
    check("SHARE-116 新 Host 发布精确 .fpm 与 JobPinnedGateV1 Ready/catalog receipt",
          recovered && ready_receipt && exact_catalog);

    SetEvent(exit_event.get());
    host->stop();
    host.reset();
    const DWORD child_exit_wait = WaitForSingleObject(child.get(), 5000);
    DWORD child_exit_code = UINT32_MAX;
    const bool child_clean_exit = child_exit_wait == WAIT_OBJECT_0 &&
        GetExitCodeProcess(child.get(), &child_exit_code) != FALSE &&
        child_exit_code == 0;
    check("SHARE-116 恢复后的隔离 child 经 event/pipe teardown 正常退出",
          child_clean_exit);
    if (!child_clean_exit && WaitForSingleObject(child.get(), 0) == WAIT_TIMEOUT) {
        TerminateProcess(child.get(), ERROR_CANCELLED);
        WaitForSingleObject(child.get(), 5000);
    }
    std::printf("SHARE-116 gated cross-epoch E2E result: %u/%u passed; root=%ls\n",
                g_passed - passed_before,
                (g_passed - passed_before) + (g_failed - failed_before),
                root.c_str());
    return g_failed == failed_before && recovered && ready_receipt &&
        exact_catalog && exact_original_process && child_clean_exit;
}

bool run_accepted_launch_e2e(bool real_worker,
                             bool stop_after_worker_identity = false,
                             bool remove_after_ready = false,
                             bool retry_removing_after_epoch = false,
                             bool gated_launch = false,
                             bool gated_pre_ready_cross_epoch = false,
                             bool gated_gate_open_cross_epoch = false,
                             bool gated_mature_cross_epoch = false,
                             bool gated_catalog_committed_cross_epoch = false,
                             bool gated_initial_ready_disconnect = false,
                             bool retry_after_exact_death = false,
                             bool retry_catalog_committed_after_exact_death = false,
                             bool temporary_no_retry = false,
                             bool temporary_service_disconnect = false,
                             bool temporary_precommit_disconnect = false,
                             bool temporary_failed_current_epoch = false)
{
    const unsigned passed_before = g_passed;
    const unsigned failed_before = g_failed;
    const bool exact_death_retry = retry_after_exact_death ||
        retry_catalog_committed_after_exact_death;
    const bool gated_mature_recovery = gated_mature_cross_epoch ||
        gated_catalog_committed_cross_epoch;
    const bool invalid_gated_configuration =
        (gated_launch &&
         (stop_after_worker_identity || remove_after_ready ||
          retry_removing_after_epoch)) ||
        (gated_pre_ready_cross_epoch &&
         (!real_worker || !gated_launch || stop_after_worker_identity ||
          remove_after_ready || retry_removing_after_epoch)) ||
        (gated_gate_open_cross_epoch &&
         (!real_worker || !gated_launch || gated_pre_ready_cross_epoch ||
          stop_after_worker_identity || remove_after_ready ||
          retry_removing_after_epoch || gated_mature_recovery)) ||
        (gated_mature_recovery &&
         (!real_worker || !gated_launch || gated_pre_ready_cross_epoch ||
          gated_gate_open_cross_epoch || stop_after_worker_identity ||
          remove_after_ready || retry_removing_after_epoch));
    if ((temporary_failed_current_epoch &&
         (!real_worker || !temporary_no_retry || gated_launch || exact_death_retry ||
          temporary_precommit_disconnect || temporary_service_disconnect ||
          stop_after_worker_identity || remove_after_ready)) ||
        (temporary_precommit_disconnect &&
         (!real_worker || !temporary_no_retry || gated_launch || exact_death_retry ||
          temporary_service_disconnect || stop_after_worker_identity || remove_after_ready)) ||
        (remove_after_ready && stop_after_worker_identity) ||
        (retry_removing_after_epoch && (!real_worker || !remove_after_ready)) ||
        invalid_gated_configuration ||
        (gated_initial_ready_disconnect &&
         (!real_worker || !gated_launch || gated_pre_ready_cross_epoch ||
          gated_gate_open_cross_epoch || gated_mature_recovery ||
          stop_after_worker_identity || remove_after_ready ||
          retry_removing_after_epoch)) ||
        (exact_death_retry &&
          (stop_after_worker_identity || remove_after_ready ||
           retry_removing_after_epoch || gated_launch ||
           gated_initial_ready_disconnect ||
           retry_catalog_committed_after_exact_death && real_worker)))
        return false;
    std::vector<uint8_t> sid;
    const std::wstring root = test_program_data_root();
    const std::wstring fastfs_root = root + L"\\FastFS";
    const std::wstring service_root = fastfs_root + L"\\service";
    const std::wstring catalog_root = service_root + L"\\mount-catalog";
    std::wstring suffix;
    if (real_worker) {
        if (gated_initial_ready_disconnect)
            suffix = L"real-gated-initial-ready-disconnect";
        else if (gated_catalog_committed_cross_epoch)
            suffix = L"real-gated-committed";
        else if (gated_mature_cross_epoch)
            suffix = L"real-gated-mature";
        else if (gated_gate_open_cross_epoch)
            suffix = L"real-gated-open";
        else if (gated_pre_ready_cross_epoch)
            suffix = L"real-gated-pre-ready";
        else if (gated_launch)
            suffix = L"real-gated";
        else if (remove_after_ready)
            suffix = L"real-removing";
        else
            suffix = L"real";
    } else if (retry_catalog_committed_after_exact_death) {
        suffix = L"synthetic-catalog-committed-retry";
    } else if (retry_after_exact_death) {
        suffix = L"synthetic-new-pid-retry";
    } else if (stop_after_worker_identity) {
        suffix = L"synthetic-stop";
    } else if (remove_after_ready) {
        suffix = L"synthetic-removing";
    } else if (gated_launch) {
        suffix = L"synthetic-gated";
    } else {
        suffix = L"synthetic";
    }
    const std::wstring source = root + L"\\accepted-source-" + suffix;
    const std::wstring mount_point = root + L"\\accepted-mount-" + suffix;
    const std::wstring worker_runtime = root + L"\\worker-runtime-" + suffix;
    std::wstring pipe_suffix;
    if (real_worker) {
        if (gated_initial_ready_disconnect)
            pipe_suffix = L"accepted-real-gated-initial-ready-disconnect";
        else if (gated_catalog_committed_cross_epoch)
            pipe_suffix = L"accepted-real-gated-committed";
        else if (gated_mature_cross_epoch)
            pipe_suffix = L"accepted-real-gated-mature";
        else if (gated_gate_open_cross_epoch)
            pipe_suffix = L"accepted-real-gated-open";
        else if (gated_pre_ready_cross_epoch)
            pipe_suffix = L"accepted-real-gated-pre-ready";
        else if (gated_launch)
            pipe_suffix = L"accepted-real-gated";
        else if (remove_after_ready)
            pipe_suffix = L"accepted-real-removing";
        else
            pipe_suffix = L"accepted-real";
    } else if (retry_catalog_committed_after_exact_death) {
        pipe_suffix = L"accepted-catalog-committed-retry";
    } else if (retry_after_exact_death) {
        pipe_suffix = L"accepted-retry";
    } else if (stop_after_worker_identity) {
        pipe_suffix = L"accepted-stop";
    } else if (remove_after_ready) {
        pipe_suffix = L"accepted-removing";
    } else if (gated_launch) {
        pipe_suffix = L"accepted-gated";
    } else {
        pipe_suffix = L"accepted-synthetic";
    }
    const std::wstring pipe_name = isolated_pipe_name(pipe_suffix.c_str());
    const std::wstring exit_event_name = real_worker ? std::wstring{}
        : (remove_after_ready
            ? L"Local\\FastFS.Test.SHARE110.Removing."
            : (exact_death_retry
                ? (retry_catalog_committed_after_exact_death
                    ? L"Local\\FastFS.Test.SHARE133.Initial."
                    : L"Local\\FastFS.Test.SHARE123.Initial.")
            : (gated_launch
                ? L"Local\\FastFS.Test.SHARE114.GatedInitial."
                : L"Local\\FastFS.Test.SHARE99."))) +
            std::to_wstring(GetCurrentProcessId()) + L"." +
            std::to_wstring(GetTickCount64());
    const std::wstring retry_exit_event_name = exact_death_retry
        ? (retry_catalog_committed_after_exact_death
              ? L"Local\\FastFS.Test.SHARE133.Retry."
              : L"Local\\FastFS.Test.SHARE123.Retry.") +
            std::to_wstring(GetCurrentProcessId()) + L"." +
            std::to_wstring(GetTickCount64())
        : std::wstring{};
    const std::wstring ready_gate_event_name =
        stop_after_worker_identity
            ? L"Local\\FastFS.Test.SHARE100.Ready." +
                std::to_wstring(GetCurrentProcessId()) + L"." +
                std::to_wstring(GetTickCount64())
            : std::wstring{};
    const std::wstring release_gate_event_name =
        gated_pre_ready_cross_epoch
            ? L"Local\\FastFS.Test.SHARE118.Release." +
                std::to_wstring(GetCurrentProcessId()) + L"." +
                std::to_wstring(GetTickCount64())
            : std::wstring{};
    const std::wstring post_release_barrier_event_name =
        gated_gate_open_cross_epoch
            ? L"Local\\FastFS.Test.SHARE119.PostRelease." +
                std::to_wstring(GetCurrentProcessId()) + L"." +
                std::to_wstring(GetTickCount64())
            : std::wstring{};
    const std::wstring post_release_ready_event_name =
        gated_gate_open_cross_epoch
            ? L"Local\\FastFS.Test.SHARE119.PostReleaseReady." +
                std::to_wstring(GetCurrentProcessId()) + L"." +
                std::to_wstring(GetTickCount64())
            : std::wstring{};
    const std::wstring initial_ready_barrier_event_name =
        (gated_initial_ready_disconnect || temporary_precommit_disconnect)
            ? L"Local\\FastFS.Test.SHARE122.InitialReadyBarrier." +
                std::to_wstring(GetCurrentProcessId()) + L"." +
                std::to_wstring(GetTickCount64())
            : std::wstring{};
    const std::wstring initial_ready_release_event_name =
        (gated_initial_ready_disconnect || temporary_precommit_disconnect)
            ? L"Local\\FastFS.Test.SHARE122.InitialReadyRelease." +
                std::to_wstring(GetCurrentProcessId()) + L"." +
                std::to_wstring(GetTickCount64())
            : std::wstring{};
    ScopedHandle exit_event;
    ScopedHandle ready_gate_event;
    ScopedHandle release_gate_event;
    ScopedHandle post_release_barrier_event;
    ScopedHandle post_release_ready_event;
    ScopedHandle initial_ready_barrier_event;
    ScopedHandle initial_ready_release_event;
    ScopedHandle retry_exit_event;
    if (!real_worker) {
        exit_event.reset(CreateEventW(nullptr, TRUE, FALSE,
                                      exit_event_name.c_str()));
    }
    if (exact_death_retry) {
        retry_exit_event.reset(CreateEventW(
            nullptr, TRUE, FALSE, retry_exit_event_name.c_str()));
    }
    if (stop_after_worker_identity) {
        ready_gate_event.reset(CreateEventW(nullptr, TRUE, FALSE,
                                            ready_gate_event_name.c_str()));
    }
    if (gated_pre_ready_cross_epoch) {
        release_gate_event.reset(CreateEventW(nullptr, TRUE, FALSE,
                                              release_gate_event_name.c_str()));
    }
    if (gated_gate_open_cross_epoch) {
        post_release_barrier_event.reset(CreateEventW(
            nullptr, TRUE, FALSE, post_release_barrier_event_name.c_str()));
        post_release_ready_event.reset(CreateEventW(
            nullptr, TRUE, FALSE, post_release_ready_event_name.c_str()));
    }
    if (gated_initial_ready_disconnect || temporary_precommit_disconnect) {
        initial_ready_barrier_event.reset(CreateEventW(
            nullptr, TRUE, FALSE, initial_ready_barrier_event_name.c_str()));
        initial_ready_release_event.reset(CreateEventW(
            nullptr, TRUE, FALSE, initial_ready_release_event_name.c_str()));
    }
    const std::wstring worker_executable = real_worker
        ? sibling_worker_executable(
              (gated_initial_ready_disconnect || temporary_precommit_disconnect)
                  ? L"fastfs-mount-initial-ready-test.exe"
                  : L"plyfs-worker.exe")
        : std::wstring{};
    const std::wstring source_file = source + L"\\proof.txt";
    const std::wstring mounted_file = mount_point + L"\\proof.txt";
    const std::string proof = "SHARE99-PROJFS-READ";
    std::string error;
    check(real_worker
              ? (gated_launch
                    ? (gated_initial_ready_disconnect
                          ? "SHARE-122 real gated partial initial READY fixture 使用隔离 test Worker/barrier"
                          : (gated_gate_open_cross_epoch
                          ? "SHARE-119 real gated gate-open fixture 使用隔离 source/mount/runtime 与 Worker image"
                          : (gated_pre_ready_cross_epoch
                          ? "SHARE-118 real gated pre-READY fixture 使用隔离 source/mount/runtime 与 Worker image"
                          : (gated_catalog_committed_cross_epoch
                          ? "SHARE-121 real gated CatalogCommitted fixture 使用隔离 source/mount/runtime 与 Worker image"
                          : (gated_mature_cross_epoch
                          ? "SHARE-120 real gated Ready fixture 使用隔离 source/mount/runtime 与 Worker image"
                           : "SHARE-115 real gated ProjFS fixture 使用隔离 source/mount/runtime 与 Worker image")))))
                    : "SHARE-99 real ProjFS fixture 使用隔离 source/mount/runtime 与 Worker image")
              : "SHARE-99 synthetic fixture 使用新的隔离根、pipe 与 child exit event",
          current_user_sid(&sid) && !root.empty() && !pipe_name.empty() &&
              pipe_name.find(FASTFS_SERVICE_TEST_PIPE_PREFIX) == 0 &&
              (!real_worker ? exit_event.get() != nullptr
                            : !worker_executable.empty()) &&
              (!exact_death_retry || retry_exit_event.get() != nullptr) &&
              (!stop_after_worker_identity ||
               ready_gate_event.get() != nullptr) &&
              (!gated_pre_ready_cross_epoch ||
               release_gate_event.get() != nullptr) &&
              (!gated_gate_open_cross_epoch ||
               (post_release_barrier_event.get() != nullptr &&
                post_release_ready_event.get() != nullptr)) &&
              (!gated_initial_ready_disconnect ||
               (initial_ready_barrier_event.get() != nullptr &&
                initial_ready_release_event.get() != nullptr)) &&
              make_directory(root) &&
              make_directory(fastfs_root) && make_directory(service_root) &&
              set_service_parent_acl(service_root, sid) &&
              make_directory(source) && make_readonly_carrier(mount_point) &&
              make_directory(worker_runtime) &&
              (!real_worker || write_test_file(source_file, proof)) &&
              configure_test_program_data_root(root, &error));
    if (sid.empty() || (!real_worker && exit_event.get() == nullptr) ||
        (exact_death_retry && retry_exit_event.get() == nullptr) ||
        (real_worker && worker_executable.empty()) ||
        (gated_pre_ready_cross_epoch && release_gate_event.get() == nullptr) ||
        (gated_gate_open_cross_epoch &&
         (post_release_barrier_event.get() == nullptr ||
          post_release_ready_event.get() == nullptr)) ||
        (gated_initial_ready_disconnect &&
         (initial_ready_barrier_event.get() == nullptr ||
          initial_ready_release_event.get() == nullptr)))
        return false;

    auto host = std::make_unique<ServiceHost>(pipe_name);
    const bool configured =
        host->configure_test_persistent_mount_catalog_broker_sid(sid, &error) &&
        host->configure_test_persistent_worker_supervisor(
            &error, exit_event_name, worker_executable,
            real_worker ? worker_runtime : std::wstring{},
            ready_gate_event_name, gated_launch, release_gate_event_name,
            post_release_barrier_event_name, post_release_ready_event_name,
            initial_ready_barrier_event_name,
            initial_ready_release_event_name);
    check(real_worker
              ? (gated_launch
                    ? (gated_initial_ready_disconnect
                          ? "SHARE-122 Host 配置 test-only partial initial READY Worker/barrier"
                          : (gated_gate_open_cross_epoch
                          ? "SHARE-119 Host 配置 test-only real image 与 post-release barrier"
                          : (gated_pre_ready_cross_epoch
                          ? "SHARE-118 Host 配置 test-only real image 与 release barrier"
                          : (gated_catalog_committed_cross_epoch
                          ? "SHARE-121 Host 配置 test-only real image 与 mature CatalogCommitted fixture"
                          : (gated_mature_cross_epoch
                          ? "SHARE-120 Host 配置 test-only real image 与 mature Ready fixture"
                           : "SHARE-115 Host 配置 test-only real image 与隔离 Worker runtime")))))
                    : "SHARE-99 Host 配置 test-only real image 与隔离 Worker runtime")
              : "SHARE-99 Host 仅启用隔离 catalog/SID/synthetic-child hooks",
          configured);
    if (!configured) return false;

    PersistentMountCatalog seed_catalog(catalog_root);
    const bool catalog_ready = seed_catalog.initialize(sid, &error);
    PersistentMountOperationJournal seed_journal(seed_catalog);
    std::string source_utf8, mount_utf8;
    const bool paths_ready = wide_to_utf8(source, &source_utf8) &&
        wide_to_utf8(mount_point, &mount_utf8);
    uint64_t test_tag = 0;
    if (real_worker) {
        if (exact_death_retry)
            test_tag = 0x7c;
        else if (gated_initial_ready_disconnect)
            test_tag = 0x7b;
        else if (gated_catalog_committed_cross_epoch)
            test_tag = 0x7a;
        else if (gated_mature_cross_epoch)
            test_tag = 0x79;
        else if (gated_gate_open_cross_epoch)
            test_tag = 0x78;
        else if (gated_pre_ready_cross_epoch)
            test_tag = 0x77;
        else if (gated_launch)
            test_tag = 0x76;
        else
            test_tag = 0x74;
    } else {
        test_tag = remove_after_ready ? 0x75 : 0x73;
    }
    PersistentMountDefinition definition{};
    definition.mount_id = test_id(test_tag);
    definition.frontend = FASTFS_FRONTEND_PROJFS;
    definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    definition.maximum_recovery_attempts = 3;
    definition.source = source_utf8;
    if (temporary_failed_current_epoch) {
        definition.source += "/corrupt.dwarfs";
        if (!write_test_file(source + L"\\corrupt.dwarfs", "CONTRACT-04 invalid dwarfs fixture")) return false;
    }
    definition.mount_point = mount_utf8;
    fastfs_request_key request_key{};
    if (temporary_no_retry) {
        definition.lifetime = MountLifetime::Temporary;
        definition.maximum_recovery_attempts = 1;
    }
    request_key.struct_size = static_cast<uint32_t>(sizeof(request_key));
    request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    uint64_t client_tag = 0;
    uint64_t request_tag = 0;
    if (real_worker) {
        if (exact_death_retry) {
            client_tag = 0x8c;
            request_tag = 0x9c;
        } else if (gated_initial_ready_disconnect) {
            client_tag = 0x8b;
            request_tag = 0x9b;
        } else if (gated_catalog_committed_cross_epoch) {
            client_tag = 0x8a;
            request_tag = 0x9a;
        } else if (gated_mature_cross_epoch) {
            client_tag = 0x89;
            request_tag = 0x99;
        } else if (gated_gate_open_cross_epoch) {
            client_tag = 0x88;
            request_tag = 0x98;
        } else if (gated_pre_ready_cross_epoch) {
            client_tag = 0x87;
            request_tag = 0x97;
        } else if (gated_launch) {
            client_tag = 0x86;
            request_tag = 0x96;
        } else {
            client_tag = 0x84;
            request_tag = 0x94;
        }
    } else if (remove_after_ready) {
        client_tag = 0x85;
        request_tag = 0x95;
    } else {
        client_tag = 0x83;
        request_tag = 0x93;
    }
    request_key.client_id = test_id(client_tag);
    request_key.request_id = test_id(request_tag);
    PersistentMountOperationRecord accepted{};
    const bool seeded = catalog_ready && paths_ready &&
        seed_journal.accept(host->service_epoch(), request_key, sid,
                            definition, 0, &accepted, &error) ==
            PersistentMountOperationJournalResult::Created &&
        accepted.phase == PersistentMountOperationPhase::Accepted;
    check(real_worker
              ? "SHARE-99 real ProjFS 只读 mount 在启动前持久化 Accepted intent"
              : "SHARE-99 启动前持久化精确 Accepted intent（不经 public SUBMIT）",
          seeded);
    if (!seeded) return false;

    const bool started = host->start();
    check(real_worker
              ? "SHARE-99 Host 用真实 plyfs-worker.exe 消费 Accepted"
              : "SHARE-99 唯一 Host 启动后自动投递 Accepted 到有界 dispatcher",
          started && host->state() == LifecycleState::Running);
    if (!started) {
        host.reset();
        return false;
    }
    const uint64_t first_host_epoch = host->service_epoch();

    PersistentMountCatalog verify_catalog(catalog_root);
    const bool verify_catalog_ready = verify_catalog.initialize(sid, &error);
    PersistentMountOperationJournal verify_journal(verify_catalog);
    PersistentMountOperationRecord observed{};

    if (temporary_failed_current_epoch) {
        PersistentMountOperationRecord failed;
        const ULONGLONG deadline = GetTickCount64() + 15000;
        bool exact_dead = false;
        while (verify_catalog_ready && GetTickCount64() < deadline) {
            if (verify_journal.lookup(request_key, sid, &failed, &error) == PersistentMountOperationJournalResult::Found &&
                failed.phase == PersistentMountOperationPhase::WorkerIdentified &&
                host->temporary_mount_operation_expired(failed)) {
                exact_dead = true;
                break;
            }
            Sleep(20);
        }
        check("CONTRACT-04 损坏源在当前 epoch 首启后失败，未提交 READY/catalog", exact_dead &&
            failed.service_epoch == first_host_epoch && failed.committed_catalog_revision == 0 &&
            failed.launch_attempts == 1 && failed.retry_history.empty());
        ScopedHandle child(exact_dead ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
            FALSE, failed.worker_pid) : nullptr);
        DWORD exit_code = STILL_ACTIVE;
        const bool exit_known = child.get() && GetExitCodeProcess(child.get(), &exit_code);
        FILETIME created{}, exited{}, kernel{}, user{};
        ULARGE_INTEGER creation{};
        const bool exact_process = child.get() &&
            GetProcessTimes(child.get(), &created, &exited, &kernel, &user) &&
            (creation.LowPart = created.dwLowDateTime, creation.HighPart = created.dwHighDateTime,
             creation.QuadPart == failed.worker_creation_time);
        if (!exit_known || !exact_process || exit_code == 0 || exit_code >= 0x10000)
            std::printf("CONTRACT04 child=%d exit_known=%d exact=%d exit=%lu log=%ls\n",
                child.get() != nullptr, exit_known, exact_process, exit_code, host->log_path().c_str());
        check("CONTRACT-04 真实 Worker 已运行并以产品状态失败，不能把 loader 失败算源验证",
            exit_known && exact_process && exit_code != 0 && exit_code < 0x10000);
        fastfs::manager::ManagerRegistrationLease manager;
        fastfs_status_t status = FASTFS_STATUS_INTERNAL;
        const bool registered = fastfs::manager::register_manager_with_service(
            pipe_name, test_id(0xaf), 3000, &manager, &status, &error);
        fastfs_service_persistent_mount_operation_reply reply;
        check("CONTRACT-04 认证 STATUS 返回 FAILED 并保留原 journal revision", exact_dead && registered &&
            fastfs::manager::query_persistent_mount_operation_status_with_service(
                pipe_name, manager, request_key, 3000, &reply, &status, &error) && status == FASTFS_STATUS_OK &&
            reply.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_FAILED &&
            reply.journal_revision == failed.record_revision);
        auto forged = manager;
        forged.registration_token.bytes[0] ^= 0x80;
        check("CONTRACT-04 错误 Manager token 无法触发失败清理", registered &&
            !fastfs::manager::remove_persistent_mount_operation_with_service(
                pipe_name, forged, request_key, 3000, &reply, &status, &error) &&
            verify_journal.lookup(request_key, sid, &observed, &error) == PersistentMountOperationJournalResult::Found &&
            observed.record_revision == failed.record_revision);
        const bool wire_removed = exact_dead && registered &&
            fastfs::manager::remove_persistent_mount_operation_with_service(
                pipe_name, manager, request_key, 3000, &reply, &status, &error);
        PersistentMountOperationRecord removed;
        const bool terminal = wire_removed && status == FASTFS_STATUS_OK &&
            reply.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED &&
            verify_journal.lookup(request_key, sid, &removed, &error) == PersistentMountOperationJournalResult::Found &&
            removed.phase == PersistentMountOperationPhase::Removed &&
            removed.record_revision == failed.record_revision + 1 &&
            removed.committed_catalog_revision == 0 && removed.service_epoch == first_host_epoch;
        if (!terminal) std::printf("CONTRACT04 REMOVE status=%u detail=%s\n", static_cast<unsigned>(status), error.c_str());
        check("CONTRACT-04 当前 Host 清理真实 claim 后 durable Removed，不重启 Service", terminal);
        std::vector<uint8_t> log;
        const bool logged = read_file_bytes(host->log_path(), &log);
        const std::string diagnostic(log.begin(), log.end());
        check("CONTRACT-04 Worker 已完成注册并报告 FRONTEND 失败，覆盖 active claim 清理", logged &&
            diagnostic.find("worker_state=8 worker_phase=5") != std::string::npos);
        fastfs_service_persistent_mount_operation_terminal_reply projection{};
        check("CONTRACT-04 终态仍有 retained HANDLE exact-dead 与当前 claim/owner 释放读回", terminal &&
            host->project_persistent_mount_operation_terminal(request_key, sid, &projection, &error) &&
            projection.terminal_state == FASTFS_OPERATION_TERMINAL_REMOVED &&
            projection.worker_observation == FASTFS_OPERATION_WORKER_EXACT_DEAD &&
            projection.claim_released && projection.owner_released &&
            projection.registration_epoch == first_host_epoch);
        std::vector<PersistentMountDefinition> definitions;
        check("CONTRACT-04 REMOVE 重放幂等，保留源、目录及 durable receipt", terminal &&
            fastfs::manager::remove_persistent_mount_operation_with_service(
                pipe_name, manager, request_key, 3000, &reply, &status, &error) && status == FASTFS_STATUS_OK &&
            reply.journal_revision == removed.record_revision &&
            verify_catalog.load_all(&definitions, &error) && definitions.empty() &&
            GetFileAttributesW(mount_point.c_str()) != INVALID_FILE_ATTRIBUTES &&
            GetFileAttributesW((source + L"\\corrupt.dwarfs").c_str()) != INVALID_FILE_ATTRIBUTES);
        host->stop();
        std::printf("==== FA10 CONTRACT-04 failed temporary launch: %u/%u passed ====\n",
            g_passed - passed_before, g_passed - passed_before + g_failed - failed_before);
        return g_failed == failed_before;
    }

    if (temporary_precommit_disconnect) {
        const bool barrier_reached = verify_catalog_ready &&
            WaitForSingleObject(initial_ready_barrier_event.get(), 10000) == WAIT_OBJECT_0;
        check("SHARE-149 真实临时 Worker 在 PLAN_ACCEPTED 后、注册/挂载/READY 前进入 barrier", barrier_reached);
        const ULONGLONG deadline = GetTickCount64() + 5000;
        PersistentMountOperationRecord partial;
        while (barrier_reached && GetTickCount64() < deadline) {
            if (verify_journal.lookup(request_key, sid, &partial, &error) ==
                    PersistentMountOperationJournalResult::Found &&
                partial.phase == PersistentMountOperationPhase::WorkerIdentified) break;
            Sleep(20);
        }
        std::vector<PersistentMountDefinition> definitions;
        const bool identified = barrier_reached &&
            partial.phase == PersistentMountOperationPhase::WorkerIdentified &&
            partial.worker_pid != 0 && partial.worker_creation_time != 0 &&
            partial.committed_catalog_revision == 0 &&
            partial.launch_protocol == PersistentMountLaunchProtocol::TemporaryJobScopedV1 &&
            verify_catalog.load_all(&definitions, &error) && definitions.empty();
        check("SHARE-149 PID/create-time 已落盘，尚无 .fpm/commit/READY", identified);
        ScopedHandle child(identified ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
            FALSE, partial.worker_pid) : nullptr);
        FILETIME created{}, exited{}, kernel{}, user{};
        ULARGE_INTEGER creation{};
        const bool exact_alive = child.get() != nullptr &&
            GetProcessTimes(child.get(), &created, &exited, &kernel, &user) != FALSE &&
            (creation.LowPart = created.dwLowDateTime, creation.HighPart = created.dwHighDateTime,
             creation.QuadPart == partial.worker_creation_time) &&
            process_matches_image(child.get(), worker_executable) &&
            WaitForSingleObject(child.get(), 0) == WAIT_TIMEOUT;
        check("SHARE-149 barrier 保留原始进程对象及精确 Worker image/create-time", exact_alive);
        const bool stopped = host->request_stop();
        host->stop();
        host.reset();
        const bool released = SetEvent(initial_ready_release_event.get()) != FALSE;
        const bool dead = released && child.get() != nullptr &&
            WaitForSingleObject(child.get(), 10000) == WAIT_OBJECT_0;
        check("SHARE-149 首个 READY 前 Service 停止后原 Worker 退出（临时 Job fence 兜底）", stopped && dead);
        PersistentMountOperationRecord retained;
        const bool unchanged = verify_journal.lookup(request_key, sid, &retained, &error) ==
                PersistentMountOperationJournalResult::Found &&
            retained.phase == partial.phase && retained.record_revision == partial.record_revision &&
            retained.worker_pid == partial.worker_pid && retained.worker_creation_time == partial.worker_creation_time &&
            retained.committed_catalog_revision == 0;
        check("SHARE-149 旧 Host 保留未提交 receipt，不伪造 Ready/catalog", unchanged);
        host = std::make_unique<ServiceHost>(pipe_name);
        const bool restarted = host->configure_test_persistent_mount_catalog_broker_sid(sid, &error) &&
            host->configure_test_persistent_worker_supervisor(&error, std::wstring{}, worker_executable,
                worker_runtime) && host->start();
        check("SHARE-149 新 epoch Host 正常启动、不重投临时 Worker", restarted &&
            host->service_epoch() != partial.service_epoch && host->persistent_mount_count() == 0 &&
            host->temporary_mount_operation_expired(retained));
        fastfs::manager::ManagerRegistrationLease manager;
        fastfs_status_t status = FASTFS_STATUS_INTERNAL;
        const bool registered = restarted && fastfs::manager::register_manager_with_service(
            pipe_name, test_id(0xae), 3000, &manager, &status, &error);
        check("SHARE-149 Manager 认证仅连接唯一隔离 Service pipe", registered && manager.valid);
        fastfs_service_persistent_mount_operation_reply reply;
        check("SHARE-149 认证 STATUS 将精确死亡的未提交 receipt 投影 FAILED",
            registered && fastfs::manager::query_persistent_mount_operation_status_with_service(
                pipe_name, manager, request_key, 3000, &reply, &status, &error) && status == FASTFS_STATUS_OK &&
            reply.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_FAILED &&
            reply.journal_revision == partial.record_revision && reply.service_epoch == partial.service_epoch);
        const bool wire_removed = registered && fastfs::manager::remove_persistent_mount_operation_with_service(
            pipe_name, manager, request_key, 3000, &reply, &status, &error);
        PersistentMountOperationRecord terminal;
        const bool removed = wire_removed && status == FASTFS_STATUS_OK &&
            reply.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED &&
            verify_journal.lookup(request_key, sid, &terminal, &error) == PersistentMountOperationJournalResult::Found &&
            terminal.phase == PersistentMountOperationPhase::Removed &&
            terminal.record_revision == partial.record_revision + 1 && terminal.committed_catalog_revision == 0 &&
            terminal.worker_pid == partial.worker_pid && terminal.worker_creation_time == partial.worker_creation_time &&
            terminal.launch_attempts == 1 && terminal.retry_history.empty();
        if (!removed) std::printf("SHARE149 REMOVE status=%u detail=%s\n", static_cast<unsigned>(status), error.c_str());
        check("SHARE-149 新 Host exact-dead/absence/NoOwner 后发布真实未提交 Removed", removed);
        check("SHARE-149 REMOVE 重放幂等，无 .fpm/替代 Worker", removed &&
            fastfs::manager::remove_persistent_mount_operation_with_service(
                pipe_name, manager, request_key, 3000, &reply, &status, &error) && status == FASTFS_STATUS_OK &&
            reply.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED &&
            reply.journal_revision == terminal.record_revision &&
            verify_catalog.load_all(&definitions, &error) && definitions.empty());
        check("SHARE-149 未提交终态 STATUS 稳定返回 REMOVED 而不是 FAILED/READY",
            removed && fastfs::manager::query_persistent_mount_operation_status_with_service(
                pipe_name, manager, request_key, 3000, &reply, &status, &error) && status == FASTFS_STATUS_OK &&
            reply.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED &&
            reply.journal_revision == terminal.record_revision && reply.service_epoch == host->service_epoch());
        auto forged = manager;
        forged.registration_token.bytes[0] ^= 0x80;
        check("SHARE-149 错误 Manager lease 不得查询或修改终态",
            !fastfs::manager::query_persistent_mount_operation_status_with_service(
                pipe_name, forged, request_key, 3000, &reply, &status, &error) && status == FASTFS_STATUS_ACCESS_DENIED &&
            !fastfs::manager::remove_persistent_mount_operation_with_service(
                pipe_name, forged, request_key, 3000, &reply, &status, &error) && status == FASTFS_STATUS_ACCESS_DENIED &&
            verify_journal.lookup(request_key, sid, &retained, &error) == PersistentMountOperationJournalResult::Found &&
            retained.record_revision == terminal.record_revision);
        host->stop();
        host.reset();
        host = std::make_unique<ServiceHost>(pipe_name);
        const bool terminal_restart = host->configure_test_persistent_mount_catalog_broker_sid(sid, &error) &&
            host->configure_test_persistent_worker_supervisor(&error, std::wstring{}, worker_executable,
                worker_runtime) && host->start();
        check("SHARE-149 再重启可读取 JobScoped v8 terminal，receipt 不变、不启动 Worker", terminal_restart &&
            verify_journal.lookup(request_key, sid, &retained, &error) == PersistentMountOperationJournalResult::Found &&
            retained.record_revision == terminal.record_revision && retained.committed_catalog_revision == 0 &&
            host->persistent_mount_count() == 0);
        host->stop();
        std::printf("==== FA10 temporary precommit SHARE-149: %u/%u passed ====\n",
            g_passed - passed_before, g_passed - passed_before + g_failed - failed_before);
        return g_failed == failed_before;
    }

    if (gated_initial_ready_disconnect) {
        const bool barrier_reached = verify_catalog_ready &&
            WaitForSingleObject(initial_ready_barrier_event.get(), 20000) ==
                WAIT_OBJECT_0;
        check("SHARE-122 Worker 已发送首个 PLAN_ACCEPTED STATUS 后进入 partial READY barrier",
              barrier_reached);

        PersistentMountOperationRecord partial{};
        const bool partial_record_ready = barrier_reached &&
            verify_journal.lookup(request_key, sid, &partial, &error) ==
                PersistentMountOperationJournalResult::Found &&
            partial.phase == PersistentMountOperationPhase::WorkerStartArmed &&
            partial.worker_pid != 0 && partial.worker_creation_time != 0 &&
            partial.launch_protocol ==
                PersistentMountLaunchProtocol::JobPinnedGateV1;
        check("SHARE-122 partial STATUS cutpoint 保留 WorkerStartArmed/PID/create-time durable receipt",
              partial_record_ready);

        ScopedHandle partial_child;
        if (partial_record_ready) {
            partial_child.reset(OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE,
                FALSE, partial.worker_pid));
        }
        FILETIME partial_created{}, partial_exited{}, partial_kernel{}, partial_user{};
        ULARGE_INTEGER partial_value{};
        const bool partial_child_exact =
            partial_child.get() != nullptr &&
            GetProcessTimes(partial_child.get(), &partial_created, &partial_exited,
                            &partial_kernel, &partial_user) != FALSE &&
            (partial_value.LowPart = partial_created.dwLowDateTime,
             partial_value.HighPart = partial_created.dwHighDateTime,
             partial_value.QuadPart == partial.worker_creation_time) &&
            WaitForSingleObject(partial_child.get(), 0) == WAIT_TIMEOUT &&
            process_matches_image(partial_child.get(), worker_executable);
        check("SHARE-122 partial STATUS cutpoint 仍指向精确存活的 test Worker",
              partial_record_ready && partial_child_exact);

        const uint64_t partial_revision = partial.record_revision;
        const DWORD partial_pid = partial.worker_pid;
        const uint64_t partial_creation_time = partial.worker_creation_time;
        const bool first_host_stop = host->request_stop();
        host->stop();
        host.reset();
        check("SHARE-122 第一 Host 关闭 partial initial READY listener 且不伪造 Ready",
              first_host_stop);

        const bool release_signaled =
            SetEvent(initial_ready_release_event.get()) != FALSE;
        check("SHARE-122 释放 test Worker barrier 以观察旧 pipe 断线后的 fail-closed",
              release_signaled);
        const bool partial_child_dead = partial_child.get() != nullptr &&
            WaitForSingleObject(partial_child.get(), 10000) == WAIT_OBJECT_0;
        check("SHARE-122 旧 Worker 在 partial STATUS 断线后自然退出",
              partial_child_dead);

        PersistentMountOperationRecord after_stop{};
        std::vector<PersistentMountDefinition> partial_definitions;
        const bool partial_state_preserved =
            verify_journal.lookup(request_key, sid, &after_stop, &error) ==
                PersistentMountOperationJournalResult::Found &&
            after_stop.phase == PersistentMountOperationPhase::WorkerStartArmed &&
            after_stop.record_revision == partial_revision &&
            after_stop.worker_pid == partial_pid &&
            after_stop.worker_creation_time == partial_creation_time &&
            after_stop.launch_protocol ==
                PersistentMountLaunchProtocol::JobPinnedGateV1 &&
            verify_catalog.load_all(&partial_definitions, &error) &&
            partial_definitions.empty();
        check("SHARE-122 partial STATUS 断线后 journal revision/identity 保留且无 .fpm/Ready catalog",
              partial_state_preserved);

        host = std::make_unique<ServiceHost>(pipe_name);
        const bool recovery_configured =
            host->configure_test_persistent_mount_catalog_broker_sid(
                sid, &error) &&
            host->configure_test_persistent_worker_supervisor(
                &error, std::wstring{}, worker_executable, worker_runtime,
                std::wstring{}, true, std::wstring{});
        check("SHARE-122 第二 Host 配置 gated partial READY fail-closed recovery seam",
              recovery_configured);
        const bool recovery_started = recovery_configured && host->start();
        check("SHARE-122 第二 Host 对已退出 partial READY Worker fail closed 且不开放 listener",
              !recovery_started && host->state() == LifecycleState::Failed);
        const bool no_listener =
            WaitNamedPipeW(pipe_name.c_str(), 0) == FALSE &&
            GetLastError() == ERROR_FILE_NOT_FOUND;
        check("SHARE-122 partial READY failure 后 test pipe 保持闭锁",
              no_listener);

        PersistentMountOperationRecord after_recovery{};
        std::vector<PersistentMountDefinition> definitions_after_recovery;
        const bool no_ready_after_recovery =
            verify_journal.lookup(request_key, sid, &after_recovery, &error) ==
                PersistentMountOperationJournalResult::Found &&
            after_recovery.phase == PersistentMountOperationPhase::WorkerStartArmed &&
            after_recovery.record_revision == partial_revision &&
            after_recovery.worker_pid == partial_pid &&
            after_recovery.worker_creation_time == partial_creation_time &&
            verify_catalog.load_all(&definitions_after_recovery, &error) &&
            definitions_after_recovery.empty();
        check("SHARE-122 第二 Host 不拼接旧/新 STATUS、不写 Ready/.fpm",
              no_ready_after_recovery);
        host->stop();
        host.reset();
        std::printf("SHARE-122 partial initial READY disconnect result: %u/%u passed; root=%ls\n",
                    g_passed, g_passed + g_failed, root.c_str());
        return g_failed == 0 && barrier_reached && partial_record_ready &&
            partial_child_exact && first_host_stop && release_signaled &&
            partial_child_dead && partial_state_preserved &&
            recovery_configured && !recovery_started && no_listener &&
            no_ready_after_recovery;
    }

    DWORD pre_ready_worker_pid = 0;
    uint64_t pre_ready_worker_creation_time = 0;
    const ULONGLONG deadline = GetTickCount64() + 20000;
    bool host_stop_requested = false;
    bool ready_gate_released = false;
    while (verify_catalog_ready && GetTickCount64() < deadline) {
        const auto lookup = verify_journal.lookup(
            request_key, sid, &observed, &error);
        if (lookup == PersistentMountOperationJournalResult::Found &&
            stop_after_worker_identity && !host_stop_requested &&
            observed.phase == PersistentMountOperationPhase::WorkerIdentified) {
            host_stop_requested = host->request_stop();
            SetEvent(ready_gate_event.get());
            ready_gate_released = true;
            check("Worker PID/create-time durable 后 Service STOP fence 生效",
                  host_stop_requested &&
                      host->state() == LifecycleState::Draining);
        }
        if (lookup == PersistentMountOperationJournalResult::Found &&
            (gated_pre_ready_cross_epoch
                 ? observed.phase == PersistentMountOperationPhase::WorkerIdentified
                 : (gated_gate_open_cross_epoch
                        ? observed.phase == PersistentMountOperationPhase::WorkerStartArmed
                        : observed.phase == PersistentMountOperationPhase::Ready))) {
            break;
        }
        /* 独立 verifier 直接读取 .fmo 文件；降低轮询频率，避免在 Host 原子替换
         * journal 时持有仅 FILE_SHARE_READ 的测试读句柄。真实 wire 查询由 Service 锁串行化。 */
        Sleep(100);
    }
    if (stop_after_worker_identity && !ready_gate_released) {
        if (ready_gate_event.get() != nullptr)
            SetEvent(ready_gate_event.get());
        if (!host_stop_requested) host_stop_requested = host->request_stop();
    }

    if (gated_pre_ready_cross_epoch) {
        const bool cut_record_ready =
            verify_catalog_ready &&
            observed.phase == PersistentMountOperationPhase::WorkerIdentified &&
            observed.worker_pid != 0 && observed.worker_creation_time != 0 &&
            observed.launch_protocol ==
                PersistentMountLaunchProtocol::JobPinnedGateV1 &&
            release_gate_event.get() != nullptr &&
            WaitForSingleObject(release_gate_event.get(), 0) == WAIT_TIMEOUT;
        pre_ready_worker_pid = observed.worker_pid;
        pre_ready_worker_creation_time = observed.worker_creation_time;
        check("SHARE-118 真实 Worker 在 gate release 前只落盘 WorkerIdentified，barrier 保持未触发",
              cut_record_ready);

        ScopedHandle cut_child;
        if (cut_record_ready) {
            cut_child.reset(OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE,
                FALSE, pre_ready_worker_pid));
        }
        FILETIME cut_created{}, cut_exited{}, cut_kernel{}, cut_user{};
        ULARGE_INTEGER cut_value{};
        const bool cut_child_exact =
            cut_child.get() != nullptr &&
            GetProcessTimes(cut_child.get(), &cut_created, &cut_exited,
                            &cut_kernel, &cut_user) != FALSE &&
            (cut_value.LowPart = cut_created.dwLowDateTime,
             cut_value.HighPart = cut_created.dwHighDateTime,
             cut_value.QuadPart == pre_ready_worker_creation_time) &&
            WaitForSingleObject(cut_child.get(), 0) == WAIT_TIMEOUT &&
            process_matches_image(cut_child.get(), worker_executable);
        check("SHARE-118 barrier cutpoint 仍保留精确存活的 plyfs-worker.exe",
              cut_record_ready && cut_child_exact);

        const bool first_host_stop = host->request_stop();
        check("SHARE-118 第一 Host STOP 只退出 barrier，不释放 gated Worker",
              first_host_stop && host->state() == LifecycleState::Draining &&
                  release_gate_event.get() != nullptr &&
                  WaitForSingleObject(release_gate_event.get(), 0) == WAIT_TIMEOUT);
        host->stop();
        host.reset();

        PersistentMountOperationRecord cut_after_stop{};
        std::string cut_error;
        const bool cut_persisted =
            verify_journal.lookup(request_key, sid, &cut_after_stop,
                                  &cut_error) ==
                PersistentMountOperationJournalResult::Found &&
            cut_after_stop.phase == PersistentMountOperationPhase::WorkerIdentified &&
            cut_after_stop.worker_pid == pre_ready_worker_pid &&
            cut_after_stop.worker_creation_time == pre_ready_worker_creation_time &&
            cut_after_stop.launch_protocol ==
                PersistentMountLaunchProtocol::JobPinnedGateV1;
        check("SHARE-118 第一 Host 退出后 .fmo 仍保持同一 WorkerIdentified/PID/create-time",
              cut_persisted);

        host = std::make_unique<ServiceHost>(pipe_name);
        const bool recovery_configured =
            host->configure_test_persistent_mount_catalog_broker_sid(
                sid, &error) &&
            host->configure_test_persistent_worker_supervisor(
                &error, std::wstring{}, worker_executable, worker_runtime,
                std::wstring{}, true, std::wstring{});
        check("SHARE-118 第二 Host 以 gated test seam 配置真实 Worker recovery",
              recovery_configured);
        const bool recovery_started = recovery_configured && host->start();
        const bool new_epoch = recovery_started &&
            host->state() == LifecycleState::Running &&
            host->service_epoch() != 0 &&
            host->service_epoch() != first_host_epoch;
        check("SHARE-118 第二 Host 在新 epoch 启动并接管 gated Worker",
              new_epoch);

        PersistentMountOperationRecord recovered{};
        const ULONGLONG recovery_deadline = GetTickCount64() + 20000;
        while (verify_catalog_ready && GetTickCount64() < recovery_deadline) {
            const auto lookup = verify_journal.lookup(
                request_key, sid, &recovered, &error);
            if (lookup == PersistentMountOperationJournalResult::Found &&
                recovered.phase == PersistentMountOperationPhase::Ready) {
                observed = recovered;
                break;
            }
            Sleep(100);
        }
        check("SHARE-118 新 Host 释放 gate 后完成真实 initial READY/catalog receipt",
              observed.phase == PersistentMountOperationPhase::Ready &&
                  observed.worker_pid == pre_ready_worker_pid &&
                  observed.worker_creation_time == pre_ready_worker_creation_time);
    }
    if (gated_gate_open_cross_epoch) {
        const bool cut_record_ready =
            verify_catalog_ready &&
            observed.phase == PersistentMountOperationPhase::WorkerStartArmed &&
            observed.worker_pid != 0 && observed.worker_creation_time != 0 &&
            observed.launch_protocol ==
                PersistentMountLaunchProtocol::JobPinnedGateV1 &&
            post_release_ready_event.get() != nullptr &&
            WaitForSingleObject(post_release_ready_event.get(), 10000) ==
                WAIT_OBJECT_0 &&
            post_release_barrier_event.get() != nullptr &&
            WaitForSingleObject(post_release_barrier_event.get(), 0) ==
                WAIT_TIMEOUT;
        pre_ready_worker_pid = observed.worker_pid;
        pre_ready_worker_creation_time = observed.worker_creation_time;
        check("SHARE-119 真实 Worker 已在 gate 放行后停在首个 control pipe 前，.fmo 为 WorkerStartArmed",
              cut_record_ready);

        ScopedHandle cut_child;
        if (cut_record_ready) {
            cut_child.reset(OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE,
                FALSE, pre_ready_worker_pid));
        }
        FILETIME cut_created{}, cut_exited{}, cut_kernel{}, cut_user{};
        ULARGE_INTEGER cut_value{};
        const bool cut_child_exact =
            cut_child.get() != nullptr &&
            GetProcessTimes(cut_child.get(), &cut_created, &cut_exited,
                            &cut_kernel, &cut_user) != FALSE &&
            (cut_value.LowPart = cut_created.dwLowDateTime,
             cut_value.HighPart = cut_created.dwHighDateTime,
             cut_value.QuadPart == pre_ready_worker_creation_time) &&
            WaitForSingleObject(cut_child.get(), 0) == WAIT_TIMEOUT &&
            process_matches_image(cut_child.get(), worker_executable);
        check("SHARE-119 gate-open cutpoint 仍保留精确存活的 plyfs-worker.exe",
              cut_record_ready && cut_child_exact);

        const bool first_host_stop = host->request_stop();
        check("SHARE-119 第一 Host STOP 保留已放行但未接管 control pipe 的 Worker",
              first_host_stop && host->state() == LifecycleState::Draining);
        host->stop();
        host.reset();

        PersistentMountOperationRecord cut_after_stop{};
        std::string cut_error;
        const bool cut_persisted =
            verify_journal.lookup(request_key, sid, &cut_after_stop,
                                  &cut_error) ==
                PersistentMountOperationJournalResult::Found &&
            cut_after_stop.phase == PersistentMountOperationPhase::WorkerStartArmed &&
            cut_after_stop.worker_pid == pre_ready_worker_pid &&
            cut_after_stop.worker_creation_time == pre_ready_worker_creation_time &&
            cut_after_stop.launch_protocol ==
                PersistentMountLaunchProtocol::JobPinnedGateV1;
        check("SHARE-119 第一 Host 退出后 .fmo 保持 WorkerStartArmed/PID/create-time",
              cut_persisted);

        host = std::make_unique<ServiceHost>(pipe_name);
        const bool recovery_configured =
            host->configure_test_persistent_mount_catalog_broker_sid(
                sid, &error) &&
            host->configure_test_persistent_worker_supervisor(
                &error, std::wstring{}, worker_executable, worker_runtime,
                std::wstring{}, true, std::wstring{});
        check("SHARE-119 第二 Host 以 gated test seam 配置 WorkerStartArmed recovery",
              recovery_configured);
        const bool recovery_started = recovery_configured && host->start();
        const bool new_epoch = recovery_started &&
            host->state() == LifecycleState::Running &&
            host->service_epoch() != 0 &&
            host->service_epoch() != first_host_epoch;
        check("SHARE-119 第二 Host 在新 epoch 接管已放行的真实 Worker",
              new_epoch);

        PersistentMountOperationRecord recovered{};
        const ULONGLONG recovery_deadline = GetTickCount64() + 20000;
        while (verify_catalog_ready && GetTickCount64() < recovery_deadline) {
            const auto lookup = verify_journal.lookup(
                request_key, sid, &recovered, &error);
            if (lookup == PersistentMountOperationJournalResult::Found &&
                recovered.phase == PersistentMountOperationPhase::Ready) {
                observed = recovered;
                break;
            }
            Sleep(100);
        }
        check("SHARE-119 新 Host 复用 WorkerStartArmed 并完成 initial READY/catalog receipt",
              observed.phase == PersistentMountOperationPhase::Ready &&
                  observed.worker_pid == pre_ready_worker_pid &&
                  observed.worker_creation_time == pre_ready_worker_creation_time);
    }
    if (gated_mature_recovery) {
        bool mature_fixture_ready = true;
        if (gated_catalog_committed_cross_epoch) {
            PersistentMountOperationRecord committed_fixture = observed;
            committed_fixture.phase =
                PersistentMountOperationPhase::CatalogCommitted;
            committed_fixture.owner_disposition =
                PersistentMountOwnerDisposition::NoOwner;
            if (committed_fixture.record_revision == UINT64_MAX)
                mature_fixture_ready = false;
            else {
                ++committed_fixture.record_revision;
                std::vector<uint8_t> committed_bytes;
                PersistentMountOperationRecord decoded{};
                const std::wstring operation_path =
                    first_operation_record_path(catalog_root);
                mature_fixture_ready =
                    build_job_pinned_v4_fixture(
                        committed_fixture, &committed_bytes) &&
                    replace_file_bytes(operation_path, committed_bytes) &&
                    verify_journal.lookup(request_key, sid, &decoded, &error) ==
                        PersistentMountOperationJournalResult::Found &&
                    decoded.phase ==
                        PersistentMountOperationPhase::CatalogCommitted &&
                    decoded.record_revision == committed_fixture.record_revision &&
                    decoded.committed_catalog_revision ==
                        decoded.target_definition.revision &&
                    decoded.launch_protocol ==
                        PersistentMountLaunchProtocol::JobPinnedGateV1;
                if (mature_fixture_ready) observed = std::move(decoded);
            }
            check("SHARE-121 将真实 gated Ready 精确降至 CatalogCommitted durable fixture",
                  mature_fixture_ready);
        }
        const PersistentMountOperationPhase mature_phase =
            gated_catalog_committed_cross_epoch
                ? PersistentMountOperationPhase::CatalogCommitted
                : PersistentMountOperationPhase::Ready;
        const char *mature_prefix = gated_catalog_committed_cross_epoch
            ? "SHARE-121" : "SHARE-120";
        const bool mature_record_ready =
            verify_catalog_ready &&
            mature_fixture_ready && observed.phase == mature_phase &&
            observed.worker_pid != 0 && observed.worker_creation_time != 0 &&
            observed.launch_protocol ==
                PersistentMountLaunchProtocol::JobPinnedGateV1;
        const DWORD mature_worker_pid = observed.worker_pid;
        const uint64_t mature_worker_creation_time =
            observed.worker_creation_time;
        const uint64_t mature_record_revision = observed.record_revision;
        const uint64_t expected_ready_revision =
            mature_phase == PersistentMountOperationPhase::CatalogCommitted &&
                    mature_record_revision != UINT64_MAX
                ? mature_record_revision + 1
                : mature_record_revision;
        check((std::string(mature_prefix) +
               (gated_catalog_committed_cross_epoch
                    ? " 旧 Host 保留 CatalogCommitted gated durable receipt"
                    : " 旧 Host 已完成 gated initial READY 与精确 Ready receipt"))
                  .c_str(),
              mature_record_ready);

        ScopedHandle mature_child;
        if (mature_record_ready) {
            mature_child.reset(OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE,
                FALSE, mature_worker_pid));
        }
        FILETIME mature_created{}, mature_exited{}, mature_kernel{}, mature_user{};
        ULARGE_INTEGER mature_value{};
        const bool mature_child_exact =
            mature_child.get() != nullptr &&
            GetProcessTimes(mature_child.get(), &mature_created, &mature_exited,
                            &mature_kernel, &mature_user) != FALSE &&
            (mature_value.LowPart = mature_created.dwLowDateTime,
             mature_value.HighPart = mature_created.dwHighDateTime,
             mature_value.QuadPart == mature_worker_creation_time) &&
            WaitForSingleObject(mature_child.get(), 0) == WAIT_TIMEOUT &&
            process_matches_image(mature_child.get(), worker_executable);
        check((std::string(mature_prefix) +
               " gated mature cutpoint 保留精确存活的 plyfs-worker.exe").c_str(),
              mature_record_ready && mature_child_exact);

        const bool first_host_stop = host->request_stop();
        host->stop();
        host.reset();
        check((std::string(mature_prefix) +
               " 第一 Host 关闭 control pipe 但不主动停止成熟 Worker").c_str(),
              first_host_stop && mature_child.get() != nullptr &&
                  WaitForSingleObject(mature_child.get(), 0) == WAIT_TIMEOUT);

        PersistentMountOperationRecord after_stop{};
        const bool mature_record_preserved =
            verify_journal.lookup(request_key, sid, &after_stop, &error) ==
                PersistentMountOperationJournalResult::Found &&
            after_stop.phase == mature_phase &&
            after_stop.record_revision == mature_record_revision &&
            after_stop.worker_pid == mature_worker_pid &&
            after_stop.worker_creation_time == mature_worker_creation_time &&
            after_stop.launch_protocol ==
                PersistentMountLaunchProtocol::JobPinnedGateV1;
        check((std::string(mature_prefix) +
               " 第一 Host 退出后成熟 journal/PID/create-time 原样保留").c_str(),
              mature_record_preserved);

        host = std::make_unique<ServiceHost>(pipe_name);
        const bool recovery_configured =
            host->configure_test_persistent_mount_catalog_broker_sid(
                sid, &error) &&
            host->configure_test_persistent_worker_supervisor(
                &error, std::wstring{}, worker_executable, worker_runtime,
                std::wstring{}, true, std::wstring{});
        check((std::string(mature_prefix) +
               " 第二 Host 配置 gated mature reconnect test seam").c_str(),
              recovery_configured);
        const bool recovery_started = recovery_configured && host->start();
        const bool new_epoch = recovery_started &&
            host->state() == LifecycleState::Running &&
            host->service_epoch() != 0 && host->service_epoch() != first_host_epoch;
        check((std::string(mature_prefix) +
               " 第二 Host 以新 epoch 重建 listener 并接管成熟 Worker").c_str(),
              new_epoch);

        PersistentMountOperationRecord recovered{};
        const ULONGLONG mature_recovery_deadline = GetTickCount64() + 20000;
        while (verify_catalog_ready && GetTickCount64() < mature_recovery_deadline) {
            const auto lookup = verify_journal.lookup(
                request_key, sid, &recovered, &error);
            if (lookup == PersistentMountOperationJournalResult::Found &&
                recovered.phase == PersistentMountOperationPhase::Ready) {
                observed = recovered;
                break;
            }
            Sleep(100);
        }
        check((std::string(mature_prefix) +
               " mature gated reconnect 完成当前 epoch READY proof").c_str(),
              observed.phase == PersistentMountOperationPhase::Ready &&
                  observed.record_revision == expected_ready_revision &&
                  observed.worker_pid == mature_worker_pid &&
                  observed.worker_creation_time == mature_worker_creation_time &&
                  host->persistent_mount_count() == 1);
    }
    const bool ready = verify_catalog_ready &&
        observed.phase == PersistentMountOperationPhase::Ready &&
        observed.worker_pid != 0 && observed.worker_creation_time != 0 &&
        observed.committed_catalog_revision ==
            observed.target_definition.revision &&
        observed.target_definition.revision >
            observed.expected_catalog_revision &&
        !observed.worker_control_pipe.empty();
    const bool launch_protocol_matches =
        !gated_launch ||
        observed.launch_protocol == PersistentMountLaunchProtocol::JobPinnedGateV1;
    if (gated_launch) {
        check("SHARE-114 Host 初次 Accepted launch 保留 JobPinnedGateV1 协议到 Ready receipt",
              verify_catalog_ready && launch_protocol_matches);
    }
    check(real_worker
              ? (gated_launch
                    ? "SHARE-115 real MountWorkerHost 已提交 gated PID/create-time、READY registration、.fpm 与 Ready receipt"
                    : "SHARE-99 real Worker 已提交 PID/create-time、READY registration、.fpm 与 Ready receipt")
              : (stop_after_worker_identity
                    ? "SHARE-100 STOP 后仍提交精确 READY/catalog receipt"
                    : "SHARE-99 synthetic Worker 已提交 PID/create-time、READY registration、.fpm 与 Ready receipt"),
          ready && launch_protocol_matches &&
              (!stop_after_worker_identity || host_stop_requested));

    ScopedHandle child;
    uint64_t child_creation_time = 0;
    if (observed.worker_pid != 0 && observed.worker_creation_time != 0) {
        child.reset(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION |
                                    PROCESS_TERMINATE | SYNCHRONIZE,
                                FALSE, observed.worker_pid));
        FILETIME created{}, exited{}, kernel{}, user{};
        ULARGE_INTEGER value{};
        if (child.get() != nullptr &&
            GetProcessTimes(child.get(), &created, &exited, &kernel, &user)) {
            value.LowPart = created.dwLowDateTime;
            value.HighPart = created.dwHighDateTime;
            child_creation_time = value.QuadPart;
        }
    }
    const bool process_exact = child.get() != nullptr &&
        child_creation_time == observed.worker_creation_time &&
        WaitForSingleObject(child.get(), 0) == WAIT_TIMEOUT;
    const bool image_exact = !real_worker ||
        process_matches_image(child.get(), worker_executable);
    check(real_worker
              ? "Ready receipt PID/create-time 精确指向 plyfs-worker.exe"
              : "Ready receipt PID/create-time 精确指向仍存活的合成 Worker child",
          ready && process_exact && image_exact);

    if (exact_death_retry) {
        const uint64_t old_record_revision = retry_catalog_committed_after_exact_death
            ? (observed.record_revision == 0 ? 0 : observed.record_revision - 1)
            : observed.record_revision;
        const uint32_t old_worker_pid = observed.worker_pid;
        const uint64_t old_worker_creation_time =
            observed.worker_creation_time;
        const uint32_t old_launch_attempts = observed.launch_attempts;

        bool catalog_committed_fixture_ready = true;
        if (retry_catalog_committed_after_exact_death) {
            PersistentMountOperationRecord catalog_committed_fixture = observed;
            catalog_committed_fixture.phase =
                PersistentMountOperationPhase::CatalogCommitted;
            catalog_committed_fixture.record_revision = old_record_revision;
            std::vector<uint8_t> fixture_bytes;
            const std::wstring operation_path =
                first_operation_record_path(catalog_root);
            catalog_committed_fixture_ready =
                old_record_revision != 0 &&
                build_job_pinned_v4_fixture(
                    catalog_committed_fixture, &fixture_bytes) &&
                replace_file_bytes(operation_path, fixture_bytes);
            PersistentMountOperationRecord decoded_fixture{};
            catalog_committed_fixture_ready =
                catalog_committed_fixture_ready &&
                verify_journal.lookup(request_key, sid, &decoded_fixture,
                                      &error) ==
                    PersistentMountOperationJournalResult::Found &&
                decoded_fixture.phase ==
                    PersistentMountOperationPhase::CatalogCommitted &&
                decoded_fixture.record_revision == old_record_revision &&
                decoded_fixture.worker_pid == old_worker_pid &&
                decoded_fixture.worker_creation_time ==
                    old_worker_creation_time &&
                decoded_fixture.committed_catalog_revision ==
                    observed.target_definition.revision;
            check("SHARE-133 将已提交 catalog 的旧 Ready receipt 回退为精确 CatalogCommitted cutpoint",
                  catalog_committed_fixture_ready);
        }

        bool controlled_real_worker_stop = false;
        if (real_worker && !temporary_service_disconnect) {
            DWORD worker_stop_error = ERROR_SUCCESS;
            controlled_real_worker_stop = host->stop_test_persistent_worker(
                definition.mount_id, 15000, &worker_stop_error);
        }
        const bool first_host_stop = host->request_stop();
        host->stop();
        host.reset();
        if (temporary_service_disconnect) {
            controlled_real_worker_stop = real_worker && process_exact &&
                WaitForSingleObject(child.get(), 10000) == WAIT_OBJECT_0;
            check("SHARE-148 活动临时真实 Worker 在 Service 控制断线后自行停止投影并退出（未发送 STOP）",
                  first_host_stop && controlled_real_worker_stop);
        }
        PersistentMountOperationRecord after_stop{};
        const bool old_state_preserved =
            verify_journal.lookup(request_key, sid, &after_stop, &error) ==
                PersistentMountOperationJournalResult::Found &&
            after_stop.phase == (retry_catalog_committed_after_exact_death
                ? PersistentMountOperationPhase::CatalogCommitted
                : PersistentMountOperationPhase::Ready) &&
            after_stop.record_revision == old_record_revision &&
            after_stop.worker_pid == old_worker_pid &&
            after_stop.worker_creation_time == old_worker_creation_time &&
            after_stop.launch_attempts == old_launch_attempts &&
            child.get() != nullptr &&
            WaitForSingleObject(child.get(), 0) ==
                (real_worker ? WAIT_OBJECT_0 : WAIT_TIMEOUT);
        check(retry_catalog_committed_after_exact_death
                  ? "SHARE-133 第一 Host 保留 CatalogCommitted/PID/create-time，旧 Worker 尚未进入 replacement"
                  : (real_worker
                        ? "SHARE-132 第一 Host 保留旧 Ready/PID/create-time，真实 Worker 已受控精确退出"
                        : "SHARE-123 第一 Host 退出后保留旧 Ready/PID/create-time 且 Worker 仍存活"),
              catalog_committed_fixture_ready && first_host_stop && old_state_preserved &&
                  (!real_worker || controlled_real_worker_stop));

        bool old_exit_requested = false;
        if (real_worker) {
            /* 真实 Worker 走 Host-owned graceful STOP，随后以精确死亡
             * 作为跨 epoch retry 的输入；生产 Host 不会主动杀进程。 */
            old_exit_requested = controlled_real_worker_stop;
        } else {
            old_exit_requested = SetEvent(exit_event.get()) != FALSE;
        }
        const bool old_child_dead = old_exit_requested && child.get() != nullptr &&
            WaitForSingleObject(child.get(), 10000) == WAIT_OBJECT_0;
        check(retry_catalog_committed_after_exact_death
                  ? "SHARE-133 CatalogCommitted 旧 Worker 精确退出后才进入新 PID retry"
                  : (real_worker
                        ? "SHARE-132 隔离真实 Worker 精确退出后才进入新 PID retry"
                        : "SHARE-123 精确旧 Worker 自然退出后才进入新 PID retry"),
              old_child_dead);

        host = std::make_unique<ServiceHost>(pipe_name);
        const bool retry_configured =
            host->configure_test_persistent_mount_catalog_broker_sid(
                sid, &error) &&
            host->configure_test_persistent_worker_supervisor(
                &error,
                exact_death_retry && !real_worker ? retry_exit_event_name
                                                  : std::wstring{},
                real_worker ? worker_executable : std::wstring{},
                real_worker ? worker_runtime : std::wstring{},
                std::wstring{}, false);
        check(retry_catalog_committed_after_exact_death
                  ? "SHARE-133 第二 Host 配置 CatalogCommitted synthetic new-PID retry seam"
                  : (real_worker
                        ? "SHARE-132 第二 Host 配置真实 Worker new-PID retry seam"
                        : "SHARE-123 第二 Host 配置隔离 synthetic new-PID retry seam"),
              retry_configured);
        const bool retry_started = retry_configured && host->start();
        if (temporary_no_retry) {
            PersistentMountOperationRecord retained;
            const bool same_receipt = retry_started &&
                verify_journal.lookup(request_key, sid, &retained, &error) ==
                    PersistentMountOperationJournalResult::Found &&
                retained.record_revision == old_record_revision &&
                retained.service_epoch == first_host_epoch &&
                retained.worker_pid == old_worker_pid &&
                retained.worker_creation_time == old_worker_creation_time &&
                retained.launch_attempts == old_launch_attempts &&
                retained.retry_history.empty();
            check("SHARE-146 临时 Worker 已精确死亡时新 Host 正常启动但不改 receipt/不创建 replacement",
                  same_receipt && host->state() == LifecycleState::Running);
            check("SHARE-146 临时精确死亡在 STATUS 中报告 FAILED 而非永久 STARTING",
                  same_receipt && host->temporary_mount_operation_expired(retained) &&
                  !host->persistent_mount_operation_ready_proven(retained));
            if (temporary_service_disconnect) {
                const auto removed = host->remove_persistent_mount_operation(request_key, sid, &error);
                PersistentMountOperationRecord final;
                const bool terminal = removed.code == PersistentMountRemovalCode::Removed &&
                    removed.catalog_finalized && !removed.stop_attempted &&
                    verify_journal.lookup(request_key, sid, &final, &error) ==
                        PersistentMountOperationJournalResult::Found &&
                    final.phase == PersistentMountOperationPhase::Removed &&
                    final.worker_pid == old_worker_pid && final.worker_creation_time == old_worker_creation_time &&
                    final.launch_attempts == old_launch_attempts && final.retry_history.empty();
                if (!terminal) std::printf("SHARE148 REMOVE detail=%s code=%u\n", error.c_str(), static_cast<unsigned>(removed.code));
                std::vector<PersistentMountDefinition> remaining;
                check("SHARE-148 新 Host 不假冒旧 READY，以 exact-dead/absence/NoOwner 清理旧 .fpm",
                      terminal && verify_catalog.load_all(&remaining, &error) && remaining.empty());
                const auto replay = host->remove_persistent_mount_operation(request_key, sid, &error);
                check("SHARE-148 显式 REMOVE 重放幂等，原 Worker 身份保留且无 replacement",
                      terminal && replay.code == PersistentMountRemovalCode::Removed &&
                      replay.record_revision == final.record_revision);
            }
            host->stop();
            std::printf("==== FA10 temporary %s: %u/%u passed ====\n",
                        temporary_service_disconnect ? "Service disconnect SHARE-148" : "exact-death SHARE-146",
                        g_passed - passed_before,
                        g_passed - passed_before + g_failed - failed_before);
            return g_failed == failed_before;
        }
        check(retry_catalog_committed_after_exact_death
                  ? "SHARE-133 第二 Host 仅在 CatalogCommitted exact-death proof 后启动 replacement Worker"
                  : (real_worker
                        ? "SHARE-132 第二 Host 仅在 exact-death proof 后启动真实 replacement Worker"
                        : "SHARE-123 第二 Host 仅在 exact-death proof 后启动 replacement Worker"),
              retry_started && host->state() == LifecycleState::Running);

        PersistentMountOperationRecord retried{};
        const bool retry_ready =
            retry_started &&
            verify_journal.lookup(request_key, sid, &retried, &error) ==
                PersistentMountOperationJournalResult::Found &&
            retried.phase == PersistentMountOperationPhase::Ready &&
            retried.service_epoch == host->service_epoch() &&
            retried.record_revision == old_record_revision + 4 &&
            retried.launch_attempts == old_launch_attempts + 1 &&
            retried.worker_pid != 0 && retried.worker_creation_time != 0 &&
            (retried.worker_pid != old_worker_pid ||
             retried.worker_creation_time != old_worker_creation_time) &&
            retried.retry_history.size() == 1 &&
            retried.retry_history[0].attempt == old_launch_attempts + 1 &&
            retried.retry_history[0].source_record_revision ==
                old_record_revision &&
            retried.retry_history[0].source_service_epoch == first_host_epoch &&
            retried.retry_history[0].owner_fence_service_epoch ==
                host->service_epoch() &&
            retried.retry_history[0].owner_fence_revision ==
                old_record_revision &&
            retried.retry_history[0].worker_pid == old_worker_pid &&
            retried.retry_history[0].worker_creation_time ==
                old_worker_creation_time &&
            retried.retry_history[0].target_catalog_revision ==
                retried.target_definition.revision &&
            host->persistent_mount_count() == 1;
        check(retry_catalog_committed_after_exact_death
                  ? "SHARE-133 Journal CAS/relaunch 从 CatalogCommitted 完成新的 durable Ready revision 与 retry budget 记账"
                  : (real_worker
                        ? "SHARE-132 Journal CAS/relaunch 完成真实 Worker 的 durable Ready revision 与 retry budget 记账"
                        : "SHARE-123 Journal CAS/relaunch 完成新的 durable Ready revision 与 retry budget 记账"),
              retry_ready);

        ScopedHandle retry_child;
        uint64_t retry_child_creation_time = 0;
        if (retry_ready) {
            retry_child.reset(OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE,
                FALSE, retried.worker_pid));
            FILETIME retry_created{}, retry_exited{}, retry_kernel{}, retry_user{};
            ULARGE_INTEGER retry_value{};
            if (retry_child.get() != nullptr &&
                GetProcessTimes(retry_child.get(), &retry_created,
                                &retry_exited, &retry_kernel,
                                &retry_user)) {
                retry_value.LowPart = retry_created.dwLowDateTime;
                retry_value.HighPart = retry_created.dwHighDateTime;
                retry_child_creation_time = retry_value.QuadPart;
            }
        }
        const bool replacement_exact = retry_ready &&
            retry_child.get() != nullptr &&
            retry_child_creation_time == retried.worker_creation_time &&
            WaitForSingleObject(retry_child.get(), 0) == WAIT_TIMEOUT &&
            process_matches_image(retry_child.get(),
                                  real_worker ? worker_executable
                                              : current_test_executable());
        check(retry_catalog_committed_after_exact_death
                  ? "SHARE-133 replacement PID/create-time 精确指向新的 synthetic Worker"
                  : (real_worker
                        ? "SHARE-132 replacement PID/create-time 精确指向新的 plyfs-worker.exe"
                        : "SHARE-123 replacement PID/create-time 精确指向新的 synthetic Worker"),
              replacement_exact);

        if (retry_exit_event.get() != nullptr)
            if (!real_worker) SetEvent(retry_exit_event.get());
        bool replacement_stop_requested = true;
        if (real_worker) {
            /* Service stop deliberately preserves a persistent Worker for
             * cross-epoch reattach.  The isolated test must therefore use the
             * same Host-owned graceful STOP seam used for the old Worker,
             * before closing the second Host. */
            DWORD replacement_stop_error = ERROR_SUCCESS;
            replacement_stop_requested = host->stop_test_persistent_worker(
                definition.mount_id, 15000, &replacement_stop_error);
        }
        host->stop();
        host.reset();
        const DWORD retry_child_wait = retry_child.get() == nullptr
            ? WAIT_FAILED : WaitForSingleObject(retry_child.get(), 10000);
        const bool replacement_clean_exit =
            retry_child_wait == WAIT_OBJECT_0;
        if (!replacement_clean_exit && retry_child.get() != nullptr &&
            WaitForSingleObject(retry_child.get(), 0) == WAIT_TIMEOUT) {
            TerminateProcess(retry_child.get(), ERROR_CANCELLED);
            WaitForSingleObject(retry_child.get(), 5000);
        }
        check(retry_catalog_committed_after_exact_death
                  ? "SHARE-133 replacement Worker 经 retry event 正常退出"
                  : (real_worker
                        ? "SHARE-132 replacement Worker 经 Host-owned graceful STOP 后退出"
                        : "SHARE-123 replacement Worker 经 retry event 正常退出"),
              replacement_stop_requested && replacement_clean_exit);
        std::printf(retry_catalog_committed_after_exact_death
                        ? "SHARE-133 synthetic CatalogCommitted exact-death new-PID retry result: %u/%u passed; root=%ls\n"
                        : (real_worker
                              ? "SHARE-132 real exact-death new-PID retry result: %u/%u passed; root=%ls\n"
                              : "SHARE-123 synthetic exact-death new-PID retry result: %u/%u passed; root=%ls\n"),
                    g_passed - passed_before,
                    (g_passed - passed_before) + (g_failed - failed_before),
                    root.c_str());
        return g_failed == failed_before && retry_ready &&
            replacement_exact && replacement_clean_exit;
    }

    const bool mounted_read_ok = !real_worker ||
        file_matches(mounted_file, proof);
    if (real_worker) {
        check("ProjFS readonly mount 可读回 lower 中的唯一 proof 文件",
              ready && mounted_read_ok);
    }

    bool removing_exercised = false;
    if (remove_after_ready && ready) {
        bool unknown_disposition_fixture_ready =
            !retry_removing_after_epoch;
        if (retry_removing_after_epoch) {
            PersistentMountOperationRecord unknown_ready = observed;
            unknown_ready.owner_disposition =
                PersistentMountOwnerDisposition::Unknown;
            const std::wstring operation_path =
                first_operation_record_path(catalog_root);
            std::vector<uint8_t> unknown_fixture_bytes;
            std::vector<uint8_t> unknown_fixture_on_disk;
            PersistentMountOperationRecord decoded_unknown{};
            const bool fixture_built =
                observed.phase == PersistentMountOperationPhase::Ready &&
                observed.owner_disposition ==
                    PersistentMountOwnerDisposition::NoOwner &&
                build_job_pinned_v4_fixture(
                    unknown_ready, &unknown_fixture_bytes);
            const bool fixture_written = fixture_built &&
                replace_file_bytes(operation_path, unknown_fixture_bytes);
            const bool fixture_round_trip = fixture_written &&
                read_file_bytes(operation_path, &unknown_fixture_on_disk) &&
                unknown_fixture_on_disk == unknown_fixture_bytes &&
                verify_journal.lookup(request_key, sid, &decoded_unknown,
                                      &error) ==
                    PersistentMountOperationJournalResult::Found &&
                decoded_unknown.phase == PersistentMountOperationPhase::Ready &&
                decoded_unknown.owner_disposition ==
                    PersistentMountOwnerDisposition::Unknown &&
                decoded_unknown.worker_pid == observed.worker_pid &&
                decoded_unknown.worker_creation_time ==
                    observed.worker_creation_time;
            unknown_disposition_fixture_ready = fixture_round_trip;
            check("SHARE-113 将隔离 Ready .fmo v4 的 owner field 精确置为 Unknown 并重读原始 bytes",
                  unknown_disposition_fixture_ready);
        }

        PersistentMountRemovalResult removing_result{};
        std::string removing_error;
        const bool queued = unknown_disposition_fixture_ready &&
            host->run_test_persistent_mount_remove(
                request_key, sid, &removing_result, &removing_error);
        PersistentMountOperationRecord removing_record{};
        const bool removing_record_persisted =
            verify_journal.lookup(request_key, sid, &removing_record,
                                  &error) ==
                PersistentMountOperationJournalResult::Found &&
            removing_record.phase == (retry_removing_after_epoch
                ? PersistentMountOperationPhase::Removing
                : PersistentMountOperationPhase::Removed) &&
            removing_record.owner_disposition ==
                (retry_removing_after_epoch
                    ? PersistentMountOwnerDisposition::Unknown
                    : PersistentMountOwnerDisposition::NoOwner);
        std::vector<PersistentMountDefinition> definitions_after_remove;
        const bool catalog_read = verify_catalog.load_all(
            &definitions_after_remove, &error);
        const bool catalog_state_matches = catalog_read &&
            (retry_removing_after_epoch
                ? definitions_after_remove.size() == 1 &&
                    fastfs_runtime_id_equal(
                        &definitions_after_remove[0].mount_id,
                        &removing_record.target_definition.mount_id) &&
                    definitions_after_remove[0].revision ==
                        removing_record.target_definition.revision
                : definitions_after_remove.empty());
        bool removing_raw_bytes_match = !retry_removing_after_epoch;
        if (retry_removing_after_epoch && removing_record_persisted) {
            std::vector<uint8_t> expected_removing_bytes;
            std::vector<uint8_t> actual_removing_bytes;
            const std::wstring operation_path =
                first_operation_record_path(catalog_root);
            removing_raw_bytes_match =
                build_job_pinned_v4_fixture(
                    removing_record, &expected_removing_bytes) &&
                read_file_bytes(operation_path, &actual_removing_bytes) &&
                actual_removing_bytes == expected_removing_bytes;
        }
        const bool exact_child_dead = child.get() != nullptr &&
            WaitForSingleObject(child.get(), 0) == WAIT_OBJECT_0;
        removing_exercised = queued &&
            removing_result.code == (retry_removing_after_epoch
                ? PersistentMountRemovalCode::Pending
                : PersistentMountRemovalCode::Removed) &&
            removing_result.phase == (retry_removing_after_epoch
                ? PersistentMountOperationPhase::Removing
                : PersistentMountOperationPhase::Removed) &&
            removing_result.stop_attempted &&
            removing_result.catalog_finalized != retry_removing_after_epoch &&
            removing_record_persisted && catalog_state_matches &&
            removing_raw_bytes_match && exact_child_dead;
        if (!removing_exercised) {
            std::printf("SHARE-113/111 detail: queued=%d code=%u phase=%u stop=%d record=%d catalog=%d raw=%d child_dead=%d error=%s\n",
                        queued ? 1 : 0,
                        static_cast<unsigned>(removing_result.code),
                        static_cast<unsigned>(removing_result.phase),
                        removing_result.stop_attempted ? 1 : 0,
                        removing_record_persisted ? 1 : 0,
                        catalog_state_matches ? 1 : 0,
                        removing_raw_bytes_match ? 1 : 0,
                        exact_child_dead ? 1 : 0,
                        removing_error.c_str());
        }
        check(retry_removing_after_epoch
                  ? "SHARE-113 第一 Host 对 Unknown owner fence 保留 Removing 与精确 .fpm"
                  : "SHARE-111 Host queue 驱动 non-shared NoOwner fence：Removed/.fpm finalizer",
              removing_exercised);
        check(retry_removing_after_epoch
                  ? "SHARE-113 Removing v4 原始 bytes 与 Unknown owner field 保持一致"
                  : "SHARE-111 NoOwner disposition 后 .fpm 已精确收口",
              removing_raw_bytes_match && catalog_state_matches);
    }

    if (stop_after_worker_identity) {
        check("SHARE-100 STOP drain 等待活动 launch 收口后再完成 Host stop",
              host->state() == LifecycleState::Draining &&
                  observed.phase == PersistentMountOperationPhase::Ready);
    }

    DWORD graceful_stop_error = ERROR_SUCCESS;
    bool graceful_worker_stop = false;
    if (real_worker && ready) {
        graceful_worker_stop = remove_after_ready
            ? (removing_exercised || host->stop_test_persistent_worker(
                  definition.mount_id, 15000, &graceful_stop_error))
            : host->stop_test_persistent_worker(
                  definition.mount_id, 15000, &graceful_stop_error);
    }
    if (real_worker) {
        check(remove_after_ready
                  ? "SHARE-110 ServiceHost 经 Removing coordinator 向真实 Worker 发 graceful STOP"
                  : "ServiceHost 经当前 READY control pipe 向真实 Worker 发 graceful STOP",
              remove_after_ready ? removing_exercised : graceful_worker_stop);
    }

    /* 只清退本测试启动的精确 child；不接触 SCM、固定 FastFS 或 helper。 */
    if (exit_event.get() != nullptr) SetEvent(exit_event.get());
    host->stop();
    host.reset(); /* 关闭 Host ownership；synthetic child 靠 event + pipe close 退出。 */
    DWORD child_wait = child.get() == nullptr ? WAIT_FAILED
        : WaitForSingleObject(child.get(), 5000);
    const bool forced_cleanup = child_wait != WAIT_OBJECT_0 &&
        child.get() != nullptr &&
        child_creation_time == observed.worker_creation_time;
    if (forced_cleanup) {
        TerminateProcess(child.get(), ERROR_CANCELLED);
        child_wait = WaitForSingleObject(child.get(), 5000);
    }
    const bool clean_exit = child_wait == WAIT_OBJECT_0 && !forced_cleanup &&
        (!real_worker || graceful_worker_stop);
    check(real_worker
              ? "真实 plyfs-worker.exe graceful STOP 后退出（没有强制清理）"
              : "synthetic Worker 按 test event/私有 pipe teardown 退出",
          clean_exit);

    bool removing_epoch_retry_passed = !retry_removing_after_epoch;
    if (retry_removing_after_epoch && clean_exit && removing_exercised) {
        PersistentMountCatalog first_host_catalog(catalog_root);
        PersistentMountOperationJournal first_host_journal(first_host_catalog);
        std::string retry_error;
        PersistentMountOperationRecord before_retry{};
        std::vector<PersistentMountDefinition> catalog_before_retry;
        const bool first_host_state_reopened =
            first_host_catalog.initialize(sid, &retry_error) &&
            first_host_journal.lookup(request_key, sid, &before_retry,
                &retry_error) == PersistentMountOperationJournalResult::Found &&
            before_retry.phase == PersistentMountOperationPhase::Removing &&
            before_retry.owner_disposition ==
                PersistentMountOwnerDisposition::Unknown &&
            before_retry.service_epoch == first_host_epoch &&
            before_retry.worker_pid == observed.worker_pid &&
            before_retry.worker_creation_time ==
                observed.worker_creation_time &&
            first_host_catalog.load_all(&catalog_before_retry, &retry_error) &&
            catalog_before_retry.size() == 1 &&
            fastfs_runtime_id_equal(&catalog_before_retry[0].mount_id,
                                    &definition.mount_id) &&
            catalog_before_retry[0].revision ==
                before_retry.target_definition.revision;
        check("SHARE-113 第一 Host 退出后重新打开 .fmo/.fpm：Removing、旧 PID/create-time 与 Unknown 均保留",
              first_host_state_reopened);

        const std::wstring retry_pipe =
            isolated_pipe_name(L"share113-removing-new-epoch");
        ServiceHost retry_host(retry_pipe);
        std::string retry_configure_error;
        const bool retry_configured =
            retry_host.configure_test_persistent_mount_catalog_broker_sid(
                sid, &retry_configure_error);
        const bool retry_started = retry_configured && retry_host.start();
        const bool new_epoch_started = retry_started &&
            retry_host.state() == LifecycleState::Running &&
            retry_host.service_epoch() != 0 &&
            retry_host.service_epoch() != first_host_epoch &&
            retry_host.persistent_mount_count() == 1;
        check("SHARE-113 第二隔离 Host 以新 epoch 重开同一 catalog/journal，并保留 Removing 恢复栅栏",
              new_epoch_started);

        PersistentMountRemovalResult retry_result{};
        std::string retry_remove_error;
        const bool retry_queued = new_epoch_started &&
            retry_host.run_test_persistent_mount_remove(
                request_key, sid, &retry_result, &retry_remove_error);
        PersistentMountOperationRecord after_retry{};
        PersistentMountCatalog retry_catalog(catalog_root);
        PersistentMountOperationJournal retry_journal(retry_catalog);
        std::vector<PersistentMountDefinition> catalog_after_retry;
        const bool retry_state_unchanged = retry_queued &&
            retry_catalog.initialize(sid, &retry_error) &&
            retry_journal.lookup(request_key, sid, &after_retry,
                &retry_error) == PersistentMountOperationJournalResult::Found &&
            after_retry.phase == PersistentMountOperationPhase::Removing &&
            after_retry.record_revision == before_retry.record_revision &&
            after_retry.service_epoch == before_retry.service_epoch &&
            after_retry.owner_disposition ==
                PersistentMountOwnerDisposition::Unknown &&
            after_retry.worker_pid == before_retry.worker_pid &&
            after_retry.worker_creation_time ==
                before_retry.worker_creation_time &&
            retry_catalog.load_all(&catalog_after_retry, &retry_error) &&
            catalog_after_retry.size() == 1 &&
            fastfs_runtime_id_equal(&catalog_after_retry[0].mount_id,
                                    &before_retry.target_definition.mount_id) &&
            catalog_after_retry[0].revision ==
                before_retry.target_definition.revision;
        const bool retried_fail_closed = retry_queued &&
            retry_result.code == PersistentMountRemovalCode::Pending &&
            retry_result.phase == PersistentMountOperationPhase::Removing &&
            !retry_result.stop_attempted && !retry_result.catalog_finalized &&
            WaitForSingleObject(child.get(), 0) == WAIT_OBJECT_0 &&
            retry_state_unchanged;
        if (!retried_fail_closed) {
            std::printf("SHARE-113 retry detail: started=%d epoch=%llu/%llu queued=%d code=%u phase=%u stop=%d finalized=%d unchanged=%d error=%s\n",
                        retry_started ? 1 : 0,
                        static_cast<unsigned long long>(first_host_epoch),
                        static_cast<unsigned long long>(retry_host.service_epoch()),
                        retry_queued ? 1 : 0,
                        static_cast<unsigned>(retry_result.code),
                        static_cast<unsigned>(retry_result.phase),
                        retry_result.stop_attempted ? 1 : 0,
                        retry_result.catalog_finalized ? 1 : 0,
                        retry_state_unchanged ? 1 : 0,
                        retry_remove_error.c_str());
        }
        check("SHARE-113 新 epoch 的 NotTracked Worker 保持 Unknown：不猜 ExactDead/不 STOP/不完成 Removing",
              retried_fail_closed);
        retry_host.stop();
        removing_epoch_retry_passed = first_host_state_reopened &&
            new_epoch_started && retried_fail_closed;
    }

    std::printf("Accepted launch E2E result: kind=%ls root=%ls phase=%u pid=%lu\n",
                real_worker ? (gated_launch ? L"real-gated-projfs"
                                             : L"real-projfs")
                            : L"synthetic",
                root.c_str(), static_cast<unsigned>(observed.phase),
                static_cast<unsigned long>(observed.worker_pid));
    return g_failed == 0 && removing_epoch_retry_passed;
}

fastfs_request_key temporary_launch_test_key()
{
    fastfs_request_key key{};
    key.struct_size = sizeof(key);
    key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    key.client_id = test_id(0xc1);
    key.request_id = test_id(0xd1);
    return key;
}

int temporary_launch_host_child(int argc, wchar_t **argv)
{
    if (argc != 6) return 2;
    const std::wstring root = argv[2], pipe = argv[3];
    std::vector<uint8_t> sid;
    std::string error;
    if (!current_user_sid(&sid) || !configure_test_program_data_root(root, &error)) return 3;
    ServiceHost host(pipe);
    const auto image = sibling_worker_executable(L"plyfs-worker.exe");
    if (!host.configure_test_persistent_mount_catalog_broker_sid(sid, &error) ||
        !host.configure_test_persistent_worker_supervisor(&error, {}, image, root + L"\\runtime") ||
        !host.configure_test_temporary_launch_barrier(argv[4], argv[5], &error)) return 4;
    PersistentMountCatalog catalog(root + L"\\PlyFS\\service\\mount-catalog");
    if (!catalog.initialize(sid, &error)) return 5;
    PersistentMountOperationJournal journal(catalog);
    PersistentMountDefinition definition;
    definition.mount_id = test_id(0xb1);
    definition.frontend = FASTFS_FRONTEND_PROJFS;
    definition.lifetime = MountLifetime::Temporary;
    definition.maximum_recovery_attempts = 1;
    if (!wide_to_utf8(root + L"\\source", &definition.source) ||
        !wide_to_utf8(root + L"\\mount", &definition.mount_point)) return 6;
    PersistentMountOperationRecord accepted;
    if (journal.accept(host.service_epoch(), temporary_launch_test_key(), sid,
            definition, 0, &accepted, &error) != PersistentMountOperationJournalResult::Created ||
        !host.start()) return 7;
    // 父测试只在 barrier 后终止此精确进程；失败路径最多等待 30 秒。
    ScopedHandle release(OpenEventW(SYNCHRONIZE, FALSE, argv[5]));
    if (!release.get()) return 8;
    WaitForSingleObject(release.get(), 30000);
    host.request_stop();
    host.stop();
    return 0;
}

bool run_temporary_launch_crash(bool retain_query_witness, bool exercise_faults = false)
{
    const unsigned failures_before = g_failed;
    const auto root = test_program_data_root();
    std::string root_text;
    if (wide_to_utf8(root, &root_text)) std::printf("SHARE150_RUN_ROOT=%s\n", root_text.c_str());
    const auto service_root = root + L"\\PlyFS\\service";
    const auto catalog_root = service_root + L"\\mount-catalog";
    const auto pipe = isolated_pipe_name(L"share150-launch-crash");
    const auto event_suffix = std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(GetTickCount64());
    const auto ready_name = L"Local\\FastFS.Test.SHARE150.Ready." + event_suffix;
    const auto release_name = L"Local\\FastFS.Test.SHARE150.Release." + event_suffix;
    ScopedHandle ready(CreateEventW(nullptr, TRUE, FALSE, ready_name.c_str()));
    ScopedHandle release(CreateEventW(nullptr, TRUE, FALSE, release_name.c_str()));
    std::vector<uint8_t> sid;
    std::string error;
    const bool fixture = ready.get() && release.get() && current_user_sid(&sid) &&
        make_directory(root) && make_directory(root + L"\\FastFS") &&
        make_directory(service_root) && set_service_parent_acl(service_root, sid) &&
        make_directory(root + L"\\source") && make_readonly_carrier(root + L"\\mount") &&
        make_directory(root + L"\\runtime");
    check("SHARE-150 准确崩溃点使用独立根、当前 SID 和唯一 pipe/event", fixture);
    if (!fixture) return false;
    const auto exe = current_test_executable();
    std::wstring command = quote_argument(exe) + L" --temporary-launch-host-child " +
        quote_argument(root) + L" " + quote_argument(pipe) + L" " + quote_argument(ready_name) +
        L" " + quote_argument(release_name);
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION info{};
    const bool spawned = CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, FALSE,
        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &info) != FALSE;
    ScopedHandle launcher(info.hProcess), thread(info.hThread);
    struct CrashCleanup final {
        HANDLE process;
        ~CrashCleanup() {
            if (process && WaitForSingleObject(process, 0) == WAIT_TIMEOUT) {
                TerminateProcess(process, ERROR_CANCELLED);
                WaitForSingleObject(process, 10000);
            }
        }
    } crash_cleanup{launcher.get()};
    check("SHARE-150 独立 Host process 到达创建后、身份落盘前 barrier", spawned &&
        WaitForSingleObject(ready.get(), 15000) == WAIT_OBJECT_0);
    if (g_failed != failures_before) return false;
    PersistentMountCatalog catalog(catalog_root);
    const bool initialized = catalog.initialize(sid, &error);
    PersistentMountOperationJournal journal(catalog);
    PersistentMountOperationRecord armed;
    const auto key = temporary_launch_test_key();
    std::vector<PersistentMountDefinition> definitions;
    const bool observed = initialized && journal.lookup(key, sid, &armed, &error) ==
        PersistentMountOperationJournalResult::Found &&
        armed.phase == PersistentMountOperationPhase::LaunchArmed && !armed.worker_pid &&
        !armed.worker_creation_time && !armed.committed_catalog_revision &&
        armed.launch_protocol == PersistentMountLaunchProtocol::TemporaryJobScopedV1 &&
        armed.launcher_pid == info.dwProcessId && armed.launcher_creation_time &&
        catalog.load_all(&definitions, &error) && definitions.empty();
    check("SHARE-150 v8 先保存真实 launcher 身份，未伪造 Worker PID/catalog", observed);
    if (!observed) return false;
    const std::wstring control(armed.worker_control_pipe.begin(), armed.worker_control_pipe.end());
    const auto job_name = L"Global\\FastFS.ServiceWorker.TemporaryJob." + control.substr(control.size() - 32);
    ScopedHandle job(OpenJobObjectW(JOB_OBJECT_QUERY | JOB_OBJECT_TERMINATE | READ_CONTROL | WRITE_DAC,
                                   FALSE, job_name.c_str()));
    JOBOBJECT_BASIC_PROCESS_ID_LIST members{};
    const bool member_found = job.get() && QueryInformationJobObject(job.get(),
        JobObjectBasicProcessIdList, &members, sizeof(members), nullptr) &&
        members.NumberOfAssignedProcesses == 1 && members.NumberOfProcessIdsInList == 1;
    ScopedHandle child(member_found ? OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
        FALSE, static_cast<DWORD>(members.ProcessIdList[0])) : nullptr);
    check("SHARE-150 已创建真实 Worker 原子成为 Job 唯一成员，尚未运行", member_found &&
        child.get() && process_matches_image(child.get(), sibling_worker_executable(L"plyfs-worker.exe")) &&
        WaitForSingleObject(child.get(), 0) == WAIT_TIMEOUT &&
        GetFileAttributesW((root + L"\\runtime\\mounts").c_str()) == INVALID_FILE_ATTRIBUTES);
    ServiceWorkerSupervisor supervisor;
    TemporaryLaunchQuiescenceProof proof;
    const bool supervisor_ready = supervisor.initialize_for_test(sid);
    check("SHARE-150 原启动者存活时不得生成无 PID 终态证明", supervisor_ready &&
        !supervisor.prove_temporary_launch_quiescent(control, armed.launcher_pid,
            armed.launcher_creation_time, nullptr, &proof));
    if (g_failed != failures_before) return false;
    if (!retain_query_witness) job.reset();
    const bool crashed = TerminateProcess(launcher.get(), ERROR_CANCELLED) &&
        WaitForSingleObject(launcher.get(), 10000) == WAIT_OBJECT_0;
    check("SHARE-150 仅终止隔离 Host 原始进程 HANDLE，不触碰 SCM", crashed);
    if (retain_query_witness) {
        // 此测试持有的第三方 query/terminate HANDLE 会推迟 last-close；不能隐瞒这个边界。
        check("SHARE-150 第三方 Job HANDLE 存续时不谎报 quiescent", crashed &&
            WaitForSingleObject(child.get(), 0) == WAIT_TIMEOUT &&
            !supervisor.prove_temporary_launch_quiescent(control, armed.launcher_pid,
                armed.launcher_creation_time, nullptr, &proof));
        check("SHARE-150 测试显式终止精确 Job 并等待真实 Worker 退出", job.get() &&
            TerminateJobObject(job.get(), ERROR_CANCELLED) &&
            WaitForSingleObject(child.get(), 10000) == WAIT_OBJECT_0);
    } else {
        check("SHARE-150 Service-only last-close Job 在真实 Host 崩溃后终止原 Worker", crashed &&
            WaitForSingleObject(child.get(), 10000) == WAIT_OBJECT_0);
    }
    const bool proved = supervisor.prove_temporary_launch_quiescent(control, armed.launcher_pid,
        armed.launcher_creation_time, nullptr, &proof);
    check("SHARE-150 Job 缺席保持未知，成功查询零成员才证明 quiescent",
        proved == retain_query_witness && (!proved || proof.matches(
            armed.worker_control_pipe, armed.launcher_pid, armed.launcher_creation_time)));
    check("SHARE-150 错误 launcher 创建时间不可产生证明", !supervisor.prove_temporary_launch_quiescent(
        control, armed.launcher_pid, armed.launcher_creation_time + 1));
    if (retain_query_witness) {
        PACL original = nullptr, broadened = nullptr;
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        const bool read_security = GetSecurityInfo(job.get(), SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION, nullptr, nullptr, &original, nullptr, &descriptor) == ERROR_SUCCESS;
        std::vector<uint8_t> world(SECURITY_MAX_SID_SIZE);
        DWORD size = static_cast<DWORD>(world.size());
        const bool world_ready = CreateWellKnownSid(WinWorldSid, nullptr, world.data(), &size);
        EXPLICIT_ACCESSW entry{};
        entry.grfAccessPermissions = JOB_OBJECT_QUERY;
        entry.grfAccessMode = GRANT_ACCESS;
        entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entry.Trustee.ptstrName = reinterpret_cast<LPWSTR>(world.data());
        const bool changed = read_security && world_ready &&
            SetEntriesInAclW(1, &entry, original, &broadened) == ERROR_SUCCESS &&
            SetSecurityInfo(job.get(), SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                nullptr, nullptr, broadened, nullptr) == ERROR_SUCCESS;
        check("SHARE-150 Job DACL 被扩大时不能借空成员发布终态", changed &&
            !supervisor.prove_temporary_launch_quiescent(control, armed.launcher_pid, armed.launcher_creation_time));
        const bool restored = read_security && SetSecurityInfo(job.get(), SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr, nullptr, original, nullptr) == ERROR_SUCCESS;
        if (broadened) LocalFree(broadened);
        if (descriptor) LocalFree(descriptor);
        check("SHARE-150 原受保护 Job DACL 恢复后才允许正向证明", restored &&
            supervisor.prove_temporary_launch_quiescent(control, armed.launcher_pid,
                armed.launcher_creation_time, nullptr, &proof));
    }
    if (g_failed != failures_before) return false;
    check("SHARE-150 新 Host 使用独立根恢复且不重建临时 Worker", configure_test_program_data_root(root, &error));
    ServiceHost host(pipe);
    const bool restarted = host.configure_test_persistent_mount_catalog_broker_sid(sid, &error) &&
        host.configure_test_persistent_worker_supervisor(&error, {},
            sibling_worker_executable(L"plyfs-worker.exe"), root + L"\\runtime") && host.start();
    check("SHARE-150 新 epoch 启动不重投无 PID 临时请求", restarted &&
        host.service_epoch() != armed.service_epoch && host.persistent_mount_count() == 0);
    if (retain_query_witness && restarted) {
        PersistentMountOperationRecoveryEvidence evidence;
        evidence.current_service_epoch = host.service_epoch();
        evidence.worker = PersistentMountOperationWorkerObservation::None;
        evidence.observed_worker_id = armed.worker_id;
        evidence.worker_registration_cleared = true;
        evidence.registration_epoch = host.service_epoch();
        PersistentMountOperationRecord rejected;
        const auto attempt = [&](uint64_t revision, const auto &candidate,
                                 const auto &os_proof) {
            return journal.complete_quiescent_temporary_launch(host.service_epoch(), key, sid,
                revision, candidate, os_proof, &rejected, &error);
        };
        check("SHARE-150 stale CAS 不允许发布无 PID 终态", attempt(
            armed.record_revision + 1, evidence, proof) == PersistentMountOperationJournalResult::Busy);
        auto wrong = evidence;
        wrong.worker_registration_cleared = false;
        check("SHARE-150 缺少当前 registration 缺席证明保持 Pending", attempt(
            armed.record_revision, wrong, proof) == PersistentMountOperationJournalResult::Busy);
        wrong = evidence; wrong.observed_worker_id.bytes[0] ^= 1;
        check("SHARE-150 不同 Worker ID 不能借用 launch proof", attempt(
            armed.record_revision, wrong, proof) == PersistentMountOperationJournalResult::Busy);
        TemporaryLaunchQuiescenceProof empty;
        check("SHARE-150 默认空 OS proof 不能成为权限", attempt(
            armed.record_revision, evidence, empty) == PersistentMountOperationJournalResult::Busy);
        std::vector<uint8_t> foreign_sid(SECURITY_MAX_SID_SIZE);
        DWORD foreign_size = static_cast<DWORD>(foreign_sid.size());
        const bool foreign_ready = CreateWellKnownSid(WinWorldSid, nullptr, foreign_sid.data(), &foreign_size);
        foreign_sid.resize(foreign_size);
        check("SHARE-150 外来 subject SID 不得修改原 operation", foreign_ready &&
            journal.complete_quiescent_temporary_launch(host.service_epoch(), key, foreign_sid,
                armed.record_revision, evidence, proof, &rejected, &error) ==
                    PersistentMountOperationJournalResult::NotFound);
        check("SHARE-150 当前原 epoch 不能走过期 launch 收口", journal.complete_quiescent_temporary_launch(
            armed.service_epoch, key, sid, armed.record_revision, evidence, proof, &rejected, &error) ==
                PersistentMountOperationJournalResult::Busy);
        if (exercise_faults) {
            struct Fault final {
                PersistentMountOperationJournalWritePoint point;
                bool armed = true;
            } fault{PersistentMountOperationJournalWritePoint::AfterFlushBeforeReplace};
            const auto inject = [](void *context, PersistentMountOperationJournalWritePoint point) noexcept {
                auto *value = static_cast<Fault *>(context);
                if (!value->armed || value->point != point) return false;
                value->armed = false;
                return true;
            };
            PersistentMountOperationJournal fault_journal(catalog, inject, &fault);
            const auto complete = [&] {
                return fault_journal.complete_quiescent_temporary_launch(host.service_epoch(), key, sid,
                    armed.record_revision, evidence, proof, &rejected, &error);
            };
            PersistentMountOperationRecord retained;
            check("SHARE-150 replace 前故障不提前发布 Removed", complete() ==
                PersistentMountOperationJournalResult::Io &&
                journal.lookup(key, sid, &retained, &error) == PersistentMountOperationJournalResult::Found &&
                retained.phase == PersistentMountOperationPhase::LaunchArmed &&
                retained.record_revision == armed.record_revision);
            fault.point = PersistentMountOperationJournalWritePoint::AfterReplaceBeforeVerify;
            fault.armed = true;
            check("SHARE-150 replace 后丢回复必须按真实 v8 终态重读", complete() ==
                PersistentMountOperationJournalResult::Io &&
                journal.lookup(key, sid, &retained, &error) == PersistentMountOperationJournalResult::Found &&
                retained.phase == PersistentMountOperationPhase::Removed &&
                retained.record_revision == armed.record_revision + 1 && !retained.worker_pid &&
                !retained.worker_creation_time && !retained.committed_catalog_revision);
        }
    }
    fastfs::manager::ManagerRegistrationLease manager;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    const bool registered = restarted && fastfs::manager::register_manager_with_service(
        pipe, test_id(0xe1), 3000, &manager, &status, &error);
    fastfs_service_persistent_mount_operation_reply reply;
    check("SHARE-150 认证 STATUS 精确区分 Job 未知与已证明过期", registered &&
        fastfs::manager::query_persistent_mount_operation_status_with_service(
            pipe, manager, key, 3000, &reply, &status, &error) && status == FASTFS_STATUS_OK &&
        reply.operation_state == (exercise_faults ? FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED :
            retain_query_witness ? FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_FAILED
            : FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_RECOVERY_PENDING));
    const bool remove_call = registered && fastfs::manager::remove_persistent_mount_operation_with_service(
        pipe, manager, key, 3000, &reply, &status, &error);
    PersistentMountOperationRecord after;
    const bool reloaded = journal.lookup(key, sid, &after, &error) == PersistentMountOperationJournalResult::Found;
    if (retain_query_witness && (!remove_call || status != FASTFS_STATUS_OK ||
        after.phase != PersistentMountOperationPhase::Removed)) {
        std::printf("SHARE150 REMOVE call=%u status=%u phase=%u revision=%llu detail=%s\n",
            remove_call ? 1 : 0, static_cast<unsigned>(status), static_cast<unsigned>(after.phase),
            static_cast<unsigned long long>(after.record_revision), error.c_str());
        PersistentMountRemovalResult diagnostic;
        std::string diagnostic_error;
        host.run_test_persistent_mount_remove(key, sid, &diagnostic, &diagnostic_error);
        std::printf("SHARE150 HOST code=%u detail=%s\n", static_cast<unsigned>(diagnostic.code), diagnostic_error.c_str());
    }
    check("SHARE-150 仅零成员正向证明可发布无 PID Removed；未知保持原 receipt", reloaded &&
        (retain_query_witness ? remove_call && status == FASTFS_STATUS_OK &&
            after.phase == PersistentMountOperationPhase::Removed &&
            after.record_revision == armed.record_revision + 1 :
            after.phase == armed.phase && after.record_revision == armed.record_revision) &&
        !after.worker_pid && !after.worker_creation_time && !after.committed_catalog_revision &&
        after.launcher_pid == armed.launcher_pid &&
        catalog.load_all(&definitions, &error) && definitions.empty());
    if (retain_query_witness) {
        check("SHARE-150 认证 REMOVE replay 幂等、终态保留真实无 PID 身份", remove_call &&
            fastfs::manager::remove_persistent_mount_operation_with_service(
                pipe, manager, key, 3000, &reply, &status, &error) && status == FASTFS_STATUS_OK &&
            reply.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED &&
            reply.journal_revision == after.record_revision);
        check("SHARE-150 后来出现 exact target 也不能由无 PID tombstone 删除", catalog.save(
            armed.target_definition, &error) &&
            journal.finalize_removed_mount(key, sid, after.record_revision, &error) == FASTFS_STATUS_BUSY &&
            catalog.load_all(&definitions, &error) && definitions.size() == 1);
        // 只清理本测试明确创建的 catalog fixture；不涉及挂载、文件内容或生产 Store。
        check("SHARE-150 撤回本测试 target 后 finalizer 才恢复 absent 幂等", catalog.remove(
            armed.target_definition.mount_id, armed.target_definition.revision, &error) == FASTFS_STATUS_OK &&
            journal.finalize_removed_mount(key, sid, after.record_revision, &error) == FASTFS_STATUS_OK);
    }
    host.request_stop();
    host.stop();
    ServiceHost third(pipe);
    const bool third_started = third.configure_test_persistent_mount_catalog_broker_sid(sid, &error) &&
        third.configure_test_persistent_worker_supervisor(&error, {},
            sibling_worker_executable(L"plyfs-worker.exe"), root + L"\\runtime") && third.start();
    PersistentMountOperationRecord third_record;
    check("SHARE-150 再重启保持 v8 receipt 与阶段，不创建 Worker 或 .fpm", third_started &&
        third.service_epoch() != host.service_epoch() && third.persistent_mount_count() == 0 &&
        journal.lookup(key, sid, &third_record, &error) == PersistentMountOperationJournalResult::Found &&
        third_record.phase == after.phase && third_record.record_revision == after.record_revision &&
        third_record.launcher_pid == after.launcher_pid && !third_record.worker_pid &&
        catalog.load_all(&definitions, &error) && definitions.empty());
    third.request_stop();
    third.stop();
    std::printf("SHARE150 witness=%u %u PASS / %u FAIL\n", retain_query_witness ? 1 : 0, g_passed, g_failed);
    return g_failed == failures_before;
}

} // namespace

int wmain(int argc, wchar_t **argv)
{
    if (argc > 1 && std::wcscmp(argv[1], L"--temporary-launch-host-child") == 0)
        return temporary_launch_host_child(argc, argv);
    if (argc > 1 && std::wcscmp(argv[1], L"--share150-temporary-launch-crash") == 0)
        return run_temporary_launch_crash(false) && run_temporary_launch_crash(true) &&
            run_temporary_launch_crash(true, true) ? 0 : 1;
    bool synthetic_suite = false;
    bool needs_provider = argc == 1;
    for (int index = 1; index < argc; ++index) {
        const std::wstring arg = argv[index];
        if (arg == L"--synthetic-suite") synthetic_suite = true;
        if (arg == L"--share113-removing-epoch" ||
            arg == L"--share146-temporary-real-death" ||
            arg == L"--share148-temporary-real-service-disconnect" ||
            arg == L"--share115-gated-real" ||
            arg == L"--share118-gated-real-pre-ready" ||
            arg == L"--share119-gated-real-open" ||
            arg == L"--share120-gated-real-mature" ||
            arg == L"--share121-gated-real-catalog-committed" ||
            arg == L"--share122-gated-real-initial-ready-disconnect" ||
            arg == L"--share132-real-new-pid-retry") needs_provider = true;
    }
    if (needs_provider && !provider_test_identity_available()) {
        std::puts("SKIP: strict readonly real-provider recovery requires elevated isolated test token; ordinary reader must not get provider write rights");
        return 77;
    }
    if (synthetic_suite) {
        const bool ok =
            run_recovery_e2e(PersistentMountOperationPhase::Ready) &&
            run_recovery_e2e(PersistentMountOperationPhase::WorkerIdentified) &&
            run_recovery_e2e(PersistentMountOperationPhase::CatalogCommitted) &&
            run_recovery_e2e(PersistentMountOperationPhase::WorkerIdentified, true) &&
            run_recovery_e2e(PersistentMountOperationPhase::WorkerIdentified, false, true) &&
            run_recovery_e2e(PersistentMountOperationPhase::LaunchArmed) &&
            run_recovery_e2e(PersistentMountOperationPhase::WorkerIdentified, false, false, true) &&
            run_accepted_launch_e2e(false) &&
            run_accepted_launch_e2e(false, true) &&
            run_accepted_launch_e2e(false, false, false, false, true) &&
            run_accepted_launch_e2e(false, false, false, false, false, false, false,
                                    false, false, false, true) &&
            run_gated_cross_epoch_recovery_e2e();
        return ok ? 0 : 1;
    }
    for (int index = 1; index < argc; ++index) {
        if (std::wcscmp(argv[index], L"--failed-temporary-launch") == 0)
            return run_accepted_launch_e2e(true, false, false, false, false, false,
                false, false, false, false, false, false, true, false, false, true) ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share149-temporary-real-precommit") == 0)
            return run_accepted_launch_e2e(true, false, false, false, false, false,
                false, false, false, false, false, false, true, false, true) ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share148-temporary-real-service-disconnect") == 0)
            return run_accepted_launch_e2e(true, false, false, false, false, false,
                false, false, false, false, true, false, true, true) ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share146-temporary-death") == 0)
            return run_accepted_launch_e2e(false, false, false, false, false, false,
                false, false, false, false, true, false, true) ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share146-temporary-real-death") == 0)
            return run_accepted_launch_e2e(true, false, false, false, false, false,
                false, false, false, false, true, false, true) ? 0 : 1;
        if (std::wcscmp(argv[index], L"--host-recovery-child") == 0)
            return child_mode(argc, argv);
        if (std::wcscmp(argv[index], L"--share113-removing-epoch") == 0)
            return run_accepted_launch_e2e(true, false, true, true) ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share115-gated-real") == 0)
            return run_accepted_launch_e2e(true, false, false, false, true)
                ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share118-gated-real-pre-ready") == 0)
            return run_accepted_launch_e2e(true, false, false, false, true, true)
                ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share119-gated-real-open") == 0)
            return run_accepted_launch_e2e(true, false, false, false, true,
                                           false, true) ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share120-gated-real-mature") == 0)
            return run_accepted_launch_e2e(true, false, false, false, true,
                                           false, false, true) ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share121-gated-real-catalog-committed") == 0)
            return run_accepted_launch_e2e(true, false, false, false, true,
                                           false, false, false, true) ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share122-gated-real-initial-ready-disconnect") == 0)
            return run_accepted_launch_e2e(true, false, false, false, true,
                                           false, false, false, false, true)
                ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share123-synthetic-new-pid-retry") == 0)
            return run_accepted_launch_e2e(false, false, false, false, false,
                                           false, false, false, false, false,
                                           true) ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share132-real-new-pid-retry") == 0)
            return run_accepted_launch_e2e(true, false, false, false, false,
                                           false, false, false, false, false,
                                           true) ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share133-synthetic-catalog-committed-retry") == 0)
            return run_accepted_launch_e2e(false, false, false, false, false,
                                           false, false, false, false, false,
                                           false, true) ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share156-shared-owner-recovery") == 0)
            return run_shared_owner_pin_cross_epoch_recovery_e2e() ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share158-shared-owner-pin-remove") == 0)
            return run_shared_owner_pin_cross_epoch_recovery_e2e(true) ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share159-shared-owner-pin-retry") == 0)
            return run_shared_owner_pin_cross_epoch_recovery_e2e(true, true)
                ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share160-shared-owner-pin-cross-epoch-remove") == 0)
            return run_shared_owner_pin_cross_epoch_recovery_e2e(true, true, true)
                ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share125-worker-identified-committed") == 0)
            return run_recovery_e2e(
                PersistentMountOperationPhase::WorkerIdentified,
                false, false, false, true) ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share125-launch-armed-committed") == 0)
            return run_recovery_e2e(
                PersistentMountOperationPhase::LaunchArmed,
                false, false, false, true) ? 0 : 1;
        if (std::wcscmp(argv[index], L"--share116-gated-cross-epoch") == 0)
            return run_gated_cross_epoch_recovery_e2e() ? 0 : 1;
    }
    const bool recovery_ready_passed =
        run_recovery_e2e(PersistentMountOperationPhase::Ready);
    const bool recovery_worker_identified_passed = recovery_ready_passed &&
        run_recovery_e2e(PersistentMountOperationPhase::WorkerIdentified);
    const bool recovery_catalog_commit_passed =
        recovery_worker_identified_passed &&
        run_recovery_e2e(PersistentMountOperationPhase::CatalogCommitted);
    const bool recovery_bad_worker_time_passed = recovery_catalog_commit_passed &&
        run_recovery_e2e(PersistentMountOperationPhase::WorkerIdentified, true);
    const bool recovery_catalog_conflict_passed = recovery_bad_worker_time_passed &&
        run_recovery_e2e(PersistentMountOperationPhase::WorkerIdentified, false, true);
    const bool recovery_launch_armed_rejected_passed =
        recovery_catalog_conflict_passed &&
        run_recovery_e2e(PersistentMountOperationPhase::LaunchArmed);
    const bool recovery_gated_protocol_rejected_passed =
        recovery_launch_armed_rejected_passed &&
        run_recovery_e2e(PersistentMountOperationPhase::WorkerIdentified,
                         false, false, true);
    const bool accepted_synthetic_passed =
        recovery_gated_protocol_rejected_passed &&
        run_accepted_launch_e2e(false);
    const bool accepted_real_passed = accepted_synthetic_passed &&
        run_accepted_launch_e2e(true);
    const bool accepted_real_gated_passed = accepted_real_passed &&
        run_accepted_launch_e2e(true, false, false, false, true);
    const bool accepted_real_gated_pre_ready_passed =
        accepted_real_gated_passed &&
        run_accepted_launch_e2e(true, false, false, false, true, true);
    const bool accepted_real_gated_open_passed =
        accepted_real_gated_pre_ready_passed &&
        run_accepted_launch_e2e(true, false, false, false, true, false, true);
    const bool accepted_real_gated_mature_passed =
        accepted_real_gated_open_passed &&
        run_accepted_launch_e2e(true, false, false, false, true, false, false,
                                true);
    const bool accepted_real_gated_committed_passed =
        accepted_real_gated_mature_passed &&
        run_accepted_launch_e2e(true, false, false, false, true, false, false,
                                false, true);
    const bool accepted_real_gated_partial_initial_passed =
        accepted_real_gated_committed_passed &&
        run_accepted_launch_e2e(true, false, false, false, true, false, false,
                                false, false, true);
    const bool accepted_synthetic_retry_passed =
        accepted_real_gated_partial_initial_passed &&
        run_accepted_launch_e2e(false, false, false, false, false, false, false,
                                false, false, false, true);
    const bool accepted_real_retry_passed =
        accepted_synthetic_retry_passed &&
        run_accepted_launch_e2e(true, false, false, false, false, false, false,
                                false, false, false, true);
    const bool accepted_stop_race_passed = accepted_synthetic_retry_passed &&
        run_accepted_launch_e2e(false, true);
    const bool accepted_gated_initial_passed = accepted_stop_race_passed &&
        run_accepted_launch_e2e(false, false, false, false, true);
    const bool accepted_removing_passed = accepted_stop_race_passed &&
        run_accepted_launch_e2e(true, false, true);
    const bool accepted_removing_cross_epoch_passed =
        accepted_removing_passed &&
        run_accepted_launch_e2e(true, false, true, true);
    const bool gated_cross_epoch_recovery_passed =
        accepted_removing_cross_epoch_passed &&
        run_gated_cross_epoch_recovery_e2e();
    const bool passed = recovery_ready_passed &&
        recovery_worker_identified_passed && recovery_catalog_commit_passed &&
        recovery_bad_worker_time_passed && recovery_catalog_conflict_passed &&
        recovery_launch_armed_rejected_passed &&
        recovery_gated_protocol_rejected_passed && accepted_synthetic_passed &&
        accepted_real_passed && accepted_real_gated_passed &&
        accepted_real_gated_pre_ready_passed &&
        accepted_real_gated_open_passed &&
        accepted_real_gated_mature_passed &&
        accepted_real_gated_committed_passed &&
        accepted_real_gated_partial_initial_passed &&
        accepted_synthetic_retry_passed && accepted_real_retry_passed &&
        accepted_stop_race_passed && accepted_gated_initial_passed &&
        accepted_removing_passed &&
        accepted_removing_cross_epoch_passed &&
        gated_cross_epoch_recovery_passed;
    return passed ? 0 : 1;
}
