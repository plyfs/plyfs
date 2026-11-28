#include "service_worker_supervisor.h"

#include "service_pipe_security.h"

#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <cwchar>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>

namespace fastfs::service {
namespace {

constexpr wchar_t k_pipe_prefix[] = L"\\\\.\\pipe\\fastfs-mount-";
constexpr DWORD k_pipe_timeout_max_ms = 30000;
constexpr DWORD k_process_termination_wait_ms = 5000;
constexpr DWORD k_worker_frame_max_bytes =
    static_cast<DWORD>(FASTFS_IPC_MAX_PAYLOAD_DEFAULT);
static_assert(std::is_nothrow_move_assignable<PeerIdentity>::value,
              "quarantined Worker identity must move without throwing");

#if defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
bool g_fail_termination_for_test = false;
DWORD g_termination_wait_ms_for_test = k_process_termination_wait_ms;
#endif

class ScopedHandle final {
public:
    ScopedHandle() = default;
    explicit ScopedHandle(HANDLE value) : value_(value) {}
    ~ScopedHandle() { reset(); }
    ScopedHandle(const ScopedHandle &) = delete;
    ScopedHandle &operator=(const ScopedHandle &) = delete;
    HANDLE get() const noexcept { return value_; }
    HANDLE release() noexcept
    {
        HANDLE value = value_;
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

struct PipeSecurity final {
    SECURITY_ATTRIBUTES attributes{};
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PACL dacl = nullptr;

    ~PipeSecurity()
    {
        if (dacl != nullptr) LocalFree(dacl);
        if (descriptor != nullptr) LocalFree(descriptor);
    }
};

bool set_error(DWORD value, DWORD *out)
{
    if (out != nullptr) *out = value;
    SetLastError(value);
    return false;
}

DWORD remaining_timeout_ms(ULONGLONG deadline) noexcept
{
    const ULONGLONG now = GetTickCount64();
    if (now >= deadline) return 0;
    return static_cast<DWORD>(std::min<ULONGLONG>(
        deadline - now, static_cast<ULONGLONG>(MAXDWORD)));
}

bool finish_cancelled_pipe_io(HANDLE pipe,
                              OVERLAPPED *overlapped,
                              DWORD failure,
                              DWORD *error)
{
    CancelIoEx(pipe, overlapped);
    DWORD ignored = 0;
    GetOverlappedResult(pipe, overlapped, &ignored, TRUE);
    return set_error(failure == ERROR_SUCCESS ? ERROR_OPERATION_ABORTED
                                               : failure,
                     error);
}

bool transfer_pipe_exact(HANDLE pipe,
                         HANDLE process,
                         HANDLE stop_event,
                         ULONGLONG deadline,
                         void *buffer,
                         size_t size,
                         bool write,
                         DWORD *error)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE || process == nullptr ||
        process == INVALID_HANDLE_VALUE || (buffer == nullptr && size != 0)) {
        return set_error(ERROR_INVALID_PARAMETER, error);
    }
    auto *bytes = static_cast<uint8_t *>(buffer);
    size_t offset = 0;
    while (offset < size) {
        ScopedHandle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (event.get() == nullptr) return set_error(GetLastError(), error);
        OVERLAPPED overlapped{};
        overlapped.hEvent = event.get();
        const DWORD requested = static_cast<DWORD>(std::min<size_t>(
            size - offset, static_cast<size_t>(MAXDWORD)));
        DWORD transferred = 0;
        const BOOL started = write
            ? WriteFile(pipe, bytes + offset, requested, nullptr, &overlapped)
            : ReadFile(pipe, bytes + offset, requested, nullptr, &overlapped);
        const DWORD start_error = started != FALSE ? ERROR_SUCCESS
                                                   : GetLastError();
        if (started == FALSE && start_error != ERROR_IO_PENDING) {
            return set_error(start_error, error);
        }

        bool completed = false;
        if (started != FALSE) {
            completed = GetOverlappedResult(pipe, &overlapped, &transferred,
                                            FALSE) != FALSE;
        } else {
            std::array<HANDLE, 3> waits{};
            DWORD count = 0;
            /* I/O completion wins simultaneous stop/process signals. */
            waits[count++] = event.get();
            waits[count++] = process;
            if (stop_event != nullptr) waits[count++] = stop_event;
            const DWORD remaining = remaining_timeout_ms(deadline);
            if (remaining == 0) {
                return finish_cancelled_pipe_io(pipe, &overlapped,
                                                ERROR_TIMEOUT, error);
            }
            const DWORD wait_result = WaitForMultipleObjects(
                count, waits.data(), FALSE, remaining);
            if (wait_result == WAIT_OBJECT_0) {
                completed = GetOverlappedResult(
                    pipe, &overlapped, &transferred, FALSE) != FALSE;
            } else {
                DWORD failure = ERROR_SUCCESS;
                if (wait_result == WAIT_TIMEOUT) {
                    failure = ERROR_TIMEOUT;
                } else if (wait_result == WAIT_FAILED) {
                    failure = GetLastError();
                } else if (wait_result == WAIT_OBJECT_0 + 1) {
                    failure = ERROR_PROCESS_ABORTED;
                } else if (stop_event != nullptr &&
                           wait_result == WAIT_OBJECT_0 + 2) {
                    failure = ERROR_CANCELLED;
                } else {
                    failure = ERROR_INVALID_HANDLE;
                }
                return finish_cancelled_pipe_io(pipe, &overlapped, failure,
                                                error);
            }
        }
        if (!completed) return set_error(GetLastError(), error);
        if (transferred == 0) return set_error(ERROR_BROKEN_PIPE, error);
        offset += transferred;
    }
    if (error != nullptr) *error = ERROR_SUCCESS;
    return true;
}

bool read_worker_frame(HANDLE pipe,
                       HANDLE process,
                       HANDLE stop_event,
                       ULONGLONG deadline,
                       fastfs_ipc_frame_header *header,
                       std::vector<uint8_t> *payload,
                       DWORD *error)
{
    if (header == nullptr || payload == nullptr ||
        !transfer_pipe_exact(pipe, process, stop_event, deadline, header,
                             sizeof(*header), false, error)) {
        return false;
    }
    if (header->header_size != sizeof(*header) ||
        header->payload_size > k_worker_frame_max_bytes ||
        !fastfs_ipc_frame_is_valid(
            header, sizeof(*header) + header->payload_size,
            k_worker_frame_max_bytes)) {
        return set_error(ERROR_INVALID_DATA, error);
    }
    try {
        payload->assign(static_cast<size_t>(header->payload_size), 0);
    } catch (...) {
        return set_error(ERROR_NOT_ENOUGH_MEMORY, error);
    }
    if (!payload->empty() &&
        !transfer_pipe_exact(pipe, process, stop_event, deadline,
                             payload->data(), payload->size(), false, error)) {
        return false;
    }
    return true;
}

bool write_worker_frame(HANDLE pipe,
                        HANDLE process,
                        HANDLE stop_event,
                        ULONGLONG deadline,
                        uint32_t message_type,
                        uint32_t flags,
                        const fastfs_request_id &request_id,
                        const void *payload,
                        size_t payload_size,
                        DWORD *error)
{
    if (!fastfs_runtime_id_is_valid(&request_id) ||
        fastfs_runtime_id_is_zero(&request_id) ||
        payload_size > k_worker_frame_max_bytes ||
        (payload == nullptr && payload_size != 0)) {
        return set_error(ERROR_INVALID_PARAMETER, error);
    }
    fastfs_ipc_frame_header header;
    fastfs_ipc_frame_header_init(&header);
    header.message_type = message_type;
    header.flags = flags;
    header.payload_size = payload_size;
    header.request_id = request_id;
    if (!transfer_pipe_exact(pipe, process, stop_event, deadline, &header,
                             sizeof(header), true, error)) {
        return false;
    }
    return payload_size == 0 ||
           transfer_pipe_exact(pipe, process, stop_event, deadline,
                               const_cast<void *>(payload), payload_size, true,
                               error);
}

bool generate_runtime_id(fastfs_runtime_id *out, DWORD *error)
{
    if (out == nullptr) return set_error(ERROR_INVALID_PARAMETER, error);
    fastfs_runtime_id_init(out);
    if (BCryptGenRandom(nullptr, out->bytes,
                        static_cast<ULONG>(sizeof(out->bytes)),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return set_error(ERROR_GEN_FAILURE, error);
    }
    if (fastfs_runtime_id_is_zero(out))
        return set_error(ERROR_GEN_FAILURE, error);
    if (error != nullptr) *error = ERROR_SUCCESS;
    return true;
}

bool worker_status_matches_process(const fastfs_worker_status &status,
                                   const fastfs_worker_id &worker_id,
                                   DWORD process_id,
                                   uint64_t process_creation_time) noexcept
{
    return fastfs_worker_status_is_valid(&status) &&
           fastfs_runtime_id_equal(&status.worker_id, &worker_id) &&
           status.process_id == process_id &&
           status.process_creation_time == process_creation_time;
}

bool worker_status_descriptor_matches(
    const fastfs_worker_status &status,
    const fastfs_worker_descriptor_ref &expected_descriptor) noexcept
{
    const bool descriptor_expected =
        fastfs_worker_descriptor_ref_is_zero(&expected_descriptor) == 0;
    if (status.view_id_valid != (descriptor_expected ? 1u : 0u) ||
        status.generation_id_valid != status.view_id_valid) {
        return false;
    }
    if (!descriptor_expected) {
        return fastfs_runtime_id_is_zero(&status.view_id) &&
            fastfs_runtime_id_is_zero(&status.generation_id) &&
            fastfs_worker_descriptor_ref_is_zero(&status.descriptor);
    }
    return fastfs_worker_descriptor_ref_is_valid(&expected_descriptor) &&
        fastfs_runtime_id_equal(&status.view_id,
                                &expected_descriptor.view_id) &&
        fastfs_runtime_id_equal(&status.generation_id,
                                &expected_descriptor.generation_id) &&
        fastfs_worker_descriptor_ref_equal(&status.descriptor,
                                           &expected_descriptor);
}

bool sid_is_valid(const std::vector<uint8_t> &sid)
{
    return !sid.empty() && sid.size() <= SECURITY_MAX_SID_SIZE &&
           IsValidSid(const_cast<uint8_t *>(sid.data())) != FALSE &&
           GetLengthSid(const_cast<uint8_t *>(sid.data())) == sid.size();
}

bool peer_uses_local_service_account(const PeerIdentity &peer)
{
    if (!sid_is_valid(peer.user_sid)) return false;
    std::array<uint8_t, SECURITY_MAX_SID_SIZE> local_service_sid{};
    DWORD sid_size = static_cast<DWORD>(local_service_sid.size());
    return CreateWellKnownSid(WinLocalServiceSid, nullptr,
                              local_service_sid.data(), &sid_size) != FALSE &&
           EqualSid(const_cast<uint8_t *>(peer.user_sid.data()),
                    local_service_sid.data()) != FALSE;
}

bool token_contains_sid(HANDLE token, PSID expected_sid)
{
    if (token == nullptr || expected_sid == nullptr ||
        IsValidSid(expected_sid) == FALSE) return false;

    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    if (needed == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        return false;
    std::vector<uint8_t> token_user;
    try {
        token_user.resize(needed);
    } catch (...) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    if (GetTokenInformation(token, TokenUser, token_user.data(), needed,
                            &needed) == FALSE) return false;
    const auto *user = reinterpret_cast<const TOKEN_USER *>(token_user.data());
    if (EqualSid(user->User.Sid, expected_sid) != FALSE) return true;

    needed = 0;
    GetTokenInformation(token, TokenGroups, nullptr, 0, &needed);
    if (needed == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        return false;
    std::vector<uint8_t> token_groups;
    try {
        token_groups.resize(needed);
    } catch (...) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    if (GetTokenInformation(token, TokenGroups, token_groups.data(), needed,
                            &needed) == FALSE) return false;
    const auto *groups = reinterpret_cast<const TOKEN_GROUPS *>(
        token_groups.data());
    for (DWORD index = 0; index < groups->GroupCount; ++index) {
        const SID_AND_ATTRIBUTES &group = groups->Groups[index];
        if ((group.Attributes & SE_GROUP_ENABLED) != 0 &&
            (group.Attributes & SE_GROUP_USE_FOR_DENY_ONLY) == 0 &&
            EqualSid(group.Sid, expected_sid) != FALSE) return true;
    }
    return false;
}

bool token_can_own_sid(HANDLE token, PSID expected_sid)
{
    if (token == nullptr || expected_sid == nullptr ||
        IsValidSid(expected_sid) == FALSE) return false;

    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    if (needed == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        return false;
    std::vector<uint8_t> token_user;
    try {
        token_user.resize(needed);
    } catch (...) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    if (GetTokenInformation(token, TokenUser, token_user.data(), needed,
                            &needed) == FALSE) return false;
    const auto *user = reinterpret_cast<const TOKEN_USER *>(token_user.data());
    if (EqualSid(user->User.Sid, expected_sid) != FALSE) return true;

    needed = 0;
    GetTokenInformation(token, TokenGroups, nullptr, 0, &needed);
    if (needed == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        return false;
    std::vector<uint8_t> token_groups;
    try {
        token_groups.resize(needed);
    } catch (...) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    if (GetTokenInformation(token, TokenGroups, token_groups.data(), needed,
                            &needed) == FALSE) return false;
    const auto *groups = reinterpret_cast<const TOKEN_GROUPS *>(
        token_groups.data());
    for (DWORD index = 0; index < groups->GroupCount; ++index) {
        const SID_AND_ATTRIBUTES &group = groups->Groups[index];
        constexpr DWORD required = SE_GROUP_ENABLED | SE_GROUP_OWNER;
        if ((group.Attributes & required) == required &&
            (group.Attributes & SE_GROUP_USE_FOR_DENY_ONLY) == 0 &&
            EqualSid(group.Sid, expected_sid) != FALSE) return true;
    }
    return false;
}

bool build_pipe_security(const std::vector<uint8_t> &worker_sid,
                         PipeSecurity *out,
                         DWORD *error)
{
    if (out == nullptr || !sid_is_valid(worker_sid))
        return set_error(ERROR_INVALID_PARAMETER, error);

    std::array<uint8_t, SECURITY_MAX_SID_SIZE> system_sid{};
    DWORD system_sid_size = static_cast<DWORD>(system_sid.size());
    if (CreateWellKnownSid(WinLocalSystemSid, nullptr, system_sid.data(),
                           &system_sid_size) == FALSE) {
        return set_error(GetLastError(), error);
    }

    std::array<EXPLICIT_ACCESSW, 2> entries{};
    entries[0].grfAccessPermissions = GENERIC_READ | GENERIC_WRITE |
                                      SYNCHRONIZE;
    entries[0].grfAccessMode = GRANT_ACCESS;
    entries[0].grfInheritance = NO_INHERITANCE;
    entries[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entries[0].Trustee.TrusteeType = TRUSTEE_IS_USER;
    entries[0].Trustee.ptstrName =
        reinterpret_cast<LPWSTR>(const_cast<uint8_t *>(worker_sid.data()));
    entries[1].grfAccessPermissions = GENERIC_ALL;
    entries[1].grfAccessMode = GRANT_ACCESS;
    entries[1].grfInheritance = NO_INHERITANCE;
    entries[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entries[1].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    entries[1].Trustee.ptstrName = reinterpret_cast<LPWSTR>(system_sid.data());

    const DWORD acl_result = SetEntriesInAclW(
        static_cast<ULONG>(entries.size()), entries.data(), nullptr,
        &out->dacl);
    if (acl_result != ERROR_SUCCESS || out->dacl == nullptr)
        return set_error(acl_result == ERROR_SUCCESS ? ERROR_INVALID_ACL
                                                     : acl_result,
                         error);

    out->descriptor = LocalAlloc(LPTR, SECURITY_DESCRIPTOR_MIN_LENGTH);
    if (out->descriptor == nullptr)
        return set_error(ERROR_NOT_ENOUGH_MEMORY, error);
    if (InitializeSecurityDescriptor(out->descriptor,
                                     SECURITY_DESCRIPTOR_REVISION) == FALSE ||
        SetSecurityDescriptorOwner(
            out->descriptor,
            const_cast<uint8_t *>(worker_sid.data()), FALSE) == FALSE ||
        SetSecurityDescriptorDacl(out->descriptor, TRUE, out->dacl, FALSE) ==
            FALSE ||
        SetSecurityDescriptorControl(out->descriptor,
                                     SE_DACL_PROTECTED,
                                     SE_DACL_PROTECTED) == FALSE) {
        return set_error(GetLastError(), error);
    }
    out->attributes.nLength = sizeof(out->attributes);
    out->attributes.lpSecurityDescriptor = out->descriptor;
    out->attributes.bInheritHandle = FALSE;
    if (error != nullptr) *error = ERROR_SUCCESS;
    return true;
}

bool valid_control_pipe_name(const std::wstring &name)
{
    const size_t prefix_length = std::wcslen(k_pipe_prefix);
    if (name.size() != prefix_length + 32 || name.size() >= 256 ||
        name.compare(0, prefix_length, k_pipe_prefix) != 0) return false;
    for (size_t index = prefix_length; index < name.size(); ++index) {
        const wchar_t ch = name[index];
        if (!((ch >= L'0' && ch <= L'9') ||
              (ch >= L'a' && ch <= L'f'))) return false;
    }
    return true;
}

/* Job membership 或继承句柄只能作为对象生存证据；恢复必须在同一 Job
 * 里同时核对进程句柄、唯一 PID 与当前未释放的 gate。 */
bool exact_single_job_member(HANDLE job, HANDLE process, DWORD expected_pid,
                             DWORD *error)
{
    JOBOBJECT_BASIC_PROCESS_ID_LIST ids{};
    DWORD returned = 0;
    if (QueryInformationJobObject(job, JobObjectBasicProcessIdList,
                                  &ids, sizeof(ids), &returned) == FALSE) {
        const DWORD observed_error = GetLastError();
        return set_error(observed_error == ERROR_MORE_DATA
                             ? ERROR_INVALID_DATA : observed_error,
                         error);
    }
    if (ids.NumberOfAssignedProcesses != 1 ||
        ids.NumberOfProcessIdsInList != 1 ||
        ids.ProcessIdList[0] != expected_pid) {
        return set_error(ERROR_INVALID_DATA, error);
    }
    BOOL member = FALSE;
    if (IsProcessInJob(process, job, &member) == FALSE)
        return set_error(GetLastError(), error);
    return member != FALSE || set_error(ERROR_ACCESS_DENIED, error);
}

bool gate_is_unreleased(HANDLE gate, DWORD *error)
{
    const DWORD state = WaitForSingleObject(gate, 0);
    if (state == WAIT_TIMEOUT) return true;
    return set_error(state == WAIT_OBJECT_0
                         ? ERROR_INVALID_STATE
                         : (GetLastError() == ERROR_SUCCESS
                                ? ERROR_INVALID_HANDLE : GetLastError()),
                     error);
}

std::wstring quote_argument(const std::wstring &argument)
{
    std::wstring result;
    result.push_back(L'"');
    size_t backslashes = 0;
    for (wchar_t ch : argument) {
        if (ch == L'\\') {
            ++backslashes;
            continue;
        }
        if (ch == L'"') {
            result.append(backslashes * 2 + 1, L'\\');
            result.push_back(L'"');
            backslashes = 0;
            continue;
        }
        result.append(backslashes, L'\\');
        backslashes = 0;
        result.push_back(ch);
    }
    result.append(backslashes * 2, L'\\');
    result.push_back(L'"');
    return result;
}

bool module_path(std::wstring *out)
{
    if (out == nullptr) return false;
    std::vector<wchar_t> buffer(32768, L'\0');
    const DWORD length = GetModuleFileNameW(
        nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length == 0 || length >= buffer.size()) return false;
    out->assign(buffer.data(), length);
    return true;
}

bool worker_executable_path(std::wstring *service_path,
                            std::wstring *path,
                            std::wstring *directory,
                            DWORD *error)
{
    std::wstring service_image;
    if (!module_path(&service_image)) return set_error(GetLastError(), error);
    const std::wstring::size_type slash = service_image.find_last_of(L"\\/");
    if (slash == std::wstring::npos)
        return set_error(ERROR_BAD_PATHNAME, error);
    *directory = service_image.substr(0, slash);
    if (service_path != nullptr) *service_path = service_image;
#if defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    *path = service_image;
#else
    *path = *directory + L"\\plyfs-worker.exe";
#endif
    const DWORD attributes = GetFileAttributesW(path->c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES)
        return set_error(GetLastError(), error);
    if ((attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) !=
        0) return set_error(ERROR_ACCESS_DENIED, error);
    return true;
}

bool build_sanitized_worker_environment(std::vector<wchar_t> *out,
                                        DWORD *error)
{
    if (out == nullptr) return set_error(ERROR_INVALID_PARAMETER, error);
    std::vector<wchar_t> system_path(32768, L'\0');
    const UINT actual_system_length = GetSystemDirectoryW(
        system_path.data(), static_cast<UINT>(system_path.size()));
    if (actual_system_length == 0 || actual_system_length >= system_path.size())
        return set_error(GetLastError() == ERROR_SUCCESS
                             ? ERROR_FILENAME_EXCED_RANGE : GetLastError(),
                         error);
    const std::wstring safe_path(system_path.data(), actual_system_length);

    LPWCH raw_environment = GetEnvironmentStringsW();
    if (raw_environment == nullptr) return set_error(GetLastError(), error);
    struct EnvironmentBlockGuard final {
        LPWCH value;
        ~EnvironmentBlockGuard() { if (value != nullptr) FreeEnvironmentStringsW(value); }
    } environment_guard{raw_environment};

    std::vector<std::wstring> entries;
    bool replaced_path = false;
    try {
        for (const wchar_t *entry = raw_environment; *entry != L'\0';) {
            const size_t length = std::wcslen(entry);
            std::wstring value(entry, length);
            const size_t equal = value.find(L'=',
                (!value.empty() && value[0] == L'=') ? 1 : 0);
            if (equal == std::wstring::npos) {
                return set_error(ERROR_INVALID_DATA, error);
            }
            const std::wstring name = value.substr(0, equal);
            if (CompareStringOrdinal(name.c_str(), -1, L"PATH", -1, TRUE) ==
                CSTR_EQUAL) {
                if (!replaced_path) {
                    entries.emplace_back(L"PATH=" + safe_path);
                    replaced_path = true;
                }
            } else {
                entries.push_back(std::move(value));
            }
            entry += length + 1;
        }
        if (!replaced_path) entries.emplace_back(L"PATH=" + safe_path);
        std::sort(entries.begin(), entries.end(), [](const std::wstring &left,
                                                     const std::wstring &right) {
            const size_t left_equal = left.find(L'=',
                (!left.empty() && left[0] == L'=') ? 1 : 0);
            const size_t right_equal = right.find(L'=',
                (!right.empty() && right[0] == L'=') ? 1 : 0);
            const std::wstring left_name = left.substr(0, left_equal);
            const std::wstring right_name = right.substr(0, right_equal);
            const int names = CompareStringOrdinal(left_name.c_str(), -1,
                                                   right_name.c_str(), -1, TRUE);
            if (names != CSTR_EQUAL) return names == CSTR_LESS_THAN;
            return CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1,
                                        FALSE) == CSTR_LESS_THAN;
        });
        size_t total = 1;
        for (const std::wstring &entry : entries) {
            if (entry.size() >= 32767 || total > 32767 - entry.size() - 1)
                return set_error(ERROR_FILENAME_EXCED_RANGE, error);
            total += entry.size() + 1;
        }
        out->clear();
        out->reserve(total);
        for (const std::wstring &entry : entries) {
            out->insert(out->end(), entry.begin(), entry.end());
            out->push_back(L'\0');
        }
        out->push_back(L'\0');
        if (entries.empty()) out->push_back(L'\0');
    } catch (const std::bad_alloc &) {
        return set_error(ERROR_NOT_ENOUGH_MEMORY, error);
    }
    if (error != nullptr) *error = ERROR_SUCCESS;
    return true;
}

bool pipe_client_is_expected(HANDLE pipe,
                             HANDLE process,
                             const PeerIdentity &expected,
                             DWORD *error)
{
    DWORD client_pid = 0;
    if (GetNamedPipeClientProcessId(pipe, &client_pid) == FALSE)
        return set_error(GetLastError(), error);
    if (client_pid != expected.process_id)
        return set_error(ERROR_ACCESS_DENIED, error);
    PeerIdentity actual;
    if (!capture_process_identity_from_handle(process, &actual))
        return set_error(GetLastError() == ERROR_SUCCESS
                             ? ERROR_ACCESS_DENIED : GetLastError(),
                         error);
    const bool matches = identity_matches_exact_peer(expected, actual);
    if (!matches) return set_error(ERROR_ACCESS_DENIED, error);
    if (error != nullptr) *error = ERROR_SUCCESS;
    return true;
}

bool connect_and_authenticate(HANDLE pipe,
                              HANDLE process,
                              HANDLE stop_event,
                              DWORD timeout_ms,
                              const PeerIdentity &expected,
                              DWORD *error)
{
    ScopedHandle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (event.get() == nullptr) return set_error(GetLastError(), error);
    OVERLAPPED overlapped{};
    overlapped.hEvent = event.get();

    bool connected = false;
    const BOOL result = ConnectNamedPipe(pipe, &overlapped);
    if (result != FALSE) {
        connected = true;
    } else {
        const DWORD connect_error = GetLastError();
        if (connect_error == ERROR_PIPE_CONNECTED) {
            connected = true;
        } else if (connect_error == ERROR_IO_PENDING) {
            std::array<HANDLE, 3> waits{};
            DWORD count = 0;
            /* Pipe completion is index zero, so an exact peer wins a simultaneous
             * stop signal and is not rolled back after it has begun registration. */
            waits[count++] = event.get();
            if (stop_event != nullptr) waits[count++] = stop_event;
            waits[count++] = process;
            const DWORD wait = WaitForMultipleObjects(count, waits.data(), FALSE,
                                                      timeout_ms);
            if (wait == WAIT_OBJECT_0) {
                DWORD transferred = 0;
                connected = GetOverlappedResult(pipe, &overlapped,
                                                &transferred, FALSE) != FALSE;
                if (!connected) return set_error(GetLastError(), error);
            } else {
                const DWORD wait_error = wait == WAIT_TIMEOUT
                    ? ERROR_TIMEOUT
                    : (wait == WAIT_FAILED
                           ? GetLastError()
                           : (stop_event != nullptr && wait == WAIT_OBJECT_0 + 1
                                  ? ERROR_CANCELLED
                                  : ERROR_PROCESS_ABORTED));
                CancelIoEx(pipe, &overlapped);
                DWORD transferred = 0;
                GetOverlappedResult(pipe, &overlapped, &transferred, TRUE);
                /* ConnectNamedPipe can race the timeout/cancel boundary. Treat an
                 * already connected exact child as success before failing closed. */
                DWORD client_pid = 0;
                if (GetNamedPipeClientProcessId(pipe, &client_pid) != FALSE &&
                    client_pid == expected.process_id) {
                    connected = true;
                } else {
                    return set_error(wait_error, error);
                }
            }
        } else {
            return set_error(connect_error, error);
        }
    }

    if (!connected ||
        !pipe_client_is_expected(pipe, process, expected, error))
        return false;
    if (error != nullptr) *error = ERROR_SUCCESS;
    return true;
}

bool terminate_unadmitted_process(HANDLE process) noexcept
{
    if (process == nullptr || process == INVALID_HANDLE_VALUE) return false;
    const DWORD initial_wait = WaitForSingleObject(process, 0);
    if (initial_wait == WAIT_OBJECT_0) return true;
    if (initial_wait != WAIT_TIMEOUT) return false;
#if defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    if (g_fail_termination_for_test) {
        SetLastError(ERROR_ACCESS_DENIED);
    } else
#endif
    {
        /* The wait below is authoritative; termination itself is asynchronous. */
        TerminateProcess(process, ERROR_CANCELLED);
    }
    DWORD wait_ms = k_process_termination_wait_ms;
#if defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    wait_ms = g_termination_wait_ms_for_test;
#endif
    return WaitForSingleObject(process, wait_ms) ==
           WAIT_OBJECT_0;
}

} // namespace

class LaunchFailureGuard final {
public:
    LaunchFailureGuard(
        ScopedHandle &process,
        TrustedWorkerBundle &image_bundle,
        const ServiceWorkerSupervisor::RollbackAdmission &rollback,
        PeerIdentity &identity,
        ServiceOwnedWorker *out) noexcept
        : process_(process), image_bundle_(image_bundle), rollback_(rollback),
          identity_(identity), out_(out)
    {
    }

    ~LaunchFailureGuard()
    {
        if (committed_) return;
        const bool process_exited =
            terminate_unadmitted_process(process_.get());
        if (!process_exited) {
            /* Keep the exact process object alive for caller-directed recovery.
             * The admission remains installed until that owner proves death. */
            out_->reset();
            out_->process_ = process_.release();
            out_->identity_ = std::move(identity_);
            out_->image_bundle_ = std::move(image_bundle_);
            return;
        }
        out_->reset();
        if (admission_attempted_) {
            try {
                rollback_(identity_);
            } catch (...) {
                /* A failed rollback is conservative: the exact admission stays fenced. */
            }
        }
    }

    void mark_admission_attempted() noexcept { admission_attempted_ = true; }
    void commit() noexcept { committed_ = true; }

private:
    ScopedHandle &process_;
    TrustedWorkerBundle &image_bundle_;
    const ServiceWorkerSupervisor::RollbackAdmission &rollback_;
    PeerIdentity &identity_;
    ServiceOwnedWorker *out_ = nullptr;
    bool admission_attempted_ = false;
    bool committed_ = false;
};

/* Gated creation has no suspended thread to hand to the legacy guard. Before
 * the exact process object is adopted by Host, every exceptional return must
 * still prove child death; after transfer the guard is explicitly committed
 * and the caller owns the quarantine decision. */
class GatedProcessFailureGuard final {
public:
    GatedProcessFailureGuard(
        ScopedHandle &process,
        const ServiceWorkerSupervisor::RollbackAdmission &rollback,
        PeerIdentity &identity) noexcept
        : process_(process), rollback_(rollback), identity_(identity) {}

    ~GatedProcessFailureGuard()
    {
        if (committed_) return;
        const bool exited = terminate_unadmitted_process(process_.get());
        if (exited && admission_attempted_) {
            try { rollback_(identity_); } catch (...) {}
        }
    }

    void mark_admission_attempted() noexcept { admission_attempted_ = true; }
    void commit() noexcept { committed_ = true; }

private:
    ScopedHandle &process_;
    const ServiceWorkerSupervisor::RollbackAdmission &rollback_;
    PeerIdentity &identity_;
    bool admission_attempted_ = false;
    bool committed_ = false;
};

#if defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
void set_worker_supervisor_termination_failure_for_test(bool fail,
                                                        DWORD wait_ms) noexcept
{
    g_fail_termination_for_test = fail;
    g_termination_wait_ms_for_test = wait_ms;
}
#endif

ServiceOwnedWorker::~ServiceOwnedWorker()
{
    reset();
}

ServiceOwnedWorker::ServiceOwnedWorker() noexcept
{
    fastfs_runtime_id_init(&control_mount_id_);
    fastfs_runtime_id_init(&control_worker_id_);
    fastfs_worker_descriptor_ref_init(&control_descriptor_);
}

ServiceOwnedWorker::ServiceOwnedWorker(ServiceOwnedWorker &&other) noexcept
{
    *this = std::move(other);
}

ServiceOwnedWorker &ServiceOwnedWorker::operator=(
    ServiceOwnedWorker &&other) noexcept
{
    if (this == &other) return *this;
    reset();
    process_ = std::exchange(other.process_, nullptr);
    control_pipe_ = std::exchange(other.control_pipe_, INVALID_HANDLE_VALUE);
    launch_job_ = std::exchange(other.launch_job_, nullptr);
    launch_gate_ = std::exchange(other.launch_gate_, nullptr);
    launch_thread_ = std::exchange(other.launch_thread_, nullptr);
    control_pipe_name_ = std::move(other.control_pipe_name_);
    launch_job_name_ = std::move(other.launch_job_name_);
    launch_gate_name_ = std::move(other.launch_gate_name_);
    identity_ = std::move(other.identity_);
    image_bundle_ = std::move(other.image_bundle_);
    launch_phase_ = std::exchange(
        other.launch_phase_, ServiceOwnedWorkerLaunchPhase::None);
    gated_initial_ready_observed_ =
        std::exchange(other.gated_initial_ready_observed_, false);
    control_ready_service_epoch_ =
        std::exchange(other.control_ready_service_epoch_, 0);
    control_mount_id_ = other.control_mount_id_;
    control_worker_id_ = other.control_worker_id_;
    control_descriptor_ = other.control_descriptor_;
    control_registration_token_ = other.control_registration_token_;
    fastfs_runtime_id_init(&other.control_mount_id_);
    fastfs_runtime_id_init(&other.control_worker_id_);
    fastfs_worker_descriptor_ref_init(&other.control_descriptor_);
    other.control_registration_token_.fill(0);
    other.identity_ = PeerIdentity{};
    return *this;
}

bool ServiceOwnedWorker::valid() const noexcept
{
#if defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    const bool image_valid = true;
#else
    const bool image_valid = image_bundle_.valid();
#endif
    return process_ != nullptr && process_ != INVALID_HANDLE_VALUE &&
           control_pipe_ != nullptr && control_pipe_ != INVALID_HANDLE_VALUE &&
           identity_.is_valid() && valid_control_pipe_name(control_pipe_name_) &&
           (launch_phase_ == ServiceOwnedWorkerLaunchPhase::None ||
            launch_phase_ ==
                ServiceOwnedWorkerLaunchPhase::GatedControlConnected ||
            launch_phase_ ==
                ServiceOwnedWorkerLaunchPhase::TemporaryControlConnected) &&
           image_valid;
}

bool ServiceOwnedWorker::needs_cleanup() const noexcept
{
    return process_ != nullptr && process_ != INVALID_HANDLE_VALUE && !valid();
}

bool ServiceOwnedWorker::matches_exact_peer(
    const PeerIdentity &peer) const noexcept
{
    return valid() && identity_matches_exact_peer(identity_, peer);
}

ServiceOwnedWorkerProcessObservation ServiceOwnedWorker::observe_process(
    DWORD expected_process_id,
    uint64_t expected_creation_time) const noexcept
{
    if (process_ == nullptr || process_ == INVALID_HANDLE_VALUE ||
        !identity_.is_valid() || expected_process_id == 0 ||
        expected_creation_time == 0) {
        return ServiceOwnedWorkerProcessObservation::Unknown;
    }

    const DWORD handle_process_id = GetProcessId(process_);
    if (handle_process_id == 0) {
        return ServiceOwnedWorkerProcessObservation::Unknown;
    }
    if (identity_.process_id != handle_process_id ||
        identity_.process_id != expected_process_id ||
        identity_.process_creation_time != expected_creation_time) {
        return ServiceOwnedWorkerProcessObservation::IdentityMismatch;
    }

    const DWORD wait_result = WaitForSingleObject(process_, 0);
    if (wait_result == WAIT_TIMEOUT) {
        return ServiceOwnedWorkerProcessObservation::ExactAlive;
    }
    if (wait_result == WAIT_OBJECT_0) {
        return ServiceOwnedWorkerProcessObservation::ExactDead;
    }
    return ServiceOwnedWorkerProcessObservation::Unknown;
}

bool ServiceOwnedWorker::observe_initial_ready(
    const fastfs_mount_id &expected_mount_id,
    const fastfs_worker_id &expected_worker_id,
    uint64_t expected_service_epoch,
    const fastfs_worker_descriptor_ref &expected_descriptor,
    HANDLE stop_event,
    DWORD timeout_ms,
    DWORD *error)
{
    const bool descriptor_expected =
        fastfs_worker_descriptor_ref_is_zero(&expected_descriptor) == 0;
    if (!fastfs_runtime_id_is_valid(&expected_mount_id) ||
        fastfs_runtime_id_is_zero(&expected_mount_id) ||
        !fastfs_runtime_id_is_valid(&expected_worker_id) ||
        fastfs_runtime_id_is_zero(&expected_worker_id) ||
        fastfs_runtime_id_equal(&expected_mount_id, &expected_worker_id) ||
        expected_service_epoch == 0 || timeout_ms == 0 ||
        timeout_ms > k_pipe_timeout_max_ms ||
        (descriptor_expected &&
         !fastfs_worker_descriptor_ref_is_valid(&expected_descriptor))) {
        return set_error(ERROR_INVALID_PARAMETER, error);
    }
    if (!valid() || control_ready_service_epoch_ != 0) {
        return set_error(ERROR_BUSY, error);
    }
    if (observe_process(identity_.process_id,
                        identity_.process_creation_time) !=
        ServiceOwnedWorkerProcessObservation::ExactAlive) {
        return set_error(ERROR_PROCESS_ABORTED, error);
    }
    if (stop_event != nullptr &&
        WaitForSingleObject(stop_event, 0) == WAIT_OBJECT_0) {
        return set_error(ERROR_CANCELLED, error);
    }

    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    bool io_started = false;
    auto fail = [&](DWORD detail) {
        control_ready_service_epoch_ = 0;
        fastfs_runtime_id_init(&control_mount_id_);
        fastfs_runtime_id_init(&control_worker_id_);
        fastfs_worker_descriptor_ref_init(&control_descriptor_);
        control_registration_token_.fill(0);
        if (io_started && control_pipe_ != nullptr &&
            control_pipe_ != INVALID_HANDLE_VALUE) {
            CloseHandle(control_pipe_);
            control_pipe_ = INVALID_HANDLE_VALUE;
        }
        return set_error(detail == ERROR_SUCCESS ? ERROR_INVALID_DATA : detail,
                         error);
    };

    SecurityId ready_registration_token{};
    for (size_t index = 0; index != 6; ++index) {
        fastfs_ipc_frame_header header{};
        std::vector<uint8_t> payload;
        io_started = true;
        DWORD detail = ERROR_SUCCESS;
        if (!read_worker_frame(control_pipe_, process_, stop_event, deadline,
                               &header, &payload, &detail) ||
            header.message_type != FASTFS_WORKER_MESSAGE_STATUS ||
            header.flags != FASTFS_IPC_FRAME_FLAG_RESPONSE ||
            fastfs_runtime_id_is_zero(&header.request_id) ||
            payload.size() != sizeof(fastfs_worker_status)) {
            return fail(detail);
        }

        fastfs_worker_status status{};
        std::memcpy(&status, payload.data(), sizeof(status));
        last_reported_status_ = status.status;
        last_reported_state_ = status.state;
        last_reported_phase_ = status.phase;
        last_reported_flags_ = header.flags;
        if (!worker_status_matches_process(
                status, expected_worker_id, identity_.process_id,
                identity_.process_creation_time) ||
            status.status != FASTFS_STATUS_OK) {
            return fail(ERROR_ACCESS_DENIED);
        }

        bool stage_matches = false;
        switch (index) {
        case 0:
            stage_matches = status.state == FASTFS_WORKER_STATE_PLAN_ACCEPTED &&
                status.phase == FASTFS_WORKER_PHASE_PLAN &&
                status.service_epoch == 0 &&
                status.registration_valid == 0 && status.ready == 0;
            break;
        case 1:
            stage_matches = status.state == FASTFS_WORKER_STATE_REGISTERING &&
                status.phase == FASTFS_WORKER_PHASE_SERVICE &&
                status.service_epoch == 0 &&
                status.registration_valid == 0 && status.ready == 0;
            break;
        case 2:
            stage_matches = status.state == FASTFS_WORKER_STATE_REGISTERED &&
                status.phase == FASTFS_WORKER_PHASE_SERVICE &&
                status.service_epoch == expected_service_epoch &&
                status.registration_valid == 1 && status.ready == 0;
            break;
        case 3:
            stage_matches = status.state == FASTFS_WORKER_STATE_REGISTERED &&
                status.phase == FASTFS_WORKER_PHASE_BACKEND &&
                status.service_epoch == expected_service_epoch &&
                status.registration_valid == 1 && status.ready == 0;
            break;
        case 4:
            stage_matches = status.state == FASTFS_WORKER_STATE_REGISTERED &&
                status.phase == FASTFS_WORKER_PHASE_FRONTEND &&
                status.service_epoch == expected_service_epoch &&
                status.registration_valid == 1 && status.ready == 0;
            break;
        case 5: {
            const bool descriptor_matches =
                worker_status_descriptor_matches(status,
                                                 expected_descriptor);
            stage_matches = status.state == FASTFS_WORKER_STATE_READY &&
                status.phase == FASTFS_WORKER_PHASE_FRONTEND &&
                status.service_epoch == expected_service_epoch &&
                status.registration_valid == 1 && status.ready == 1 &&
                descriptor_matches;
            break;
        }
        default:
            break;
        }
        if (!stage_matches) return fail(ERROR_ACCESS_DENIED);
        if (index == 5) {
            std::memcpy(ready_registration_token.data(),
                        status.registration_token.bytes,
                        ready_registration_token.size());
        }
    }

    if (observe_process(identity_.process_id,
                        identity_.process_creation_time) !=
        ServiceOwnedWorkerProcessObservation::ExactAlive) {
        return fail(ERROR_PROCESS_ABORTED);
    }
    control_mount_id_ = expected_mount_id;
    control_worker_id_ = expected_worker_id;
    control_descriptor_ = expected_descriptor;
    control_registration_token_ = ready_registration_token;
    control_ready_service_epoch_ = expected_service_epoch;
    if (launch_phase_ ==
        ServiceOwnedWorkerLaunchPhase::GatedControlConnected) {
        gated_initial_ready_observed_ = true;
    }
    if (error != nullptr) *error = ERROR_SUCCESS;
    SetLastError(ERROR_SUCCESS);
    return true;
}

bool ServiceOwnedWorker::complete_control_reconnect(
    const fastfs_runtime_id &expected_mount_id,
    const fastfs_runtime_id &expected_worker_id,
    uint64_t expected_service_epoch,
    const fastfs_worker_descriptor_ref &expected_descriptor,
    HANDLE stop_event,
    DWORD timeout_ms,
    DWORD *error)
{
    const bool expects_descriptor =
        fastfs_worker_descriptor_ref_is_zero(&expected_descriptor) == 0;
    if (control_ready_service_epoch_ != 0)
        return set_error(ERROR_BUSY, error);
    fastfs_runtime_id_init(&control_mount_id_);
    fastfs_runtime_id_init(&control_worker_id_);
    fastfs_worker_descriptor_ref_init(&control_descriptor_);
    control_registration_token_.fill(0);
    if (process_ == nullptr || process_ == INVALID_HANDLE_VALUE ||
        control_pipe_ == nullptr || control_pipe_ == INVALID_HANDLE_VALUE ||
        !identity_.is_valid() || expected_service_epoch == 0 ||
        timeout_ms == 0 || timeout_ms > k_pipe_timeout_max_ms ||
        !fastfs_runtime_id_is_valid(&expected_mount_id) ||
        fastfs_runtime_id_is_zero(&expected_mount_id) ||
        !fastfs_runtime_id_is_valid(&expected_worker_id) ||
        fastfs_runtime_id_is_zero(&expected_worker_id) ||
        fastfs_runtime_id_equal(&expected_mount_id, &expected_worker_id) ||
        (expects_descriptor &&
         !fastfs_worker_descriptor_ref_is_valid(&expected_descriptor))) {
        return set_error(ERROR_INVALID_PARAMETER, error);
    }
    if (observe_process(identity_.process_id,
                        identity_.process_creation_time) !=
        ServiceOwnedWorkerProcessObservation::ExactAlive) {
        return set_error(ERROR_PROCESS_ABORTED, error);
    }
    if (stop_event != nullptr &&
        WaitForSingleObject(stop_event, 0) == WAIT_OBJECT_0) {
        return set_error(ERROR_CANCELLED, error);
    }

    control_ready_service_epoch_ = 0;
    bool io_started = false;
    auto fail = [&](DWORD detail) {
        control_ready_service_epoch_ = 0;
        fastfs_runtime_id_init(&control_mount_id_);
        fastfs_runtime_id_init(&control_worker_id_);
        fastfs_worker_descriptor_ref_init(&control_descriptor_);
        control_registration_token_.fill(0);
        if (io_started && control_pipe_ != nullptr &&
            control_pipe_ != INVALID_HANDLE_VALUE) {
            CloseHandle(control_pipe_);
            control_pipe_ = INVALID_HANDLE_VALUE;
        }
        return set_error(detail == ERROR_SUCCESS ? ERROR_INVALID_DATA : detail,
                         error);
    };
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    DWORD detail = ERROR_SUCCESS;
    fastfs_ipc_frame_header header{};
    std::vector<uint8_t> payload;

    io_started = true;
    if (!read_worker_frame(control_pipe_, process_, stop_event, deadline,
                           &header, &payload, &detail) ||
        header.message_type != FASTFS_WORKER_MESSAGE_RECONNECT_HELLO ||
        header.flags != FASTFS_IPC_FRAME_FLAG_REQUEST ||
        fastfs_runtime_id_is_zero(&header.request_id) ||
        payload.size() != sizeof(fastfs_worker_reconnect_hello)) {
        return fail(detail);
    }
    fastfs_worker_reconnect_hello hello{};
    std::memcpy(&hello, payload.data(), sizeof(hello));
    if (!fastfs_worker_reconnect_hello_is_valid(&hello) ||
        !fastfs_runtime_id_equal(&hello.mount_id, &expected_mount_id) ||
        !fastfs_runtime_id_equal(&hello.worker_id, &expected_worker_id) ||
        hello.process_creation_time != identity_.process_creation_time) {
        return fail(ERROR_ACCESS_DENIED);
    }

    fastfs_worker_reconnect_challenge challenge;
    fastfs_worker_reconnect_challenge_init(&challenge);
    challenge.mount_id = expected_mount_id;
    challenge.worker_id = expected_worker_id;
    challenge.nonce = hello.nonce;
    if (!generate_runtime_id(&challenge.challenge, &detail) ||
        !write_worker_frame(
            control_pipe_, process_, stop_event, deadline,
            FASTFS_WORKER_MESSAGE_RECONNECT_CHALLENGE,
            FASTFS_IPC_FRAME_FLAG_RESPONSE, header.request_id, &challenge,
            sizeof(challenge), &detail)) {
        return fail(detail);
    }

    fastfs_ipc_frame_header complete_header{};
    payload.clear();
    if (!read_worker_frame(control_pipe_, process_, stop_event, deadline,
                           &complete_header, &payload, &detail) ||
        complete_header.message_type !=
            FASTFS_WORKER_MESSAGE_RECONNECT_COMPLETE ||
        complete_header.flags != FASTFS_IPC_FRAME_FLAG_REQUEST ||
        fastfs_runtime_id_is_zero(&complete_header.request_id) ||
        payload.size() != sizeof(fastfs_worker_reconnect_complete)) {
        return fail(detail);
    }
    fastfs_worker_reconnect_complete complete{};
    std::memcpy(&complete, payload.data(), sizeof(complete));
    if (!fastfs_worker_reconnect_complete_is_valid(&complete) ||
        complete.status != FASTFS_STATUS_OK ||
        !fastfs_runtime_id_equal(&complete.mount_id, &expected_mount_id) ||
        !fastfs_runtime_id_equal(&complete.worker_id, &expected_worker_id) ||
        !fastfs_runtime_id_equal(&complete.nonce, &hello.nonce) ||
        !fastfs_runtime_id_equal(&complete.challenge,
                                 &challenge.challenge)) {
        return fail(ERROR_ACCESS_DENIED);
    }
    if (!write_worker_frame(
            control_pipe_, process_, stop_event, deadline,
            FASTFS_WORKER_MESSAGE_RECONNECT_COMPLETE,
            FASTFS_IPC_FRAME_FLAG_RESPONSE, complete_header.request_id,
            &challenge, sizeof(challenge), &detail)) {
        return fail(detail);
    }

    fastfs_runtime_id reconnect_request_id;
    if (!generate_runtime_id(&reconnect_request_id, &detail) ||
        !write_worker_frame(
            control_pipe_, process_, stop_event, deadline,
            FASTFS_WORKER_MESSAGE_RECONNECT,
            FASTFS_IPC_FRAME_FLAG_REQUEST, reconnect_request_id,
            &reconnect_request_id, 0, &detail)) {
        return fail(detail);
    }

    fastfs_worker_status final_status;
    fastfs_worker_status_init(&final_status);
    for (size_t index = 0; index != 3; ++index) {
        header = fastfs_ipc_frame_header{};
        payload.clear();
        if (!read_worker_frame(control_pipe_, process_, stop_event, deadline,
                               &header, &payload, &detail) ||
            header.message_type != FASTFS_WORKER_MESSAGE_STATUS ||
            header.flags != FASTFS_IPC_FRAME_FLAG_RESPONSE ||
            fastfs_runtime_id_is_zero(&header.request_id) ||
            payload.size() != sizeof(fastfs_worker_status)) {
            return fail(detail);
        }
        fastfs_worker_status status{};
        std::memcpy(&status, payload.data(), sizeof(status));
        if (!worker_status_matches_process(status, expected_worker_id,
                                           identity_.process_id,
                                           identity_.process_creation_time) ||
            status.phase != FASTFS_WORKER_PHASE_SERVICE) {
            return fail(ERROR_ACCESS_DENIED);
        }
        if (index < 2) {
            if (status.state != FASTFS_WORKER_STATE_REGISTERING ||
                status.status != FASTFS_STATUS_OK ||
                status.registration_valid != 0 || status.ready != 0) {
                return fail(ERROR_ACCESS_DENIED);
            }
        } else {
            final_status = status;
        }
    }

    if (final_status.status != FASTFS_STATUS_OK ||
        final_status.state != FASTFS_WORKER_STATE_READY ||
        final_status.registration_valid != 1 || final_status.ready != 1 ||
        final_status.service_epoch != expected_service_epoch ||
        fastfs_runtime_id_is_zero(&final_status.registration_token)) {
        return fail(ERROR_ACCESS_DENIED);
    }
    if (expects_descriptor) {
        if (final_status.view_id_valid != 1 ||
            final_status.generation_id_valid != 1 ||
            !fastfs_runtime_id_equal(&final_status.view_id,
                                     &expected_descriptor.view_id) ||
            !fastfs_runtime_id_equal(&final_status.generation_id,
                                     &expected_descriptor.generation_id) ||
            !fastfs_worker_descriptor_ref_equal(
                &final_status.descriptor, &expected_descriptor)) {
            return fail(ERROR_ACCESS_DENIED);
        }
    } else if (final_status.view_id_valid != 0 ||
               final_status.generation_id_valid != 0 ||
               !fastfs_worker_descriptor_ref_is_zero(
                   &final_status.descriptor)) {
        return fail(ERROR_ACCESS_DENIED);
    }
    if (observe_process(identity_.process_id,
                        identity_.process_creation_time) !=
        ServiceOwnedWorkerProcessObservation::ExactAlive) {
        return fail(ERROR_PROCESS_ABORTED);
    }

    control_ready_service_epoch_ = expected_service_epoch;
    control_mount_id_ = expected_mount_id;
    control_worker_id_ = expected_worker_id;
    control_descriptor_ = expected_descriptor;
    std::memcpy(control_registration_token_.data(),
                final_status.registration_token.bytes,
                control_registration_token_.size());
    if (error != nullptr) *error = ERROR_SUCCESS;
    return true;
}

bool ServiceOwnedWorker::request_stop_and_wait(
    const fastfs_mount_id &expected_mount_id,
    const fastfs_worker_id &expected_worker_id,
    uint64_t expected_service_epoch,
    HANDLE stop_event,
    DWORD timeout_ms,
    DWORD *error)
{
    if (expected_service_epoch == 0 || timeout_ms == 0 ||
        timeout_ms > k_pipe_timeout_max_ms ||
        !fastfs_runtime_id_is_valid(&expected_mount_id) ||
        fastfs_runtime_id_is_zero(&expected_mount_id) ||
        !fastfs_runtime_id_is_valid(&expected_worker_id) ||
        fastfs_runtime_id_is_zero(&expected_worker_id) ||
        fastfs_runtime_id_equal(&expected_mount_id, &expected_worker_id)) {
        return set_error(ERROR_INVALID_PARAMETER, error);
    }
    if (!valid() || !control_ready_for_epoch(expected_service_epoch) ||
        !fastfs_runtime_id_equal(&control_mount_id_, &expected_mount_id) ||
        !fastfs_runtime_id_equal(&control_worker_id_, &expected_worker_id)) {
        return set_error(ERROR_BUSY, error);
    }
    if (observe_process(identity_.process_id,
                        identity_.process_creation_time) !=
        ServiceOwnedWorkerProcessObservation::ExactAlive) {
        return set_error(ERROR_PROCESS_ABORTED, error);
    }
    if (stop_event != nullptr &&
        WaitForSingleObject(stop_event, 0) == WAIT_OBJECT_0) {
        return set_error(ERROR_CANCELLED, error);
    }

    fastfs_request_id request_id{};
    DWORD detail = ERROR_SUCCESS;
    if (!generate_runtime_id(&request_id, &detail))
        return set_error(detail, error);
    const fastfs_worker_descriptor_ref expected_descriptor =
        control_descriptor_;

    /* STOP 一经尝试就不能再把旧 READY 握手当作可复用控制面。写失败也可能
     * 是对端已经收到完整命令、但回执丢失；上层须重新观察进程和 owner journal。 */
    control_ready_service_epoch_ = 0;
    fastfs_runtime_id_init(&control_mount_id_);
    fastfs_runtime_id_init(&control_worker_id_);
    fastfs_worker_descriptor_ref_init(&control_descriptor_);
    control_registration_token_.fill(0);
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    if (!write_worker_frame(
            control_pipe_, process_, stop_event, deadline,
            FASTFS_WORKER_MESSAGE_STOP, FASTFS_IPC_FRAME_FLAG_REQUEST,
            request_id, nullptr, 0, &detail)) {
        return set_error(detail, error);
    }

    bool draining = false;
    bool stopped_status = false;
    while (!stopped_status) {
        fastfs_ipc_frame_header header{};
        std::vector<uint8_t> payload;
        if (!read_worker_frame(control_pipe_, process_, stop_event, deadline,
                               &header, &payload, &detail) ||
            header.message_type != FASTFS_WORKER_MESSAGE_STATUS ||
            header.flags != FASTFS_IPC_FRAME_FLAG_RESPONSE ||
            fastfs_runtime_id_is_zero(&header.request_id) ||
            payload.size() != sizeof(fastfs_worker_status)) {
            return set_error(detail == ERROR_SUCCESS ? ERROR_INVALID_DATA
                                                       : detail,
                             error);
        }
        fastfs_worker_status status{};
        std::memcpy(&status, payload.data(), sizeof(status));
        if (!worker_status_matches_process(
                status, expected_worker_id, identity_.process_id,
                identity_.process_creation_time) ||
            status.phase != FASTFS_WORKER_PHASE_CONTROL) {
            return set_error(ERROR_ACCESS_DENIED, error);
        }
        if (!draining) {
            const bool descriptor_matches =
                worker_status_descriptor_matches(status,
                                                 expected_descriptor);
            if (status.state != FASTFS_WORKER_STATE_DRAINING ||
                status.status != FASTFS_STATUS_OK || status.ready != 0 ||
                status.registration_valid != 1 ||
                status.service_epoch != expected_service_epoch ||
                !descriptor_matches) {
                return set_error(ERROR_INVALID_DATA, error);
            }
            draining = true;
            if (observe_process(identity_.process_id,
                                identity_.process_creation_time) !=
                ServiceOwnedWorkerProcessObservation::ExactAlive) {
                return set_error(ERROR_PROCESS_ABORTED, error);
            }
            continue;
        }
        if (status.state != FASTFS_WORKER_STATE_STOPPED ||
            status.status != FASTFS_STATUS_OK || status.ready != 0 ||
            status.registration_valid != 0 || status.service_epoch != 0) {
            return set_error(ERROR_INVALID_DATA, error);
        }
        stopped_status = true;
    }

    for (;;) {
        const DWORD remaining = remaining_timeout_ms(deadline);
        if (remaining == 0) return set_error(ERROR_TIMEOUT, error);
        HANDLE waits[2] = {process_, stop_event};
        const DWORD count = stop_event == nullptr ? 1 : 2;
        const DWORD wait = WaitForMultipleObjects(count, waits, FALSE, remaining);
        if (wait == WAIT_OBJECT_0) break;
        if (stop_event != nullptr && wait == WAIT_OBJECT_0 + 1)
            return set_error(ERROR_CANCELLED, error);
        if (wait == WAIT_TIMEOUT) return set_error(ERROR_TIMEOUT, error);
        if (wait == WAIT_FAILED) return set_error(GetLastError(), error);
        return set_error(ERROR_INVALID_HANDLE, error);
    }
    if (observe_process(identity_.process_id,
                        identity_.process_creation_time) !=
        ServiceOwnedWorkerProcessObservation::ExactDead) {
        return set_error(ERROR_ACCESS_DENIED, error);
    }
    if (error != nullptr) *error = ERROR_SUCCESS;
    SetLastError(ERROR_SUCCESS);
    return true;
}

bool ServiceOwnedWorker::copy_ready_registration_lease(
    RegistrationLease *out) const
{
    if (out == nullptr) return false;
    *out = RegistrationLease{};
    if (!valid() || control_ready_service_epoch_ == 0 ||
        security_id_is_zero(control_registration_token_) ||
        observe_process(identity_.process_id,
                        identity_.process_creation_time) !=
            ServiceOwnedWorkerProcessObservation::ExactAlive) {
        return false;
    }

    RegistrationLease lease{};
    std::memcpy(lease.stable_id.data(), control_worker_id_.bytes,
                lease.stable_id.size());
    lease.registration_token = control_registration_token_;
    lease.role = RegistrationRole::Worker;
    lease.service_epoch = control_ready_service_epoch_;
    try {
        lease.peer = identity_;
    } catch (...) {
        return false;
    }
    if (!lease.is_valid()) return false;
    *out = std::move(lease);
    return true;
}

void ServiceOwnedWorker::reset() noexcept
{
    if (control_pipe_ != nullptr && control_pipe_ != INVALID_HANDLE_VALUE)
        CloseHandle(control_pipe_);
    control_pipe_ = INVALID_HANDLE_VALUE;
    if (launch_gate_ != nullptr && launch_gate_ != INVALID_HANDLE_VALUE)
        CloseHandle(launch_gate_);
    launch_gate_ = nullptr;
    if (launch_thread_ != nullptr && launch_thread_ != INVALID_HANDLE_VALUE)
        CloseHandle(launch_thread_);
    launch_thread_ = nullptr;
    if (launch_job_ != nullptr && launch_job_ != INVALID_HANDLE_VALUE)
        CloseHandle(launch_job_);
    launch_job_ = nullptr;
    if (process_ != nullptr && process_ != INVALID_HANDLE_VALUE)
        CloseHandle(process_);
    process_ = nullptr;
    control_pipe_name_.clear();
    launch_job_name_.clear();
    launch_gate_name_.clear();
    identity_ = PeerIdentity{};
    image_bundle_ = TrustedWorkerBundle{};
    launch_phase_ = ServiceOwnedWorkerLaunchPhase::None;
    gated_initial_ready_observed_ = false;
    control_ready_service_epoch_ = 0;
    fastfs_runtime_id_init(&control_mount_id_);
    fastfs_runtime_id_init(&control_worker_id_);
    fastfs_worker_descriptor_ref_init(&control_descriptor_);
    control_registration_token_.fill(0);
}

ServiceOwnedWorkerTable::AdoptionReservation::~AdoptionReservation()
{
    reset();
}

ServiceOwnedWorkerTable::AdoptionReservation::AdoptionReservation(
    AdoptionReservation &&other) noexcept
    : owner_(other.owner_), stable_id_(other.stable_id_),
      node_(std::move(other.node_))
{
    other.owner_ = nullptr;
    other.stable_id_ = SecurityId{};
}

ServiceOwnedWorkerTable::AdoptionReservation &
ServiceOwnedWorkerTable::AdoptionReservation::operator=(
    AdoptionReservation &&other) noexcept
{
    if (this != &other) {
        reset();
        owner_ = other.owner_;
        stable_id_ = other.stable_id_;
        node_ = std::move(other.node_);
        other.owner_ = nullptr;
        other.stable_id_ = SecurityId{};
    }
    return *this;
}

void ServiceOwnedWorkerTable::AdoptionReservation::reset() noexcept
{
    if (owner_ != nullptr) owner_->release_adoption_reservation(stable_id_);
    owner_ = nullptr;
    stable_id_ = SecurityId{};
    node_ = WorkerMap::node_type{};
}

bool ServiceOwnedWorkerTable::reserve_adoption(
    const SecurityId &stable_id,
    AdoptionReservation *out) noexcept
{
    if (out == nullptr || out->active() || security_id_is_zero(stable_id))
        return false;

    WorkerMap::node_type prepared_node;
    try {
        WorkerMap staging;
        const auto prepared = std::make_shared<ServiceOwnedWorker>();
        const auto inserted = staging.emplace(stable_id, prepared);
        if (!inserted.second) return false;
        prepared_node = staging.extract(inserted.first);
    } catch (...) {
        return false;
    }

    try {
        std::lock_guard<std::mutex> lock(mutex_);
        if (workers_.find(stable_id) != workers_.end() ||
            reserved_ids_.find(stable_id) != reserved_ids_.end()) {
            return false;
        }
        if (!reserved_ids_.insert(stable_id).second) return false;
        out->owner_ = this;
        out->stable_id_ = stable_id;
        out->node_ = std::move(prepared_node);
        return true;
    } catch (...) {
        return false;
    }
}

bool ServiceOwnedWorkerTable::adopt_reserved(
    AdoptionReservation *reservation,
    ServiceOwnedWorker *source) noexcept
{
    if (reservation == nullptr || reservation->owner_ != this ||
        reservation->node_.empty() || source == nullptr ||
        source->process_handle() == nullptr ||
        source->process_handle() == INVALID_HANDLE_VALUE ||
        !source->identity().is_valid()) {
        return false;
    }

    try {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto reserved = reserved_ids_.find(reservation->stable_id_);
        if (reserved == reserved_ids_.end() ||
            workers_.find(reservation->stable_id_) != workers_.end()) {
            return false;
        }

        /* Node handle carries both map node and shared control block, so insert
         * does not allocate after the Supervisor has created a process. */
        auto inserted = workers_.insert(std::move(reservation->node_));
        if (!inserted.inserted) {
            reservation->node_ = std::move(inserted.node);
            return false;
        }

        /* ServiceOwnedWorker move assignment is noexcept; HANDLE custody changes
         * only after the already allocated node is visible in the table. */
        *inserted.position->second = std::move(*source);
        reserved_ids_.erase(reserved);
        reservation->owner_ = nullptr;
        reservation->stable_id_ = SecurityId{};
        return true;
    } catch (...) {
        return false;
    }
}

void ServiceOwnedWorkerTable::release_adoption_reservation(
    const SecurityId &stable_id) noexcept
{
    try {
        std::lock_guard<std::mutex> lock(mutex_);
        reserved_ids_.erase(stable_id);
    } catch (...) {
        /* std::mutex/set erase are non-allocating; fail closed if the runtime
         * nevertheless reports an exceptional synchronization failure. */
    }
}

bool ServiceOwnedWorkerTable::adopt(const SecurityId &stable_id,
                                    ServiceOwnedWorker *source)
{
    if (security_id_is_zero(stable_id) || source == nullptr ||
        source->process_handle() == nullptr ||
        source->process_handle() == INVALID_HANDLE_VALUE ||
        !source->identity().is_valid()) {
        return false;
    }

    AdoptionReservation reservation;
    return reserve_adoption(stable_id, &reservation) &&
        adopt_reserved(&reservation, source);
}

bool ServiceOwnedWorkerTable::acquire(const SecurityId &stable_id,
                                      Lease *out) const noexcept
{
    if (out == nullptr) return false;
    *out = Lease{};
    if (security_id_is_zero(stable_id)) return false;

    try {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto found = workers_.find(stable_id);
        if (found == workers_.end() || found->second == nullptr) return false;
        out->worker_ = found->second;
        return true;
    } catch (...) {
        *out = Lease{};
        return false;
    }
}

ServiceOwnedWorkerProcessObservation ServiceOwnedWorkerTable::observe(
    const SecurityId &stable_id,
    DWORD expected_process_id,
    uint64_t expected_creation_time,
    const PeerIdentity &expected_peer) const noexcept
{
    if (security_id_is_zero(stable_id) || expected_process_id == 0 ||
        expected_creation_time == 0 || !expected_peer.is_valid())
        return ServiceOwnedWorkerProcessObservation::Unknown;

    std::shared_ptr<ServiceOwnedWorker> worker;
    try {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto found = workers_.find(stable_id);
        if (found == workers_.end() || found->second == nullptr)
            return ServiceOwnedWorkerProcessObservation::NotTracked;
        worker = found->second;
    } catch (...) {
        return ServiceOwnedWorkerProcessObservation::Unknown;
    }
    if (!identity_matches_exact_peer(worker->identity(), expected_peer))
        return ServiceOwnedWorkerProcessObservation::IdentityMismatch;
    return worker->observe_process(expected_process_id, expected_creation_time);
}

bool ServiceOwnedWorkerTable::erase_if_exact_dead(
    const SecurityId &stable_id,
    DWORD expected_process_id,
    uint64_t expected_creation_time,
    const PeerIdentity &expected_peer) noexcept
{
    if (security_id_is_zero(stable_id) || !expected_peer.is_valid())
        return false;
    try {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto found = workers_.find(stable_id);
        if (found == workers_.end() || found->second == nullptr) return false;
        const std::shared_ptr<ServiceOwnedWorker> worker = found->second;
        /* map + this local reference are the only allowed owners at removal. */
        if (worker.use_count() != 2 ||
            !identity_matches_exact_peer(worker->identity(), expected_peer) ||
            worker->observe_process(expected_process_id,
                                    expected_creation_time) !=
                ServiceOwnedWorkerProcessObservation::ExactDead) {
            return false;
        }
        workers_.erase(found);
        return true;
    } catch (...) {
        return false;
    }
}

size_t ServiceOwnedWorkerTable::size() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return workers_.size();
}

bool ServiceWorkerSupervisor::initialize(DWORD *error)
{
    std::vector<uint8_t> service_sid;
    DWORD sid_error = ERROR_SUCCESS;
    if (!derive_fastfs_service_sid(&service_sid, &sid_error))
        return set_error(sid_error, error);
    return initialize_with_sid(service_sid, error);
}

bool ServiceWorkerSupervisor::validate_worker_bundle(DWORD *error) const
{
    if (!ready_) return set_error(ERROR_INVALID_STATE, error);
    try {
        std::wstring service_image;
        std::wstring executable;
        std::wstring working_directory;
        if (!worker_executable_path(&service_image, &executable,
                                    &working_directory, error)) {
            return false;
        }
        TrustedWorkerBundle bundle;
#if defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
        /* 合成 child 测试不模拟安装包；真实 bundle gate 由专用 Service E2E 覆盖。 */
        (void)service_image;
        (void)working_directory;
        (void)bundle;
        if (error != nullptr) *error = ERROR_SUCCESS;
        return true;
#else
        return verify_service_worker_bundle(service_image, executable, &bundle,
                                            error);
#endif
    } catch (const std::bad_alloc &) {
        return set_error(ERROR_NOT_ENOUGH_MEMORY, error);
    } catch (...) {
        return set_error(ERROR_GEN_FAILURE, error);
    }
}

#if defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
bool ServiceWorkerSupervisor::initialize_for_test(
    const std::vector<uint8_t> &worker_sid,
    DWORD *error)
{
    return initialize_with_sid(worker_sid, error);
}

bool ServiceWorkerSupervisor::set_worker_executable_for_test(
    const std::wstring &path,
    DWORD *error)
{
    if (!ready_ || path.empty() || path.find(L'\0') != std::wstring::npos)
        return set_error(ERROR_INVALID_PARAMETER, error);
    std::vector<wchar_t> full_path(32768, L'\0');
    const DWORD full_length = GetFullPathNameW(
        path.c_str(), static_cast<DWORD>(full_path.size()),
        full_path.data(), nullptr);
    if (full_length == 0 || full_length >= full_path.size())
        return set_error(GetLastError() == ERROR_SUCCESS
                             ? ERROR_FILENAME_EXCED_RANGE : GetLastError(),
                         error);
    const DWORD attributes = GetFileAttributesW(full_path.data());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) !=
            0) {
        return set_error(attributes == INVALID_FILE_ATTRIBUTES
                             ? GetLastError() : ERROR_ACCESS_DENIED,
                         error);
    }
    try {
        test_worker_executable_path_.assign(full_path.data(), full_length);
    } catch (...) {
        return set_error(ERROR_NOT_ENOUGH_MEMORY, error);
    }
    if (error != nullptr) *error = ERROR_SUCCESS;
    return true;
}
#endif

bool ServiceWorkerSupervisor::initialize_with_sid(
    const std::vector<uint8_t> &worker_sid,
    DWORD *error)
{
    ready_ = false;
    worker_sid_.clear();
    if (!sid_is_valid(worker_sid))
        return set_error(ERROR_INVALID_SID, error);
    HANDLE raw_token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token) == FALSE)
        return set_error(GetLastError(), error);
    ScopedHandle token(raw_token);
    if (!token_contains_sid(token.get(),
                            const_cast<uint8_t *>(worker_sid.data())) ||
        !token_can_own_sid(token.get(),
                           const_cast<uint8_t *>(worker_sid.data())))
        return set_error(ERROR_ACCESS_DENIED, error);
    try {
        worker_sid_ = worker_sid;
    } catch (...) {
        return set_error(ERROR_NOT_ENOUGH_MEMORY, error);
    }
    ready_ = true;
    if (error != nullptr) *error = ERROR_SUCCESS;
    return true;
}

bool ServiceWorkerSupervisor::generate_control_pipe_name(
    std::wstring *out,
    DWORD *error)
{
    if (out == nullptr) return set_error(ERROR_INVALID_PARAMETER, error);
    std::array<uint8_t, 16> random{};
    if (BCryptGenRandom(nullptr, random.data(),
                        static_cast<ULONG>(random.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        return set_error(ERROR_GEN_FAILURE, error);
    }
    static constexpr wchar_t hex[] = L"0123456789abcdef";
    try {
        std::wstring value = k_pipe_prefix;
        value.reserve(std::wcslen(k_pipe_prefix) + random.size() * 2);
        for (uint8_t byte : random) {
            value.push_back(hex[byte >> 4]);
            value.push_back(hex[byte & 0x0f]);
        }
        *out = std::move(value);
    } catch (...) {
        return set_error(ERROR_NOT_ENOUGH_MEMORY, error);
    }
    if (error != nullptr) *error = ERROR_SUCCESS;
    return true;
}

bool ServiceWorkerSupervisor::launch_worker(
    const std::vector<std::wstring> &arguments,
    const std::wstring &control_pipe_name,
    HANDLE stop_event,
    DWORD timeout_ms,
    const AdmitProcess &admit,
    const RollbackAdmission &rollback,
    ServiceOwnedWorker *out,
    DWORD *error)
{
    return launch_worker_impl(arguments, control_pipe_name, stop_event,
                             timeout_ms, admit, rollback, false, out, error);
}

bool ServiceWorkerSupervisor::create_admitted_temporary_worker(
    const std::vector<std::wstring> &arguments,
    const std::wstring &control_pipe_name, const AdmitProcess &admit,
    const RollbackAdmission &rollback, ServiceOwnedWorker *out, DWORD *error)
{
    return launch_worker_impl(arguments, control_pipe_name, nullptr,
                             10000, admit, rollback, true, out, error);
}

bool ServiceWorkerSupervisor::launch_worker_impl(
    const std::vector<std::wstring> &arguments,
    const std::wstring &control_pipe_name, HANDLE stop_event, DWORD timeout_ms,
    const AdmitProcess &admit, const RollbackAdmission &rollback,
    bool temporary_scoped, ServiceOwnedWorker *out, DWORD *error)
{
    if (out == nullptr) return set_error(ERROR_INVALID_PARAMETER, error);
    if (out->valid() || out->needs_cleanup())
        return set_error(ERROR_BUSY, error);
    *out = ServiceOwnedWorker{};
    if (!ready_ || !admit || !rollback ||
        !valid_control_pipe_name(control_pipe_name) || timeout_ms == 0 ||
        timeout_ms > k_pipe_timeout_max_ms) {
        return set_error(ERROR_INVALID_PARAMETER, error);
    }
    if (stop_event != nullptr &&
        WaitForSingleObject(stop_event, 0) == WAIT_OBJECT_0)
        return set_error(ERROR_CANCELLED, error);

    try {
    PipeSecurity security;
    if (!build_pipe_security(worker_sid_, &security, error)) return false;
    HANDLE raw_pipe = CreateNamedPipeW(
        control_pipe_name.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
            PIPE_REJECT_REMOTE_CLIENTS,
        1,
        64 * 1024,
        64 * 1024,
        0,
        &security.attributes);
    if (raw_pipe == INVALID_HANDLE_VALUE)
        return set_error(GetLastError(), error);
    ScopedHandle pipe(raw_pipe);

    std::wstring service_image;
    std::wstring executable;
    std::wstring working_directory;
    if (!worker_executable_path(&service_image, &executable,
                                &working_directory, error))
        return false;
#if defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    if (!test_worker_executable_path_.empty()) {
        const std::wstring::size_type slash =
            test_worker_executable_path_.find_last_of(L"\\/");
        if (slash == std::wstring::npos || slash == 0)
            return set_error(ERROR_BAD_PATHNAME, error);
        executable = test_worker_executable_path_;
        service_image = executable;
        working_directory = executable.substr(0, slash);
    }
#endif
    TrustedWorkerBundle image_bundle;
#if !defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    if (!verify_service_worker_bundle(service_image, executable, &image_bundle,
                                      error)) return false;
#endif
    std::wstring command_line = quote_argument(executable);
    for (const std::wstring &argument : arguments) {
        if (argument.find(L'\0') != std::wstring::npos)
            return set_error(ERROR_INVALID_PARAMETER, error);
        command_line.push_back(L' ');
        command_line.append(quote_argument(argument));
    }
    command_line.append(L" --control-pipe ");
    command_line.append(quote_argument(control_pipe_name));
    command_line.append(L" --service-owned");
    if (command_line.size() >= 32767)
        return set_error(ERROR_FILENAME_EXCED_RANGE, error);
    std::vector<wchar_t> mutable_command;
    try {
        mutable_command.assign(command_line.begin(), command_line.end());
        mutable_command.push_back(L'\0');
    } catch (...) {
        return set_error(ERROR_NOT_ENOUGH_MEMORY, error);
    }

    std::vector<wchar_t> child_environment;
    if (!build_sanitized_worker_environment(&child_environment, error))
        return false;

    ScopedHandle job;
    std::wstring job_name;
    std::vector<uint8_t> attribute_storage;
    struct AttributeGuard final {
        LPPROC_THREAD_ATTRIBUTE_LIST value = nullptr;
        ~AttributeGuard() { if (value) DeleteProcThreadAttributeList(value); }
    } attribute_guard;
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(STARTUPINFOW);
    DWORD creation_flags = CREATE_NO_WINDOW | CREATE_SUSPENDED |
                           CREATE_UNICODE_ENVIRONMENT;
    if (temporary_scoped) {
        job_name = L"Global\\FastFS.ServiceWorker.TemporaryJob." +
            control_pipe_name.substr(std::wcslen(k_pipe_prefix));
        SetLastError(ERROR_SUCCESS);
        job.reset(CreateJobObjectW(&security.attributes, job_name.c_str()));
        if (job.get() == nullptr) return set_error(GetLastError(), error);
        if (GetLastError() == ERROR_ALREADY_EXISTS)
            return set_error(ERROR_ALREADY_EXISTS, error);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        if (!SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation,
                                     &limits, sizeof(limits)))
            return set_error(GetLastError(), error);
        SIZE_T bytes = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
        if (!bytes) return set_error(GetLastError(), error);
        attribute_storage.resize(bytes);
        auto *attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(
            attribute_storage.data());
        if (!InitializeProcThreadAttributeList(attributes, 1, 0, &bytes))
            return set_error(GetLastError(), error);
        attribute_guard.value = attributes;
        HANDLE jobs[] = {job.get()};
        if (!UpdateProcThreadAttribute(attributes, 0,
                PROC_THREAD_ATTRIBUTE_JOB_LIST, jobs, sizeof(jobs), nullptr, nullptr))
            return set_error(GetLastError(), error);
        startup.StartupInfo.cb = sizeof(startup);
        startup.lpAttributeList = attributes;
        creation_flags |= EXTENDED_STARTUPINFO_PRESENT;
    }
    PROCESS_INFORMATION process_info{};
    if (CreateProcessW(executable.c_str(), mutable_command.data(), nullptr,
                       nullptr, FALSE, creation_flags,
                       child_environment.data(), working_directory.c_str(), &startup.StartupInfo,
                       &process_info) == FALSE) {
        return set_error(GetLastError(), error);
    }
    ScopedHandle process(process_info.hProcess);
    ScopedHandle thread(process_info.hThread);

    PeerIdentity expected;
    LaunchFailureGuard failure_guard(process, image_bundle, rollback,
                                     expected, out);
    HANDLE raw_child_token = nullptr;
    const bool identity_captured =
        capture_process_identity_from_handle(process.get(), &expected);
    const bool child_token_opened = identity_captured &&
        OpenProcessToken(process.get(), TOKEN_QUERY, &raw_child_token) != FALSE;
    ScopedHandle child_token(raw_child_token);
    if (!identity_captured || !child_token_opened ||
        !token_contains_sid(child_token.get(),
                            const_cast<uint8_t *>(worker_sid_.data()))) {
        const DWORD failure = identity_captured && child_token_opened
            ? ERROR_ACCESS_DENIED : GetLastError();
        return set_error(failure == ERROR_SUCCESS ? ERROR_ACCESS_DENIED
                                                   : failure,
                         error);
    }

    DWORD admission_error = ERROR_SUCCESS;
    failure_guard.mark_admission_attempted();
    if (!admit(process.get(), expected, &admission_error)) {
        return set_error(admission_error == ERROR_SUCCESS
                             ? ERROR_ACCESS_DENIED : admission_error,
                         error);
    }

    if (temporary_scoped) {
        out->control_pipe_name_ = control_pipe_name;
        out->launch_job_name_ = job_name;
        out->identity_ = std::move(expected);
        out->image_bundle_ = std::move(image_bundle);
        out->launch_phase_ = ServiceOwnedWorkerLaunchPhase::TemporarySuspended;
        out->process_ = process.release();
        out->control_pipe_ = pipe.release();
        out->launch_job_ = job.release();
        out->launch_thread_ = thread.release();
        failure_guard.commit();
        if (error) *error = ERROR_SUCCESS;
        return true;
    }

    const DWORD resume_result = ResumeThread(thread.get());
    if (resume_result == static_cast<DWORD>(-1)) {
        const DWORD failure = GetLastError();
        return set_error(failure, error);
    }
    thread.reset();

    DWORD connect_error = ERROR_SUCCESS;
    if (!connect_and_authenticate(pipe.get(), process.get(), stop_event,
                                   timeout_ms, expected, &connect_error)) {
        DWORD child_exit_code = STILL_ACTIVE;
        if (GetExitCodeProcess(process.get(), &child_exit_code) != FALSE &&
            child_exit_code != STILL_ACTIVE && child_exit_code != ERROR_SUCCESS) {
            /* Preserve the concrete Worker startup status when the child
             * exits before the private pipe handshake; the caller still
             * treats the process as unowned and rolls the durable arm back. */
            return set_error(child_exit_code, error);
        }
        return set_error(connect_error, error);
    }

    out->control_pipe_name_ = control_pipe_name;
    out->identity_ = std::move(expected);
    out->process_ = process.get();
    out->control_pipe_ = pipe.get();
    out->image_bundle_ = std::move(image_bundle);
    failure_guard.commit();
    process.release();
    pipe.release();
    if (error != nullptr) *error = ERROR_SUCCESS;
    return true;
    } catch (const std::bad_alloc &) {
        return set_error(ERROR_NOT_ENOUGH_MEMORY, error);
    } catch (...) {
        return set_error(ERROR_GEN_FAILURE, error);
    }
}

bool ServiceWorkerSupervisor::release_temporary_worker_start_and_connect(
    ServiceOwnedWorker *worker, HANDLE stop_event, DWORD timeout_ms, DWORD *error)
{
    if (!ready_ || !worker || !worker->needs_cleanup() ||
        worker->launch_phase_ != ServiceOwnedWorkerLaunchPhase::TemporarySuspended ||
        !worker->launch_thread_ || !worker->launch_job_ || timeout_ms == 0 ||
        timeout_ms > k_pipe_timeout_max_ms)
        return set_error(ERROR_INVALID_PARAMETER, error);
    if (stop_event && WaitForSingleObject(stop_event, 0) == WAIT_OBJECT_0)
        return set_error(ERROR_CANCELLED, error);
    BOOL member = FALSE;
    if (!IsProcessInJob(worker->process_, worker->launch_job_, &member) || !member)
        return set_error(ERROR_ACCESS_DENIED, error);
    const DWORD previous = ResumeThread(worker->launch_thread_);
    if (previous == static_cast<DWORD>(-1)) return set_error(GetLastError(), error);
    CloseHandle(worker->launch_thread_);
    worker->launch_thread_ = nullptr;
    worker->launch_phase_ = ServiceOwnedWorkerLaunchPhase::TemporaryStartReleased;
    if (previous != 1) return set_error(ERROR_INVALID_STATE, error);
    if (!connect_and_authenticate(worker->control_pipe_, worker->process_,
            stop_event, timeout_ms, worker->identity_, error)) return false;
    worker->launch_phase_ = ServiceOwnedWorkerLaunchPhase::TemporaryControlConnected;
    if (error) *error = ERROR_SUCCESS;
    return true;
}

bool ServiceWorkerSupervisor::prove_temporary_launch_quiescent(
    const std::wstring &control_pipe_name, DWORD launcher_pid,
    uint64_t launcher_creation_time, DWORD *error,
    TemporaryLaunchQuiescenceProof *proof) const
{
    if (proof) *proof = TemporaryLaunchQuiescenceProof{};
    if (!ready_ || !valid_control_pipe_name(control_pipe_name) ||
        !launcher_pid || !launcher_creation_time)
        return set_error(ERROR_INVALID_PARAMETER, error);
    /* 必须先排除旧启动者继续创建的能力，再查询 Job；不能倒置顺序。 */
    ScopedHandle launcher(OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                                      FALSE, launcher_pid));
    if (!launcher.get()) {
        if (GetLastError() != ERROR_INVALID_PARAMETER)
            return set_error(GetLastError(), error);
    } else {
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!GetProcessTimes(launcher.get(), &created, &exited, &kernel, &user))
            return set_error(GetLastError(), error);
        const uint64_t stamp = (static_cast<uint64_t>(created.dwHighDateTime) << 32) |
                               created.dwLowDateTime;
        if (stamp != launcher_creation_time)
            return set_error(ERROR_INVALID_DATA, error);
        const DWORD wait = WaitForSingleObject(launcher.get(), 0);
        if (wait != WAIT_OBJECT_0)
            return set_error(wait == WAIT_TIMEOUT ? ERROR_BUSY : GetLastError(), error);
    }
    try {
        const std::wstring name = L"Global\\FastFS.ServiceWorker.TemporaryJob." +
            control_pipe_name.substr(std::wcslen(k_pipe_prefix));
        ScopedHandle job(OpenJobObjectW(JOB_OBJECT_QUERY | READ_CONTROL, FALSE, name.c_str()));
        if (!job.get()) {
            /* 命名对象消失不是终止完成屏障；not-found 也必须保持未知。 */
            return set_error(GetLastError(), error);
        } else {
            PSID owner = nullptr;
            PACL dacl = nullptr;
            PSECURITY_DESCRIPTOR descriptor = nullptr;
            const DWORD security_result = GetSecurityInfo(job.get(), SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &owner, nullptr, &dacl, nullptr, &descriptor);
            struct DescriptorGuard final {
                PSECURITY_DESCRIPTOR value;
                ~DescriptorGuard() { if (value) LocalFree(value); }
            } descriptor_guard{descriptor};
            SECURITY_DESCRIPTOR_CONTROL control{};
            DWORD revision = 0;
            ACL_SIZE_INFORMATION acl_info{};
            bool security_valid = security_result == ERROR_SUCCESS && owner && dacl &&
                EqualSid(owner, const_cast<uint8_t *>(worker_sid_.data())) &&
                GetSecurityDescriptorControl(descriptor, &control, &revision) &&
                (control & SE_DACL_PROTECTED) &&
                GetAclInformation(dacl, &acl_info, sizeof(acl_info), AclSizeInformation) &&
                acl_info.AceCount == 2;
            bool saw_worker = false, saw_system = false;
            for (DWORD i = 0; security_valid && i < acl_info.AceCount; ++i) {
                void *raw = nullptr;
                if (!GetAce(dacl, i, &raw) || !raw) { security_valid = false; break; }
                const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(raw);
                if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || ace->Header.AceFlags ||
                    ace->Header.AceSize < sizeof(ACCESS_ALLOWED_ACE)) { security_valid = false; break; }
                PSID sid = const_cast<DWORD *>(&ace->SidStart);
                if (!IsValidSid(sid) || offsetof(ACCESS_ALLOWED_ACE, SidStart) + GetLengthSid(sid) >
                        ace->Header.AceSize) { security_valid = false; break; }
                if (EqualSid(sid, const_cast<uint8_t *>(worker_sid_.data()))) saw_worker = true;
                else if (IsWellKnownSid(sid, WinLocalSystemSid)) saw_system = true;
                else security_valid = false;
            }
            /* 不从一个同名、第三方可控的空 Job 获取终态证明。 */
            if (!security_valid || !saw_worker || !saw_system)
                return set_error(ERROR_ACCESS_DENIED, error);
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
            if (!QueryInformationJobObject(job.get(), JobObjectExtendedLimitInformation,
                    &limits, sizeof(limits), nullptr))
                return set_error(GetLastError(), error);
            const DWORD required = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
                                   JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            if (limits.BasicLimitInformation.LimitFlags != required ||
                limits.BasicLimitInformation.ActiveProcessLimit != 1)
                return set_error(ERROR_INVALID_DATA, error);
            JOBOBJECT_BASIC_PROCESS_ID_LIST members{};
            if (!QueryInformationJobObject(job.get(), JobObjectBasicProcessIdList,
                    &members, sizeof(members), nullptr))
                return set_error(GetLastError(), error);
            if (members.NumberOfAssignedProcesses || members.NumberOfProcessIdsInList)
                return set_error(ERROR_BUSY, error);
        }
        if (proof) {
            proof->control_pipe_ = control_pipe_name;
            proof->launcher_pid_ = launcher_pid;
            proof->launcher_created_ = launcher_creation_time;
        }
        if (error) *error = ERROR_SUCCESS;
        return true;
    } catch (...) { return set_error(ERROR_NOT_ENOUGH_MEMORY, error); }
}

bool TemporaryLaunchQuiescenceProof::matches(
    const std::string &pipe, DWORD pid, uint64_t created) const noexcept
{
    if (!launcher_pid_ || !launcher_created_ || launcher_pid_ != pid ||
        launcher_created_ != created || pipe.size() != control_pipe_.size()) return false;
    for (size_t i = 0; i < pipe.size(); ++i)
        if (static_cast<unsigned char>(pipe[i]) != control_pipe_[i]) return false;
    return true;
}

bool ServiceWorkerSupervisor::create_admitted_gated_worker(
    const std::vector<std::wstring> &arguments,
    const std::wstring &control_pipe_name,
    const AdmitProcess &admit,
    const RollbackAdmission &rollback,
    ServiceOwnedWorker *out,
    DWORD *error)
{
    if (out == nullptr) return set_error(ERROR_INVALID_PARAMETER, error);
    if (out->valid() || out->needs_cleanup())
        return set_error(ERROR_BUSY, error);
    *out = ServiceOwnedWorker{};
    if (!ready_ || !admit || !rollback ||
        !valid_control_pipe_name(control_pipe_name)) {
        return set_error(ERROR_INVALID_PARAMETER, error);
    }

    /* The control-pipe token is already random and grammar-checked. Deriving
     * both names from it lets a later epoch deterministically reopen the
     * objects without persisting process-local HANDLE values. */
    const size_t pipe_prefix_length = std::wcslen(k_pipe_prefix);
    const std::wstring token = control_pipe_name.substr(pipe_prefix_length);
    const std::wstring job_name =
        L"Local\\FastFS.ServiceWorker.Job." + token;
    const std::wstring gate_name =
        L"Local\\FastFS.ServiceWorker.Gate." + token;

    try {
        PipeSecurity security;
        if (!build_pipe_security(worker_sid_, &security, error)) return false;
        HANDLE raw_pipe = CreateNamedPipeW(
            control_pipe_name.c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
                FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
                PIPE_REJECT_REMOTE_CLIENTS,
            1, 64 * 1024, 64 * 1024, 0, &security.attributes);
        if (raw_pipe == INVALID_HANDLE_VALUE)
            return set_error(GetLastError(), error);
        ScopedHandle pipe(raw_pipe);

        SetLastError(ERROR_SUCCESS);
        HANDLE raw_job = CreateJobObjectW(&security.attributes, job_name.c_str());
        if (raw_job == nullptr)
            return set_error(GetLastError(), error);
        if (GetLastError() == ERROR_ALREADY_EXISTS) {
            CloseHandle(raw_job);
            return set_error(ERROR_ALREADY_EXISTS, error);
        }
        ScopedHandle job(raw_job);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        if (SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation,
                                    &limits, sizeof(limits)) == FALSE) {
            return set_error(GetLastError(), error);
        }

        SetLastError(ERROR_SUCCESS);
        HANDLE raw_gate = CreateEventW(&security.attributes, TRUE, FALSE,
                                       gate_name.c_str());
        if (raw_gate == nullptr)
            return set_error(GetLastError(), error);
        if (GetLastError() == ERROR_ALREADY_EXISTS) {
            CloseHandle(raw_gate);
            return set_error(ERROR_ALREADY_EXISTS, error);
        }
        ScopedHandle gate(raw_gate);

        HANDLE child_job = nullptr;
        if (DuplicateHandle(GetCurrentProcess(), job.get(), GetCurrentProcess(),
                            &child_job, JOB_OBJECT_QUERY, TRUE, 0) == FALSE) {
            return set_error(GetLastError(), error);
        }
        ScopedHandle child_job_guard(child_job);
        HANDLE child_gate = nullptr;
        if (DuplicateHandle(GetCurrentProcess(), gate.get(), GetCurrentProcess(),
                            &child_gate, SYNCHRONIZE, TRUE, 0) == FALSE) {
            return set_error(GetLastError(), error);
        }
        ScopedHandle child_gate_guard(child_gate);

        std::wstring service_image;
        std::wstring executable;
        std::wstring working_directory;
        if (!worker_executable_path(&service_image, &executable,
                                    &working_directory, error)) {
            return false;
        }
#if defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
        if (!test_worker_executable_path_.empty()) {
            const std::wstring::size_type slash =
                test_worker_executable_path_.find_last_of(L"\\/");
            if (slash == std::wstring::npos || slash == 0)
                return set_error(ERROR_BAD_PATHNAME, error);
            executable = test_worker_executable_path_;
            service_image = executable;
            working_directory = executable.substr(0, slash);
        }
#endif
        TrustedWorkerBundle image_bundle;
#if !defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
        if (!verify_service_worker_bundle(service_image, executable,
                                          &image_bundle, error)) return false;
#endif

        auto handle_text = [](HANDLE value) {
            return std::to_wstring(static_cast<unsigned long long>(
                reinterpret_cast<uintptr_t>(value)));
        };
        std::wstring command_line = quote_argument(executable);
        for (const std::wstring &argument : arguments) {
            if (argument.find(L'\0') != std::wstring::npos)
                return set_error(ERROR_INVALID_PARAMETER, error);
            command_line.push_back(L' ');
            command_line.append(quote_argument(argument));
        }
        command_line.append(L" --control-pipe ");
        command_line.append(quote_argument(control_pipe_name));
        command_line.append(L" --service-owned --start-gate-handle ");
        command_line.append(handle_text(child_gate));
        command_line.append(L" --job-pin-handle ");
        command_line.append(handle_text(child_job));
        /* The gate may cover durable journal publication and table adoption;
         * do not reuse the short legacy 3s connect default for that window. */
        command_line.append(L" --timeout-ms 30000");
        if (command_line.size() >= 32767)
            return set_error(ERROR_FILENAME_EXCED_RANGE, error);

        SIZE_T attribute_bytes = 0;
        InitializeProcThreadAttributeList(nullptr, 2, 0, &attribute_bytes);
        if (attribute_bytes == 0)
            return set_error(GetLastError(), error);
        std::vector<uint8_t> attribute_storage(attribute_bytes);
        auto *attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(
            attribute_storage.data());
        if (InitializeProcThreadAttributeList(attributes, 2, 0,
                                              &attribute_bytes) == FALSE) {
            return set_error(GetLastError(), error);
        }
        struct AttributeGuard final {
            LPPROC_THREAD_ATTRIBUTE_LIST value = nullptr;
            ~AttributeGuard()
            {
                if (value != nullptr) DeleteProcThreadAttributeList(value);
            }
        } attribute_guard{attributes};
        HANDLE inherited_handles[] = {child_job, child_gate};
        HANDLE job_list[] = {job.get()};
        if (UpdateProcThreadAttribute(
                attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                inherited_handles, sizeof(inherited_handles), nullptr,
                nullptr) == FALSE ||
            UpdateProcThreadAttribute(
                attributes, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                job_list, sizeof(job_list), nullptr, nullptr) == FALSE) {
            return set_error(GetLastError(), error);
        }

        std::vector<wchar_t> mutable_command;
        mutable_command.assign(command_line.begin(), command_line.end());
        mutable_command.push_back(L'\0');
        std::vector<wchar_t> child_environment;
        if (!build_sanitized_worker_environment(&child_environment, error))
            return false;

        STARTUPINFOEXW startup{};
        startup.StartupInfo.cb = sizeof(startup);
        startup.lpAttributeList = attributes;
        PROCESS_INFORMATION process_info{};
        if (CreateProcessW(
                executable.c_str(), mutable_command.data(), nullptr, nullptr,
                TRUE,
                DETACHED_PROCESS | CREATE_UNICODE_ENVIRONMENT |
                    EXTENDED_STARTUPINFO_PRESENT,
                child_environment.data(), working_directory.c_str(),
                &startup.StartupInfo, &process_info) == FALSE) {
            return set_error(GetLastError(), error);
        }
        ScopedHandle process(process_info.hProcess);
        ScopedHandle thread(process_info.hThread);
        PeerIdentity expected;
        GatedProcessFailureGuard process_guard(process, rollback, expected);
        if (!capture_process_identity_from_handle(process.get(), &expected))
            return set_error(GetLastError(), error);
        HANDLE raw_child_token = nullptr;
        if (OpenProcessToken(process.get(), TOKEN_QUERY, &raw_child_token) ==
            FALSE) {
            return set_error(GetLastError(), error);
        }
        ScopedHandle child_token(raw_child_token);
        if (!token_contains_sid(child_token.get(),
                                const_cast<uint8_t *>(worker_sid_.data())) ||
            WaitForSingleObject(process.get(), 0) != WAIT_TIMEOUT) {
            return set_error(ERROR_ACCESS_DENIED, error);
        }

        DWORD admission_error = ERROR_SUCCESS;
        process_guard.mark_admission_attempted();
        if (!admit(process.get(), expected, &admission_error)) {
            const bool exited = terminate_unadmitted_process(process.get());
            if (exited) {
                return set_error(admission_error == ERROR_SUCCESS
                                     ? ERROR_ACCESS_DENIED : admission_error,
                                 error);
            }
            /* Do not claim rollback when exact process death is unproven. */
            out->process_ = process.release();
            out->control_pipe_ = pipe.release();
            out->launch_job_ = job.release();
            out->launch_gate_ = gate.release();
            out->control_pipe_name_ = control_pipe_name;
            out->launch_job_name_ = job_name;
            out->launch_gate_name_ = gate_name;
            out->identity_ = std::move(expected);
            out->image_bundle_ = std::move(image_bundle);
            out->launch_phase_ = ServiceOwnedWorkerLaunchPhase::GatedAdmitted;
            process_guard.commit();
            return set_error(ERROR_TIMEOUT, error);
        }
        out->control_pipe_name_ = control_pipe_name;
        out->launch_job_name_ = job_name;
        out->launch_gate_name_ = gate_name;
        out->identity_ = std::move(expected);
        out->image_bundle_ = std::move(image_bundle);
        out->launch_phase_ = ServiceOwnedWorkerLaunchPhase::GatedAdmitted;
        out->process_ = process.release();
        out->control_pipe_ = pipe.release();
        out->launch_job_ = job.release();
        out->launch_gate_ = gate.release();
        process_guard.commit();
        if (error != nullptr) *error = ERROR_SUCCESS;
        SetLastError(ERROR_SUCCESS);
        return true;
    } catch (const std::bad_alloc &) {
        return set_error(ERROR_NOT_ENOUGH_MEMORY, error);
    } catch (...) {
        return set_error(ERROR_GEN_FAILURE, error);
    }
}

bool ServiceWorkerSupervisor::prepare_gated_worker_for_recovery(
    const std::wstring &control_pipe_name,
    DWORD expected_process_id,
    uint64_t expected_creation_time,
    bool *gate_released,
    ServiceOwnedWorker *out,
    DWORD *error)
{
    if (gate_released != nullptr) *gate_released = false;
    if (out == nullptr || gate_released == nullptr)
        return set_error(ERROR_INVALID_PARAMETER, error);
    if (out->valid() || out->needs_cleanup())
        return set_error(ERROR_BUSY, error);
    *out = ServiceOwnedWorker{};
    if (!ready_ || !valid_control_pipe_name(control_pipe_name) ||
        expected_process_id == 0 || expected_creation_time == 0) {
        return set_error(ERROR_INVALID_PARAMETER, error);
    }

    /* 与 create_admitted_gated_worker 使用相同、由 durable pipe token
     * 确定的对象名。不得从 legacy .fmo 的任意 pipe name 推断曾有 Job。 */
    try {
        const std::wstring token = control_pipe_name.substr(
            std::wcslen(k_pipe_prefix));
        ServiceOwnedWorker candidate;
        if (!prepare_existing_worker_for_reattach(
                control_pipe_name, expected_process_id,
                expected_creation_time, &candidate, error)) {
            return false;
        }
        const std::wstring job_name =
            L"Local\\FastFS.ServiceWorker.Job." + token;
        const std::wstring gate_name =
            L"Local\\FastFS.ServiceWorker.Gate." + token;
        ScopedHandle job(OpenJobObjectW(
            JOB_OBJECT_QUERY, FALSE, job_name.c_str()));
        if (job.get() == nullptr) return set_error(GetLastError(), error);
        ScopedHandle gate(OpenEventW(
            SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE, gate_name.c_str()));
        bool released = false;
        if (gate.get() == nullptr) {
            const DWORD gate_error = GetLastError();
            /* Worker 在 gate wait 后会关闭自己的 duplicate，旧 Host 也会
             * 关闭 parent handle；此时命名 Event 自然消失。对已落盘的
             * WorkerStartArmed，精确 Job/进程身份足以把“已消费 gate”与
             * “非法普通进程”区分开；其它错误仍严格拒绝。 */
            if (gate_error != ERROR_FILE_NOT_FOUND &&
                gate_error != ERROR_PATH_NOT_FOUND) {
                return set_error(gate_error, error);
            }
            released = true;
        } else {
            const DWORD gate_state = WaitForSingleObject(gate.get(), 0);
            if (gate_state == WAIT_OBJECT_0) {
                released = true;
                gate.reset();
            } else if (gate_state != WAIT_TIMEOUT) {
                return set_error(GetLastError() == ERROR_SUCCESS
                                     ? ERROR_INVALID_HANDLE : GetLastError(),
                                 error);
            }
        }
        if (!exact_single_job_member(job.get(), candidate.process_,
                                     expected_process_id, error)) {
            return false;
        }

        PipeSecurity security;
        if (!build_pipe_security(worker_sid_, &security, error)) return false;
        ScopedHandle pipe(CreateNamedPipeW(
            control_pipe_name.c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
                FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
                PIPE_REJECT_REMOTE_CLIENTS,
            1, 64 * 1024, 64 * 1024, 0, &security.attributes));
        if (pipe.get() == INVALID_HANDLE_VALUE)
            return set_error(GetLastError(), error);

        /* 新 listener 已抢到唯一 first instance，但旧 Service 与同 SID
         * Worker 的时序仍不能仅凭名称证明；返回前再次核对 exact 对象。 */
        PeerIdentity current;
        if (!capture_process_identity_from_handle(candidate.process_, &current) ||
            !identity_matches_exact_peer(candidate.identity_, current) ||
            WaitForSingleObject(candidate.process_, 0) != WAIT_TIMEOUT) {
            return set_error(ERROR_ACCESS_DENIED, error);
        }
        if (!exact_single_job_member(job.get(), candidate.process_,
                                     expected_process_id, error)) {
            return false;
        }
        if (gate.get() != nullptr) {
            const DWORD gate_state = WaitForSingleObject(gate.get(), 0);
            if (gate_state == WAIT_OBJECT_0) {
                released = true;
                gate.reset();
            } else if (gate_state != WAIT_TIMEOUT) {
                return set_error(GetLastError() == ERROR_SUCCESS
                                     ? ERROR_INVALID_HANDLE : GetLastError(),
                                 error);
            }
        }

        candidate.launch_job_name_ = job_name;
        candidate.launch_gate_name_ = gate_name;
        candidate.launch_phase_ = released
            ? ServiceOwnedWorkerLaunchPhase::GatedStartReleased
            : ServiceOwnedWorkerLaunchPhase::GatedAdmitted;
        candidate.launch_job_ = job.release();
        candidate.launch_gate_ = released ? nullptr : gate.release();
        candidate.control_pipe_ = pipe.release();
        *gate_released = released;
        *out = std::move(candidate);
        if (error != nullptr) *error = ERROR_SUCCESS;
        SetLastError(ERROR_SUCCESS);
        return true;
    } catch (const std::bad_alloc &) {
        return set_error(ERROR_NOT_ENOUGH_MEMORY, error);
    } catch (...) {
        return set_error(ERROR_GEN_FAILURE, error);
    }
}

bool ServiceWorkerSupervisor::prepare_unreleased_gated_worker_for_recovery(
    const std::wstring &control_pipe_name,
    DWORD expected_process_id,
    uint64_t expected_creation_time,
    ServiceOwnedWorker *out,
    DWORD *error)
{
    bool gate_released = false;
    if (!prepare_gated_worker_for_recovery(
            control_pipe_name, expected_process_id, expected_creation_time,
            &gate_released, out, error)) {
        return false;
    }
    if (gate_released) {
        /* 旧 WorkerIdentified 入口的合同仍然是 closed-gate only；调用方
         * 若误把 release 后记录送来，不能保留新 listener 或伪装成功。 */
        *out = ServiceOwnedWorker{};
        return set_error(ERROR_INVALID_STATE, error);
    }
    return true;
}

bool ServiceWorkerSupervisor::release_gated_worker_start(
    ServiceOwnedWorker *worker,
    DWORD *error)
{
    if (!ready_ || worker == nullptr ||
        worker->launch_phase_ != ServiceOwnedWorkerLaunchPhase::GatedAdmitted ||
        worker->launch_gate_ == nullptr ||
        worker->launch_gate_ == INVALID_HANDLE_VALUE ||
        worker->launch_job_ == nullptr ||
        worker->launch_job_ == INVALID_HANDLE_VALUE ||
        worker->control_pipe_ == nullptr ||
        worker->control_pipe_ == INVALID_HANDLE_VALUE ||
        worker->process_ == nullptr || worker->process_ == INVALID_HANDLE_VALUE ||
        !worker->identity_.is_valid()) {
        return set_error(ERROR_INVALID_PARAMETER, error);
    }
    if (worker->observe_process(worker->identity_.process_id,
                                worker->identity_.process_creation_time) !=
        ServiceOwnedWorkerProcessObservation::ExactAlive) {
        return set_error(ERROR_PROCESS_ABORTED, error);
    }
    if (!exact_single_job_member(worker->launch_job_, worker->process_,
                                 worker->identity_.process_id, error) ||
        !gate_is_unreleased(worker->launch_gate_, error)) {
        return false;
    }
    if (SetEvent(worker->launch_gate_) == FALSE)
        return set_error(GetLastError(), error);
    CloseHandle(worker->launch_gate_);
    worker->launch_gate_ = nullptr;
    worker->launch_phase_ = ServiceOwnedWorkerLaunchPhase::GatedStartReleased;
    if (error != nullptr) *error = ERROR_SUCCESS;
    return true;
}

#if defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
bool ServiceWorkerSupervisor::release_gated_worker_start_without_control_listener_for_test(
    ServiceOwnedWorker *worker,
    DWORD *error)
{
    if (!ready_ || worker == nullptr ||
        worker->launch_phase_ != ServiceOwnedWorkerLaunchPhase::GatedAdmitted ||
        worker->launch_gate_ == nullptr ||
        worker->launch_gate_ == INVALID_HANDLE_VALUE ||
        worker->launch_job_ == nullptr ||
        worker->launch_job_ == INVALID_HANDLE_VALUE ||
        worker->process_ == nullptr || worker->process_ == INVALID_HANDLE_VALUE ||
        !worker->identity_.is_valid()) {
        return set_error(ERROR_INVALID_PARAMETER, error);
    }
    if (worker->observe_process(worker->identity_.process_id,
                                worker->identity_.process_creation_time) !=
        ServiceOwnedWorkerProcessObservation::ExactAlive) {
        return set_error(ERROR_PROCESS_ABORTED, error);
    }
    if (!exact_single_job_member(worker->launch_job_, worker->process_,
                                 worker->identity_.process_id, error) ||
        !gate_is_unreleased(worker->launch_gate_, error)) {
        return false;
    }
    /* Closing the listener before SetEvent removes the only old-epoch pipe
     * instance.  The Worker may then retry CreateFile until the new Host owns
     * the same durable token. */
    if (worker->control_pipe_ != nullptr &&
        worker->control_pipe_ != INVALID_HANDLE_VALUE) {
        CloseHandle(worker->control_pipe_);
        worker->control_pipe_ = INVALID_HANDLE_VALUE;
    }
    if (SetEvent(worker->launch_gate_) == FALSE)
        return set_error(GetLastError(), error);
    CloseHandle(worker->launch_gate_);
    worker->launch_gate_ = nullptr;
    worker->launch_phase_ = ServiceOwnedWorkerLaunchPhase::GatedStartReleased;
    if (error != nullptr) *error = ERROR_SUCCESS;
    SetLastError(ERROR_SUCCESS);
    return true;
}

bool ServiceWorkerSupervisor::create_gated_worker_control_listener_for_test(
    ServiceOwnedWorker *worker,
    DWORD *error)
{
    if (!ready_ || worker == nullptr ||
        worker->launch_phase_ != ServiceOwnedWorkerLaunchPhase::GatedStartReleased ||
        worker->process_ == nullptr || worker->process_ == INVALID_HANDLE_VALUE ||
        worker->control_pipe_ != INVALID_HANDLE_VALUE ||
        !worker->identity_.is_valid() ||
        !valid_control_pipe_name(worker->control_pipe_name_)) {
        return set_error(ERROR_INVALID_PARAMETER, error);
    }
    if (worker->observe_process(worker->identity_.process_id,
                                worker->identity_.process_creation_time) !=
        ServiceOwnedWorkerProcessObservation::ExactAlive) {
        return set_error(ERROR_PROCESS_ABORTED, error);
    }
    PipeSecurity security;
    if (!build_pipe_security(worker_sid_, &security, error)) return false;
    ScopedHandle pipe(CreateNamedPipeW(
        worker->control_pipe_name_.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
            FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
            PIPE_REJECT_REMOTE_CLIENTS,
        1, 64 * 1024, 64 * 1024, 0, &security.attributes));
    if (pipe.get() == INVALID_HANDLE_VALUE)
        return set_error(GetLastError(), error);
    worker->control_pipe_ = pipe.release();
    if (error != nullptr) *error = ERROR_SUCCESS;
    SetLastError(ERROR_SUCCESS);
    return true;
}
#endif

bool ServiceWorkerSupervisor::connect_gated_worker_control_pipe(
    ServiceOwnedWorker *worker,
    HANDLE stop_event,
    DWORD timeout_ms,
    DWORD *error)
{
    if (!ready_ || worker == nullptr ||
        worker->launch_phase_ !=
            ServiceOwnedWorkerLaunchPhase::GatedStartReleased ||
        worker->process_ == nullptr || worker->process_ == INVALID_HANDLE_VALUE ||
        worker->control_pipe_ == nullptr ||
        worker->control_pipe_ == INVALID_HANDLE_VALUE ||
        !worker->identity_.is_valid() || timeout_ms == 0 ||
        timeout_ms > k_pipe_timeout_max_ms) {
        return set_error(ERROR_INVALID_PARAMETER, error);
    }
    if (worker->observe_process(worker->identity_.process_id,
                                worker->identity_.process_creation_time) !=
        ServiceOwnedWorkerProcessObservation::ExactAlive) {
        return set_error(ERROR_PROCESS_ABORTED, error);
    }
    DWORD connect_error = ERROR_SUCCESS;
    if (!connect_and_authenticate(worker->control_pipe_, worker->process_,
                                  stop_event, timeout_ms, worker->identity_,
                                  &connect_error)) {
        CloseHandle(worker->control_pipe_);
        worker->control_pipe_ = INVALID_HANDLE_VALUE;
        return set_error(connect_error == ERROR_SUCCESS
                             ? ERROR_ACCESS_DENIED : connect_error,
                         error);
    }
    worker->launch_phase_ =
        ServiceOwnedWorkerLaunchPhase::GatedControlConnected;
    if (error != nullptr) *error = ERROR_SUCCESS;
    SetLastError(ERROR_SUCCESS);
    return true;
}

bool ServiceWorkerSupervisor::attach_existing_worker_control_pipe(
    const std::wstring &control_pipe_name,
    DWORD expected_process_id,
    uint64_t expected_creation_time,
    HANDLE stop_event,
    DWORD timeout_ms,
    ServiceOwnedWorker *out,
    DWORD *error)
{
    if (out == nullptr) return set_error(ERROR_INVALID_PARAMETER, error);
    if (out->valid() || out->needs_cleanup())
        return set_error(ERROR_BUSY, error);
    *out = ServiceOwnedWorker{};
    if (!ready_ || !valid_control_pipe_name(control_pipe_name) ||
        expected_process_id == 0 || expected_creation_time == 0 ||
        timeout_ms == 0 || timeout_ms > k_pipe_timeout_max_ms) {
        return set_error(ERROR_INVALID_PARAMETER, error);
    }
    if (stop_event != nullptr &&
        WaitForSingleObject(stop_event, 0) == WAIT_OBJECT_0) {
        return set_error(ERROR_CANCELLED, error);
    }

    try {
        HANDLE raw_process = OpenProcess(
            PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
            FALSE, expected_process_id);
        if (raw_process == nullptr)
            return set_error(GetLastError(), error);
        ScopedHandle process(raw_process);

        PeerIdentity expected;
        if (!capture_process_identity_from_handle(process.get(), &expected))
            return set_error(GetLastError() == ERROR_SUCCESS
                                 ? ERROR_ACCESS_DENIED : GetLastError(),
                             error);
        if (expected.process_id != expected_process_id ||
            expected.process_creation_time != expected_creation_time) {
            return set_error(ERROR_ACCESS_DENIED, error);
        }
        const DWORD initial_process_state = WaitForSingleObject(process.get(), 0);
        if (initial_process_state == WAIT_OBJECT_0)
            return set_error(ERROR_PROCESS_ABORTED, error);
        if (initial_process_state != WAIT_TIMEOUT)
            return set_error(GetLastError() == ERROR_SUCCESS
                                 ? ERROR_INVALID_HANDLE : GetLastError(),
                             error);

        HANDLE raw_token = nullptr;
        if (OpenProcessToken(process.get(), TOKEN_QUERY, &raw_token) == FALSE)
            return set_error(GetLastError(), error);
        ScopedHandle token(raw_token);
        if (!token_contains_sid(token.get(),
                               const_cast<uint8_t *>(worker_sid_.data()))) {
            return set_error(ERROR_ACCESS_DENIED, error);
        }
#if !defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
        if (!peer_uses_local_service_account(expected) ||
            expected.session_id != 0) {
            return set_error(ERROR_ACCESS_DENIED, error);
        }
#endif

        std::wstring service_image;
        std::wstring executable;
        std::wstring working_directory;
        if (!worker_executable_path(&service_image, &executable,
                                    &working_directory, error)) {
            return false;
        }
        TrustedWorkerBundle image_bundle;
#if !defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
        if (CompareStringOrdinal(expected.image_path.c_str(), -1,
                                 executable.c_str(), -1, TRUE) != CSTR_EQUAL) {
            return set_error(ERROR_ACCESS_DENIED, error);
        }
        if (!verify_service_worker_bundle(service_image, executable,
                                          &image_bundle, error)) {
            return false;
        }
#endif

        PipeSecurity security;
        if (!build_pipe_security(worker_sid_, &security, error)) return false;
        ScopedHandle pipe(CreateNamedPipeW(
            control_pipe_name.c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
                FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
                PIPE_REJECT_REMOTE_CLIENTS,
            1, 64 * 1024, 64 * 1024, 0, &security.attributes));
        if (pipe.get() == INVALID_HANDLE_VALUE)
            return set_error(GetLastError(), error);

        DWORD connect_error = ERROR_SUCCESS;
        if (!connect_and_authenticate(pipe.get(), process.get(), stop_event,
                                      timeout_ms, expected, &connect_error)) {
            return set_error(connect_error == ERROR_SUCCESS
                                 ? ERROR_ACCESS_DENIED : connect_error,
                             error);
        }

        DWORD pipe_client_pid = 0;
        PeerIdentity connected_peer;
        if (GetNamedPipeClientProcessId(pipe.get(), &pipe_client_pid) == FALSE)
            return set_error(GetLastError(), error);
        if (pipe_client_pid != expected.process_id)
            return set_error(ERROR_ACCESS_DENIED, error);
        if (!capture_process_identity_from_handle(process.get(),
                                                 &connected_peer)) {
            return set_error(GetLastError() == ERROR_SUCCESS
                                 ? ERROR_ACCESS_DENIED : GetLastError(),
                             error);
        }
        if (!identity_matches_exact_peer(expected, connected_peer))
            return set_error(ERROR_ACCESS_DENIED, error);
        const DWORD final_process_state = WaitForSingleObject(process.get(), 0);
        if (final_process_state != WAIT_TIMEOUT) {
            return set_error(final_process_state == WAIT_OBJECT_0
                                 ? ERROR_PROCESS_ABORTED
                                 : (GetLastError() == ERROR_SUCCESS
                                        ? ERROR_INVALID_HANDLE : GetLastError()),
                             error);
        }

        out->control_pipe_name_ = control_pipe_name;
        out->identity_ = std::move(expected);
        out->process_ = process.get();
        out->control_pipe_ = pipe.get();
        out->image_bundle_ = std::move(image_bundle);
        process.release();
        pipe.release();
        if (error != nullptr) *error = ERROR_SUCCESS;
        return true;
    } catch (const std::bad_alloc &) {
        return set_error(ERROR_NOT_ENOUGH_MEMORY, error);
    } catch (...) {
        return set_error(ERROR_GEN_FAILURE, error);
    }
}

bool ServiceWorkerSupervisor::prepare_existing_worker_for_reattach(
    const std::wstring &control_pipe_name,
    DWORD expected_process_id,
    uint64_t expected_creation_time,
    ServiceOwnedWorker *out,
    DWORD *error)
{
    if (out == nullptr) return set_error(ERROR_INVALID_PARAMETER, error);
    if (out->valid() || out->needs_cleanup())
        return set_error(ERROR_BUSY, error);
    *out = ServiceOwnedWorker{};
    if (!ready_ || !valid_control_pipe_name(control_pipe_name) ||
        expected_process_id == 0 || expected_creation_time == 0) {
        return set_error(ERROR_INVALID_PARAMETER, error);
    }

    try {
        HANDLE raw_process = OpenProcess(
            PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
            FALSE, expected_process_id);
        if (raw_process == nullptr)
            return set_error(GetLastError(), error);
        ScopedHandle process(raw_process);

        PeerIdentity expected;
        if (!capture_process_identity_from_handle(process.get(), &expected))
            return set_error(GetLastError() == ERROR_SUCCESS
                                 ? ERROR_ACCESS_DENIED : GetLastError(),
                             error);
        if (expected.process_id != expected_process_id ||
            expected.process_creation_time != expected_creation_time) {
            return set_error(ERROR_ACCESS_DENIED, error);
        }
        const DWORD process_state = WaitForSingleObject(process.get(), 0);
        if (process_state != WAIT_TIMEOUT) {
            return set_error(process_state == WAIT_OBJECT_0
                                 ? ERROR_PROCESS_ABORTED
                                 : (GetLastError() == ERROR_SUCCESS
                                        ? ERROR_INVALID_HANDLE : GetLastError()),
                             error);
        }

        HANDLE raw_token = nullptr;
        if (OpenProcessToken(process.get(), TOKEN_QUERY, &raw_token) == FALSE)
            return set_error(GetLastError(), error);
        ScopedHandle token(raw_token);
        if (!token_contains_sid(token.get(),
                                const_cast<uint8_t *>(worker_sid_.data()))) {
            return set_error(ERROR_ACCESS_DENIED, error);
        }
#if !defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
        if (!peer_uses_local_service_account(expected) ||
            expected.session_id != 0) {
            return set_error(ERROR_ACCESS_DENIED, error);
        }
#endif

        std::wstring service_image;
        std::wstring executable;
        std::wstring working_directory;
        if (!worker_executable_path(&service_image, &executable,
                                    &working_directory, error)) {
            return false;
        }
        TrustedWorkerBundle image_bundle;
#if !defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
        if (CompareStringOrdinal(expected.image_path.c_str(), -1,
                                 executable.c_str(), -1, TRUE) != CSTR_EQUAL) {
            return set_error(ERROR_ACCESS_DENIED, error);
        }
        if (!verify_service_worker_bundle(service_image, executable,
                                          &image_bundle, error)) {
            return false;
        }
#endif

        /* Build a quarantine-capable object before opening the pipe. If the
         * caller adopts it now, every later reconnect error retains hProcess. */
        ServiceOwnedWorker prepared;
        prepared.control_pipe_name_ = control_pipe_name;
        prepared.identity_ = std::move(expected);
        prepared.process_ = process.get();
        prepared.image_bundle_ = std::move(image_bundle);
        process.release();
        *out = std::move(prepared);
        if (error != nullptr) *error = ERROR_SUCCESS;
        SetLastError(ERROR_SUCCESS);
        return true;
    } catch (const std::bad_alloc &) {
        return set_error(ERROR_NOT_ENOUGH_MEMORY, error);
    } catch (...) {
        return set_error(ERROR_GEN_FAILURE, error);
    }
}

bool ServiceWorkerSupervisor::prove_exact_worker_death(
    const std::wstring &control_pipe_name,
    DWORD expected_process_id,
    uint64_t expected_creation_time,
    DWORD *error) const
{
    const bool valid_pipe = valid_control_pipe_name(control_pipe_name);
    if (!ready_) return set_error(ERROR_INVALID_STATE, error);
    if (!valid_pipe) return set_error(ERROR_INVALID_NAME, error);
    if (expected_process_id == 0 || expected_creation_time == 0) {
        /* Keep this diagnostic bounded to the explicit recovery failure; it
         * helps distinguish a malformed durable pipe from a missing PID. */
        if (error != nullptr) *error = ERROR_INVALID_PARAMETER;
        SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    }

    try {
        HANDLE raw_process = OpenProcess(
            PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
            FALSE, expected_process_id);
        if (raw_process == nullptr) {
            const DWORD open_error = GetLastError();
            /* Windows 在 durable PID 已经退出、且系统不再保留可打开的
             * process object 时通常返回 ERROR_INVALID_PARAMETER。上一
             * epoch 已经以 Service-owned HANDLE/creation-time 证明该
             * Worker 身份；若 PID 被复用，OpenProcess 会成功并在下面
             * 比较 creation-time，因此仅这个明确的“PID 不存在”结果可
             * 作为 ExactDead，其他错误仍保持 fail-closed。 */
            if (open_error == ERROR_INVALID_PARAMETER) {
                if (error != nullptr) *error = ERROR_SUCCESS;
                SetLastError(ERROR_SUCCESS);
                return true;
            }
            return set_error(open_error, error);
        }
        ScopedHandle process(raw_process);

        if (GetProcessId(process.get()) != expected_process_id) {
            return set_error(ERROR_ACCESS_DENIED, error);
        }

        FILETIME created{}, exited{}, kernel{}, user{};
        if (GetProcessTimes(process.get(), &created, &exited, &kernel, &user) ==
            FALSE) {
            return set_error(GetLastError(), error);
        }
        ULARGE_INTEGER creation_value{};
        creation_value.LowPart = created.dwLowDateTime;
        creation_value.HighPart = created.dwHighDateTime;
        if (creation_value.QuadPart != expected_creation_time) {
            return set_error(ERROR_ACCESS_DENIED, error);
        }

        const DWORD process_state = WaitForSingleObject(process.get(), 0);
        if (process_state != WAIT_OBJECT_0 && process_state != WAIT_TIMEOUT) {
            return set_error(GetLastError() == ERROR_SUCCESS
                                 ? ERROR_INVALID_HANDLE : GetLastError(),
                             error);
        }

        /* A live exact PID is not a retry candidate.  Validate its complete
         * security/image identity before returning this sentinel so Host can
         * safely fall through to the normal same-PID reconnect path. */
        if (process_state == WAIT_TIMEOUT) {
            PeerIdentity expected;
            if (!capture_process_identity_from_handle(process.get(), &expected))
                return set_error(GetLastError() == ERROR_SUCCESS
                                     ? ERROR_ACCESS_DENIED : GetLastError(),
                                 error);
            if (expected.process_id != expected_process_id ||
                expected.process_creation_time != expected_creation_time) {
                return set_error(ERROR_ACCESS_DENIED, error);
            }

            HANDLE raw_token = nullptr;
            if (OpenProcessToken(process.get(), TOKEN_QUERY, &raw_token) == FALSE)
                return set_error(GetLastError(), error);
            ScopedHandle token(raw_token);
            if (!token_contains_sid(token.get(),
                                    const_cast<uint8_t *>(worker_sid_.data()))) {
                return set_error(ERROR_ACCESS_DENIED, error);
            }
#if !defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
            if (!peer_uses_local_service_account(expected) ||
                expected.session_id != 0) {
                return set_error(ERROR_ACCESS_DENIED, error);
            }
#endif

#if !defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
            std::wstring service_image;
            std::wstring executable;
            std::wstring working_directory;
            if (!worker_executable_path(&service_image, &executable,
                                        &working_directory, error)) {
                return false;
            }
            if (CompareStringOrdinal(expected.image_path.c_str(), -1,
                                     executable.c_str(), -1, TRUE) != CSTR_EQUAL) {
                return set_error(ERROR_ACCESS_DENIED, error);
            }
            TrustedWorkerBundle image_bundle;
            if (!verify_service_worker_bundle(service_image, executable,
                                              &image_bundle, error)) {
                return false;
            }
#endif
            return set_error(ERROR_PROCESS_ABORTED, error);
        }

        /* The exact process object is already signaled and its PID/create-time
         * pair matched.  A terminated process may no longer expose a token or
         * image path on Windows; the durable admission performed while it was
         * alive is the security proof, while this check prevents PID reuse. */
        if (process_state == WAIT_OBJECT_0) {
            HANDLE raw_token = nullptr;
            if (OpenProcessToken(process.get(), TOKEN_QUERY, &raw_token) != FALSE) {
                ScopedHandle token(raw_token);
                if (!token_contains_sid(token.get(),
                                        const_cast<uint8_t *>(worker_sid_.data()))) {
                    return set_error(ERROR_ACCESS_DENIED, error);
                }
            }
            if (error != nullptr) *error = ERROR_SUCCESS;
            SetLastError(ERROR_SUCCESS);
            return true;
        }
        if (process_state == WAIT_TIMEOUT) {
            return set_error(ERROR_PROCESS_ABORTED, error);
        }
        if (process_state != WAIT_OBJECT_0) {
            return set_error(GetLastError() == ERROR_SUCCESS
                                 ? ERROR_INVALID_HANDLE : GetLastError(),
                             error);
        }

        if (error != nullptr) *error = ERROR_SUCCESS;
        SetLastError(ERROR_SUCCESS);
        return true;
    } catch (const std::bad_alloc &) {
        return set_error(ERROR_NOT_ENOUGH_MEMORY, error);
    } catch (...) {
        return set_error(ERROR_GEN_FAILURE, error);
    }
}

bool ServiceWorkerSupervisor::reattach_tracked_worker_control_pipe(
    ServiceOwnedWorker *worker,
    HANDLE stop_event,
    DWORD timeout_ms,
    DWORD *error)
{
    if (!ready_ || worker == nullptr || worker->valid() ||
        !worker->needs_cleanup() || worker->process_ == nullptr ||
        worker->process_ == INVALID_HANDLE_VALUE ||
        worker->control_pipe_ != INVALID_HANDLE_VALUE ||
        !worker->identity_.is_valid() ||
        worker->launch_phase_ == ServiceOwnedWorkerLaunchPhase::GatedAdmitted ||
        !valid_control_pipe_name(worker->control_pipe_name_) ||
        worker->control_ready_service_epoch_ != 0 || timeout_ms == 0 ||
        timeout_ms > k_pipe_timeout_max_ms) {
        return set_error(ERROR_INVALID_PARAMETER, error);
    }
    if (worker->launch_phase_ ==
            ServiceOwnedWorkerLaunchPhase::GatedControlConnected &&
        !worker->gated_initial_ready_observed_) {
        /* 此 pipe 曾连通过；无法从只读局部状态判断 Worker 是否已消费
         * Service registration/挂载等业务资源，不允许重播初始状态链。 */
        return set_error(ERROR_NOT_SUPPORTED, error);
    }
    if (stop_event != nullptr &&
        WaitForSingleObject(stop_event, 0) != WAIT_TIMEOUT) {
        return set_error(ERROR_CANCELLED, error);
    }

    try {
        if (worker->launch_phase_ != ServiceOwnedWorkerLaunchPhase::None) {
            /* 同 epoch gated listener 重建必须沿用原 Job/process，而不是
             * 悄悄退回 Legacy transport。已放行的 gate 不会重新创建。 */
            if (worker->launch_job_ == nullptr ||
                worker->launch_job_ == INVALID_HANDLE_VALUE ||
                worker->launch_gate_ != nullptr ||
                worker->launch_job_name_.empty() ||
                worker->launch_gate_name_.empty()) {
                return set_error(ERROR_ACCESS_DENIED, error);
            }
            BOOL in_job = FALSE;
            if (IsProcessInJob(worker->process_, worker->launch_job_,
                               &in_job) == FALSE || in_job == FALSE) {
                return set_error(ERROR_ACCESS_DENIED, error);
            }
        }
        PeerIdentity expected;
        if (!capture_process_identity_from_handle(worker->process_, &expected) ||
            !identity_matches_exact_peer(worker->identity_, expected)) {
            return set_error(GetLastError() == ERROR_SUCCESS
                                 ? ERROR_ACCESS_DENIED : GetLastError(),
                             error);
        }
        const DWORD initial_process_state =
            WaitForSingleObject(worker->process_, 0);
        if (initial_process_state != WAIT_TIMEOUT) {
            return set_error(initial_process_state == WAIT_OBJECT_0
                                 ? ERROR_PROCESS_ABORTED
                                 : (GetLastError() == ERROR_SUCCESS
                                        ? ERROR_INVALID_HANDLE : GetLastError()),
                             error);
        }

        HANDLE raw_token = nullptr;
        if (OpenProcessToken(worker->process_, TOKEN_QUERY, &raw_token) == FALSE)
            return set_error(GetLastError(), error);
        ScopedHandle token(raw_token);
        if (!token_contains_sid(token.get(),
                               const_cast<uint8_t *>(worker_sid_.data()))) {
            return set_error(ERROR_ACCESS_DENIED, error);
        }
#if !defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
        if (!peer_uses_local_service_account(expected) ||
            expected.session_id != 0) {
            return set_error(ERROR_ACCESS_DENIED, error);
        }
#endif

        std::wstring service_image;
        std::wstring executable;
        std::wstring working_directory;
        if (!worker_executable_path(&service_image, &executable,
                                    &working_directory, error)) {
            return false;
        }
        TrustedWorkerBundle image_bundle;
#if !defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
        if (CompareStringOrdinal(expected.image_path.c_str(), -1,
                                 executable.c_str(), -1, TRUE) != CSTR_EQUAL) {
            return set_error(ERROR_ACCESS_DENIED, error);
        }
        if (!verify_service_worker_bundle(service_image, executable,
                                          &image_bundle, error)) {
            return false;
        }
#endif

        PipeSecurity security;
        if (!build_pipe_security(worker_sid_, &security, error)) return false;
        ScopedHandle pipe(CreateNamedPipeW(
            worker->control_pipe_name_.c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
                FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
                PIPE_REJECT_REMOTE_CLIENTS,
            1, 64 * 1024, 64 * 1024, 0, &security.attributes));
        if (pipe.get() == INVALID_HANDLE_VALUE)
            return set_error(GetLastError(), error);

        DWORD connect_error = ERROR_SUCCESS;
        if (!connect_and_authenticate(pipe.get(), worker->process_, stop_event,
                                      timeout_ms, expected, &connect_error)) {
            return set_error(connect_error == ERROR_SUCCESS
                                 ? ERROR_ACCESS_DENIED : connect_error,
                             error);
        }
        DWORD pipe_client_pid = 0;
        if (GetNamedPipeClientProcessId(pipe.get(), &pipe_client_pid) == FALSE)
            return set_error(GetLastError(), error);
        if (pipe_client_pid != expected.process_id)
            return set_error(ERROR_ACCESS_DENIED, error);

        PeerIdentity connected_peer;
        if (!capture_process_identity_from_handle(worker->process_,
                                                 &connected_peer) ||
            !identity_matches_exact_peer(expected, connected_peer)) {
            return set_error(GetLastError() == ERROR_SUCCESS
                                 ? ERROR_ACCESS_DENIED : GetLastError(),
                             error);
        }
        const DWORD final_process_state =
            WaitForSingleObject(worker->process_, 0);
        if (final_process_state != WAIT_TIMEOUT) {
            return set_error(final_process_state == WAIT_OBJECT_0
                                 ? ERROR_PROCESS_ABORTED
                                 : (GetLastError() == ERROR_SUCCESS
                                        ? ERROR_INVALID_HANDLE : GetLastError()),
                             error);
        }

        worker->control_pipe_ = pipe.get();
        worker->image_bundle_ = std::move(image_bundle);
        if (worker->launch_phase_ ==
            ServiceOwnedWorkerLaunchPhase::GatedStartReleased) {
            worker->launch_phase_ =
                ServiceOwnedWorkerLaunchPhase::GatedControlConnected;
        }
        pipe.release();
        if (error != nullptr) *error = ERROR_SUCCESS;
        SetLastError(ERROR_SUCCESS);
        return true;
    } catch (const std::bad_alloc &) {
        return set_error(ERROR_NOT_ENOUGH_MEMORY, error);
    } catch (...) {
        return set_error(ERROR_GEN_FAILURE, error);
    }
}

} // namespace fastfs::service
