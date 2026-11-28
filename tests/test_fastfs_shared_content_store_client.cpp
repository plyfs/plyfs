/**
 * @file test_fastfs_shared_content_store_client.cpp
 *
 * FA10A：稳定 Store client 的 registration/reserve/lookup 隔离 Service E2E。
 * 测试使用专用 console Service、ProgramData 沙箱和 test pipe，不触碰 SCM
 * FastFS 服务；不传输对象字节。
 */
#include "runtime/resources/shared_content_store/service_store_client.h"
#include "runtime/resources/shared_content_store/service_store_maintenance.h"
#include "runtime/resources/shared_content_store/service_pinned_object_view.h"
#include "runtime/resources/shared_content_store/machine_store_root.h"
#include "runtime/service/service_security.h"

#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

namespace sc = fastfs::shared_content_store;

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
} while (0)

void make_id(fastfs_runtime_id *output, uint8_t seed)
{
    fastfs_runtime_id_init(output);
    for (size_t index = 0; index != sizeof(output->bytes); ++index)
        output->bytes[index] = static_cast<uint8_t>(seed + index + 1);
}

std::wstring module_directory()
{
    wchar_t buffer[32768] = {};
    const DWORD length = GetModuleFileNameW(
        nullptr, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
    if (length == 0 || length >= sizeof(buffer) / sizeof(buffer[0])) return {};
    const std::wstring path(buffer, length);
    const std::wstring::size_type slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

bool ensure_directory(const std::wstring &path)
{
    if (path.empty()) return false;
    if (CreateDirectoryW(path.c_str(), nullptr) != FALSE) return true;
    if (GetLastError() != ERROR_ALREADY_EXISTS) return false;
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

std::wstring environment_value(const wchar_t *name, bool *present)
{
    if (present != nullptr) *present = false;
    wchar_t buffer[32768] = {};
    const DWORD length = GetEnvironmentVariableW(
        name, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
    if (length == 0 || length >= sizeof(buffer) / sizeof(buffer[0])) return {};
    if (present != nullptr) *present = true;
    return std::wstring(buffer, length);
}

bool create_child(const std::wstring &service_path,
                  const std::wstring &event_name,
                  const std::wstring &program_data,
                  const std::wstring &pipe_name,
                  PROCESS_INFORMATION *output,
                  const std::wstring &test_store_parent = {},
                  bool crash_after_view_reconcile_store_rotate = false)
{
    if (output == nullptr) return false;
    std::memset(output, 0, sizeof(*output));
    const std::wstring command =
        L"\"" + service_path + L"\" --console --stop-event \"" +
        event_name + L"\" --pipe-name \"" + pipe_name + L"\"" +
        (test_store_parent.empty() ? std::wstring() :
            L" --test-store-parent \"" + test_store_parent + L"\"");
    std::vector<wchar_t> command_line(command.begin(), command.end());
    command_line.push_back(L'\0');

    bool had_program_data = false;
    const std::wstring old_program_data = environment_value(
        L"ProgramData", &had_program_data);
    bool had_reconcile_failpoint = false;
    const std::wstring old_reconcile_failpoint = environment_value(
        L"FASTFS_TEST_RECONCILE_VIEW_CRASH_AFTER_STORE_ROTATE",
        &had_reconcile_failpoint);
    if (SetEnvironmentVariableW(L"ProgramData", program_data.c_str()) == FALSE)
        return false;
    const BOOL failpoint_configured = SetEnvironmentVariableW(
        L"FASTFS_TEST_RECONCILE_VIEW_CRASH_AFTER_STORE_ROTATE",
        crash_after_view_reconcile_store_rotate ? pipe_name.c_str() : nullptr);
    if (failpoint_configured == FALSE) {
        if (had_program_data)
            SetEnvironmentVariableW(L"ProgramData", old_program_data.c_str());
        else
            SetEnvironmentVariableW(L"ProgramData", nullptr);
        return false;
    }
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    const std::wstring working_directory = module_directory();
    const BOOL created = CreateProcessW(
        nullptr,
        command_line.data(),
        nullptr,
        nullptr,
        FALSE,
        CREATE_NO_WINDOW,
        nullptr,
        working_directory.empty() ? nullptr : working_directory.c_str(),
        &startup,
        output);
    if (had_program_data)
        SetEnvironmentVariableW(L"ProgramData", old_program_data.c_str());
    else
        SetEnvironmentVariableW(L"ProgramData", nullptr);
    if (had_reconcile_failpoint)
        SetEnvironmentVariableW(
            L"FASTFS_TEST_RECONCILE_VIEW_CRASH_AFTER_STORE_ROTATE",
            old_reconcile_failpoint.c_str());
    else
        SetEnvironmentVariableW(
            L"FASTFS_TEST_RECONCILE_VIEW_CRASH_AFTER_STORE_ROTATE", nullptr);
    return created != FALSE;
}

bool wait_child_exit(PROCESS_INFORMATION *process, DWORD expected_exit_code,
                     DWORD timeout_ms = 5000)
{
    if (process == nullptr || process->hProcess == nullptr ||
        WaitForSingleObject(process->hProcess, timeout_ms) != WAIT_OBJECT_0)
        return false;
    DWORD actual_exit_code = 1;
    const bool got_exit_code = GetExitCodeProcess(
        process->hProcess, &actual_exit_code) != FALSE;
    if (process->hThread != nullptr) CloseHandle(process->hThread);
    CloseHandle(process->hProcess);
    process->hThread = nullptr;
    process->hProcess = nullptr;
    return got_exit_code && actual_exit_code == expected_exit_code;
}

bool protect_test_store_parent(const std::wstring &path, PSID broker_sid)
{
    std::vector<uint8_t> system(SECURITY_MAX_SID_SIZE);
    std::vector<uint8_t> admins(SECURITY_MAX_SID_SIZE);
    DWORD system_size = static_cast<DWORD>(system.size());
    DWORD admins_size = static_cast<DWORD>(admins.size());
    if (broker_sid == nullptr || !IsValidSid(broker_sid) ||
        !CreateWellKnownSid(WinLocalSystemSid, nullptr,
                            system.data(), &system_size) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr,
                            admins.data(), &admins_size)) return false;
    PSID principals[] = {system.data(), admins.data(), broker_sid};
    EXPLICIT_ACCESSW entries[3]{};
    for (size_t index = 0; index != 3; ++index) {
        entries[index].grfAccessPermissions = GENERIC_ALL;
        entries[index].grfAccessMode = SET_ACCESS;
        entries[index].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        entries[index].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[index].Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        entries[index].Trustee.ptstrName =
            reinterpret_cast<LPWSTR>(principals[index]);
    }
    PACL acl = nullptr;
    if (SetEntriesInAclW(3, entries, nullptr, &acl) != ERROR_SUCCESS ||
        acl == nullptr) return false;
    const DWORD result = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, acl, nullptr);
    LocalFree(acl);
    return result == ERROR_SUCCESS;
}

bool stop_child(PROCESS_INFORMATION *process, HANDLE stop_event)
{
    if (process == nullptr || process->hProcess == nullptr ||
        stop_event == nullptr) return false;
    SetEvent(stop_event);
    const bool exited = WaitForSingleObject(process->hProcess, 5000) == WAIT_OBJECT_0;
    if (!exited) {
        TerminateProcess(process->hProcess, 1);
        WaitForSingleObject(process->hProcess, 2000);
    }
    DWORD exit_code = 1;
    const bool clean = exited &&
        GetExitCodeProcess(process->hProcess, &exit_code) != FALSE &&
        exit_code == 0;
    CloseHandle(process->hThread);
    CloseHandle(process->hProcess);
    process->hThread = nullptr;
    process->hProcess = nullptr;
    return clean;
}

bool crash_child(PROCESS_INFORMATION *process, DWORD expected_exit_code)
{
    if (process == nullptr || process->hProcess == nullptr) return false;
    const BOOL terminated = TerminateProcess(process->hProcess,
                                             expected_exit_code);
    const bool exited = WaitForSingleObject(process->hProcess, 5000) ==
                        WAIT_OBJECT_0;
    DWORD actual_exit_code = 1;
    const bool got_exit_code = GetExitCodeProcess(process->hProcess,
                                                  &actual_exit_code) != FALSE;
    CloseHandle(process->hThread);
    CloseHandle(process->hProcess);
    process->hThread = nullptr;
    process->hProcess = nullptr;
    return terminated != FALSE && exited && got_exit_code &&
           actual_exit_code == expected_exit_code;
}

fastfs::shared_content_store::BuildKey make_key(
    const fastfs_runtime_id &cache_domain_id)
{
    fastfs::shared_content_store::BuildKey key;
    key.cache_domain_id = cache_domain_id;
    key.object_domain = fastfs::shared_content_store::ObjectDomain::DecodedFile;
    key.producer = "fa10a.service-store-client/v1";
    key.reader_compat_version = 12;
    key.source_identity = {0x31, 0x42, 0x53};
    key.logical_selector = "entry/client.bin";
    for (size_t index = 0; index != key.options_digest.size(); ++index)
        key.options_digest[index] = static_cast<uint8_t>(0x40 + index);
    key.logical_size = 11;
    return key;
}

fastfs::shared_content_store::ObjectDescriptor make_descriptor(
    const fastfs::shared_content_store::BuildKey &key)
{
    const std::string payload = "hello world";
    fastfs::shared_content_store::ObjectDescriptor descriptor;
    descriptor.cache_domain_id = key.cache_domain_id;
    descriptor.object_domain = key.object_domain;
    descriptor.logical_size = key.logical_size;
    descriptor.stored_size = payload.size();
    descriptor.producer = key.producer;
    descriptor.reader_compat_version = key.reader_compat_version;
    std::string error;
    if (!fastfs::shared_content_store::compute_object_digest(
            key.object_domain, payload.data(), payload.size(),
            &descriptor.object_digest, &error)) {
        std::printf("    descriptor fixture error: %s\n", error.c_str());
    }
    return descriptor;
}

bool make_random_id(fastfs_runtime_id *output)
{
    if (output == nullptr) return false;
    for (unsigned attempt = 0; attempt != 8; ++attempt) {
        fastfs_runtime_id_init(output);
        if (BCryptGenRandom(nullptr, output->bytes, sizeof(output->bytes),
                            BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 &&
            !fastfs_runtime_id_is_zero(output)) return true;
    }
    return false;
}

std::string id_hex(const fastfs_runtime_id &value)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string result;
    result.reserve(sizeof(value.bytes) * 2);
    for (const uint8_t byte : value.bytes) {
        result.push_back(kHex[(byte >> 4) & 0x0f]);
        result.push_back(kHex[byte & 0x0f]);
    }
    return result;
}

uint64_t unix_time_ms()
{
    FILETIME value{};
    GetSystemTimeAsFileTime(&value);
    ULARGE_INTEGER ticks{};
    ticks.LowPart = value.dwLowDateTime;
    ticks.HighPart = value.dwHighDateTime;
    constexpr uint64_t kWindowsToUnixEpoch100ns = UINT64_C(116444736000000000);
    return ticks.QuadPart <= kWindowsToUnixEpoch100ns
        ? 1
        : (ticks.QuadPart - kWindowsToUnixEpoch100ns) / UINT64_C(10000);
}

fastfs::shared_content_store::BuildKey make_production_key(
    const fastfs_runtime_id &cache_domain_id,
    const std::string &selector)
{
    auto key = make_key(cache_domain_id);
    key.producer = "fa10a.gc02.production-proof/v1";
    key.source_identity.assign(cache_domain_id.bytes,
                               cache_domain_id.bytes +
                                   sizeof(cache_domain_id.bytes));
    key.logical_selector = selector;
    for (size_t index = 0; index != key.options_digest.size(); ++index) {
        key.options_digest[index] = static_cast<uint8_t>(
            cache_domain_id.bytes[index % sizeof(cache_domain_id.bytes)] ^
            static_cast<uint8_t>(index + 0x51));
    }
    return key;
}

int run_production_restart_reconcile()
{
    std::printf("==== FA10A-GC-02 production Store restart/reconcile ====\n");
    wchar_t production_gate[8] = {};
    const DWORD production_gate_size = GetEnvironmentVariableW(
        L"FASTFS_TEST_PRODUCTION_STORE_WRITE", production_gate,
        static_cast<DWORD>(sizeof(production_gate) /
                           sizeof(production_gate[0])));
    if (production_gate_size != 1 || production_gate[0] != L'1') {
        std::printf("production Store write gate is closed; set "
                    "FASTFS_TEST_PRODUCTION_STORE_WRITE=1 after explicit "
                    "authorization\n");
        return 2;
    }
    const std::wstring module_dir = module_directory();
    const std::wstring test_work = module_dir + L"\\test-work";
    const std::wstring evidence_root = test_work + L"\\gc02-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());

    fastfs_runtime_id client_id{};
    fastfs_runtime_id cache_domain_id{};
    fastfs_runtime_id committed_request_id{};
    fastfs_runtime_id pin_request_id{};
    fastfs_runtime_id holder_id{};
    fastfs_runtime_id generation_id{};
    fastfs_runtime_id pending_request_id{};
    fastfs_runtime_id unpin_request_id{};
    const bool ids_ready = make_random_id(&client_id) &&
        make_random_id(&cache_domain_id) &&
        make_random_id(&committed_request_id) &&
        make_random_id(&pin_request_id) && make_random_id(&holder_id) &&
        make_random_id(&generation_id) &&
        make_random_id(&pending_request_id) &&
        make_random_id(&unpin_request_id);
    CHECK("production proof creates opaque unique identities", ids_ready);
    CHECK("production proof module directory is available", !module_dir.empty());
    CHECK("production proof test-work directory is available",
          ensure_directory(test_work));
    if (!ids_ready || module_dir.empty() || !ensure_directory(test_work))
        return 1;

    const std::string run_token = id_hex(cache_domain_id);
    const auto committed_key = make_production_key(
        cache_domain_id, "gc02/committed-" + run_token + ".bin");
    const auto pending_key = make_production_key(
        cache_domain_id, "gc02/pending-" + run_token + ".bin");
    const std::string payload = "FA10A-GC-02 production proof " + run_token;

    fastfs_status_t store_status = FASTFS_STATUS_INTERNAL;
    std::string error;
    auto store = fastfs::shared_content_store::Store::open(
        evidence_root, cache_domain_id, &store_status, &error);
    CHECK("production proof opens a dedicated user Store",
          store != nullptr && store_status == FASTFS_STATUS_OK);
    if (store == nullptr) {
        std::printf("  STORE_ERROR: %s\n", error.c_str());
        return 1;
    }

    fastfs::shared_content_store::ServiceStoreClientOptions options;
    options.service_pipe_name = FASTFS_SERVICE_PIPE_NAME;
    options.client_id = client_id;
    options.cache_domain_id = cache_domain_id;
    options.timeout_ms = 5000;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    auto first_client = fastfs::shared_content_store::ServiceStoreClient::open(
        options, &status, &error);
    CHECK("production proof registers on the fixed SCM pipe",
          first_client != nullptr && status == FASTFS_STATUS_OK);
    if (first_client == nullptr) {
        std::printf("  OPEN_ERROR: status=%d error=%s\n",
                    static_cast<int>(status), error.c_str());
        return 1;
    }
    const uint64_t old_epoch = first_client->identity().service_epoch;

    fastfs::shared_content_store::ServiceStoreReserveResult committed_reserve;
    const bool committed_reserved = first_client->reserve(
        committed_key, committed_request_id, &committed_reserve, &error);
    CHECK("production STORE_RESERVE creates a build reservation",
          committed_reserved && committed_reserve.status == FASTFS_STATUS_OK &&
              committed_reserve.disposition ==
                  fastfs::shared_content_store::ReservationDisposition::Build);
    if (!committed_reserved || committed_reserve.status != FASTFS_STATUS_OK ||
        committed_reserve.disposition !=
            fastfs::shared_content_store::ReservationDisposition::Build) {
        std::printf("  RESERVE_ERROR: %s\n", error.c_str());
        return 1;
    }

    fastfs::shared_content_store::ServiceStoreBuilderLeaseResult committed_lease;
    const uint64_t before_now = unix_time_ms();
    const bool committed_acquired = first_client->acquire_builder(
        committed_reserve.reservation_id, committed_key, committed_request_id,
        before_now, 600000, &committed_lease, &error);
    CHECK("production STORE_ACQUIRE_BUILDER returns an active lease",
          committed_acquired && committed_lease.status == FASTFS_STATUS_OK &&
              committed_lease.lease.valid());
    if (!committed_acquired || !committed_lease.lease.valid()) return 1;

    fastfs::shared_content_store::ObjectDescriptor descriptor;
    std::unique_ptr<fastfs::shared_content_store::Publisher> publisher;
    const bool published = store->begin_publish(
            committed_key, &publisher, &error) == FASTFS_STATUS_OK &&
        publisher->write(payload.data(), payload.size(), &error) ==
            FASTFS_STATUS_OK &&
        publisher->finish(&descriptor, &error) == FASTFS_STATUS_OK;
    std::wstring object_path;
    CHECK("production proof publishes and verifies a real immutable object",
          published && descriptor.valid() &&
              store->verify_object(descriptor, &object_path, &error) ==
                  FASTFS_STATUS_OK);
    if (!published || !descriptor.valid() || object_path.empty()) return 1;

    fastfs::shared_content_store::ServiceStoreOperationResult committed_result;
    const bool committed = first_client->commit(
        committed_lease.lease, committed_key, unix_time_ms(), descriptor,
        &committed_result, &error);
    CHECK("production STORE_COMMIT persists the real descriptor",
          committed && committed_result.status == FASTFS_STATUS_OK);
    if (!committed || committed_result.status != FASTFS_STATUS_OK) return 1;

    fastfs::shared_content_store::ServiceStorePinResult old_pin;
    const bool pinned = first_client->pin(
        pin_request_id, descriptor, holder_id, generation_id, &old_pin, &error);
    CHECK("production STORE_PIN creates an active pin",
          pinned && old_pin.status == FASTFS_STATUS_OK &&
              old_pin.lease.valid() &&
              old_pin.lease.state ==
                  fastfs::shared_content_store::PinState::Active);
    if (!pinned || !old_pin.lease.valid()) return 1;

    fastfs::shared_content_store::ServiceStoreReserveResult pending_reserve;
    const bool pending_reserved = first_client->reserve(
        pending_key, pending_request_id, &pending_reserve, &error);
    fastfs::shared_content_store::ServiceStoreBuilderLeaseResult old_builder;
    const bool pending_acquired = pending_reserved && first_client->acquire_builder(
        pending_reserve.reservation_id, pending_key, pending_request_id,
        unix_time_ms(), 600000, &old_builder, &error);
    CHECK("production proof keeps a second builder lease for reconcile",
          pending_reserved && pending_reserve.status == FASTFS_STATUS_OK &&
              pending_reserve.disposition ==
                  fastfs::shared_content_store::ReservationDisposition::Build &&
              pending_acquired && old_builder.status == FASTFS_STATUS_OK &&
              old_builder.lease.valid());
    if (!pending_acquired || !old_builder.lease.valid()) return 1;

    fastfs_runtime_id lookup_request_id{};
    CHECK("production proof creates the pre-restart lookup identity",
          make_random_id(&lookup_request_id));
    fastfs::shared_content_store::ServiceStoreLookupResult before_lookup;
    const bool looked_up = first_client->lookup(
        committed_key, lookup_request_id, &before_lookup, &error);
    CHECK("production lookup sees the committed object before restart",
          looked_up && before_lookup.status == FASTFS_STATUS_OK &&
              before_lookup.state ==
                  fastfs::shared_content_store::BuildLookupState::Committed);
    if (!looked_up || before_lookup.state !=
            fastfs::shared_content_store::BuildLookupState::Committed) return 1;

    first_client.reset();
    std::printf("  GC02_DOMAIN_ID: %s\n", run_token.c_str());
    std::printf("  GC02_OLD_EPOCH: %llu\n",
                static_cast<unsigned long long>(old_epoch));
    std::printf("  GC02_EVIDENCE_ROOT: %ls\n", evidence_root.c_str());
    std::printf("  GC02_OBJECT_PATH: %ls\n", object_path.c_str());
    std::printf("GC02_READY_FOR_RESTART\n");
    std::printf("Press ENTER after the authorized SCM restart...\n");
    std::fflush(stdout);
    char line[32] = {};
    if (std::fgets(line, sizeof(line), stdin) == nullptr) {
        std::printf("  FAIL: restart continuation input was not received\n");
        return 1;
    }

    std::unique_ptr<fastfs::shared_content_store::ServiceStoreClient> second_client;
    for (unsigned attempt = 0; attempt != 30; ++attempt) {
        status = FASTFS_STATUS_INTERNAL;
        error.clear();
        second_client = fastfs::shared_content_store::ServiceStoreClient::open(
            options, &status, &error);
        if (second_client != nullptr &&
            second_client->identity().service_epoch != old_epoch) break;
        second_client.reset();
        Sleep(1000);
    }
    CHECK("production proof re-registers in a new Service epoch",
          second_client != nullptr && status == FASTFS_STATUS_OK &&
              second_client->identity().service_epoch != old_epoch);
    if (second_client == nullptr) {
        std::printf("  REOPEN_ERROR: status=%d error=%s\n",
                    static_cast<int>(status), error.c_str());
        return 1;
    }

    fastfs::shared_content_store::ServiceStoreBuilderLeaseResult new_builder;
    const bool builder_reconciled = second_client->reconcile_builder(
        old_builder.lease, pending_key, unix_time_ms(), 600000,
        &new_builder, &error);
    CHECK("production STORE_RECONCILE restores the builder lease",
          builder_reconciled && new_builder.status == FASTFS_STATUS_OK &&
              new_builder.lease.valid() &&
              new_builder.lease.service_epoch ==
                  second_client->identity().service_epoch &&
              new_builder.lease.fencing_revision >
                  old_builder.lease.fencing_revision);

    fastfs::shared_content_store::ServiceStorePinResult new_pin;
    const bool pin_reconciled = second_client->reconcile_pin(
        old_pin.lease, &new_pin, &error);
    CHECK("production STORE_RECONCILE restores the active pin",
          pin_reconciled && new_pin.status == FASTFS_STATUS_OK &&
              new_pin.lease.valid() &&
              new_pin.lease.state ==
                  fastfs::shared_content_store::PinState::Active &&
              new_pin.lease.service_epoch ==
                  second_client->identity().service_epoch &&
              new_pin.lease.fencing_revision > old_pin.lease.fencing_revision);

    fastfs_runtime_id after_lookup_request_id{};
    CHECK("production proof creates the post-restart lookup identity",
          make_random_id(&after_lookup_request_id));
    fastfs::shared_content_store::ServiceStoreLookupResult after_lookup;
    const bool after_looked_up = second_client->lookup(
        committed_key, after_lookup_request_id, &after_lookup, &error);
    CHECK("production lookup recovers the committed object after restart",
          after_looked_up && after_lookup.status == FASTFS_STATUS_OK &&
              after_lookup.state ==
                  fastfs::shared_content_store::BuildLookupState::Committed);

    fastfs::shared_content_store::ServiceStoreOperationResult aborted;
    const bool pending_aborted = builder_reconciled && second_client->abort(
        new_builder.lease, pending_key, unix_time_ms(), &aborted, &error);
    CHECK("production proof aborts the reconciled test-only builder",
          pending_aborted && aborted.status == FASTFS_STATUS_OK);

    fastfs::shared_content_store::ServiceStorePinResult released_pin;
    const bool unpinned = pin_reconciled && second_client->unpin(
        new_pin.lease, unpin_request_id, &released_pin, &error);
    CHECK("production STORE_UNPIN releases the reconciled pin",
          unpinned && released_pin.status == FASTFS_STATUS_OK &&
              released_pin.lease.state ==
                  fastfs::shared_content_store::PinState::Released);
    CHECK("production proof preserves the exact object as recyclable evidence",
          store->verify_object(descriptor, nullptr, &error) ==
              FASTFS_STATUS_OK);

    std::printf("  GC02_NEW_EPOCH: %llu\n",
                static_cast<unsigned long long>(
                    second_client->identity().service_epoch));
    std::printf("==== RESULT: %d tests, %d failures ====\n",
                g_tests, g_failures);
    return g_failures == 0 ? 0 : 1;
}

void test_client_e2e()
{
    const std::wstring module_dir = module_directory();
    const std::wstring service_path = module_dir +
        L"\\fastfs-service-reconcile-test.exe";
    const std::wstring sandbox = module_dir + L"\\test-work\\store-client-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const std::wstring pipe_name = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
        L"StoreClient." + std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    const std::wstring event_name = L"Local\\FastFS.Test.StoreClient." +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());

    CHECK("Store client Service sandbox is created", ensure_directory(sandbox));
    CHECK("Store client test Service executable exists",
          GetFileAttributesW(service_path.c_str()) != INVALID_FILE_ATTRIBUTES);
    if (module_dir.empty() ||
        GetFileAttributesW(service_path.c_str()) == INVALID_FILE_ATTRIBUTES)
        return;

    HANDLE stop_event = CreateEventW(nullptr, TRUE, FALSE, event_name.c_str());
    CHECK("Store client Service stop event is created", stop_event != nullptr);
    if (stop_event == nullptr) return;

    PROCESS_INFORMATION process{};
    const bool created = create_child(
        service_path, event_name, sandbox, pipe_name, &process);
    CHECK("Store client isolated Service starts", created);
    if (!created) {
        CloseHandle(stop_event);
        return;
    }

    fastfs_runtime_id client_id;
    fastfs_runtime_id cache_domain_id;
    fastfs_runtime_id request_id;
    make_id(&client_id, 20);
    make_id(&cache_domain_id, 90);
    make_id(&request_id, 50);

    fastfs::shared_content_store::ServiceStoreClientOptions options;
    options.service_pipe_name = pipe_name;
    options.client_id = client_id;
    options.cache_domain_id = cache_domain_id;
    options.timeout_ms = 5000;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string error;
    std::unique_ptr<fastfs::shared_content_store::ServiceStoreClient> client =
        fastfs::shared_content_store::ServiceStoreClient::open(
            options, &status, &error);
    CHECK("Store client completes Worker registration", client != nullptr &&
          status == FASTFS_STATUS_OK && error.empty());
    CHECK("Store client identity binds client/domain and receives token",
          client != nullptr &&
              fastfs_service_store_identity_is_valid(&client->identity()) &&
              fastfs_runtime_id_equal(&client->identity().client_id, &client_id) &&
              fastfs_runtime_id_equal(&client->identity().cache_domain_id,
                                      &cache_domain_id) &&
              client->identity().service_epoch != 0 &&
              !fastfs_runtime_id_is_zero(&client->identity().registration_token));

    auto concurrent_options = options;
    fastfs_runtime_id concurrent_client_id;
    fastfs_runtime_id concurrent_request_id;
    make_id(&concurrent_client_id, 21);
    make_id(&concurrent_request_id, 55);
    concurrent_options.client_id = concurrent_client_id;
    auto concurrent_client = fastfs::shared_content_store::ServiceStoreClient::open(
        concurrent_options, &status, &error);
    CHECK("首个 Worker 长连接保持打开时，第二 Worker 仍可完成注册",
          client != nullptr && concurrent_client != nullptr &&
              status == FASTFS_STATUS_OK);
    auto concurrent_key = make_key(cache_domain_id);
    concurrent_key.logical_selector = "entry/concurrent-worker.bin";
    fastfs::shared_content_store::ServiceStoreReserveResult concurrent_reserve;
    const bool concurrent_request = concurrent_client != nullptr &&
        concurrent_client->reserve(concurrent_key, concurrent_request_id,
                                   &concurrent_reserve, &error);
    CHECK("第二 Worker 在首个长连接仍存活时可完成 Service RPC",
          concurrent_request && concurrent_reserve.status == FASTFS_STATUS_OK &&
              concurrent_reserve.disposition ==
                  fastfs::shared_content_store::ReservationDisposition::Build);
    concurrent_client.reset();

    const auto key = make_key(cache_domain_id);
    const std::string object_payload = "hello world";
    fastfs_status_t store_status = FASTFS_STATUS_INTERNAL;
    std::unique_ptr<fastfs::shared_content_store::Store> worker_store =
        fastfs::shared_content_store::Store::open(
            sandbox + L"\\worker-store", cache_domain_id, &store_status,
            &error);
    CHECK("Worker Store opens inside the isolated Service sandbox",
          worker_store != nullptr && store_status == FASTFS_STATUS_OK);
    fastfs::shared_content_store::ObjectDescriptor local_descriptor;
    std::unique_ptr<fastfs::shared_content_store::Publisher> publisher;
    const bool local_published = worker_store != nullptr &&
        worker_store->begin_publish(key, &publisher, &error) == FASTFS_STATUS_OK &&
        publisher->write(object_payload.data(), object_payload.size(), &error) ==
            FASTFS_STATUS_OK &&
        publisher->finish(&local_descriptor, &error) == FASTFS_STATUS_OK;
    CHECK("Worker Store publishes the object used by the maintenance E2E",
          local_published && local_descriptor.valid() &&
              worker_store->verify_object(local_descriptor, nullptr, &error) ==
                  FASTFS_STATUS_OK);
    fastfs::shared_content_store::ServiceStoreReserveResult reserve;
    const bool reserved = client != nullptr && client->reserve(
        key, request_id, &reserve, &error);
    CHECK("Store client reserve returns build reservation",
          reserved && reserve.status == FASTFS_STATUS_OK &&
              reserve.disposition ==
                  fastfs::shared_content_store::ReservationDisposition::Build &&
              reserve.service_epoch == client->identity().service_epoch &&
              !fastfs_runtime_id_is_zero(&reserve.reservation_id));

    fastfs::shared_content_store::ServiceStoreReserveResult replay;
    const bool replayed = client != nullptr && client->reserve(
        key, request_id, &replay, &error);
    CHECK("same request ID is idempotent through stable client",
          replayed && replay.status == FASTFS_STATUS_OK &&
              replay.disposition ==
                  fastfs::shared_content_store::ReservationDisposition::Build &&
              fastfs_runtime_id_equal(&replay.reservation_id,
                                      &reserve.reservation_id));

    fastfs::shared_content_store::ServiceStoreLookupResult lookup;
    make_id(&request_id, 51);
    const bool looked_up = client != nullptr && client->lookup(
        key, request_id, &lookup, &error);
    CHECK("Store client lookup returns current building reservation",
          looked_up && lookup.status == FASTFS_STATUS_OK &&
              lookup.state == fastfs::shared_content_store::BuildLookupState::Building &&
              lookup.service_epoch == client->identity().service_epoch &&
              fastfs_runtime_id_equal(&lookup.reservation_id,
                                      &reserve.reservation_id));

    /* acquire 必须继续使用创建 reservation 时的同一 request key。 */
    make_id(&request_id, 50);
    fastfs::shared_content_store::ServiceStoreBuilderLeaseResult acquired;
    const bool acquired_builder = client != nullptr && client->acquire_builder(
        reserve.reservation_id, key, request_id, 1000, 100000, &acquired, &error);
    CHECK("Store client acquires the builder lease",
          acquired_builder && acquired.status == FASTFS_STATUS_OK &&
              acquired.lease.valid() &&
              acquired.lease.service_epoch == client->identity().service_epoch &&
              fastfs_runtime_id_equal(&acquired.lease.reservation_id,
                                      &reserve.reservation_id));

    fastfs::shared_content_store::ServiceStoreBuilderLeaseResult renewed;
    const bool renewed_builder = client != nullptr && acquired.lease.valid() &&
        client->renew_builder(acquired.lease, key, 1001, 100000,
                              &renewed, &error);
    CHECK("Store client renews the builder lease with a new proof",
          renewed_builder && renewed.status == FASTFS_STATUS_OK &&
              renewed.lease.valid() &&
              fastfs_runtime_id_equal(&renewed.lease.lease_id,
                                      &acquired.lease.lease_id) &&
              renewed.lease.fencing_revision > acquired.lease.fencing_revision);

    const auto descriptor = make_descriptor(key);
    CHECK("local Store descriptor matches the Service commit descriptor",
          local_published && descriptor == local_descriptor);
    fastfs::shared_content_store::ServiceStoreOperationResult committed;
    const bool committed_object = client != nullptr && renewed.lease.valid() &&
        client->commit(renewed.lease, key, 1002, descriptor,
                       &committed, &error);
    CHECK("Store client commits the descriptor through the builder lease",
          committed_object && committed.status == FASTFS_STATUS_OK &&
              fastfs_runtime_id_equal(&committed.reservation_id,
                                      &reserve.reservation_id));

    make_id(&request_id, 54);
    const bool looked_up_committed = client != nullptr && client->lookup(
        key, request_id, &lookup, &error);
    CHECK("Store client observes the committed descriptor state",
          looked_up_committed && lookup.status == FASTFS_STATUS_OK &&
              lookup.state == fastfs::shared_content_store::BuildLookupState::Committed &&
              fastfs_runtime_id_equal(&lookup.reservation_id,
                                      &reserve.reservation_id));

    fastfs_runtime_id holder_id;
    fastfs_runtime_id generation_id;
    fastfs_runtime_id pin_request_id;
    make_id(&holder_id, 60);
    make_id(&generation_id, 70);
    make_id(&pin_request_id, 80);
    fastfs::shared_content_store::ServiceStorePinResult pinned;
    const bool pinned_object = client != nullptr && client->pin(
        pin_request_id, descriptor, holder_id, generation_id,
        &pinned, &error);
    CHECK("Store client creates an active pin lease",
          pinned_object && pinned.status == FASTFS_STATUS_OK &&
              pinned.lease.valid() &&
              pinned.lease.state == fastfs::shared_content_store::PinState::Active &&
              pinned.lease.service_epoch == client->identity().service_epoch);

    fastfs::shared_content_store::ServiceStorePinResult pin_replay;
    const bool replayed_pin = client != nullptr && client->pin(
        pin_request_id, descriptor, holder_id, generation_id,
        &pin_replay, &error);
    CHECK("same pin request ID is idempotent through stable client",
          replayed_pin && pin_replay.status == FASTFS_STATUS_OK &&
              pin_replay.lease.valid() &&
              fastfs_runtime_id_equal(&pin_replay.lease.pin_id,
                                      &pinned.lease.pin_id) &&
              pin_replay.lease.fencing_revision == pinned.lease.fencing_revision);

    fastfs_runtime_id maintenance_plan_request_id;
    make_id(&maintenance_plan_request_id, 140);
    fastfs::shared_content_store::ServiceStoreMaintenancePlanResult protected_plan;
    const bool protected_plan_ok = client != nullptr && client->maintenance_plan(
        maintenance_plan_request_id, 1100, 16, 16, {descriptor}, {},
        &protected_plan, &error);
    CHECK("maintenance plan keeps an actively pinned object out of candidates",
          protected_plan_ok && protected_plan.status == FASTFS_STATUS_OK &&
              protected_plan.plan.object_candidates.empty() &&
              protected_plan.plan.retained_objects.size() == 1 &&
              protected_plan.plan.retained_objects[0] == descriptor);
    fastfs_runtime_id protected_report_request_id;
    make_id(&protected_report_request_id, 141);
    fastfs::shared_content_store::ServiceStoreMaintenanceReportResult protected_report;
    const bool protected_report_ok = protected_plan_ok && client->maintenance_report(
        protected_report_request_id, protected_plan.plan, {},
        &protected_report, &error);
    CHECK("empty protected maintenance plan can be reported idempotently",
          protected_report_ok && protected_report.status == FASTFS_STATUS_OK &&
              protected_report.object_candidates == 0);

    fastfs_runtime_id unpin_request_id;
    make_id(&unpin_request_id, 81);
    fastfs::shared_content_store::ServiceStorePinResult unpinned;
    const bool unpinned_object = client != nullptr && pinned.lease.valid() &&
        client->unpin(pinned.lease, unpin_request_id, &unpinned, &error);
    CHECK("Store client releases the pin lease",
          unpinned_object && unpinned.status == FASTFS_STATUS_OK &&
              unpinned.lease.valid() &&
              unpinned.lease.state == fastfs::shared_content_store::PinState::Released &&
              fastfs_runtime_id_equal(&unpinned.lease.pin_id,
                                      &pinned.lease.pin_id));

    fastfs::shared_content_store::ServiceStorePinResult unpin_replay;
    const bool replayed_unpin = client != nullptr && pinned.lease.valid() &&
        client->unpin(pinned.lease, unpin_request_id, &unpin_replay, &error);
    CHECK("same unpin request ID is idempotent through stable client",
          replayed_unpin && unpin_replay.status == FASTFS_STATUS_OK &&
              unpin_replay.lease.state ==
                  fastfs::shared_content_store::PinState::Released &&
              fastfs_runtime_id_equal(&unpin_replay.lease.pin_id,
                                      &pinned.lease.pin_id));

    auto unknown_descriptor = descriptor;
    unknown_descriptor.object_digest.bytes[0] ^= 0x5a;
    make_id(&maintenance_plan_request_id, 142);
    fastfs::shared_content_store::ServiceStoreMaintenancePlanResult cleanup_plan;
    const bool cleanup_plan_ok = client != nullptr && client->maintenance_plan(
        maintenance_plan_request_id, 1200, 16, 16,
        {descriptor, unknown_descriptor}, {}, &cleanup_plan, &error);
    CHECK("maintenance plan returns an unpinned indexed candidate",
          cleanup_plan_ok && cleanup_plan.status == FASTFS_STATUS_OK &&
              cleanup_plan.plan.object_candidates.size() == 1 &&
              cleanup_plan.plan.object_candidates[0] == descriptor);
    CHECK("maintenance plan defers an unknown object descriptor",
          cleanup_plan_ok && cleanup_plan.plan.deferred_objects.size() == 1 &&
              cleanup_plan.plan.deferred_objects[0] == unknown_descriptor);
    fastfs_runtime_id cleanup_report_request_id;
    make_id(&cleanup_report_request_id, 143);
    fastfs::shared_content_store::ServiceStoreMaintenanceOptions maintenance_options;
    maintenance_options.now_unix_ms = 1200;
    maintenance_options.staging_timeout_ms = 100;
    maintenance_options.max_staging_entries = 16;
    maintenance_options.max_object_candidates = 16;
    maintenance_options.max_retained_roots = 16;
    fastfs::shared_content_store::ServiceStoreMaintenanceExecution cleanup_execution;
    const bool cleanup_report_ok = cleanup_plan_ok && worker_store != nullptr &&
        fastfs::shared_content_store::execute_service_store_maintenance(
            worker_store.get(), client.get(), maintenance_plan_request_id,
            cleanup_report_request_id, maintenance_options,
            {descriptor, unknown_descriptor}, {}, &cleanup_execution, &error);
    CHECK("maintenance execution removes the exact local object and reports the plan",
          cleanup_report_ok && cleanup_execution.plan.status == FASTFS_STATUS_OK &&
              cleanup_execution.store_report.objects_removed == 1 &&
              cleanup_execution.store_report.object_deferred == 0 &&
              cleanup_execution.store_report.object_results.size() == 1 &&
              cleanup_execution.store_report.object_results[0].descriptor == descriptor &&
              cleanup_execution.store_report.object_results[0].disposition ==
                  fastfs::shared_content_store::MaintenanceObjectDisposition::Removed &&
              cleanup_execution.service_report.status == FASTFS_STATUS_OK &&
              cleanup_execution.service_report.object_candidates == 2 &&
              cleanup_execution.service_report.objects_removed == 1 &&
              cleanup_execution.service_report.object_deferred == 1 &&
              worker_store->verify_object(descriptor, nullptr, &error) !=
                  FASTFS_STATUS_OK);
    fastfs::shared_content_store::ServiceStoreMaintenanceReportResult cleanup_replay;
    std::vector<fastfs::shared_content_store::MaintenanceReportEntry> cleanup_entries;
    cleanup_entries.push_back({
        descriptor, fastfs::shared_content_store::MaintenanceDisposition::Removed});
    cleanup_entries.push_back({
        unknown_descriptor,
        fastfs::shared_content_store::MaintenanceDisposition::Deferred});
    const bool cleanup_replay_ok = cleanup_report_ok && client->maintenance_report(
        cleanup_report_request_id, cleanup_execution.plan.plan, cleanup_entries,
        &cleanup_replay, &error);
    CHECK("maintenance report request ID replay preserves its result",
          cleanup_replay_ok && cleanup_replay.status == FASTFS_STATUS_OK &&
              cleanup_replay.objects_removed ==
                  cleanup_execution.service_report.objects_removed &&
              cleanup_replay.object_deferred ==
                  cleanup_execution.service_report.object_deferred);

    fastfs::shared_content_store::BuildKey abort_key = key;
    abort_key.logical_selector = "entry/abort.bin";
    fastfs_runtime_id abort_reserve_request;
    fastfs_runtime_id abort_acquire_request;
    make_id(&abort_reserve_request, 90);
    abort_acquire_request = abort_reserve_request;
    fastfs::shared_content_store::ServiceStoreReserveResult abort_reserve;
    const bool reserved_abort = client != nullptr && client->reserve(
        abort_key, abort_reserve_request, &abort_reserve, &error);
    fastfs::shared_content_store::ServiceStoreBuilderLeaseResult abort_lease;
    const bool acquired_abort = client != nullptr && reserved_abort &&
        client->acquire_builder(abort_reserve.reservation_id, abort_key,
                                abort_acquire_request, 1003, 100000,
                                &abort_lease, &error);
    fastfs::shared_content_store::ServiceStoreOperationResult aborted;
    const bool aborted_build = client != nullptr && acquired_abort &&
        client->abort(abort_lease.lease, abort_key, 1004, &aborted, &error);
    CHECK("Store client aborts a second builder reservation",
          reserved_abort && abort_reserve.disposition ==
              fastfs::shared_content_store::ReservationDisposition::Build &&
              acquired_abort && aborted_build &&
              aborted.status == FASTFS_STATUS_OK &&
              fastfs_runtime_id_equal(&aborted.reservation_id,
                                      &abort_reserve.reservation_id));
    make_id(&request_id, 92);
    const bool looked_up_aborted = client != nullptr && client->lookup(
        abort_key, request_id, &lookup, &error);
    CHECK("Store client observes an aborted reservation as not found",
          looked_up_aborted && lookup.status == FASTFS_STATUS_NOT_FOUND &&
              lookup.state == fastfs::shared_content_store::BuildLookupState::NotFound);

    fastfs::shared_content_store::BuildKey wrong_domain = key;
    make_id(&wrong_domain.cache_domain_id, 91);
    fastfs::shared_content_store::ServiceStoreLookupResult rejected;
    const bool wrong_domain_result = client != nullptr && client->lookup(
        wrong_domain, request_id, &rejected, &error);
    CHECK("client rejects a BuildKey from another cache domain locally",
          !wrong_domain_result && client != nullptr && client->is_open());

    make_id(&request_id, 52);
    const bool still_usable = client != nullptr && client->lookup(
        key, request_id, &lookup, &error);
    CHECK("local rejection does not damage the authenticated pipe",
          still_usable && lookup.status == FASTFS_STATUS_OK && client->is_open());

    const bool service_stopped_while_client_open =
        stop_child(&process, stop_event);
    CHECK("Store client Service stops cleanly", service_stopped_while_client_open);
    make_id(&request_id, 93);
    const bool transport_after_stop = client != nullptr && client->lookup(
        key, request_id, &lookup, &error);
    CHECK("transport failure closes the client pipe fail-closed",
          !transport_after_stop && client != nullptr && !client->is_open());
    client.reset();
    CloseHandle(stop_event);

    const std::wstring restart_event_name = L"Local\\FastFS.Test.StoreClientRestart." +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    HANDLE restart_stop_event = CreateEventW(
        nullptr, TRUE, FALSE, restart_event_name.c_str());
    CHECK("maintenance restart Service stop event is created",
          restart_stop_event != nullptr);
    if (restart_stop_event == nullptr) return;
    PROCESS_INFORMATION restart_process{};
    const bool restart_created = create_child(
        service_path, restart_event_name, sandbox, pipe_name, &restart_process);
    CHECK("maintenance restart Service starts from the same ledger root",
          restart_created);
    if (!restart_created) {
        CloseHandle(restart_stop_event);
        return;
    }

    status = FASTFS_STATUS_INTERNAL;
    error.clear();
    auto restarted_client = fastfs::shared_content_store::ServiceStoreClient::open(
        options, &status, &error);
    CHECK("maintenance restart registers a new Worker identity",
          restarted_client != nullptr && status == FASTFS_STATUS_OK &&
              restarted_client->identity().service_epoch != 0);
    if (restarted_client == nullptr) {
        stop_child(&restart_process, restart_stop_event);
        CloseHandle(restart_stop_event);
        return;
    }

    fastfs::shared_content_store::BuildKey crash_key = key;
    crash_key.logical_selector = "entry/crash-before-report.bin";
    const std::string crash_payload = "hello world";
    fastfs::shared_content_store::ObjectDescriptor crash_descriptor;
    std::unique_ptr<fastfs::shared_content_store::Publisher> crash_publisher;
    const bool crash_published = worker_store != nullptr &&
        worker_store->begin_publish(crash_key, &crash_publisher, &error) ==
            FASTFS_STATUS_OK &&
        crash_publisher->write(crash_payload.data(), crash_payload.size(),
                               &error) == FASTFS_STATUS_OK &&
        crash_publisher->finish(&crash_descriptor, &error) == FASTFS_STATUS_OK;
    CHECK("crash recovery fixture publishes a committed object candidate",
          crash_published && crash_descriptor.valid() &&
              worker_store->verify_object(crash_descriptor, nullptr, &error) ==
                  FASTFS_STATUS_OK);

    fastfs_runtime_id crash_reserve_request;
    make_id(&crash_reserve_request, 146);
    fastfs::shared_content_store::ServiceStoreReserveResult crash_reserve;
    const bool crash_reserved = restarted_client->reserve(
        crash_key, crash_reserve_request, &crash_reserve, &error);
    CHECK("crash recovery fixture obtains a Service reservation",
          crash_reserved && crash_reserve.status == FASTFS_STATUS_OK &&
              crash_reserve.disposition ==
                  fastfs::shared_content_store::ReservationDisposition::Build);

    fastfs::shared_content_store::ServiceStoreBuilderLeaseResult crash_lease;
    const bool crash_acquired = crash_reserved && restarted_client->acquire_builder(
        crash_reserve.reservation_id, crash_key, crash_reserve_request,
        1301, 100000, &crash_lease, &error);
    CHECK("crash recovery fixture obtains a current builder lease",
          crash_acquired && crash_lease.status == FASTFS_STATUS_OK &&
              crash_lease.lease.valid());

    fastfs::shared_content_store::ServiceStoreOperationResult crash_commit;
    const bool crash_committed = crash_acquired && restarted_client->commit(
        crash_lease.lease, crash_key, 1302, crash_descriptor,
        &crash_commit, &error);
    CHECK("crash recovery fixture commits the descriptor before the crash",
          crash_committed && crash_commit.status == FASTFS_STATUS_OK);

    fastfs_runtime_id crash_plan_request_id;
    make_id(&crash_plan_request_id, 148);
    fastfs::shared_content_store::ServiceStoreMaintenancePlanResult crash_plan;
    const bool crash_plan_ok = crash_committed && restarted_client->maintenance_plan(
        crash_plan_request_id, 1303, 16, 16, {crash_descriptor}, {},
        &crash_plan, &error);
    CHECK("crash recovery fixture creates a one-candidate maintenance plan",
          crash_plan_ok && crash_plan.status == FASTFS_STATUS_OK &&
              crash_plan.plan.object_candidates.size() == 1 &&
              crash_plan.plan.object_candidates[0] == crash_descriptor);

    std::wstring crash_object_path;
    const bool crash_object_verified = crash_plan_ok && worker_store != nullptr &&
        worker_store->verify_object(crash_descriptor, &crash_object_path,
                                    &error) == FASTFS_STATUS_OK;
    const DWORD crash_object_attributes = crash_object_verified
        ? GetFileAttributesW(crash_object_path.c_str())
        : INVALID_FILE_ATTRIBUTES;
    const bool crash_final_removed = crash_object_verified &&
        (crash_object_attributes & FILE_ATTRIBUTE_READONLY) != 0 &&
        SetFileAttributesW(crash_object_path.c_str(), FILE_ATTRIBUTE_NORMAL) != FALSE &&
        DeleteFileW(crash_object_path.c_str()) != FALSE;
    CHECK("crash window removes only final while leaving descriptor index for recovery",
          crash_final_removed &&
              GetFileAttributesW(crash_object_path.c_str()) ==
                  INVALID_FILE_ATTRIBUTES);

    restarted_client.reset();
    const bool crashed = crash_child(&restart_process, 137);
    CloseHandle(restart_stop_event);
    restart_stop_event = nullptr;
    CHECK("maintenance Service terminates in the injected pre-report crash window",
          crashed);

    const std::wstring crash_recovery_event_name =
        L"Local\\FastFS.Test.StoreClientCrashRecovery." +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    restart_stop_event = CreateEventW(nullptr, TRUE, FALSE,
                                      crash_recovery_event_name.c_str());
    CHECK("crash recovery Service stop event is created",
          restart_stop_event != nullptr);
    if (restart_stop_event == nullptr) return;
    const bool recovery_created = create_child(
        service_path, crash_recovery_event_name, sandbox, pipe_name,
        &restart_process);
    CHECK("crash recovery Service reloads the same ledger root",
          recovery_created);
    if (!recovery_created) {
        CloseHandle(restart_stop_event);
        return;
    }

    status = FASTFS_STATUS_INTERNAL;
    error.clear();
    restarted_client = fastfs::shared_content_store::ServiceStoreClient::open(
        options, &status, &error);
    CHECK("crash recovery registers a new Worker identity",
          restarted_client != nullptr && status == FASTFS_STATUS_OK &&
              restarted_client->identity().service_epoch != 0);
    if (restarted_client == nullptr) {
        stop_child(&restart_process, restart_stop_event);
        CloseHandle(restart_stop_event);
        return;
    }

    fastfs_runtime_id crash_report_request_id;
    make_id(&crash_report_request_id, 149);
    fastfs::shared_content_store::ServiceStoreMaintenanceOptions crash_options;
    crash_options.now_unix_ms = 1304;
    crash_options.staging_timeout_ms = 100;
    crash_options.max_staging_entries = 16;
    crash_options.max_object_candidates = 16;
    crash_options.max_retained_roots = 16;
    fastfs::shared_content_store::ServiceStoreMaintenanceExecution crash_recovery;
    const bool crash_recovery_ok =
        fastfs::shared_content_store::execute_service_store_maintenance(
            worker_store.get(), restarted_client.get(), crash_plan_request_id,
            crash_report_request_id, crash_options, {crash_descriptor}, {},
            &crash_recovery, &error);
    CHECK("crash recovery replays the lost plan and reports one orphan-index cleanup",
          crash_recovery_ok && crash_recovery.plan.status == FASTFS_STATUS_OK &&
              crash_recovery.plan.plan.object_candidates.size() == 1 &&
              crash_recovery.store_report.object_candidates == 1 &&
              crash_recovery.store_report.objects_removed == 1 &&
              crash_recovery.store_report.object_deferred == 0 &&
              crash_recovery.store_report.index_orphans_removed == 1 &&
              crash_recovery.store_report.object_results.size() == 1 &&
              crash_recovery.store_report.object_results[0].descriptor ==
                  crash_descriptor &&
              crash_recovery.store_report.object_results[0].disposition ==
                  fastfs::shared_content_store::MaintenanceObjectDisposition::Removed &&
              crash_recovery.service_report.status == FASTFS_STATUS_OK &&
              crash_recovery.service_report.objects_removed == 1 &&
              crash_recovery.service_report.object_deferred == 0 &&
              worker_store->verify_object(crash_descriptor, nullptr, &error) !=
                  FASTFS_STATUS_OK);

    make_id(&maintenance_plan_request_id, 144);
    fastfs::shared_content_store::ServiceStoreMaintenanceOptions restart_options;
    restart_options.now_unix_ms = 1300;
    restart_options.staging_timeout_ms = 100;
    restart_options.max_staging_entries = 16;
    restart_options.max_object_candidates = 16;
    restart_options.max_retained_roots = 16;
    fastfs::shared_content_store::ServiceStoreMaintenanceExecution stale_execution;
    const bool stale_report_ok =
        fastfs::shared_content_store::execute_service_store_maintenance(
            worker_store.get(), restarted_client.get(),
            maintenance_plan_request_id, cleanup_report_request_id,
            restart_options, {descriptor}, {}, &stale_execution, &error);
    CHECK("persisted report request key is fenced after Service process restart",
          stale_report_ok && stale_execution.plan.status == FASTFS_STATUS_OK &&
              stale_execution.store_report.object_deferred == 1 &&
              stale_execution.service_report.status == FASTFS_STATUS_PROTOCOL);

    fastfs_runtime_id retry_report_request_id;
    make_id(&retry_report_request_id, 145);
    fastfs::shared_content_store::ServiceStoreMaintenanceExecution retry_execution;
    const bool retry_report_ok =
        fastfs::shared_content_store::execute_service_store_maintenance(
            worker_store.get(), restarted_client.get(),
            maintenance_plan_request_id, retry_report_request_id,
            restart_options, {descriptor}, {}, &retry_execution, &error);
    CHECK("post-restart local absence is reported as deferred and persisted",
          retry_report_ok && retry_execution.plan.status == FASTFS_STATUS_OK &&
              retry_execution.store_report.objects_removed == 0 &&
              retry_execution.store_report.object_deferred == 1 &&
              retry_execution.service_report.status == FASTFS_STATUS_OK &&
              retry_execution.service_report.object_candidates == 1 &&
              retry_execution.service_report.objects_removed == 0 &&
              retry_execution.service_report.object_deferred == 1);

    restarted_client.reset();
    const bool restart_stopped = stop_child(&restart_process, restart_stop_event);
    CloseHandle(restart_stop_event);
    CHECK("maintenance restart Service exits cleanly", restart_stopped);
}

void test_client_reconcile_e2e()
{
    const std::wstring module_dir = module_directory();
    const std::wstring service_path = module_dir +
        L"\\fastfs-service-reconcile-test.exe";
    const std::wstring sandbox = module_dir + L"\\test-work\\store-client-reconcile-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const std::wstring pipe_name = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
        L"StoreClientReconcile." + std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    const std::wstring first_event = L"Local\\FastFS.Test.StoreClientReconcile." +
        std::to_wstring(GetCurrentProcessId()) + L".1." +
        std::to_wstring(GetTickCount64());
    const std::wstring second_event = L"Local\\FastFS.Test.StoreClientReconcile." +
        std::to_wstring(GetCurrentProcessId()) + L".2." +
        std::to_wstring(GetTickCount64());

    CHECK("client reconcile Service sandbox is created", ensure_directory(sandbox));
    CHECK("client reconcile Service executable exists",
          GetFileAttributesW(service_path.c_str()) != INVALID_FILE_ATTRIBUTES);
    if (module_dir.empty() ||
        GetFileAttributesW(service_path.c_str()) == INVALID_FILE_ATTRIBUTES)
        return;

    HANDLE first_stop = CreateEventW(nullptr, TRUE, FALSE, first_event.c_str());
    CHECK("client reconcile first stop event is created", first_stop != nullptr);
    if (first_stop == nullptr) return;
    PROCESS_INFORMATION first_process{};
    const bool first_created = create_child(
        service_path, first_event, sandbox, pipe_name, &first_process);
    CHECK("client reconcile first Service starts", first_created);
    if (!first_created) {
        CloseHandle(first_stop);
        return;
    }

    fastfs_runtime_id client_id;
    fastfs_runtime_id cache_domain_id;
    make_id(&client_id, 120);
    make_id(&cache_domain_id, 121);
    fastfs::shared_content_store::ServiceStoreClientOptions options;
    options.service_pipe_name = pipe_name;
    options.client_id = client_id;
    options.cache_domain_id = cache_domain_id;
    options.timeout_ms = 5000;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string error;
    std::shared_ptr<fastfs::shared_content_store::ServiceStoreClient> first_client =
        fastfs::shared_content_store::ServiceStoreClient::open(
            options, &status, &error);
    CHECK("client reconcile first registration succeeds",
          first_client != nullptr && status == FASTFS_STATUS_OK);
    if (first_client == nullptr) {
        stop_child(&first_process, first_stop);
        CloseHandle(first_stop);
        return;
    }
    const uint64_t old_epoch = first_client->identity().service_epoch;

    auto builder_key = make_key(cache_domain_id);
    builder_key.logical_selector = "entry/reconcile-builder.bin";
    fastfs_runtime_id builder_request_id;
    make_id(&builder_request_id, 122);
    fastfs::shared_content_store::ServiceStoreReserveResult builder_reserve;
    const bool builder_reserved = first_client->reserve(
        builder_key, builder_request_id, &builder_reserve, &error);
    fastfs::shared_content_store::ServiceStoreBuilderLeaseResult old_builder;
    const bool builder_acquired = builder_reserved && first_client->acquire_builder(
        builder_reserve.reservation_id, builder_key, builder_request_id,
        1000, 100000, &old_builder, &error);
    CHECK("client reconcile keeps an active builder lease before restart",
          builder_reserved && builder_reserve.disposition ==
              fastfs::shared_content_store::ReservationDisposition::Build &&
              builder_acquired && old_builder.status == FASTFS_STATUS_OK &&
              old_builder.lease.valid());

    auto committed_key = make_key(cache_domain_id);
    committed_key.logical_selector = "entry/reconcile-pin.bin";
    const auto committed_descriptor = make_descriptor(committed_key);
    const std::string committed_payload = "hello world";
    auto view_store = fastfs::shared_content_store::Store::open(
        sandbox + L"\\pinned-view-store", cache_domain_id, nullptr, &error);
    std::unique_ptr<fastfs::shared_content_store::Publisher> view_publisher;
    fastfs::shared_content_store::ObjectDescriptor published_descriptor;
    const bool view_published = view_store &&
        view_store->begin_publish(committed_key, &view_publisher, &error) ==
            FASTFS_STATUS_OK &&
        view_publisher->write(committed_payload.data(), committed_payload.size(),
                              &error) == FASTFS_STATUS_OK &&
        view_publisher->finish(&published_descriptor, &error) == FASTFS_STATUS_OK;
    CHECK("reconcile fixture publishes the exact object in its own Store",
          view_published && published_descriptor == committed_descriptor);
    fastfs_runtime_id committed_request_id;
    make_id(&committed_request_id, 123);
    fastfs::shared_content_store::ServiceStoreReserveResult committed_reserve;
    const bool committed_reserved = first_client->reserve(
        committed_key, committed_request_id, &committed_reserve, &error);
    fastfs::shared_content_store::ServiceStoreBuilderLeaseResult committed_lease;
    const bool committed_acquired = committed_reserved && first_client->acquire_builder(
        committed_reserve.reservation_id, committed_key, committed_request_id,
        1001, 100000, &committed_lease, &error);
    fastfs::shared_content_store::ServiceStoreOperationResult committed_result;
    const bool committed_ok = committed_acquired && first_client->commit(
        committed_lease.lease, committed_key, 1002, committed_descriptor,
        &committed_result, &error);
    // 仅测试编译目标注入：Service 已持久答复 Active pin，但调用方看不到应答。
    // 恢复必须复用精确 request ID/descriptor/holder/generation；不得生成新 key。
    fastfs_runtime_id lost_pin_request, lost_holder, lost_generation, lost_unpin;
    make_id(&lost_pin_request, 171);
    make_id(&lost_holder, 172);
    make_id(&lost_generation, 173);
    make_id(&lost_unpin, 174);
    const std::wstring owner_root = sandbox + L"\\owner-pin";
    CHECK("client reconcile owner journal directory created",
          ensure_directory(owner_root));
    fastfs::shared_content_store::OwnerPinIntent lost_intent;
    lost_intent.client_id = first_client->identity().client_id;
    make_id(&lost_intent.view_id, 190);
    lost_intent.pin_request_id = lost_pin_request;
    lost_intent.unpin_request_id = lost_unpin;
    lost_intent.holder_id = lost_holder;
    lost_intent.generation_id = lost_generation;
    lost_intent.descriptor = committed_descriptor;
    fastfs::shared_content_store::OwnerPinJournal lost_journal(
        owner_root, lost_intent.view_id);
    const fastfs_service_store_identity lost_registration = first_client->identity();
    std::unique_ptr<fastfs::shared_content_store::ServicePinnedObjectView> lost_view;
    if (committed_ok && view_published)
        fastfs::shared_content_store::set_test_drop_pin_reply_once(true);
    const bool lost_opened = committed_ok && view_published &&
        fastfs::shared_content_store::ServicePinnedObjectView::open_journaled(
            *view_store, first_client, lost_intent, lost_journal,
            &lost_view, &error);
    const bool expected_loss = error == "test-injected active PIN reply loss";
    fastfs::shared_content_store::OwnerPinRecord lost_record;
    const bool durable_lost_intent = lost_journal.load(&lost_record, &error) &&
        lost_record.phase == fastfs::shared_content_store::OwnerPinPhase::Intent;
    CHECK("acknowledged pin reply loss returns no view or fabricated lease",
          !lost_opened && !lost_view && expected_loss && durable_lost_intent &&
              !first_client->is_open());
    first_client.reset();
    auto unproven_client = fastfs::shared_content_store::ServiceStoreClient::open(
        options, &status, &error);
    CHECK("ordinary duplicate registration cannot take over the active client ID",
          !unproven_client && status == FASTFS_STATUS_ACCESS_DENIED);
    fastfs_service_store_identity incorrect_registration = lost_registration;
    incorrect_registration.registration_token.bytes[0] ^= 0x80;
    auto incorrect_client = fastfs::shared_content_store::ServiceStoreClient::reconnect(
        options, incorrect_registration, &status, &error);
    CHECK("incorrect prior registration token cannot reconnect the active client",
          !incorrect_client && status == FASTFS_STATUS_ACCESS_DENIED);
    std::shared_ptr<fastfs::shared_content_store::ServiceStoreClient> replay_client =
        fastfs::shared_content_store::ServiceStoreClient::reconnect(
            options, lost_registration, &status, &error);
    CHECK("old registration token rotates the client in the same Service epoch",
          replay_client && status == FASTFS_STATUS_OK &&
              replay_client->identity().service_epoch == old_epoch &&
              !fastfs_runtime_id_equal(&replay_client->identity().registration_token,
                                       &lost_registration.registration_token));
    if (!replay_client) {
        std::printf("  LOST_PIN_REOPEN_ERROR: status=%d error=%s\n",
                    static_cast<int>(status), error.c_str());
        stop_child(&first_process, first_stop);
        CloseHandle(first_stop);
        return;
    }
    first_client = replay_client;
    fastfs_runtime_id lost_plan_request;
    make_id(&lost_plan_request, 175);
    fastfs::shared_content_store::ServiceStoreMaintenancePlanResult lost_plan;
    const bool pin_remains = replay_client->maintenance_plan(
        lost_plan_request, 1003, 16, 16, {committed_descriptor}, {},
        &lost_plan, &error);
    CHECK("lost reply left exactly the committed object retained by Service",
          pin_remains && lost_plan.status == FASTFS_STATUS_OK &&
              lost_plan.plan.object_candidates.empty() &&
              lost_plan.plan.retained_objects.size() == 1 &&
              lost_plan.plan.retained_objects[0] == committed_descriptor);
    std::unique_ptr<fastfs::shared_content_store::ServicePinnedObjectView> replayed_view;
    const bool replayed = fastfs::shared_content_store::ServicePinnedObjectView::open_journaled(
        *view_store, replay_client, lost_intent, lost_journal, &replayed_view, &error);
    CHECK("same PIN request key recovers the active pin and verified mapped bytes",
          replayed && replayed_view && replayed_view->has_pending_pin() &&
              replayed_view->size() == committed_payload.size() &&
              std::memcmp(replayed_view->data(), committed_payload.data(),
                          committed_payload.size()) == 0);
    const bool replay_released = replayed_view &&
        replayed_view->close_journaled(lost_intent, lost_journal, &error);
    const bool durable_release = lost_journal.load(&lost_record, &error) &&
        lost_record.phase == fastfs::shared_content_store::OwnerPinPhase::Released;
    CHECK("journaled lost PIN reply replays proof and releases exactly once",
          replayed && replay_released && durable_release);
    fastfs_runtime_id after_replay_plan_request;
    make_id(&after_replay_plan_request, 176);
    fastfs::shared_content_store::ServiceStoreMaintenancePlanResult after_replay_plan;
    const bool no_hidden_pin = replay_released && replay_client->maintenance_plan(
        after_replay_plan_request, 1004, 16, 16, {committed_descriptor}, {},
        &after_replay_plan, &error);
    CHECK("replayed pin unpin leaves no second hidden retained pin",
          no_hidden_pin && after_replay_plan.status == FASTFS_STATUS_OK &&
              after_replay_plan.plan.retained_objects.empty() &&
              after_replay_plan.plan.object_candidates.size() == 1 &&
              after_replay_plan.plan.object_candidates[0] == committed_descriptor);
    fastfs_runtime_id holder_id;
    fastfs_runtime_id generation_id;
    fastfs_runtime_id pin_request_id;
    make_id(&holder_id, 124);
    make_id(&generation_id, 125);
    make_id(&pin_request_id, 126);
    fastfs_runtime_id unpin_request_id;
    make_id(&unpin_request_id, 127);
    fastfs::shared_content_store::OwnerPinIntent kept_intent;
    kept_intent.client_id = first_client->identity().client_id;
    make_id(&kept_intent.view_id, 191);
    kept_intent.pin_request_id = pin_request_id;
    kept_intent.unpin_request_id = unpin_request_id;
    kept_intent.holder_id = holder_id;
    kept_intent.generation_id = generation_id;
    kept_intent.descriptor = committed_descriptor;
    fastfs::shared_content_store::OwnerPinJournal kept_journal(
        owner_root, kept_intent.view_id);
    std::unique_ptr<fastfs::shared_content_store::ServicePinnedObjectView> pinned_view;
    const bool pin_ok = committed_ok && view_published &&
        fastfs::shared_content_store::ServicePinnedObjectView::open_journaled(
            *view_store, first_client, kept_intent, kept_journal,
            &pinned_view, &error);
    fastfs::shared_content_store::ServiceStorePinResult old_pin;
    if (pinned_view) {
        old_pin.status = FASTFS_STATUS_OK;
        old_pin.lease = pinned_view->lease();
    }
    CHECK("client reconcile keeps a committed active pin before restart",
          committed_reserved && committed_reserve.disposition ==
              fastfs::shared_content_store::ReservationDisposition::Build &&
              committed_acquired && committed_ok &&
              committed_result.status == FASTFS_STATUS_OK && pin_ok &&
              old_pin.lease.valid() &&
              old_pin.lease.state == fastfs::shared_content_store::PinState::Active &&
              pinned_view && pinned_view->size() == committed_payload.size() &&
              std::memcmp(pinned_view->data(), committed_payload.data(),
                          committed_payload.size()) == 0);
    if (!pin_ok) {
        std::printf("  PINNED_VIEW_ERROR: %s\n", error.c_str());
        if (pinned_view) pinned_view->close_journaled(kept_intent, kept_journal, &error);
    }

    // Service 已认可 pin，但本地 Store 错根导致映射失败：必须保留释放凭据。
    auto absent_store = fastfs::shared_content_store::Store::open(
        sandbox + L"\\absent-view-store", cache_domain_id, nullptr, &error);
    fastfs_runtime_id absent_request, absent_holder, absent_generation, absent_unpin;
    make_id(&absent_request, 131);
    make_id(&absent_holder, 132);
    make_id(&absent_generation, 133);
    make_id(&absent_unpin, 134);
    std::unique_ptr<fastfs::shared_content_store::ServicePinnedObjectView> absent_view;
    const bool absent_mapped = absent_store && committed_ok &&
        fastfs::shared_content_store::ServicePinnedObjectView::open(
            *absent_store, first_client, committed_descriptor, absent_request,
            absent_holder, absent_generation, absent_unpin, &absent_view, &error);
    CHECK("failed local mapping retains an exact pin for explicit release",
          !absent_mapped && absent_view && !absent_view->mapped() &&
              absent_view->has_pending_pin());
    const bool absent_released = absent_view && absent_view->close(&error);
    CHECK("failed mapping releases its Service pin explicitly",
          absent_released && !absent_view->has_pending_pin());

    fastfs_runtime_id wrong_store_domain;
    make_id(&wrong_store_domain, 140);
    auto wrong_store = fastfs::shared_content_store::Store::open(
        sandbox + L"\\wrong-domain-view-store", wrong_store_domain,
        nullptr, &error);
    std::unique_ptr<fastfs::shared_content_store::ServicePinnedObjectView> wrong_view;
    const bool wrong_opened = wrong_store &&
        fastfs::shared_content_store::ServicePinnedObjectView::open(
            *wrong_store, first_client, committed_descriptor, absent_request,
            absent_holder, absent_generation, absent_unpin, &wrong_view, &error);
    CHECK("different Store domain is rejected before Service pin or local mapping",
          wrong_store && !wrong_opened && !wrong_view && first_client->is_open());

    fastfs_runtime_id protected_request;
    make_id(&protected_request, 135);
    fastfs::shared_content_store::ServiceStoreMaintenancePlanResult protected_plan;
    const bool protected_ok = pin_ok && first_client->maintenance_plan(
        protected_request, 1100, 16, 16, {committed_descriptor}, {},
        &protected_plan, &error);
    CHECK("live mapped pin protects the exact object from Service GC plan",
          protected_ok && protected_plan.status == FASTFS_STATUS_OK &&
              protected_plan.plan.object_candidates.empty() &&
              protected_plan.plan.retained_objects.size() == 1 &&
              protected_plan.plan.retained_objects[0] == committed_descriptor);

    fastfs_runtime_id pending_pin_id, pending_holder, pending_generation;
    fastfs_runtime_id pending_unpin_id;
    make_id(&pending_pin_id, 136);
    make_id(&pending_holder, 137);
    make_id(&pending_generation, 138);
    make_id(&pending_unpin_id, 139);
    std::unique_ptr<fastfs::shared_content_store::ServicePinnedObjectView> pending_view;
    const bool pending_opened = committed_ok && view_published &&
        fastfs::shared_content_store::ServicePinnedObjectView::open(
            *view_store, first_client, committed_descriptor, pending_pin_id,
            pending_holder, pending_generation, pending_unpin_id,
            &pending_view, &error);
    CHECK("second mapped pin prepares a release failure across Service restart",
          pending_opened && pending_view && pending_view->mapped() &&
              pending_view->has_pending_pin());

    // 另一份唯一 pin 在丢失应答后立刻重启 Service：没有旧 proof，不能猜测 pin_id
    // 或改用新 key 代替恢复；先断言 retained，再以原 intent 显式恢复并释放。
    fastfs_runtime_id orphan_request, orphan_holder, orphan_generation, orphan_unpin;
    make_id(&orphan_request, 181);
    make_id(&orphan_holder, 182);
    make_id(&orphan_generation, 183);
    make_id(&orphan_unpin, 184);
    fastfs::shared_content_store::OwnerPinIntent orphan_intent;
    orphan_intent.client_id = first_client->identity().client_id;
    make_id(&orphan_intent.view_id, 192);
    orphan_intent.pin_request_id = orphan_request;
    orphan_intent.unpin_request_id = orphan_unpin;
    orphan_intent.holder_id = orphan_holder;
    orphan_intent.generation_id = orphan_generation;
    orphan_intent.descriptor = committed_descriptor;
    fastfs::shared_content_store::OwnerPinJournal orphan_journal(
        owner_root, orphan_intent.view_id);
    std::unique_ptr<fastfs::shared_content_store::ServicePinnedObjectView> orphan_view;
    if (committed_ok && view_published)
        fastfs::shared_content_store::set_test_drop_pin_reply_once(true);
    const bool orphan_opened = committed_ok && view_published &&
        fastfs::shared_content_store::ServicePinnedObjectView::open_journaled(
            *view_store, first_client, orphan_intent, orphan_journal,
            &orphan_view, &error);
    fastfs::shared_content_store::OwnerPinRecord orphan_record;
    const bool orphan_durable_intent = orphan_journal.load(&orphan_record, nullptr) &&
        orphan_record.phase == fastfs::shared_content_store::OwnerPinPhase::Intent;
    CHECK("lost pin reply just before restart cannot expose a view or proof",
          !orphan_opened && !orphan_view && orphan_durable_intent && !first_client->is_open() &&
              error == "test-injected active PIN reply loss");

    first_client.reset();
    const bool first_stopped = stop_child(&first_process, first_stop);
    CloseHandle(first_stop);
    CHECK("client reconcile first Service flushes its ledger", first_stopped);
    const bool release_failed = pending_view && !pending_view->close(&error);
    CHECK("failed unpin drops local view but keeps its exact recovery lease",
          release_failed && !pending_view->mapped() &&
              pending_view->has_pending_pin());

    HANDLE second_stop = CreateEventW(nullptr, TRUE, FALSE, second_event.c_str());
    CHECK("client reconcile second stop event is created", second_stop != nullptr);
    if (second_stop == nullptr) return;
    PROCESS_INFORMATION second_process{};
    const bool second_created = create_child(
        service_path, second_event, sandbox, pipe_name, &second_process);
    CHECK("client reconcile second Service starts from the same root", second_created);
    if (!second_created) {
        CloseHandle(second_stop);
        return;
    }

    status = FASTFS_STATUS_INTERNAL;
    error.clear();
    std::shared_ptr<fastfs::shared_content_store::ServiceStoreClient> second_client =
        fastfs::shared_content_store::ServiceStoreClient::open(
            options, &status, &error);
    CHECK("client reconcile registers a new authenticated client",
          second_client != nullptr && status == FASTFS_STATUS_OK);
    if (second_client == nullptr) {
        stop_child(&second_process, second_stop);
        CloseHandle(second_stop);
        return;
    }
    CHECK("client reconcile observes a new Service epoch",
          second_client->identity().service_epoch != 0 &&
              second_client->identity().service_epoch != old_epoch);

    fastfs::shared_content_store::ServiceStorePinResult orphan_replay;
    const bool orphan_replayed = second_client->pin(
        orphan_request, committed_descriptor, orphan_holder, orphan_generation,
        &orphan_replay, &error);
    CHECK("new epoch cannot replay a recovery-pending pin without its old proof",
          orphan_replayed && orphan_replay.status == FASTFS_STATUS_BUSY &&
              !orphan_replay.lease.valid());

    fastfs_runtime_id wrong_intent_generation;
    make_id(&wrong_intent_generation, 186);
    fastfs::shared_content_store::ServiceStorePinResult wrong_intent;
    const bool wrong_intent_sent = second_client->recover_pin_intent(
        orphan_request, committed_descriptor, orphan_holder,
        wrong_intent_generation, &wrong_intent, &error);
    CHECK("changed generation cannot claim a pending pin without the old proof",
          wrong_intent_sent && wrong_intent.status == FASTFS_STATUS_PROTOCOL &&
              !wrong_intent.lease.valid());
    fastfs_runtime_id missing_intent_request;
    make_id(&missing_intent_request, 188);
    fastfs::shared_content_store::ServiceStorePinResult missing_intent;
    const bool missing_sent = second_client->recover_pin_intent(
        missing_intent_request, committed_descriptor, orphan_holder,
        orphan_generation, &missing_intent, &error);
    CHECK("unknown intent cannot create or claim a different pending pin",
          missing_sent && missing_intent.status == FASTFS_STATUS_NOT_FOUND &&
              !missing_intent.lease.valid());

    const bool release_reconciled = pending_view && pending_view->
        reconcile_after_restart(second_client, &error);
    CHECK("failed release reconciles the exact pin in the new epoch",
          release_reconciled && pending_view->has_pending_pin() &&
              pending_view->lease().service_epoch ==
                  second_client->identity().service_epoch);
    const bool release_retried = release_reconciled && pending_view->close(&error);
    CHECK("reconciled release confirms unpin with no local view left",
          release_retried && !pending_view->has_pending_pin() &&
              !pending_view->mapped());

    fastfs::shared_content_store::ServiceStoreBuilderLeaseResult reconciled_builder;
    const bool builder_reconciled = old_builder.lease.valid() && second_client->
        reconcile_builder(old_builder.lease, builder_key, 2000, 100000,
                          &reconciled_builder, &error);
    CHECK("client explicitly reconciles the recovered builder lease",
          builder_reconciled && reconciled_builder.status == FASTFS_STATUS_OK &&
              reconciled_builder.lease.valid() &&
              reconciled_builder.lease.service_epoch ==
                  second_client->identity().service_epoch &&
              !fastfs_runtime_id_equal(&reconciled_builder.lease.lease_id,
                                       &old_builder.lease.lease_id) &&
              reconciled_builder.lease.fencing_revision >
                  old_builder.lease.fencing_revision);

    fastfs::shared_content_store::ServiceStorePinResult reconciled_pin;
    const bool pin_reconciled = pinned_view && pinned_view->
        reconcile_journaled_after_restart(second_client, kept_intent,
                                          kept_journal, &error);
    if (pin_reconciled) {
        reconciled_pin.status = FASTFS_STATUS_OK;
        reconciled_pin.lease = pinned_view->lease();
    }
    CHECK("client explicitly reconciles the recovered pin lease",
          pin_reconciled && reconciled_pin.status == FASTFS_STATUS_OK &&
              reconciled_pin.lease.valid() &&
              reconciled_pin.lease.state ==
                  fastfs::shared_content_store::PinState::Active &&
              fastfs_runtime_id_equal(&reconciled_pin.lease.pin_id,
                                      &old_pin.lease.pin_id) &&
              reconciled_pin.lease.service_epoch ==
                  second_client->identity().service_epoch &&
              reconciled_pin.lease.fencing_revision >
                  old_pin.lease.fencing_revision && pinned_view->mapped() &&
              std::memcmp(pinned_view->data(), committed_payload.data(),
                          committed_payload.size()) == 0);
    fastfs::shared_content_store::OwnerPinRecord refreshed_proof;
    CHECK("owner journal persists the current epoch and fencing before unpin",
          pin_reconciled && kept_journal.load(&refreshed_proof, &error) &&
              refreshed_proof.phase ==
                  fastfs::shared_content_store::OwnerPinPhase::Proof &&
              refreshed_proof.proof.service_epoch == pinned_view->lease().service_epoch &&
              refreshed_proof.proof.fencing_revision ==
                  pinned_view->lease().fencing_revision);
    fastfs_runtime_id after_restart_plan_id;
    make_id(&after_restart_plan_id, 161);
    fastfs::shared_content_store::ServiceStoreMaintenancePlanResult after_restart_plan;
    const bool still_protected = pin_reconciled && second_client->maintenance_plan(
        after_restart_plan_id, 2000, 16, 16, {committed_descriptor}, {},
        &after_restart_plan, &error);
    CHECK("reconciled mapped pin still protects the exact GC candidate",
          still_protected && after_restart_plan.status == FASTFS_STATUS_OK &&
              after_restart_plan.plan.object_candidates.empty() &&
              after_restart_plan.plan.retained_objects.size() == 1 &&
              after_restart_plan.plan.retained_objects[0] == committed_descriptor);

    fastfs::shared_content_store::ServiceStoreOperationResult reconciled_commit;
    const bool post_reconcile_commit = builder_reconciled && second_client->commit(
        reconciled_builder.lease, builder_key, 2001,
        make_descriptor(builder_key), &reconciled_commit, &error);
    CHECK("reconciled builder commits before another Service restart",
          post_reconcile_commit && reconciled_commit.status == FASTFS_STATUS_OK);

    // 保持同一个已映射的 pin/view，连续跨两个真实 Service epoch 验证
    // ledger -> reconcile -> 持久 proof 的闭环；不借旧 revision 释放。
    const auto first_refresh = pinned_view ? pinned_view->lease() :
        fastfs::shared_content_store::PinLease{};
    const std::wstring third_event = L"Local\\FastFS.Test.StoreClientReconcile." +
        std::to_wstring(GetCurrentProcessId()) + L".3." +
        std::to_wstring(GetTickCount64());
    HANDLE third_stop = CreateEventW(nullptr, TRUE, FALSE, third_event.c_str());
    CHECK("client reconcile third stop event is created", third_stop != nullptr);
    if (third_stop == nullptr) {
        second_client.reset();
        stop_child(&second_process, second_stop);
        CloseHandle(second_stop);
        return;
    }
    second_client.reset();
    const bool second_stopped = stop_child(&second_process, second_stop);
    CloseHandle(second_stop);
    CHECK("client reconcile second Service exits with the mapped pin active",
          second_stopped);
    if (!second_stopped) {
        CloseHandle(third_stop);
        return;
    }
    PROCESS_INFORMATION third_process{};
    const bool third_created = create_child(
        service_path, third_event, sandbox, pipe_name, &third_process);
    CHECK("client reconcile third Service starts from the same root", third_created);
    if (!third_created) {
        CloseHandle(third_stop);
        return;
    }
    std::shared_ptr<fastfs::shared_content_store::ServiceStoreClient> third_client =
        fastfs::shared_content_store::ServiceStoreClient::open(options, &status, &error);
    CHECK("client reconcile registers after a second Service restart",
          third_client && status == FASTFS_STATUS_OK);
    if (!third_client) {
        stop_child(&third_process, third_stop);
        CloseHandle(third_stop);
        return;
    }
    CHECK("client reconcile sees a third, distinct Service epoch",
          third_client->identity().service_epoch != old_epoch &&
          third_client->identity().service_epoch != first_refresh.service_epoch);
    const bool twice_reconciled = pin_reconciled && pinned_view &&
        pinned_view->reconcile_journaled_after_restart(
            third_client, kept_intent, kept_journal, &error);
    fastfs::shared_content_store::OwnerPinRecord second_refresh;
    CHECK("same mapped pin persists its second real restart proof",
          twice_reconciled && pinned_view->mapped() &&
          pinned_view->size() == committed_payload.size() &&
          std::memcmp(pinned_view->data(), committed_payload.data(),
                      committed_payload.size()) == 0 &&
          kept_journal.load(&second_refresh, &error) &&
          second_refresh.phase == fastfs::shared_content_store::OwnerPinPhase::Proof &&
          second_refresh.proof.service_epoch == third_client->identity().service_epoch &&
          second_refresh.proof.fencing_revision > first_refresh.fencing_revision &&
          second_refresh.proof.fencing_revision == pinned_view->lease().fencing_revision);
    auto stale_release = first_refresh;
    stale_release.state = fastfs::shared_content_store::PinState::Released;
    CHECK("older Service proof cannot durably release a twice-rotated pin",
          twice_reconciled &&
          !kept_journal.persist_released(kept_intent, stale_release, &error));
    fastfs_runtime_id third_plan_id;
    make_id(&third_plan_id, 193);
    fastfs::shared_content_store::ServiceStoreMaintenancePlanResult third_plan;
    const bool still_protected_twice = twice_reconciled &&
        third_client->maintenance_plan(
            third_plan_id, 2004, 16, 16, {committed_descriptor}, {},
            &third_plan, &error);
    CHECK("twice-reconciled mapped pin remains a retained GC root",
          still_protected_twice && third_plan.status == FASTFS_STATUS_OK &&
          third_plan.plan.object_candidates.empty() &&
          third_plan.plan.retained_objects.size() == 1);
    second_client = std::move(third_client);

    auto wrong_view_intent = kept_intent;
    make_id(&wrong_view_intent.view_id, 192);
    const bool wrong_view_refused = twice_reconciled &&
        !pinned_view->close_journaled(wrong_view_intent, kept_journal, &error);
    CHECK("journaled release rejects a different view before unpin",
          wrong_view_refused && pinned_view->mapped() &&
              pinned_view->has_pending_pin());
    const bool post_reconcile_unpin = twice_reconciled &&
        pinned_view->close_journaled(kept_intent, kept_journal, &error);
    fastfs::shared_content_store::OwnerPinRecord kept_record;
    const bool kept_durable_released = kept_journal.load(&kept_record, &error) &&
        kept_record.phase == fastfs::shared_content_store::OwnerPinPhase::Released;
    CHECK("reconciled leases remain usable for commit and unpin",
          post_reconcile_commit && reconciled_commit.status == FASTFS_STATUS_OK &&
              post_reconcile_unpin && kept_durable_released && !pinned_view->mapped() &&
              !pinned_view->has_pending_pin() &&
              pinned_view->lease().state ==
                  fastfs::shared_content_store::PinState::Released);
    CHECK("closing a confirmed released view is idempotent",
          post_reconcile_unpin && pinned_view->close(&error));

    fastfs_runtime_id orphan_plan_request;
    make_id(&orphan_plan_request, 185);
    fastfs::shared_content_store::ServiceStoreMaintenancePlanResult orphan_plan;
    const bool orphan_retained = post_reconcile_unpin && release_retried &&
        second_client->maintenance_plan(
            orphan_plan_request, 2002, 16, 16, {committed_descriptor}, {},
            &orphan_plan, &error);
    CHECK("unknown-proof pin remains retained before explicit intent recovery",
          orphan_retained && orphan_plan.status == FASTFS_STATUS_OK &&
              orphan_plan.plan.object_candidates.empty() &&
              orphan_plan.plan.retained_objects.size() == 1 &&
              orphan_plan.plan.retained_objects[0] == committed_descriptor);

    fastfs::shared_content_store::ServiceStorePinResult recovered_orphan;
    const bool intent_recovered = second_client->recover_pin_intent(
        orphan_request, committed_descriptor, orphan_holder,
        orphan_generation, &recovered_orphan, &error);
    CHECK("same-domain exact intent recovers lost pin into current epoch",
          intent_recovered && recovered_orphan.status == FASTFS_STATUS_OK &&
              recovered_orphan.lease.valid() &&
              recovered_orphan.lease.service_epoch ==
                  second_client->identity().service_epoch &&
              recovered_orphan.lease.state ==
                  fastfs::shared_content_store::PinState::Active);
    const bool orphan_durable_proof = intent_recovered &&
        orphan_journal.persist_proof(orphan_intent, recovered_orphan.lease, &error) &&
        orphan_journal.load(&orphan_record, &error) &&
        orphan_record.phase == fastfs::shared_content_store::OwnerPinPhase::Proof;
    CHECK("restarted Service intent recovery is durably proven before release",
          orphan_durable_proof);
    fastfs::shared_content_store::ServiceStorePinResult replay_after_recovery;
    const bool recovery_reply_replayed = second_client->pin(
        orphan_request, committed_descriptor, orphan_holder,
        orphan_generation, &replay_after_recovery, &error);
    CHECK("lost intent-recovery reply can replay the original PIN without a second pin",
          intent_recovered && recovery_reply_replayed &&
              replay_after_recovery.status == FASTFS_STATUS_OK &&
              fastfs_runtime_id_equal(&replay_after_recovery.lease.pin_id,
                                      &recovered_orphan.lease.pin_id) &&
              replay_after_recovery.lease.fencing_revision ==
                  recovered_orphan.lease.fencing_revision);
    fastfs::shared_content_store::ServiceStorePinResult repeated_intent;
    const bool repeat_sent = second_client->recover_pin_intent(
        orphan_request, committed_descriptor, orphan_holder,
        orphan_generation, &repeated_intent, &error);
    CHECK("recovered active pin cannot be claimed again as pending intent",
          repeat_sent && repeated_intent.status == FASTFS_STATUS_BUSY);
    fastfs::shared_content_store::ServiceStorePinResult released_orphan;
    const bool orphan_released = orphan_durable_proof && second_client->unpin(
        recovered_orphan.lease, orphan_unpin, &released_orphan, &error);
    const bool orphan_durable_release = orphan_released &&
        released_orphan.status == FASTFS_STATUS_OK &&
        orphan_journal.persist_released(orphan_intent, released_orphan.lease, &error) &&
        orphan_journal.load(&orphan_record, &error) &&
        orphan_record.phase == fastfs::shared_content_store::OwnerPinPhase::Released;
    CHECK("recovered unknown-proof pin can be explicitly released",
          orphan_durable_release &&
              released_orphan.lease.state ==
                  fastfs::shared_content_store::PinState::Released);
    fastfs_runtime_id reclaimed_plan_request;
    make_id(&reclaimed_plan_request, 187);
    fastfs::shared_content_store::ServiceStoreMaintenancePlanResult reclaimed_plan;
    const bool reclaimed = orphan_released && second_client->maintenance_plan(
        reclaimed_plan_request, 2003, 16, 16, {committed_descriptor}, {},
        &reclaimed_plan, &error);
    CHECK("released unknown-proof pin no longer hides a retained GC root",
          reclaimed && reclaimed_plan.status == FASTFS_STATUS_OK &&
              reclaimed_plan.plan.retained_objects.empty() &&
              reclaimed_plan.plan.object_candidates.size() == 1);

    second_client.reset();
    const bool third_stopped = stop_child(&third_process, third_stop);
    CloseHandle(third_stop);
    CHECK("client reconcile third Service exits cleanly", third_stopped);
}

void test_service_owned_view_reconcile_e2e()
{
    std::printf("==== FA10 S2 Service-owned same-PID view recovery ====" "\n");
    const std::wstring module_dir = module_directory();
    const std::wstring service_path = module_dir +
        L"\\fastfs-service-reconcile-test.exe";
    const std::wstring sandbox = module_dir + L"\\test-work\\fa10-s2-view-reconcile-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const std::wstring machine_parent = sandbox + L"\\machine-parent";
    const std::wstring pipe_name = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
        L"FA10.S2." + std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    const std::wstring first_event = L"Local\\FastFS.Test.FA10.S2." +
        std::to_wstring(GetCurrentProcessId()) + L".1." +
        std::to_wstring(GetTickCount64());
    const std::wstring second_event = L"Local\\FastFS.Test.FA10.S2." +
        std::to_wstring(GetCurrentProcessId()) + L".2." +
        std::to_wstring(GetTickCount64());
    const std::wstring third_event = L"Local\\FastFS.Test.FA10.S2." +
        std::to_wstring(GetCurrentProcessId()) + L".3." +
        std::to_wstring(GetTickCount64());

    bool setup = ensure_directory(sandbox) && ensure_directory(machine_parent);
    fastfs::service::PeerIdentity current_peer;
    setup = setup && fastfs::service::capture_current_process_identity(
        &current_peer);
    setup = setup && protect_test_store_parent(
        machine_parent, current_peer.user_sid.data());
    CHECK("S2 专用 parent/pipe 使用本次进程身份和受保护隔离目录", setup);
    if (!setup || module_dir.empty() ||
        GetFileAttributesW(service_path.c_str()) == INVALID_FILE_ATTRIBUTES) return;

    HANDLE first_stop = CreateEventW(nullptr, TRUE, FALSE, first_event.c_str());
    PROCESS_INFORMATION first_process{};
    const bool first_created = first_stop != nullptr && create_child(
        service_path, first_event, sandbox, pipe_name, &first_process,
        machine_parent);
    CHECK("S2 专用 Service 在独立 pipe/ProgramData/机器 Store 中启动",
          first_created);
    if (!first_created) {
        if (first_stop != nullptr) CloseHandle(first_stop);
        return;
    }

    auto machine_root = std::make_shared<sc::MachineStoreRoot>();
    const bool root_open = sc::open_machine_store_root(
        machine_parent, current_peer.user_sid.data(), machine_root.get());
    CHECK("S2 测试进程只打开 Service 建立的隔离 machine root", root_open);
    if (!root_open) {
        stop_child(&first_process, first_stop);
        CloseHandle(first_stop);
        return;
    }
    fastfs_status_t store_status = FASTFS_STATUS_INTERNAL;
    std::string error;
    auto store = sc::Store::open(machine_root->path, machine_root->domain_id,
                                 &store_status, &error);
    const std::string bytes = "same pinned bytes";
    sc::BuildKey key = make_key(machine_root->domain_id);
    key.object_domain = sc::ObjectDomain::RawFile;
    key.producer = "fa10.share.s2/reconcile-test";
    key.logical_size = bytes.size();
    key.logical_selector = "same-pinned-object.bin";
    key.source_identity.assign(machine_root->domain_id.bytes,
                               machine_root->domain_id.bytes +
                                   sizeof(machine_root->domain_id.bytes));
    std::unique_ptr<sc::Publisher> publisher;
    const bool published = store && store_status == FASTFS_STATUS_OK &&
        store->begin_publish(key, &publisher, &error) == FASTFS_STATUS_OK &&
        publisher->write(bytes.data(), bytes.size(), &error) == FASTFS_STATUS_OK;
    sc::ObjectDescriptor descriptor;
    const bool object_ready = published &&
        publisher->finish(&descriptor, &error) == FASTFS_STATUS_OK &&
        descriptor.object_domain == sc::ObjectDomain::RawFile &&
        descriptor.stored_size == bytes.size();
    CHECK("S2 fixture publishes one exact raw object into the Service-owned Store",
          object_ready);
    if (!object_ready) {
        stop_child(&first_process, first_stop);
        CloseHandle(first_stop);
        return;
    }
    store.reset();

    fastfs_runtime_id client_id, view_id, generation_id;
    fastfs_runtime_id pin_request, unpin_request, holder_id;
    make_id(&client_id, 201);
    make_id(&view_id, 202);
    make_id(&generation_id, 203);
    make_id(&pin_request, 204);
    make_id(&unpin_request, 205);
    make_id(&holder_id, 206);
    fastfs::shared_content_store::ServiceStoreClientOptions options;
    options.service_pipe_name = pipe_name;
    options.client_id = client_id;
    options.cache_domain_id = machine_root->domain_id;
    options.timeout_ms = 5000;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    auto first_client = sc::ServiceStoreClient::open(options, &status, &error);
    CHECK("S2 first Worker registration is bound to this test process",
          first_client && status == FASTFS_STATUS_OK);
    if (!first_client) {
        stop_child(&first_process, first_stop);
        CloseHandle(first_stop);
        return;
    }
    const uint64_t old_epoch = first_client->identity().service_epoch;
    fastfs_runtime_id commit_request_id;
    make_id(&commit_request_id, 207);
    sc::ServiceStoreReserveResult descriptor_reserve;
    const bool descriptor_reserved = first_client->reserve(
        key, commit_request_id, &descriptor_reserve, &error);
    sc::ServiceStoreBuilderLeaseResult descriptor_builder;
    const bool descriptor_builder_acquired = descriptor_reserved &&
        descriptor_reserve.disposition == sc::ReservationDisposition::Build &&
        first_client->acquire_builder(
            descriptor_reserve.reservation_id, key, commit_request_id,
            1000, 100000, &descriptor_builder, &error) &&
        descriptor_builder.status == FASTFS_STATUS_OK &&
        descriptor_builder.lease.valid();
    sc::ServiceStoreOperationResult descriptor_commit;
    const bool descriptor_committed = descriptor_builder_acquired &&
        first_client->commit(descriptor_builder.lease, key, 1001, descriptor,
                             &descriptor_commit, &error) &&
        descriptor_commit.status == FASTFS_STATUS_OK;
    CHECK("S2 已发布对象先通过 Service reservation/commit 建立权威索引",
          descriptor_committed);
    sc::ServiceStorePinResult old_pin;
    const bool pin_ok = descriptor_committed && first_client->pin_view(
        view_id, generation_id, pin_request, unpin_request, holder_id,
        descriptor, &old_pin, &error) && old_pin.status == FASTFS_STATUS_OK &&
        old_pin.lease.valid() &&
        old_pin.lease.state == sc::PinState::Active;
    if (!pin_ok) {
        std::printf("  S2_PIN_DETAIL status=%u valid=%d state=%u error=%s\n",
                    static_cast<unsigned>(old_pin.status),
                    old_pin.lease.valid() ? 1 : 0,
                    static_cast<unsigned>(old_pin.lease.state), error.c_str());
    }
    CHECK("S2 Service 持久记录真实 Worker peer identity 与初始 owner proof",
          pin_ok);
    sc::ServiceStoreSectionResult old_section;
    const bool section_open = pin_ok && first_client->open_section(
        view_id, generation_id, &old_section, &error) &&
        old_section.status == FASTFS_STATUS_OK &&
        old_section.section != INVALID_HANDLE_VALUE &&
        old_section.descriptor == descriptor;
    void *mapped = section_open ? MapViewOfFile(
        old_section.section, FILE_MAP_READ, 0, 0,
        static_cast<SIZE_T>(descriptor.stored_size)) : nullptr;
    const bool initial_read = mapped != nullptr &&
        std::memcmp(mapped, bytes.data(), bytes.size()) == 0;
    CHECK("S2 Worker 从 Service 只读 section 读取唯一对象", initial_read);
    sc::OwnerPinJournal owner_journal(machine_root, view_id);
    sc::OwnerPinRecord initial_owner;
    const bool initial_owner_bound = pin_ok && owner_journal.load(
        &initial_owner, &error) && initial_owner.phase == sc::OwnerPinPhase::Proof &&
        initial_owner.intent.worker_identity.valid() &&
        initial_owner.intent.worker_identity.process_id == GetCurrentProcessId() &&
        initial_owner.proof.service_epoch == old_epoch;
    CHECK("S2 v2 owner journal 持久化了精确原 Worker PID/creation time",
          initial_owner_bound &&
              initial_owner.intent.worker_identity.process_creation_time ==
                  current_peer.process_creation_time);

    first_client.reset();
    const bool first_service_exited =
        stop_child(&first_process, first_stop);
    CloseHandle(first_stop);
    CHECK("S2 仅停止隔离 Service；Worker 的 section HANDLE 保持打开",
          first_service_exited && initial_read && initial_owner_bound);
    const bool mapped_after_exit = mapped != nullptr &&
        std::memcmp(mapped, bytes.data(), bytes.size()) == 0;
    CHECK("S2 Service 进程退出后原 Worker section 映射仍可读",
          mapped_after_exit);

    HANDLE second_stop = CreateEventW(nullptr, TRUE, FALSE, second_event.c_str());
    PROCESS_INFORMATION second_process{};
    const bool second_created = first_service_exited && second_stop != nullptr &&
        create_child(service_path, second_event, sandbox, pipe_name,
                     &second_process, machine_parent, true);
    CHECK("S2 带精确崩溃故障点的隔离 Service 在相同 Store/pipe 重启",
          second_created);
    if (!second_created) {
        if (mapped != nullptr) UnmapViewOfFile(mapped);
        if (second_stop != nullptr) CloseHandle(second_stop);
        return;
    }
    auto second_client = sc::ServiceStoreClient::open(options, &status, &error);
    const bool new_epoch = second_client && status == FASTFS_STATUS_OK &&
        second_client->identity().service_epoch != old_epoch;
    CHECK("S2 原进程在重启后 Service epoch 建立新 Worker registration", new_epoch);
    const uint64_t interrupted_epoch = new_epoch
        ? second_client->identity().service_epoch : 0;
    sc::ServiceStorePinResult interrupted;
    const bool interrupted_reply = new_epoch && second_client->reconcile_view(
        view_id, generation_id, old_pin.lease, &interrupted, &error);
    constexpr DWORD kTestReconcileCrashExitCode = 0xFA102102u;
    const bool crash_after_store_rotate = !interrupted_reply &&
        wait_child_exit(&second_process, kTestReconcileCrashExitCode, 10000);
    CHECK("S2 故障点已在 Store 新 proof 落盘后、owner 新 proof 前终止 Service",
          new_epoch && !interrupted_reply && crash_after_store_rotate);
    if (!crash_after_store_rotate) {
        second_client.reset();
        if (second_process.hProcess != nullptr)
            (void)stop_child(&second_process, second_stop);
        CloseHandle(second_stop);
        if (mapped != nullptr) UnmapViewOfFile(mapped);
        return;
    }
    second_client.reset();
    CloseHandle(second_stop);
    second_stop = nullptr;
    sc::OwnerPinRecord pending_after_crash;
    const bool pending_durable = owner_journal.load(
        &pending_after_crash, &error) &&
        pending_after_crash.phase == sc::OwnerPinPhase::ReconcilePending &&
        pending_after_crash.proof.service_epoch == old_epoch &&
        pending_after_crash.proof.fencing_revision ==
            old_pin.lease.fencing_revision;
    CHECK("S2 崩溃后 durable owner journal 保留原 proof 与 ReconcilePending",
          pending_durable);

    HANDLE third_stop = CreateEventW(nullptr, TRUE, FALSE, third_event.c_str());
    PROCESS_INFORMATION third_process{};
    const bool third_created = crash_after_store_rotate && third_stop != nullptr &&
        create_child(service_path, third_event, sandbox, pipe_name,
                     &third_process, machine_parent);
    CHECK("S2 第三 Service epoch 从相同隔离 Store 恢复启动", third_created);
    if (!third_created) {
        if (third_stop != nullptr) CloseHandle(third_stop);
        if (mapped != nullptr) UnmapViewOfFile(mapped);
        return;
    }
    auto third_client = sc::ServiceStoreClient::open(options, &status, &error);
    const bool third_epoch = third_client && status == FASTFS_STATUS_OK &&
        third_client->identity().service_epoch != interrupted_epoch &&
        third_client->identity().service_epoch != old_epoch;
    CHECK("S2 原 Worker 身份在第三 epoch 重新注册", third_epoch);
    sc::ServiceStorePinResult reconciled;
    const bool rebound = pending_durable && third_epoch &&
        third_client->reconcile_view(
            view_id, generation_id, old_pin.lease, &reconciled, &error) &&
        reconciled.status == FASTFS_STATUS_OK && reconciled.lease.valid() &&
        reconciled.lease.service_epoch == third_client->identity().service_epoch &&
        reconciled.lease.fencing_revision > old_pin.lease.fencing_revision &&
        fastfs_runtime_id_equal(&reconciled.lease.pin_id, &old_pin.lease.pin_id);
    CHECK("S2 下一 Service epoch 幂等接续 Store 已推进/journal pending 的 pin",
          rebound);
    sc::ServiceStorePinResult retry;
    const bool retry_ok = rebound && third_client->reconcile_view(
        view_id, generation_id, old_pin.lease, &retry, &error) &&
        retry.status == FASTFS_STATUS_OK &&
        retry.lease.fencing_revision == reconciled.lease.fencing_revision;
    CHECK("S2 回复丢失/重试返回同一新 proof，不再分配额外 fencing revision",
          retry_ok);
    const bool mapped_after_restart = mapped != nullptr &&
        std::memcmp(mapped, bytes.data(), bytes.size()) == 0;
    CHECK("S2 同一 Worker PID 重连后旧只读 section 继续可读",
          mapped_after_restart);
    if (mapped != nullptr) {
        UnmapViewOfFile(mapped);
        mapped = nullptr;
    }
    if (old_section.section != INVALID_HANDLE_VALUE) {
        CloseHandle(old_section.section);
        old_section.section = INVALID_HANDLE_VALUE;
    }
    fastfs_status_t close_status = FASTFS_STATUS_INTERNAL;
    const bool closed = rebound && third_client->close_section(
        view_id, generation_id, &close_status, &error) &&
        close_status == FASTFS_STATUS_OK;
    fastfs_status_t unpin_status = FASTFS_STATUS_INTERNAL;
    const bool unpinned = closed && third_client->unpin_view(
        view_id, reconciled.lease, &unpin_status, &error) &&
        unpin_status == FASTFS_STATUS_OK;
    sc::OwnerPinRecord released_owner;
    const bool release_durable = unpinned && owner_journal.load(
        &released_owner, &error) &&
        released_owner.phase == sc::OwnerPinPhase::Released &&
        released_owner.proof.service_epoch ==
            third_client->identity().service_epoch;
    CHECK("S2 双重 restart 后 CLOSE/UNPIN 使用新 proof 并精确释放 owner pin",
          closed && unpinned && release_durable);
    third_client.reset();
    const bool third_stopped = stop_child(&third_process, third_stop);
    CloseHandle(third_stop);
    CHECK("S2 final isolated Service exits cleanly after injected crash recovery",
          third_stopped);
}

void test_invalid_options()
{
    fastfs::shared_content_store::ServiceStoreClientOptions options;
    options.client_id = fastfs_runtime_id{};
    fastfs_status_t status = FASTFS_STATUS_OK;
    std::string error;
    const auto client = fastfs::shared_content_store::ServiceStoreClient::open(
        options, &status, &error);
    CHECK("zero client ID is rejected before pipe access",
          client == nullptr && status == FASTFS_STATUS_INVALID_ARGUMENT &&
              !error.empty());
}

} // namespace

int main(int argc, char **argv)
{
    if (argc == 2 &&
        std::strcmp(argv[1], "--production-restart-reconcile") == 0)
        return run_production_restart_reconcile();
    if (argc != 1) {
        std::printf("usage: test_fastfs_shared_content_store_client.exe "
                    "[--production-restart-reconcile]\n");
        return 2;
    }
    std::printf("==== FA10A stable Store client ====" "\n");
    test_invalid_options();
    test_client_e2e();
    test_client_reconcile_e2e();
    test_service_owned_view_reconcile_e2e();
    std::printf("==== RESULT: %d tests, %d failures ====" "\n",
                g_tests, g_failures);
    return g_failures == 0 ? 0 : 1;
}
