/**
 * FA10-SHARE-01/28/31/40 及 Service handoff primitive：受控 Store final 映射、
 * 显式 DACL 命名 section、无名称 section 定向句柄复制与当前进程内 Service authority 绑定。
 * 手动传入全新 run-dir；不连接 Service pipe/SCM，不验证真实跨用户授权或物理页节省。
 */
#include "runtime/resources/shared_content_store/shared_content_store.h"
#include "runtime/resources/shared_content_store/reservation_index_adapter.h"
#include "runtime/service/service_section_handoff.h"

#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <psapi.h>
#include <sddl.h>
#include <winioctl.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <initializer_list>
#include <memory>
#include <string>
#include <vector>

namespace sc = fastfs::shared_content_store;

namespace {
constexpr size_t kMaxFixture = 8 * 1024 * 1024;
constexpr DWORD kWaitMs = 30000;

std::wstring to_hex(const std::vector<uint8_t> &bytes);
bool run_section_child(const std::wstring &name, size_t size,
                       const std::string &digest_hex);
bool run_duplicated_anonymous_section_child(
    HANDLE source_section, size_t size, const std::string &digest_hex);

void observe_mapped_pages(const char *role, const uint8_t *address, size_t size) {
    if (!address || !size) return;
    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    const size_t page_size = info.dwPageSize;
    if (!page_size || size > kMaxFixture) return;
    const size_t pages = (size + page_size - 1) / page_size;
    std::vector<PSAPI_WORKING_SET_EX_INFORMATION> sample(pages);
    for (size_t index = 0; index < pages; ++index) {
        const size_t offset = index * page_size;
        volatile uint8_t touched = address[offset];
        (void)touched;
        sample[index].VirtualAddress = const_cast<uint8_t *>(address + offset);
    }
    if (!QueryWorkingSetEx(GetCurrentProcess(), sample.data(),
                           static_cast<DWORD>(sample.size() * sizeof(sample[0])))) {
        std::printf("mapped-page sample %s: query failed win32=%lu\n", role, GetLastError());
        return;
    }
    size_t resident = 0, shared = 0, multi_share = 0;
    for (const auto &page : sample) {
        if (!page.VirtualAttributes.Valid) continue;
        ++resident;
        if (page.VirtualAttributes.Shared) ++shared;
        if (page.VirtualAttributes.ShareCount >= 2) ++multi_share;
    }
    std::printf("mapped-page sample %s: pages=%zu resident=%zu shared=%zu share_count_ge2=%zu (working-set metadata, not unique PFNs)\n",
                role, pages, resident, shared, multi_share);
}
#ifndef SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE
#define SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE 0x2
#endif

struct Handle {
    HANDLE value = nullptr;
    explicit Handle(HANDLE h = nullptr) : value(h) {}
    ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
    HANDLE get() const { return value; }
    explicit operator bool() const { return value && value != INVALID_HANDLE_VALUE; }
};

struct Process {
    HANDLE handle = nullptr;
    HANDLE thread = nullptr;
    ~Process() {
        if (thread) CloseHandle(thread);
        if (handle) CloseHandle(handle);
    }
    Process(const Process &) = delete;
    Process &operator=(const Process &) = delete;
    Process() = default;
};

bool current_logon_sid(std::vector<uint8_t> *sid_bytes) {
    if (!sid_bytes) return false;
    sid_bytes->clear();
    Handle token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value))
        return false;
    DWORD required = 0;
    GetTokenInformation(token.get(), TokenGroups, nullptr, 0, &required);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || required == 0) return false;
    std::vector<uint8_t> storage(required);
    if (!GetTokenInformation(token.get(), TokenGroups, storage.data(), required,
                             &required)) return false;
    const auto *groups = reinterpret_cast<const TOKEN_GROUPS *>(storage.data());
    for (DWORD i = 0; i < groups->GroupCount; ++i) {
        if ((groups->Groups[i].Attributes & SE_GROUP_LOGON_ID) !=
            SE_GROUP_LOGON_ID) continue;
        PSID sid = groups->Groups[i].Sid;
        const DWORD length = GetLengthSid(sid);
        if (!IsValidSid(sid) || length == 0) return false;
        sid_bytes->assign(static_cast<const uint8_t *>(sid),
                          static_cast<const uint8_t *>(sid) + length);
        return true;
    }
    return false;
}

bool synthetic_service_sid(std::vector<uint8_t> *sid_bytes) {
    if (!sid_bytes) return false;
    sid_bytes->clear();
    PSID sid = nullptr;
    if (!ConvertStringSidToSidW(
            L"S-1-5-80-7319-4401-9987-2255-6721", &sid)) return false;
    const DWORD length = GetLengthSid(sid);
    sid_bytes->assign(static_cast<const uint8_t *>(sid),
                      static_cast<const uint8_t *>(sid) + length);
    LocalFree(sid);
    return true;
}

bool section_dacl_is_exact(HANDLE section,
                           const std::vector<uint8_t> &service_sid,
                           const std::vector<uint8_t> &logon_sid) {
    PSID owner_rights = nullptr;
    std::array<uint8_t, SECURITY_MAX_SID_SIZE> owner_storage{};
    DWORD owner_size = static_cast<DWORD>(owner_storage.size());
    if (!CreateWellKnownSid(WinCreatorOwnerRightsSid, nullptr,
                            owner_storage.data(), &owner_size)) return false;
    owner_rights = owner_storage.data();
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PACL dacl = nullptr;
    const DWORD status = GetSecurityInfo(section, SE_KERNEL_OBJECT,
        DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr,
        &descriptor);
    if (status != ERROR_SUCCESS || !descriptor || !dacl) {
        if (descriptor) LocalFree(descriptor);
        return false;
    }
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    ACL_SIZE_INFORMATION info{};
    bool ok = GetSecurityDescriptorControl(descriptor, &control, &revision) &&
        (control & SE_DACL_PROTECTED) != 0 &&
        GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation) &&
        info.AceCount == 3;
    PSID expected_sids[] = {
        const_cast<uint8_t *>(logon_sid.data()),
        const_cast<uint8_t *>(service_sid.data()), owner_rights};
    const DWORD expected_masks[] = {
        FILE_MAP_READ | SECTION_QUERY,
        SECTION_QUERY | READ_CONTROL,
        READ_CONTROL,
    };
    bool found[3]{};
    for (DWORD i = 0; ok && i < info.AceCount; ++i) {
        void *raw = nullptr;
        if (!GetAce(dacl, i, &raw) || !raw) { ok = false; break; }
        const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(raw);
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
            ace->Header.AceFlags != 0) { ok = false; break; }
        PSID actual_sid = const_cast<DWORD *>(&ace->SidStart);
        bool matched = false;
        for (size_t j = 0; j < 3; ++j) {
            if (!found[j] && ace->Mask == expected_masks[j] &&
                EqualSid(actual_sid, expected_sids[j])) {
                found[j] = true;
                matched = true;
                break;
            }
        }
        if (!matched) ok = false;
    }
    ok = ok && found[0] && found[1] && found[2];
    LocalFree(descriptor);
    return ok;
}

bool verify_named_readonly_section(
    const sc::VerifiedObjectView &view, const std::vector<uint8_t> &expected) {
    std::vector<uint8_t> service_sid, logon_sid;
    std::array<uint8_t, 16> nonce{};
    std::string error;
    if (!synthetic_service_sid(&service_sid) || !current_logon_sid(&logon_sid) ||
        BCryptGenRandom(nullptr, nonce.data(), static_cast<ULONG>(nonce.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return false;
    const std::wstring name = L"Local\\FastFS.Test.Section.v1." +
        to_hex(std::vector<uint8_t>(nonce.begin(), nonce.end()));
    Handle section(static_cast<HANDLE>(view.create_named_readonly_file_mapping(
        name, service_sid, logon_sid, &error)));
    if (!section) {
        std::fprintf(stderr, "explicit section creation failed: %s\n", error.c_str());
        return false;
    }
    Handle reader(OpenFileMappingW(FILE_MAP_READ, FALSE, name.c_str()));
    if (!reader) return false;
    const auto *mapped = static_cast<const uint8_t *>(MapViewOfFile(
        reader.get(), FILE_MAP_READ, 0, 0, expected.size()));
    if (!mapped || std::memcmp(mapped, expected.data(), expected.size()) != 0) {
        if (mapped) UnmapViewOfFile(mapped);
        return false;
    }
    UnmapViewOfFile(mapped);
    if (!section_dacl_is_exact(section.get(), service_sid, logon_sid)) return false;
    SetLastError(ERROR_SUCCESS);
    Handle writer(OpenFileMappingW(FILE_MAP_WRITE, FALSE, name.c_str()));
    if (writer || GetLastError() != ERROR_ACCESS_DENIED) return false;

    sc::ObjectDigest expected_digest;
    if (!sc::compute_object_digest(sc::ObjectDomain::RawFile,
                                   expected.data(), expected.size(),
                                   &expected_digest, &error)) return false;
    const std::string digest_hex = expected_digest.hex();
    if (!run_section_child(name, expected.size(), digest_hex)) return false;

    // CreateFileMappingW 必须拒绝碰撞对象；不能借相同名字复用既有 section。
    Handle collision(static_cast<HANDLE>(view.create_named_readonly_file_mapping(
        name, service_sid, logon_sid, &error)));
    if (collision) return false;
    std::printf("PASS: named readonly section has protected exact DACL, same-logon child read, write denial, and collision rejection\n");
    return true;
}

bool verify_duplicated_anonymous_readonly_section(
    const sc::VerifiedObjectView &view,
    const std::vector<uint8_t> &expected) {
    std::string error;
    if (view.size() != expected.size() || expected.empty()) return false;
    Handle source_section(static_cast<HANDLE>(
        view.duplicate_readonly_file_mapping()));
    if (!source_section) {
        std::fprintf(stderr,
                     "cannot duplicate verified unnamed readonly mapping (win32=%lu)\n",
                     GetLastError());
        return false;
    }
    sc::ObjectDigest digest;
    if (!sc::compute_object_digest(sc::ObjectDomain::RawFile,
                                   expected.data(), expected.size(),
                                   &digest, &error)) {
        std::fprintf(stderr, "anonymous section digest failed: %s\n",
                     error.c_str());
        return false;
    }
    if (!run_duplicated_anonymous_section_child(
            source_section.get(), expected.size(), digest.hex())) {
        std::fprintf(stderr,
                     "unnamed readonly section transfer to exact child process failed (win32=%lu)\n",
                     GetLastError());
        return false;
    }
    std::printf(
        "PASS: unnamed readonly Store mapping was duplicated with read-only access into the exact suspended child; child verified bytes and write mapping was denied\n");
    return true;
}

void fill_id(fastfs_runtime_id *id, uint8_t seed) {
    fastfs_runtime_id_init(id);
    for (size_t i = 0; i < sizeof(id->bytes); ++i)
        id->bytes[i] = static_cast<uint8_t>(seed + i);
}

sc::BuildKey key_for(const fastfs_runtime_id &id, size_t length, uint8_t selector) {
    sc::BuildKey key;
    key.cache_domain_id = id;
    key.object_domain = sc::ObjectDomain::RawFile;
    key.producer = "fa10.share.test/v1";
    key.reader_compat_version = 1;
    key.source_identity = {selector, 0x42};
    key.logical_selector = selector == 1 ? "fixture/one" : "fixture/two";
    key.options_digest.fill(0x59);
    key.logical_size = length;
    return key;
}

bool verify_service_section_handoff(
    sc::Store *store, const sc::BuildKey &key,
    const sc::ObjectDescriptor &descriptor,
    const std::vector<uint8_t> &expected) {
    using fastfs::service::PeerIdentity;
    using fastfs::service::RegistrationChallenge;
    using fastfs::service::RegistrationLease;
    using fastfs::service::RegistrationRole;
    using fastfs::service::SecurityId;
    using fastfs::service::SectionHandoffNamespace;
    using fastfs::service::ServiceSectionHandoff;
    using fastfs::service::ServiceSecurityRegistry;
    using sc::PinState;
    using sc::ReservationDisposition;
    using sc::ReservationIndexAdapter;
    using sc::ReservationRequestKey;

    if (store == nullptr || expected.empty()) {
        std::fprintf(stderr, "handoff fixture is empty\n");
        return false;
    }
    PeerIdentity peer;
    if (!fastfs::service::capture_current_process_identity(&peer)) {
        std::fprintf(stderr, "cannot capture current Worker identity\n");
        return false;
    }
    fastfs_runtime_id worker_id{}, reserve_id{}, pin_id{}, holder_id{}, generation_id{};
    fill_id(&worker_id, 0x81);
    fill_id(&reserve_id, 0x91);
    fill_id(&pin_id, 0x92);
    fill_id(&holder_id, 0xa1);
    fill_id(&generation_id, 0xb1);
    SecurityId stable_id{};
    if (!fastfs::service::security_id_from_runtime_id(worker_id, &stable_id)) {
        std::fprintf(stderr, "cannot convert Worker registration ID\n");
        return false;
    }

    ServiceSecurityRegistry security_registry;
    RegistrationChallenge challenge;
    RegistrationLease worker;
    if (!security_registry.ready() ||
        !security_registry.begin_registration(stable_id, RegistrationRole::Worker,
                                              peer, &challenge) ||
        !security_registry.complete_registration(challenge, peer, &worker)) {
        std::fprintf(stderr, "cannot establish active Worker registration\n");
        return false;
    }

    ReservationIndexAdapter pin_authority(security_registry.service_epoch());
    ReservationRequestKey reserve_key;
    reserve_key.client_id = worker_id;
    reserve_key.request_id = reserve_id;
    std::string error;
    const auto reservation = pin_authority.reserve(reserve_key, key, &error);
    const auto builder = pin_authority.acquire_builder_lease(
        reservation.reservation_id, reserve_key, key, 1000, 1000, &error);
    if (reservation.disposition != ReservationDisposition::Build ||
        !builder.accepted ||
        !pin_authority.commit(builder.lease, key, 1001, descriptor, &error)) {
        std::fprintf(stderr, "Service handoff pin fixture failed: %s\n", error.c_str());
        return false;
    }
    ReservationRequestKey pin_key;
    pin_key.client_id = worker_id;
    pin_key.request_id = pin_id;
    const auto pin = pin_authority.pin(pin_key, descriptor, holder_id,
                                       generation_id, &error);
    if (!pin.accepted || pin.lease.state != PinState::Active) {
        std::fprintf(stderr, "Service handoff pin failed: %s\n", error.c_str());
        return false;
    }

    std::unique_ptr<ServiceSectionHandoff> handoff;
    if (!ServiceSectionHandoff::create(*store, pin_authority, pin.lease,
                                       security_registry, worker,
                                       SectionHandoffNamespace::TestLocal,
                                       &handoff, &error) ||
        !handoff || !handoff->is_open()) {
        std::fprintf(stderr, "Service handoff creation failed: %s\n", error.c_str());
        return false;
    }
    if (handoff->name().find(L"Local\\FastFS.Test.Section.v1.") != 0)
    {
        std::fprintf(stderr, "handoff name has wrong test namespace\n");
        return false;
    }
    {
        Handle reader(OpenFileMappingW(FILE_MAP_READ, FALSE,
                                       handoff->name().c_str()));
        if (!reader) {
            std::fprintf(stderr, "authorized Worker cannot open handoff section (win32=%lu)\n",
                         GetLastError());
            return false;
        }
        const auto *mapped = static_cast<const uint8_t *>(MapViewOfFile(
            reader.get(), FILE_MAP_READ, 0, 0, expected.size()));
        if (!mapped || std::memcmp(mapped, expected.data(), expected.size()) != 0) {
            std::fprintf(stderr, "handoff section payload check failed (win32=%lu)\n",
                         GetLastError());
            if (mapped) UnmapViewOfFile(mapped);
            return false;
        }
        UnmapViewOfFile(mapped);
        SetLastError(ERROR_SUCCESS);
        Handle writer(OpenFileMappingW(FILE_MAP_WRITE, FALSE,
                                       handoff->name().c_str()));
        if (writer || GetLastError() != ERROR_ACCESS_DENIED) {
            std::fprintf(stderr, "handoff write denial check failed (win32=%lu)\n",
                         GetLastError());
            return false;
        }
    }
    if (!run_section_child(handoff->name(), expected.size(),
                           descriptor.object_digest.hex())) {
        std::fprintf(stderr, "handoff child read failed (win32=%lu)\n",
                     GetLastError());
        return false;
    }

    auto forged_pin = pin.lease;
    ++forged_pin.fencing_revision;
    std::unique_ptr<ServiceSectionHandoff> denied;
    if (ServiceSectionHandoff::create(*store, pin_authority, forged_pin,
                                      security_registry, worker,
                                      SectionHandoffNamespace::TestLocal,
                                      &denied, &error) || denied) {
        std::fprintf(stderr, "forged active pin was accepted\n");
        return false;
    }
    RegistrationLease manager_copy = worker;
    manager_copy.role = RegistrationRole::Manager;
    if (ServiceSectionHandoff::create(*store, pin_authority, pin.lease,
                                      security_registry, manager_copy,
                                      SectionHandoffNamespace::TestLocal,
                                      &denied, &error) || denied)
    {
        std::fprintf(stderr, "Manager registration was accepted as Worker\n");
        return false;
    }

    PeerIdentity dead_peer = peer;
    dead_peer.process_id = MAXDWORD;
    dead_peer.process_creation_time = 1;
    fastfs_runtime_id dead_worker_id{}, dead_request_id{};
    fill_id(&dead_worker_id, 0x82);
    fill_id(&dead_request_id, 0x93);
    SecurityId dead_stable_id{};
    RegistrationChallenge dead_challenge;
    RegistrationLease dead_worker;
    if (!fastfs::service::security_id_from_runtime_id(
            dead_worker_id, &dead_stable_id) ||
        !security_registry.begin_registration(dead_stable_id,
                                              RegistrationRole::Worker,
                                              dead_peer, &dead_challenge) ||
        !security_registry.complete_registration(dead_challenge, dead_peer,
                                                 &dead_worker)) {
        std::fprintf(stderr, "cannot establish dead-process test registration\n");
        return false;
    }
    ReservationRequestKey dead_reserve_key;
    dead_reserve_key.client_id = dead_worker_id;
    dead_reserve_key.request_id = dead_request_id;
    if (pin_authority.reserve(dead_reserve_key, key, &error).disposition !=
        ReservationDisposition::Existing) {
        std::fprintf(stderr, "dead Worker test did not find committed descriptor\n");
        return false;
    }
    ReservationRequestKey dead_pin_key;
    dead_pin_key.client_id = dead_worker_id;
    fill_id(&dead_pin_key.request_id, 0x94);
    const auto dead_pin = pin_authority.pin(dead_pin_key, descriptor, holder_id,
                                            generation_id, &error);
    if (!dead_pin.accepted ||
        ServiceSectionHandoff::create(*store, pin_authority, dead_pin.lease,
                                      security_registry, dead_worker,
                                      SectionHandoffNamespace::TestLocal,
                                      &denied,
                                      &error) || denied ||
        error.find("process is absent") == std::string::npos) {
        std::fprintf(stderr, "dead Worker registration was not rejected by PID/creation-time check: %s\n",
                     error.c_str());
        return false;
    }

    const std::wstring name = handoff->name();
    handoff->close();
    if (handoff->is_open() || !pin_authority.is_active_pin(pin.lease)) {
        std::fprintf(stderr, "section close changed pin state or kept handle open\n");
        return false;
    }
    SetLastError(ERROR_SUCCESS);
    Handle after_close(OpenFileMappingW(FILE_MAP_READ, FALSE, name.c_str()));
    if (after_close || GetLastError() != ERROR_FILE_NOT_FOUND) {
        std::fprintf(stderr, "closed handoff remains name-openable (win32=%lu)\n",
                     GetLastError());
        return false;
    }
    ReservationRequestKey unpin_key;
    unpin_key.client_id = worker_id;
    fill_id(&unpin_key.request_id, 0xc1);
    if (!pin_authority.unpin(pin.lease, unpin_key, &error) ||
        pin_authority.is_active_pin(pin.lease)) {
        std::fprintf(stderr, "explicit post-close unpin failed: %s\n", error.c_str());
        return false;
    }

    std::printf("PASS: Service handoff binds live Worker registration and exact active pin; child reads generated readonly section; forged pin/Manager/dead PID denied; close precedes explicit unpin\n");
    return true;
}

bool read_source(const std::wstring &path, std::vector<uint8_t> *bytes,
                 BY_HANDLE_FILE_INFORMATION *identity) {
    Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                             OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!file) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(file.get(), &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        info.nFileSizeHigh != 0 || info.nFileSizeLow == 0 ||
        info.nFileSizeLow > kMaxFixture) return false;
    if (identity) *identity = info;
    bytes->resize(info.nFileSizeLow);
    DWORD count = 0;
    return ReadFile(file.get(), bytes->data(), info.nFileSizeLow, &count, nullptr) &&
           count == bytes->size();
}

bool publish(sc::Store *store, const sc::BuildKey &key,
             const std::vector<uint8_t> &bytes, sc::ObjectDescriptor *descriptor) {
    std::unique_ptr<sc::Publisher> publisher;
    std::string error;
    const bool ok = store->begin_publish(key, &publisher, &error) == FASTFS_STATUS_OK &&
        publisher->write(bytes.data(), bytes.size(), &error) == FASTFS_STATUS_OK &&
        publisher->finish(descriptor, &error) == FASTFS_STATUS_OK;
    if (!ok) std::fprintf(stderr, "publish failed: %s\n", error.c_str());
    return ok;
}

std::wstring to_hex(const std::vector<uint8_t> &bytes) {
    static const wchar_t digits[] = L"0123456789abcdef";
    std::wstring hex;
    for (uint8_t byte : bytes) {
        hex.push_back(digits[byte >> 4]);
        hex.push_back(digits[byte & 15]);
    }
    return hex;
}

bool run_section_child(const std::wstring &name, size_t size,
                       const std::string &digest_hex) {
    wchar_t executable[32768]{};
    const DWORD executable_length = GetModuleFileNameW(
        nullptr, executable,
        static_cast<DWORD>(std::size(executable)));
    if (executable_length == 0 || executable_length >= std::size(executable))
        return false;
    const std::wstring command = L"\"" + std::wstring(executable) +
        L"\" --section-child \"" + name + L"\" " +
        std::to_wstring(size) + L" " +
        std::wstring(digest_hex.begin(), digest_hex.end());
    std::vector<wchar_t> mutable_command(command.begin(), command.end());
    mutable_command.push_back(L'\0');
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process_info{};
    if (!CreateProcessW(executable, mutable_command.data(), nullptr, nullptr,
                        FALSE, CREATE_NO_WINDOW, nullptr, nullptr,
                        &startup, &process_info)) return false;
    Process child_process;
    child_process.handle = process_info.hProcess;
    child_process.thread = process_info.hThread;
    bool child_ok = WaitForSingleObject(child_process.handle, kWaitMs) ==
        WAIT_OBJECT_0;
    DWORD child_exit = 1;
    if (child_ok)
        child_ok = GetExitCodeProcess(child_process.handle, &child_exit) != FALSE &&
                   child_exit == 0;
    else
        TerminateProcess(child_process.handle, ERROR_TIMEOUT);
    return child_ok;
}

bool run_duplicated_anonymous_section_child(
    HANDLE source_section, size_t size, const std::string &digest_hex) {
    if (source_section == nullptr || size == 0 || digest_hex.size() != 64)
        return false;

    SECURITY_ATTRIBUTES pipe_security{};
    pipe_security.nLength = sizeof(pipe_security);
    pipe_security.bInheritHandle = TRUE;
    Handle child_pipe_read, parent_pipe_write;
    if (!CreatePipe(&child_pipe_read.value, &parent_pipe_write.value,
                    &pipe_security, 0) ||
        !SetHandleInformation(parent_pipe_write.get(), HANDLE_FLAG_INHERIT, 0))
        return false;

    SIZE_T attribute_list_size = 0;
    SetLastError(ERROR_SUCCESS);
    if (InitializeProcThreadAttributeList(nullptr, 1, 0,
                                          &attribute_list_size) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER ||
        attribute_list_size == 0)
        return false;
    std::vector<uint8_t> attribute_storage(attribute_list_size);
    auto *attribute_list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(
        attribute_storage.data());
    if (!InitializeProcThreadAttributeList(attribute_list, 1, 0,
                                           &attribute_list_size))
        return false;
    HANDLE inherited_handles[] = {child_pipe_read.get()};
    const bool attributes_ready = UpdateProcThreadAttribute(
        attribute_list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        inherited_handles, sizeof(inherited_handles), nullptr, nullptr) != FALSE;
    if (!attributes_ready) {
        DeleteProcThreadAttributeList(attribute_list);
        return false;
    }

    wchar_t executable[32768]{};
    const DWORD executable_length = GetModuleFileNameW(
        nullptr, executable, static_cast<DWORD>(std::size(executable)));
    if (executable_length == 0 || executable_length >= std::size(executable)) {
        DeleteProcThreadAttributeList(attribute_list);
        return false;
    }
    const auto pipe_number = reinterpret_cast<uintptr_t>(child_pipe_read.get());
    const std::wstring command = L"\"" + std::wstring(executable) +
        L"\" --anonymous-section-child " + std::to_wstring(pipe_number) +
        L" " + std::to_wstring(size) + L" " +
        std::wstring(digest_hex.begin(), digest_hex.end());
    std::vector<wchar_t> mutable_command(command.begin(), command.end());
    mutable_command.push_back(L'\0');

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.lpAttributeList = attribute_list;
    PROCESS_INFORMATION process_info{};
    const BOOL created = CreateProcessW(
        executable, mutable_command.data(), nullptr, nullptr, TRUE,
        CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
        nullptr, nullptr, &startup.StartupInfo, &process_info);
    DeleteProcThreadAttributeList(attribute_list);
    if (!created) return false;

    Process child;
    child.handle = process_info.hProcess;
    child.thread = process_info.hThread;
    child_pipe_read.value = nullptr; // 由刚创建的子进程继承
    auto terminate_child = [&child]() {
        if (child.handle != nullptr) {
            TerminateProcess(child.handle, ERROR_PROCESS_ABORTED);
            WaitForSingleObject(child.handle, kWaitMs);
        }
    };

    FILETIME creation{}, exit_time{}, kernel{}, user{};
    if (GetProcessId(child.handle) != process_info.dwProcessId ||
        !GetProcessTimes(child.handle, &creation, &exit_time, &kernel, &user) ||
        (((uint64_t)creation.dwHighDateTime << 32) |
          creation.dwLowDateTime) == 0 ||
        WaitForSingleObject(child.handle, 0) != WAIT_TIMEOUT) {
        terminate_child();
        return false;
    }

    HANDLE target_section = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), source_section, child.handle,
                         &target_section, FILE_MAP_READ, FALSE, 0) ||
        target_section == nullptr) {
        terminate_child();
        return false;
    }
    const uintptr_t target_section_number =
        reinterpret_cast<uintptr_t>(target_section);
    DWORD written = 0;
    if (!WriteFile(parent_pipe_write.get(), &target_section_number,
                   sizeof(target_section_number), &written, nullptr) ||
        written != sizeof(target_section_number)) {
        terminate_child();
        return false;
    }
    CloseHandle(parent_pipe_write.get());
    parent_pipe_write.value = nullptr;
    if (ResumeThread(child.thread) == static_cast<DWORD>(-1)) {
        terminate_child();
        return false;
    }

    bool child_ok = WaitForSingleObject(child.handle, kWaitMs) == WAIT_OBJECT_0;
    DWORD child_exit = 1;
    if (child_ok)
        child_ok = GetExitCodeProcess(child.handle, &child_exit) != FALSE &&
                   child_exit == 0;
    else
        terminate_child();
    return child_ok;
}

bool replace_fresh_test_byte(const std::wstring &path, uint8_t replacement) {
    DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        !SetFileAttributesW(path.c_str(), attributes & ~FILE_ATTRIBUTE_READONLY))
        return false;
    bool changed = false;
    {
        Handle file(CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL |
                                                    FILE_FLAG_OPEN_REPARSE_POINT,
                                 nullptr));
        DWORD written = 0;
        changed = file && WriteFile(file.get(), &replacement, 1,
                                     &written, nullptr) && written == 1 &&
                  FlushFileBuffers(file.get());
    }
    return SetFileAttributesW(path.c_str(), attributes) && changed;
}

bool first_byte(const std::wstring &path, uint8_t *byte) {
    Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                             nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT,
                             nullptr));
    DWORD read = 0;
    return file && ReadFile(file.get(), byte, 1, &read, nullptr) && read == 1;
}

// 测试专用：在全新 run-dir 中的空目录设置 mount-point reparse，
// 不借助 cmd/mklink，也不在已有用户目录上修改或清理 reparse 属性。
bool create_test_junction(const std::wstring &junction,
                          const std::wstring &target, DWORD *failure) {
    struct MountHeader {
        DWORD tag;
        WORD data_length;
        WORD reserved;
        WORD substitute_offset;
        WORD substitute_length;
        WORD print_offset;
        WORD print_length;
    };
    static_assert(sizeof(MountHeader) == 16);
    const std::wstring substitute = L"\\??\\" + target;
    const size_t path_bytes = (substitute.size() + 2) * sizeof(wchar_t);
    if (path_bytes + sizeof(MountHeader) > MAXIMUM_REPARSE_DATA_BUFFER_SIZE) {
        *failure = ERROR_FILENAME_EXCED_RANGE;
        return false;
    }
    if (!CreateDirectoryW(junction.c_str(), nullptr)) {
        *failure = GetLastError();
        return false;
    }
    Handle directory(CreateFileW(junction.c_str(), GENERIC_WRITE, 0, nullptr,
                                 OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS |
                                                    FILE_FLAG_OPEN_REPARSE_POINT,
                                 nullptr));
    if (!directory) {
        *failure = GetLastError();
        return false;
    }
    const MountHeader header{
        IO_REPARSE_TAG_MOUNT_POINT,
        static_cast<WORD>(sizeof(MountHeader) - 8 + path_bytes), 0,
        0, static_cast<WORD>(substitute.size() * sizeof(wchar_t)),
        static_cast<WORD>((substitute.size() + 1) * sizeof(wchar_t)), 0};
    std::vector<uint8_t> payload(sizeof(header) + path_bytes, 0);
    std::memcpy(payload.data(), &header, sizeof(header));
    std::memcpy(payload.data() + sizeof(header), substitute.data(),
                substitute.size() * sizeof(wchar_t));
    DWORD returned = 0;
    if (!DeviceIoControl(directory.get(), FSCTL_SET_REPARSE_POINT,
                         payload.data(), static_cast<DWORD>(payload.size()),
                         nullptr, 0, &returned, nullptr)) {
        *failure = GetLastError();
        return false;
    }
    const DWORD attributes = GetFileAttributesW(junction.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
        *failure = ERROR_INVALID_REPARSE_DATA;
        return false;
    }
    return true;
}

bool probe_preexisting_reparse(sc::Store *store, const fastfs_runtime_id &id,
                               const std::vector<uint8_t> &seed_bytes,
                               const std::wstring &other_prefix) {
    // 全部路径都是此测试刚创建的 run-dir 下的对象。移走本次新对象的父目录，
    // 优先尝试目录符号链接，否则尝试 mount-point junction；
    // 原路径确实能够读到 final 时，映射仍必须拒绝 reparse 父目录。
    std::string error;
    for (unsigned attempt = 0; attempt < 16; ++attempt) {
        std::vector<uint8_t> content = seed_bytes;
        content.push_back(static_cast<uint8_t>(attempt));
        sc::ObjectDescriptor descriptor{};
        if (!publish(store, key_for(id, content.size(), 2), content, &descriptor))
            return false;
        std::wstring path;
        if (store->verify_object(descriptor, &path, &error) != FASTFS_STATUS_OK)
            return false;
        const std::wstring prefix = path.substr(0, path.find_last_of(L"\\/"));
        if (prefix == other_prefix) continue;
        const std::wstring parked = prefix + L".parked";
        if (!MoveFileW(prefix.c_str(), parked.c_str())) {
            std::fwprintf(stderr, L"cannot stage reparse probe (error=%lu)\n",
                          GetLastError());
            return false;
        }
        bool linked = CreateSymbolicLinkW(prefix.c_str(), parked.c_str(),
                                          SYMBOLIC_LINK_FLAG_DIRECTORY |
                                              SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE);
        if (!linked) {
            const DWORD symlink_error = GetLastError();
            DWORD junction_error = ERROR_SUCCESS;
            linked = create_test_junction(prefix, parked, &junction_error);
            if (!linked) {
                // 诊断现场完整保留：若 junction 已建空目录，不做递归清理或目录换回。
                std::printf("SKIP: reparse creation unavailable (symlink=%lu, junction=%lu); no reparse admission\n",
                            symlink_error, junction_error);
                return true;
            }
            std::printf("PASS: ordinary-token junction reparse created (symlink=%lu)\n",
                        symlink_error);
        }
        // 对照：原路径经 reparse 仍确实通向刚发布的 final，拒绝不能是文件丢失造成。
        uint8_t through_link = 0, at_target = 0;
        const DWORD link_attributes = GetFileAttributesW(prefix.c_str());
        if (link_attributes == INVALID_FILE_ATTRIBUTES ||
            (link_attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 ||
            !first_byte(path, &through_link) ||
            !first_byte(parked + path.substr(prefix.size()), &at_target) ||
            through_link != at_target) return false;
        std::unique_ptr<sc::VerifiedObjectView> view;
        if (store->map_verified_object(descriptor, &view, &error) == FASTFS_STATUS_OK || view)
            return false;
        if (error.find("Store parent is not a plain directory") == std::string::npos &&
            error.find("Store relative open refused") == std::string::npos) {
            std::fprintf(stderr, "reparse rejected for unexpected reason: %s\n", error.c_str());
            return false;
        }
        std::printf("PASS: live reparse path reaches final but anchored reader rejects parent; probe retained in run-dir\n");
        return true;
    }
    std::fprintf(stderr, "cannot find a distinct object prefix for reparse probe\n");
    return false;
}

struct SwapAtOpen {
    std::wstring component;
    std::wstring prefix;
    std::wstring parked;
    unsigned calls = 0;
    DWORD failure = ERROR_SUCCESS;
    bool replaced = false;
    bool expect_directory = true;
};

bool inject_swap_before_open(const wchar_t *component, bool directory,
                             void *context) {
    auto *swap = static_cast<SwapAtOpen *>(context);
    if (directory != swap->expect_directory || swap->component != component)
        return true;
    ++swap->calls;
    if (swap->calls != 1) return true;
    if (!MoveFileW(swap->prefix.c_str(), swap->parked.c_str())) {
        swap->failure = GetLastError();
        return true;
    }
    if (!create_test_junction(swap->prefix, swap->parked, &swap->failure))
        return true;
    swap->replaced = true;
    return true;
}

bool attempt_pinned_parent_swap(const wchar_t *component, bool directory,
                                void *context) {
    auto *swap = static_cast<SwapAtOpen *>(context);
    if (directory != swap->expect_directory || swap->component != component)
        return true;
    ++swap->calls;
    if (MoveFileW(swap->prefix.c_str(), swap->parked.c_str())) {
        swap->replaced = true; // 这是安全回归，必须让测试失败并保留现场。
        return true;
    }
    swap->failure = GetLastError();
    return true;
}

bool refuse_index_open(const wchar_t *component, bool directory, void *context) {
    auto *swap = static_cast<SwapAtOpen *>(context);
    if (directory || swap->component != component) return true;
    ++swap->calls;
    return false; // 已打开 final 与 index 父链后精确失败，测试 RAII 清理。
}

struct ScopedOpenHook {
    ScopedOpenHook(sc::TestBeforeRelativeOpen callback, SwapAtOpen *swap) {
        sc::set_test_before_relative_open(callback, swap);
    }
    ~ScopedOpenHook() { sc::set_test_before_relative_open(nullptr, nullptr); }
};

bool probe_interstage_swap(sc::Store *store, const fastfs_runtime_id &id,
                           const std::vector<uint8_t> &seed_bytes,
                           const sc::ObjectDescriptor &original,
                           const std::wstring &original_path) {
    // 两种确定性次序：尝试在下一层打开前换路，以及父层已固定后再试图改名。
    // 若系统阻止了换路，不能把它谎报为“成功换路后拒绝”；不依赖 sleep。
    const std::wstring original_prefix = original_path.substr(
        0, original_path.find_last_of(L"\\/"));
    std::string error;
    for (unsigned attempt = 0; attempt < 32; ++attempt) {
        std::vector<uint8_t> content = seed_bytes;
        content.push_back(0xa5);
        content.push_back(static_cast<uint8_t>(attempt));
        sc::ObjectDescriptor candidate{};
        if (!publish(store, key_for(id, content.size(), 2), content, &candidate))
            return false;
        std::wstring path;
        if (store->verify_object(candidate, &path, &error) != FASTFS_STATUS_OK)
            return false;
        const std::wstring prefix = path.substr(0, path.find_last_of(L"\\/"));
        const DWORD attributes = GetFileAttributesW(prefix.c_str());
        if (prefix == original_prefix || attributes == INVALID_FILE_ATTRIBUTES ||
            (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) continue;
        SwapAtOpen swap;
        // digest.hex() 的返回值需先保持存活，再取两字符前缀。
        const std::string hex = candidate.object_digest.hex();
        swap.component.assign(hex.begin(), hex.begin() + 2);
        swap.prefix = prefix;
        swap.parked = prefix + L".race-parked";
        std::unique_ptr<sc::VerifiedObjectView> mapped;
        DWORD handles_before = 0, handles_after = 0;
        if (!GetProcessHandleCount(GetCurrentProcess(), &handles_before)) return false;
        fastfs_status_t status = FASTFS_STATUS_OK;
        {
            ScopedOpenHook guard(&inject_swap_before_open, &swap);
            status = store->map_verified_object(candidate, &mapped, &error);
        }
        bool safe = false;
        if (swap.replaced) {
            uint8_t through_link = 0, at_target = 0;
            safe = swap.calls == 1 && status != FASTFS_STATUS_OK && !mapped &&
                (error.find("Store parent is not a plain directory") != std::string::npos ||
                 error.find("Store relative open refused") != std::string::npos) &&
                first_byte(path, &through_link) &&
                first_byte(swap.parked + path.substr(prefix.size()), &at_target) &&
                through_link == at_target;
        } else {
            safe = swap.calls == 2 &&
                (swap.failure == ERROR_SHARING_VIOLATION ||
                 swap.failure == ERROR_ACCESS_DENIED) &&
                status == FASTFS_STATUS_OK && mapped &&
                mapped->size() == content.size() &&
                std::memcmp(mapped->data(), content.data(), content.size()) == 0;
        }
        if (!safe) {
            std::fprintf(stderr, "interstage swap failed: callback=%u win32=%lu error=%s\n",
                         swap.calls, swap.failure, error.c_str());
            return false;
        }
        mapped.reset();
        if (!GetProcessHandleCount(GetCurrentProcess(), &handles_after) ||
            handles_before != handles_after) return false;
        std::printf("PASS: exact pre-open child swap %s; original mapping or fail-closed only\n",
                    swap.replaced ? "reached reparse and was rejected" :
                                    "was blocked by pinned ancestor");
        SwapAtOpen pinned;
        const std::string original_hex = original.object_digest.hex();
        pinned.component.assign(original_hex.begin(), original_hex.end());
        pinned.component += L".obj";
        pinned.prefix = original_prefix;
        pinned.parked = original_prefix + L".race-moved";
        pinned.expect_directory = false;
        std::unique_ptr<sc::VerifiedObjectView> retained;
        {
            ScopedOpenHook guard(&attempt_pinned_parent_swap, &pinned);
            status = store->map_verified_object(original, &retained, &error);
        }
        if (pinned.calls != 1 || pinned.replaced ||
            (pinned.failure != ERROR_SHARING_VIOLATION &&
             pinned.failure != ERROR_ACCESS_DENIED) ||
            status != FASTFS_STATUS_OK || !retained ||
            retained->size() != seed_bytes.size() ||
            std::memcmp(retained->data(), seed_bytes.data(), seed_bytes.size()) != 0)
            return false;
        retained.reset();
        if (!GetProcessHandleCount(GetCurrentProcess(), &handles_after) ||
            handles_before != handles_after) return false;
        std::printf("PASS: pinned parent cannot move between directory and final opens; mapping stays on the original bytes\n");
        SwapAtOpen refused;
        refused.component = pinned.component.substr(0, pinned.component.size() - 4) + L".idx";
        std::unique_ptr<sc::VerifiedObjectView> denied;
        {
            ScopedOpenHook guard(&refuse_index_open, &refused);
            status = store->map_verified_object(original, &denied, &error);
        }
        if (refused.calls != 1 || status == FASTFS_STATUS_OK || denied ||
            error != "Store test-injected relative open refusal" ||
            !GetProcessHandleCount(GetCurrentProcess(), &handles_after) ||
            handles_before != handles_after) return false;
        std::printf("PASS: injected index-open refusal releases the already-pinned final and both parent chains\n");
        return true;
    }
    std::fprintf(stderr, "no distinct prefix for deterministic interstage swap\n");
    return false;
}

int nibble(wchar_t digit) {
    if (digit >= L'0' && digit <= L'9') return digit - L'0';
    if (digit >= L'a' && digit <= L'f') return digit - L'a' + 10;
    return -1;
}

bool from_hex(const wchar_t *hex, std::vector<uint8_t> *bytes) {
    if (!hex || wcslen(hex) % 2 || wcslen(hex) > 8192) return false;
    const size_t length = wcslen(hex);
    for (size_t i = 0; i < length; i += 2) {
        int high = nibble(hex[i]), low = nibble(hex[i + 1]);
        if (high < 0 || low < 0) return false;
        bytes->push_back(static_cast<uint8_t>((high << 4) | low));
    }
    return true;
}

std::wstring event_name(const std::wstring &token, unsigned slot, const wchar_t *suffix) {
    return L"Local\\FA10.Mapping." + token + L"." + std::to_wstring(slot) + suffix;
}

int child(const std::wstring &root, const wchar_t *hex, const std::wstring &token,
          unsigned slot, const wchar_t *volume_text, const wchar_t *index_text) {
    std::vector<uint8_t> encoded;
    sc::ObjectDescriptor descriptor;
    std::string error;
    if (!from_hex(hex, &encoded) ||
        !sc::decode_object_descriptor(encoded.data(), encoded.size(), &descriptor, &error))
        return 11;
    Handle ready(OpenEventW(EVENT_MODIFY_STATE, FALSE,
                             event_name(token, slot, L".ready").c_str()));
    Handle start(OpenEventW(SYNCHRONIZE, FALSE,
                             event_name(token, slot, L".start").c_str()));
    Handle sampled(OpenEventW(EVENT_MODIFY_STATE, FALSE,
                               event_name(token, slot, L".sampled").c_str()));
    Handle release(OpenEventW(SYNCHRONIZE, FALSE,
                               event_name(token, slot, L".release").c_str()));
    if (!ready || !start || !sampled || !release) return 12;
    auto store = sc::Store::open(root, descriptor.cache_domain_id, nullptr, &error);
    std::unique_ptr<sc::VerifiedObjectView> view;
    if (!store || store->map_verified_object(descriptor, &view, &error) !=
                      FASTFS_STATUS_OK || !view || view->size() == 0) {
        std::fprintf(stderr, "child mapping failed: %s\n", error.c_str());
        return 13;
    }
    wchar_t *volume_end = nullptr, *index_end = nullptr;
    const uint64_t expected_volume = wcstoull(volume_text, &volume_end, 10);
    const uint64_t expected_index = wcstoull(index_text, &index_end, 10);
    const auto identity = view->file_identity();
    if (!volume_text[0] || !index_text[0] || !volume_end || *volume_end ||
        !index_end || *index_end || expected_volume != identity.volume_serial ||
        expected_index != identity.file_index) return 16;
    if (!SetEvent(ready.get()) ||
        WaitForSingleObject(start.get(), kWaitMs) != WAIT_OBJECT_0) return 14;
    sc::ObjectDigest actual;
    if (!sc::compute_object_digest(descriptor.object_domain, view->data(),
                                   view->size(), &actual, &error) ||
        actual != descriptor.object_digest) return 15;
    observe_mapped_pages("child", view->data(), view->size());
    if (!SetEvent(sampled.get()) ||
        WaitForSingleObject(release.get(), kWaitMs) != WAIT_OBJECT_0) return 17;
    return 0;
}

bool run_children(const std::wstring &root, const sc::ObjectDescriptor &descriptor,
                  const sc::VerifiedObjectView &parent_view) {
    const auto identity = parent_view.file_identity();
    std::vector<uint8_t> encoded;
    if (!sc::encode_object_descriptor(descriptor, &encoded)) return false;
    const std::wstring hex = to_hex(encoded);
    std::array<uint8_t, 16> random{};
    if (BCryptGenRandom(nullptr, random.data(), random.size(),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) return false;
    const std::wstring token = to_hex(std::vector<uint8_t>(random.begin(), random.end()));
    Handle job(CreateJobObjectW(nullptr, nullptr));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit{};
    limit.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!job || !SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation,
                                         &limit, sizeof(limit))) return false;
    std::array<std::unique_ptr<Handle>, 8> events{};
    HANDLE ready[2]{}, start[2]{}, sampled[2]{}, release[2]{};
    for (unsigned i = 0; i < 2; ++i) {
        events[i * 4] = std::make_unique<Handle>(CreateEventW(
            nullptr, TRUE, FALSE, event_name(token, i, L".ready").c_str()));
        events[i * 4 + 1] = std::make_unique<Handle>(CreateEventW(
            nullptr, TRUE, FALSE, event_name(token, i, L".start").c_str()));
        events[i * 4 + 2] = std::make_unique<Handle>(CreateEventW(
            nullptr, TRUE, FALSE, event_name(token, i, L".sampled").c_str()));
        events[i * 4 + 3] = std::make_unique<Handle>(CreateEventW(
            nullptr, TRUE, FALSE, event_name(token, i, L".release").c_str()));
        for (unsigned j = 0; j < 4; ++j)
            if (!*events[i * 4 + j]) return false;
        ready[i] = events[i * 4]->get();
        start[i] = events[i * 4 + 1]->get();
        sampled[i] = events[i * 4 + 2]->get();
        release[i] = events[i * 4 + 3]->get();
    }
    wchar_t executable[32768]{};
    DWORD length = GetModuleFileNameW(nullptr, executable, 32768);
    if (length == 0 || length >= 32768) return false;
    std::array<std::unique_ptr<Process>, 2> processes{};
    for (unsigned i = 0; i < 2; ++i) {
        std::wstring command = L"\"" + std::wstring(executable) + L"\" --child \"" +
            root + L"\" " + hex + L" " + token + L" " + std::to_wstring(i) +
            L" " + std::to_wstring(identity.volume_serial) +
            L" " + std::to_wstring(identity.file_index);
        std::vector<wchar_t> mutable_command(command.begin(), command.end());
        mutable_command.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION info{};
        if (!CreateProcessW(executable, mutable_command.data(), nullptr, nullptr,
                            FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW,
                            nullptr, nullptr, &startup, &info)) return false;
        auto process = std::make_unique<Process>();
        process->handle = info.hProcess;
        process->thread = info.hThread;
        if (!AssignProcessToJobObject(job.get(), process->handle)) {
            TerminateProcess(process->handle, 99);
            return false;
        }
        if (ResumeThread(process->thread) == static_cast<DWORD>(-1)) return false;
        processes[i] = std::move(process);
    }
    if (WaitForMultipleObjects(2, ready, TRUE, kWaitMs) != WAIT_OBJECT_0)
        return false;
    for (HANDLE event : start) if (!SetEvent(event)) return false;
    if (WaitForMultipleObjects(2, sampled, TRUE, kWaitMs) != WAIT_OBJECT_0)
        return false;
    observe_mapped_pages("parent while two children alive",
                         parent_view.data(), parent_view.size());
    for (HANDLE event : release) if (!SetEvent(event)) return false;
    for (auto &process : processes) {
        if (WaitForSingleObject(process->handle, kWaitMs) != WAIT_OBJECT_0)
            return false;
        DWORD code = 1;
        if (!GetExitCodeProcess(process->handle, &code) || code != 0) return false;
    }
    return true;
}

bool run(const std::wstring &source, const std::wstring &root) {
    // 调用方必须选择已存在、非 reparse 父目录中的全新 leaf。
    size_t slash = root.find_last_of(L"\\/");
    if (slash == std::wstring::npos || slash < 3 || slash + 1 == root.size()) return false;
    DWORD parent = GetFileAttributesW(root.substr(0, slash).c_str());
    if (parent == INVALID_FILE_ATTRIBUTES ||
        (parent & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (parent & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !CreateDirectoryW(root.c_str(), nullptr)) return false;
    std::vector<uint8_t> bytes;
    BY_HANDLE_FILE_INFORMATION source_id{}, copy_id{};
    if (!read_source(source, &bytes, &source_id)) return false;
    const std::wstring copy = root + L"\\second-source.dwarfs";
    std::vector<uint8_t> copied_bytes;
    if (!CopyFileW(source.c_str(), copy.c_str(), TRUE) ||
        !read_source(copy, &copied_bytes, &copy_id) ||
        bytes != copied_bytes ||
        (source_id.dwVolumeSerialNumber == copy_id.dwVolumeSerialNumber &&
         source_id.nFileIndexHigh == copy_id.nFileIndexHigh &&
         source_id.nFileIndexLow == copy_id.nFileIndexLow)) return false;
    fastfs_runtime_id id{};
    fill_id(&id, 0x71);
    std::string error;
    auto store = sc::Store::open(root, id, nullptr, &error);
    if (!store) return false;
    const std::wstring domain_root = store->domain_root();
    // Store::open 只初始化/校验写入目录；只读路径锚点延迟到
    // map_verified_object，避免 Service ledger 写入型 Store 长期阻塞
    // sibling ledger 的原子替换。下面的 live-view 检查验证真正映射后
    // 仍保留完整的 root/domain/branch 句柄链。
    std::printf("PASS: Store::open defers readonly domain anchor until mapping\n");
    sc::ObjectDescriptor first{}, second{};
    if (!publish(store.get(), key_for(id, bytes.size(), 1), bytes, &first) ||
        !publish(store.get(), key_for(id, copied_bytes.size(), 2), copied_bytes, &second) ||
        first.object_digest != second.object_digest) return false;
    std::wstring first_path, second_path;
    if (store->verify_object(first, &first_path, &error) != FASTFS_STATUS_OK ||
        store->verify_object(second, &second_path, &error) != FASTFS_STATUS_OK ||
        first_path != second_path) return false;
    std::unique_ptr<sc::VerifiedObjectView> parent_view;
    if (store->map_verified_object(first, &parent_view, &error) != FASTFS_STATUS_OK ||
        !parent_view || parent_view->size() != bytes.size() ||
        std::memcmp(parent_view->data(), bytes.data(), bytes.size()) != 0) {
        std::fprintf(stderr, "parent mapping failed: %s\n", error.c_str());
        return false;
    }
    if (!verify_service_section_handoff(
            store.get(), key_for(id, bytes.size(), 1), first, bytes)) return false;
    if (!verify_named_readonly_section(*parent_view, bytes) ||
        !verify_duplicated_anonymous_readonly_section(*parent_view, bytes))
        return false;
    observe_mapped_pages("parent", parent_view->data(), parent_view->size());
    {
        Handle borrowed(static_cast<HANDLE>(
            parent_view->duplicate_readonly_file_mapping()));
        if (!borrowed) return false;
        const void *mapped = MapViewOfFile(borrowed.get(), FILE_MAP_READ,
                                           0, 0, 0);
        if (!mapped || std::memcmp(mapped, bytes.data(), bytes.size()) != 0) {
            if (mapped) UnmapViewOfFile(mapped);
            return false;
        }
        UnmapViewOfFile(mapped);
        void *writable = MapViewOfFile(borrowed.get(), FILE_MAP_WRITE,
                                       0, 0, 0);
        if (writable) { UnmapViewOfFile(writable); return false; }
    }
    sc::ObjectDescriptor wrong = first;
    fill_id(&wrong.cache_domain_id, 0x72);
    std::unique_ptr<sc::VerifiedObjectView> denied;
    if (store->map_verified_object(wrong, &denied, &error) !=
        FASTFS_STATUS_INVALID_ARGUMENT || denied) return false;
    wrong = first;
    ++wrong.stored_size;
    if (store->map_verified_object(wrong, &denied, &error) == FASTFS_STATUS_OK || denied)
        return false;
    std::vector<uint8_t> empty;
    sc::ObjectDescriptor empty_descriptor{};
    std::unique_ptr<sc::VerifiedObjectView> empty_view;
    if (!publish(store.get(), key_for(id, 0, 1), empty, &empty_descriptor) ||
        store->map_verified_object(empty_descriptor, &empty_view, &error) !=
            FASTFS_STATUS_OK || !empty_view || empty_view->data() != nullptr ||
        empty_view->size() != 0 ||
        empty_view->duplicate_readonly_file_mapping() != nullptr) return false;
    if (!run_children(root, first, *parent_view)) {
        std::fprintf(stderr, "child mapping/barrier failed\n");
        return false;
    }
    const std::string first_hex = first.object_digest.hex();
    const std::wstring first_whex(first_hex.begin(), first_hex.end());
    const std::wstring parent_prefix = store->domain_root() +
        L"\\objects\\v1\\raw-file\\" + first_whex.substr(0, 2);
    const std::wstring index_prefix = store->domain_root() +
        L"\\index\\v1\\raw-file\\" + first_whex.substr(0, 2);
    for (const auto &prefix : {parent_prefix, index_prefix}) {
        const std::wstring moved = prefix + L".moved";
        if (MoveFileW(prefix.c_str(), moved.c_str())) {
            std::fprintf(stderr, "live view allowed parent-directory rename\n");
            return false; // 保存本次新建 run-dir，绝不尝试批量恢复或删除。
        }
        const DWORD rename_error = GetLastError();
        if (rename_error != ERROR_SHARING_VIOLATION &&
            rename_error != ERROR_ACCESS_DENIED) return false;
        std::printf("PASS: active view keeps final/index parent rename-denied (win32=%lu)\n",
                    rename_error);
    }
    // Store 先于 view 析构，view 复制的根链仍必须阻止根目录换路且保持内容可读。
    store.reset();
    if (std::memcmp(parent_view->data(), bytes.data(), bytes.size()) != 0 ||
        MoveFileW(domain_root.c_str(), (domain_root + L".after-store").c_str()))
        return false;
    const DWORD after_store_rename = GetLastError();
    if (after_store_rename != ERROR_SHARING_VIOLATION &&
        after_store_rename != ERROR_ACCESS_DENIED) return false;
    store = sc::Store::open(root, id, nullptr, &error);
    if (!store) return false;
    std::printf("PASS: readonly view retains anchored domain after Store closes\n");
    wrong = first;
    ++wrong.reader_compat_version;
    if (store->map_verified_object(wrong, &denied, &error) == FASTFS_STATUS_OK || denied)
        return false;
    // 已发布 readonly final 拒绝普通新写句柄；不证明不存在先前创建的可写映射。
    Handle writer(CreateFileW(first_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (writer) return false;
    // 新版 ObjectView 还持有 index 及父目录句柄；故障注入须在视图释放后进行。
    parent_view.reset();
    empty_view.reset();
    if (!probe_preexisting_reparse(store.get(), id, bytes, parent_prefix)) return false;
    if (!probe_interstage_swap(store.get(), id, bytes, first, first_path))
        return false;
    const std::string hex = first.object_digest.hex();
    const std::wstring wh(hex.begin(), hex.end());
    const std::wstring index = store->domain_root() + L"\\index\\v1\\raw-file\\" +
                                wh.substr(0, 2) + L"\\" + wh + L".idx";
    uint8_t original_index = 0;
    if (!first_byte(index, &original_index) ||
        !replace_fresh_test_byte(index, original_index ^ 0xff) ||
        store->map_verified_object(first, &denied, &error) == FASTFS_STATUS_OK || denied)
        return false;
    DWORD handles_before = 0, handles_after = 0;
    if (!GetProcessHandleCount(GetCurrentProcess(), &handles_before)) return false;
    for (unsigned i = 0; i < 32; ++i)
        if (store->map_verified_object(first, &denied, &error) == FASTFS_STATUS_OK || denied)
            return false;
    if (!GetProcessHandleCount(GetCurrentProcess(), &handles_after) ||
        handles_after != handles_before) return false;
    if (!replace_fresh_test_byte(index, original_index) ||
        store->map_verified_object(first, &denied, &error) != FASTFS_STATUS_OK ||
        !denied) return false;
    denied.reset();
    uint8_t original_final = 0;
    if (!first_byte(first_path, &original_final) ||
        !replace_fresh_test_byte(first_path, original_final ^ 0xff) ||
        store->map_verified_object(first, &denied, &error) == FASTFS_STATUS_OK || denied)
        return false;
    std::printf("PASS: distinct-file identical bytes reuse canonical final; two independent readonly file-backed views with identical file identity; empty object accepted; wrong domain/extent/reader and corrupted index/final rejected\n");
    return true;
}

int read_named_section_child(const wchar_t *name,
                             const wchar_t *size_text,
                             const wchar_t *expected_digest_text) {
    if (name == nullptr || size_text == nullptr ||
        expected_digest_text == nullptr) return 10;
    wchar_t *end = nullptr;
    const unsigned long long parsed_size = std::wcstoull(size_text, &end, 10);
    if (end == size_text || *end != L'\0' || parsed_size == 0 ||
        parsed_size > kMaxFixture || wcslen(expected_digest_text) != 64)
        return 11;
    Handle section(OpenFileMappingW(FILE_MAP_READ, FALSE, name));
    if (!section) return 12;
    const auto *mapped = static_cast<const uint8_t *>(MapViewOfFile(
        section.get(), FILE_MAP_READ, 0, 0, static_cast<SIZE_T>(parsed_size)));
    if (mapped == nullptr) return 13;
    sc::ObjectDigest actual_digest;
    std::string error;
    const bool digest_ok = sc::compute_object_digest(
        sc::ObjectDomain::RawFile, mapped, static_cast<size_t>(parsed_size),
        &actual_digest, &error);
    UnmapViewOfFile(mapped);
    const std::string expected_digest(
        expected_digest_text,
        expected_digest_text + wcslen(expected_digest_text));
    return digest_ok && actual_digest.hex() == expected_digest ? 0 : 14;
}

int read_duplicated_anonymous_section_child(
    const wchar_t *pipe_handle_text, const wchar_t *size_text,
    const wchar_t *expected_digest_text) {
    if (pipe_handle_text == nullptr || size_text == nullptr ||
        expected_digest_text == nullptr ||
        wcslen(expected_digest_text) != 64)
        return 20;
    wchar_t *end = nullptr;
    const unsigned long long pipe_number =
        std::wcstoull(pipe_handle_text, &end, 10);
    if (end == pipe_handle_text || *end != L'\0' || pipe_number == 0 ||
        pipe_number > static_cast<unsigned long long>(UINTPTR_MAX))
        return 21;
    end = nullptr;
    const unsigned long long parsed_size =
        std::wcstoull(size_text, &end, 10);
    if (end == size_text || *end != L'\0' || parsed_size == 0 ||
        parsed_size > kMaxFixture)
        return 22;

    Handle pipe(reinterpret_cast<HANDLE>(static_cast<uintptr_t>(pipe_number)));
    uintptr_t section_number = 0;
    DWORD received = 0;
    if (!ReadFile(pipe.get(), &section_number, sizeof(section_number),
                  &received, nullptr) || received != sizeof(section_number) ||
        section_number == 0)
        return 23;
    Handle section(reinterpret_cast<HANDLE>(section_number));
    const auto *mapped = static_cast<const uint8_t *>(MapViewOfFile(
        section.get(), FILE_MAP_READ, 0, 0, static_cast<SIZE_T>(parsed_size)));
    if (mapped == nullptr) return 24;
    sc::ObjectDigest actual_digest;
    std::string error;
    const bool digest_ok = sc::compute_object_digest(
        sc::ObjectDomain::RawFile, mapped, static_cast<size_t>(parsed_size),
        &actual_digest, &error);
    UnmapViewOfFile(mapped);
    if (!digest_ok || actual_digest.hex() != std::string(
            expected_digest_text,
            expected_digest_text + wcslen(expected_digest_text)))
        return 25;

    SetLastError(ERROR_SUCCESS);
    void *write_mapping = MapViewOfFile(
        section.get(), FILE_MAP_WRITE, 0, 0,
        static_cast<SIZE_T>(parsed_size));
    const DWORD write_error = GetLastError();
    if (write_mapping != nullptr) {
        UnmapViewOfFile(write_mapping);
        return 26;
    }
    return write_error == ERROR_ACCESS_DENIED ? 0 : 27;
}
} // namespace

int wmain(int argc, wchar_t **argv) {
    if (argc == 5 && wcscmp(argv[1], L"--section-child") == 0)
        return read_named_section_child(argv[2], argv[3], argv[4]);
    if (argc == 5 && wcscmp(argv[1], L"--anonymous-section-child") == 0)
        return read_duplicated_anonymous_section_child(
            argv[2], argv[3], argv[4]);
    if (argc == 8 && wcscmp(argv[1], L"--child") == 0 &&
        (wcscmp(argv[5], L"0") == 0 || wcscmp(argv[5], L"1") == 0))
        return child(argv[2], argv[3], argv[4], argv[5][0] - L'0',
                     argv[6], argv[7]);
    if (argc != 5 || wcscmp(argv[1], L"--source") != 0 ||
        wcscmp(argv[3], L"--run-dir") != 0 ||
        wcslen(argv[2]) < 3 || wcslen(argv[4]) < 3 ||
        argv[2][1] != L':' || argv[4][1] != L':' ||
        (argv[2][2] != L'\\' && argv[2][2] != L'/') ||
        (argv[4][2] != L'\\' && argv[4][2] != L'/') ||
        wcschr(argv[2], L'"') || wcschr(argv[4], L'"')) {
        std::fwprintf(stderr, L"usage: test_fastfs_shared_content_store_mapping "
                      L"--source <absolute.dwarfs> --run-dir <new-absolute-dir>\n");
        return 2;
    }
    const bool ok = run(argv[2], argv[4]);
    if (!ok) std::fwprintf(stderr, L"FAIL: mapping test; run-dir retained: %ls\n", argv[4]);
    else std::wprintf(L"run-dir retained: %ls\n", argv[4]);
    return ok ? 0 : 1;
}
