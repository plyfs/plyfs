#include "runtime/service/service_section_handoff.h"
#include "runtime/service/service_pipe_security.h"

#include <bcrypt.h>
#include <sddl.h>

#include <array>
#include <new>

namespace fastfs::service {
namespace {

void set_error(std::string *error, const char *message) {
    if (error != nullptr) *error = message == nullptr ? "unknown" : message;
}

std::wstring make_section_name(SectionHandoffNamespace section_namespace) {
    std::array<uint8_t, 16> nonce{};
    if (BCryptGenRandom(nullptr, nonce.data(),
                        static_cast<ULONG>(nonce.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return {};
    }
    static constexpr wchar_t digits[] = L"0123456789abcdef";
    if (section_namespace == SectionHandoffNamespace::TestLocal) {
        std::wstring name = L"Local\\FastFS.Test.Section.v1.";
        name.reserve(name.size() + nonce.size() * 2);
        for (uint8_t byte : nonce) {
            name.push_back(digits[byte >> 4]);
            name.push_back(digits[byte & 0x0f]);
        }
        return name;
    }
    const wchar_t *prefix = section_namespace ==
            SectionHandoffNamespace::TestGlobal
        ? L"Global\\FastFS.Test.Section.v1."
        : L"Global\\FastFS.Section.v1.";
    std::wstring name = prefix;
    name.reserve(name.size() + nonce.size() * 2);
    for (uint8_t byte : nonce) {
        name.push_back(digits[byte >> 4]);
        name.push_back(digits[byte & 0x0f]);
    }
    return name;
}

bool service_sid_for_handoff(SectionHandoffNamespace section_namespace,
                             std::vector<uint8_t> *sid,
                             std::string *error) {
    if (sid == nullptr) return false;
    if (section_namespace == SectionHandoffNamespace::TestLocal) {
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
        PSID synthetic = nullptr;
        if (!ConvertStringSidToSidW(L"S-1-5-80-7319-4401-9987-2255-6721",
                                    &synthetic)) {
            set_error(error, "cannot construct test Service SID");
            return false;
        }
        const DWORD length = GetLengthSid(synthetic);
        try {
            sid->assign(static_cast<const uint8_t *>(synthetic),
                        static_cast<const uint8_t *>(synthetic) + length);
        } catch (...) {
            LocalFree(synthetic);
            set_error(error, "cannot copy test Service SID");
            return false;
        }
        LocalFree(synthetic);
        return true;
#else
        set_error(error, "test section namespace is not enabled in this build");
        return false;
#endif
    }
    if (section_namespace == SectionHandoffNamespace::TestGlobal) {
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
        DWORD platform_error = ERROR_SUCCESS;
        if (!capture_test_scm_service_sid(sid, &platform_error)) {
            set_error(error,
                      "cannot capture the enabled owner Service SID from the LocalService process token");
            return false;
        }
        return true;
#else
        set_error(error, "test Global section namespace is not enabled in this build");
        return false;
#endif
    }
    DWORD platform_error = ERROR_SUCCESS;
    if (!derive_fastfs_service_sid(sid, &platform_error)) {
        set_error(error, "cannot derive the fixed FastFS Service SID");
        return false;
    }
    return true;
}

bool pin_belongs_to_worker(
    const shared_content_store::PinLease &pin,
    const RegistrationLease &worker) {
    SecurityId pin_client{};
    return security_id_from_runtime_id(pin.request_key.client_id, &pin_client) &&
           security_id_equal(pin_client, worker.stable_id);
}

bool registered_worker_process_is_alive(const PeerIdentity &peer,
                                        HANDLE authenticated_process) {
    if (!peer.is_valid()) return false;
    const bool owned = authenticated_process == nullptr;
    HANDLE process = authenticated_process;
    if (owned) {
        process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                              FALSE, peer.process_id);
    }
    if (process == nullptr) return false;
    FILETIME creation{}, exit_time{}, kernel{}, user{};
    const bool creation_matches = GetProcessId(process) == peer.process_id &&
        GetProcessTimes(
        process, &creation, &exit_time, &kernel, &user) != FALSE &&
        (((uint64_t)creation.dwHighDateTime << 32) |
          creation.dwLowDateTime) == peer.process_creation_time;
    const bool alive = WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
    if (owned) CloseHandle(process);
    return creation_matches && alive;
}

} // namespace

ServiceSectionHandoff::ServiceSectionHandoff(
    std::wstring name, HANDLE section,
    std::unique_ptr<shared_content_store::VerifiedObjectView> view)
    : name_(std::move(name)), section_(section), view_(std::move(view)) {}

ServiceSectionHandoff::~ServiceSectionHandoff() {
    close();
}

bool ServiceSectionHandoff::create(
    shared_content_store::Store &store,
    const shared_content_store::ReservationIndexAdapter &pin_authority,
    const shared_content_store::PinLease &pin,
    const ServiceSecurityRegistry &security_registry,
    const RegistrationLease &worker,
    SectionHandoffNamespace section_namespace,
    std::unique_ptr<ServiceSectionHandoff> *output,
    std::string *error,
    HANDLE authenticated_worker_process) {
    if (output != nullptr) output->reset();
    if (output == nullptr || !worker.is_valid() ||
        worker.role != RegistrationRole::Worker ||
        !security_registry.is_active(worker) ||
        !is_valid_logon_sid(worker.peer.logon_sid) ||
        !pin.valid() || pin.state != shared_content_store::PinState::Active ||
        !pin_belongs_to_worker(pin, worker) ||
        !pin_authority.is_active_pin(pin)) {
        set_error(error, "handoff requires this active Worker registration and its exact current active pin proof");
        return false;
    }
    if (!registered_worker_process_is_alive(
            worker.peer, authenticated_worker_process)) {
        set_error(error, "registered Worker process is absent, exited, or has a different creation time");
        return false;
    }

    std::unique_ptr<shared_content_store::VerifiedObjectView> view;
    const auto status = store.map_verified_object(pin.descriptor, &view, error);
    if (status != FASTFS_STATUS_OK || !view ||
        view->size() != pin.descriptor.stored_size || view->size() == 0) {
        if (status == FASTFS_STATUS_OK)
            set_error(error, "verified Store view extent does not match active pin descriptor");
        return false;
    }

    const std::wstring name = make_section_name(section_namespace);
    if (name.empty()) {
        set_error(error, "cannot generate cryptographically random section name");
        return false;
    }
    std::vector<uint8_t> service_sid;
    if (!service_sid_for_handoff(section_namespace, &service_sid, error))
        return false;
    HANDLE section = static_cast<HANDLE>(view->create_named_readonly_file_mapping(
        name, service_sid, worker.peer.logon_sid, error));
    if (section == nullptr) return false;
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    if (section_namespace == SectionHandoffNamespace::TestGlobal) {
        SetLastError(ERROR_SUCCESS);
        HANDLE service_read = OpenFileMappingW(FILE_MAP_READ, FALSE,
                                               name.c_str());
        const DWORD open_error = GetLastError();
        if (service_read != nullptr || open_error != ERROR_ACCESS_DENIED) {
            if (service_read != nullptr) CloseHandle(service_read);
            CloseHandle(section);
            set_error(error,
                      "Global test section was readable by the Service token instead of only the Worker Logon SID");
            return false;
        }
    }
#endif

    try {
        output->reset(new ServiceSectionHandoff(name, section, std::move(view)));
    } catch (const std::bad_alloc &) {
        CloseHandle(section);
        set_error(error, "cannot allocate Service section handoff state");
        return false;
    }
    return true;
}

void ServiceSectionHandoff::close() noexcept {
    if (section_ != nullptr) {
        CloseHandle(section_);
        section_ = nullptr;
    }
    view_.reset();
}

} // namespace fastfs::service
