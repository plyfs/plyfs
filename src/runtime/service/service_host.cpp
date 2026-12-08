#include "service_host.h"
#include "service_pipe_security.h"
#include "runtime/manifest/plugin_manifest.h"
#include "machine_shared_grant.h"
#include "persistent_mount_worker_plan.h"
#include "persistent_mount_operation_terminal.h"
#include "runtime/resources/shared_content_store/machine_store_root.h"
#include "runtime/resources/shared_content_store/shared_content_store.h"
#include "runtime/worker/worker_session.h"
#include "runtime/security/mount_policy.h"
#include "bound_mount_operation_codec.h"
#include "bound_mount_worker_plan_builder.h"
#include "runtime/worker/bound_mount_plan_codec.h"

#include <windows.h>
#include <shlobj.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cwchar>
#include <cstring>
#include <map>
#include <limits>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace fastfs::service {
namespace {

std::wstring g_test_program_data_root;

bool is_isolated_test_pipe_name(const std::wstring &name) noexcept
{
    constexpr wchar_t prefix[] = FASTFS_SERVICE_TEST_PIPE_PREFIX;
    constexpr size_t prefix_length = sizeof(prefix) / sizeof(prefix[0]) - 1;
    return name.size() > prefix_length &&
           name.size() <= prefix_length + 96 &&
           name.compare(0, prefix_length, prefix) == 0;
}

std::wstring known_program_data_path()
{
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    if (!g_test_program_data_root.empty()) return g_test_program_data_root;
#else
    PWSTR known_path = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DEFAULT,
                                     nullptr, &known_path)) &&
        known_path != nullptr) {
        std::wstring result(known_path);
        CoTaskMemFree(known_path);
        return result;
    }
    if (known_path != nullptr) CoTaskMemFree(known_path);
#endif
    return {};
}

std::wstring program_data_path()
{
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    if (!g_test_program_data_root.empty()) return g_test_program_data_root;
    /* 子进程隔离测试仍可用自己的环境覆盖；产品 Service 不信任环境变量。 */
    wchar_t buffer[MAX_PATH] = {};
    const DWORD length = GetEnvironmentVariableW(
        L"ProgramData", buffer, MAX_PATH);
    if (length != 0 && length < MAX_PATH) return buffer;
#endif
    return known_program_data_path();
}

bool ascii_pipe_name_to_wide(const std::string &name,
                             std::wstring *wide) noexcept
{
    if (wide == nullptr || name.empty()) return false;
    wide->clear();
    try {
        wide->reserve(name.size());
        for (unsigned char value : name) {
            if (value < 0x20 || value > 0x7e) {
                wide->clear();
                return false;
            }
            wide->push_back(static_cast<wchar_t>(value));
        }
    } catch (...) {
        wide->clear();
        return false;
    }
    return true;
}

bool wide_pipe_name_to_ascii(const std::wstring &name,
                             std::string *ascii) noexcept
{
    if (ascii == nullptr || name.empty()) return false;
    ascii->clear();
    try {
        ascii->reserve(name.size());
        for (wchar_t value : name) {
            if (value < 0x20 || value > 0x7e) {
                ascii->clear();
                return false;
            }
            ascii->push_back(static_cast<char>(value));
        }
    } catch (...) {
        ascii->clear();
        return false;
    }
    return true;
}

std::wstring runtime_id_text(const fastfs_runtime_id &value)
{
    static constexpr wchar_t hex[] = L"0123456789abcdef";
    std::wstring result;
    result.reserve(sizeof(value.bytes) * 2);
    for (uint8_t byte : value.bytes) {
        result.push_back(hex[byte >> 4]);
        result.push_back(hex[byte & 0x0f]);
    }
    return result;
}

bool same_persistent_mount_definition(
    const PersistentMountDefinition &left,
    const PersistentMountDefinition &right) noexcept
{
    try {
        std::vector<uint8_t> left_bytes;
        std::vector<uint8_t> right_bytes;
        return encode_persistent_mount_definition(left, &left_bytes) &&
               encode_persistent_mount_definition(right, &right_bytes) &&
               left_bytes == right_bytes;
    } catch (...) {
        return false;
    }
}

bool same_committed_operation_identity(
    const PersistentMountOperationRecord &expected,
    const PersistentMountOperationRecord &actual,
    PersistentMountOperationPhase phase) noexcept
{
    return expected.phase == phase && actual.phase == phase &&
           expected.record_revision == actual.record_revision &&
           expected.expected_catalog_revision ==
               actual.expected_catalog_revision &&
           expected.committed_catalog_revision ==
               actual.committed_catalog_revision &&
           expected.worker_pid == actual.worker_pid &&
           expected.worker_creation_time == actual.worker_creation_time &&
           expected.launch_protocol == actual.launch_protocol &&
           expected.worker_control_pipe == actual.worker_control_pipe &&
           expected.intent_digest == actual.intent_digest &&
           expected.subject_sid == actual.subject_sid &&
           fastfs_request_key_equal(&expected.request_key,
                                    &actual.request_key) &&
           fastfs_runtime_id_equal(&expected.worker_id, &actual.worker_id) &&
           fastfs_runtime_id_equal(&expected.shared_grant_id,
                                   &actual.shared_grant_id) &&
           expected.shared_grant_revision == actual.shared_grant_revision &&
           fastfs_runtime_id_equal(&expected.target_definition.mount_id,
                                   &actual.target_definition.mount_id) &&
           same_persistent_mount_definition(expected.target_definition,
                                            actual.target_definition);
}

bool same_ready_operation_identity(
    const PersistentMountOperationRecord &expected,
    const PersistentMountOperationRecord &actual) noexcept
{
    return same_committed_operation_identity(
        expected, actual, PersistentMountOperationPhase::Ready);
}

bool same_catalog_committed_operation_identity(
    const PersistentMountOperationRecord &expected,
    const PersistentMountOperationRecord &actual) noexcept
{
    return same_committed_operation_identity(
        expected, actual, PersistentMountOperationPhase::CatalogCommitted);
}

bool same_worker_identified_operation_identity(
    const PersistentMountOperationRecord &expected,
    const PersistentMountOperationRecord &actual) noexcept
{
    const bool expected_commit_state =
        expected.committed_catalog_revision == 0 ||
        expected.committed_catalog_revision ==
            expected.target_definition.revision;
    const bool actual_commit_state =
        actual.committed_catalog_revision == 0 ||
        actual.committed_catalog_revision ==
            actual.target_definition.revision;
    return same_committed_operation_identity(
               expected, actual,
               PersistentMountOperationPhase::WorkerIdentified) &&
           expected.service_epoch == actual.service_epoch &&
           expected_commit_state && actual_commit_state;
}

bool same_worker_start_armed_operation_identity(
    const PersistentMountOperationRecord &expected,
    const PersistentMountOperationRecord &actual) noexcept
{
    return same_committed_operation_identity(
               expected, actual,
               PersistentMountOperationPhase::WorkerStartArmed) &&
           expected.service_epoch == actual.service_epoch &&
           expected.committed_catalog_revision == 0 &&
           actual.committed_catalog_revision == 0 &&
           expected.launch_protocol ==
               PersistentMountLaunchProtocol::JobPinnedGateV1 &&
           actual.launch_protocol ==
               PersistentMountLaunchProtocol::JobPinnedGateV1;
}

bool owner_pin_peer_identity(
    const PeerIdentity &peer,
    fastfs::shared_content_store::OwnerPinPeerIdentity *out) noexcept
{
    if (out == nullptr) return false;
    try {
        fastfs::shared_content_store::OwnerPinPeerIdentity stored;
        stored.user_sid = peer.user_sid;
        stored.logon_sid = peer.logon_sid;
        stored.logon_session_high = peer.logon_session.HighPart;
        stored.logon_session_low = peer.logon_session.LowPart;
        stored.session_id = peer.session_id;
        stored.integrity_rid = peer.integrity_rid;
        stored.process_id = peer.process_id;
        stored.process_creation_time = peer.process_creation_time;
        stored.image_path = peer.image_path;
        *out = std::move(stored);
        return true;
    } catch (...) {
        *out = fastfs::shared_content_store::OwnerPinPeerIdentity{};
        return false;
    }
}

} // namespace

/*
 * Host-owned adapter for the durable Removing state machine.  This is kept in
 * the ServiceHost translation unit deliberately: it is the only component
 * allowed to combine the supervisor's original Process HANDLE, the current
 * Service registration lease and the ServicePipeServer's internal revocation
 * bridges.  No wire request reaches this object yet; the future production
 * route must schedule it outside ServicePipeServer::dispatch_mutex_.
 */
class ServiceHost::PersistentMountRemovalRuntimeAdapter final
    : public PersistentMountRemovalRuntime {
public:
    PersistentMountRemovalRuntimeAdapter(
        ServiceLifecycle &lifecycle,
        ServiceOwnedWorkerTable &workers,
        ServicePipeServer &pipe) noexcept
        : lifecycle_(lifecycle), workers_(workers), pipe_(pipe) {}

    bool cancellation_requested() const noexcept override
    {
        try {
            const LifecycleState state = lifecycle_.state();
            if (state != LifecycleState::Running) return true;
            const HANDLE stop_event = lifecycle_.stop_event();
            return stop_event == nullptr ||
                WaitForSingleObject(stop_event, 0) != WAIT_TIMEOUT;
        } catch (...) {
            return true;
        }
    }

    bool observe_worker(
        const PersistentMountOperationRecord &operation,
        uint64_t current_service_epoch,
        PersistentMountRemovalWorkerSnapshot *out) noexcept override
    {
        if (out == nullptr) return false;
        *out = PersistentMountRemovalWorkerSnapshot{};
        out->worker_id = operation.worker_id;
        out->worker_pid = operation.worker_pid;
        out->worker_creation_time = operation.worker_creation_time;
        if (current_service_epoch == 0 || operation.worker_pid == 0 ||
            operation.worker_creation_time == 0) {
            return false;
        }

        SecurityId stable_id{};
        if (!security_id_from_runtime_id(operation.worker_id, &stable_id))
            return false;

        try {
            ServiceOwnedWorkerTable::Lease worker;
            if (!workers_.acquire(stable_id, &worker) || !worker) {
                /* NotTracked is intentionally not treated as process death. */
                out->worker = PersistentMountOperationWorkerObservation::Unknown;
                return true;
            }

            const ServiceOwnedWorkerProcessObservation observation =
                worker->observe_process(
                    operation.worker_pid, operation.worker_creation_time);
            switch (observation) {
            case ServiceOwnedWorkerProcessObservation::ExactAlive:
                out->worker = PersistentMountOperationWorkerObservation::ExactAlive;
                break;
            case ServiceOwnedWorkerProcessObservation::ExactDead:
                out->worker = PersistentMountOperationWorkerObservation::ExactDead;
                break;
            case ServiceOwnedWorkerProcessObservation::IdentityMismatch:
                out->worker = PersistentMountOperationWorkerObservation::IdentityMismatch;
                break;
            case ServiceOwnedWorkerProcessObservation::NotTracked:
            case ServiceOwnedWorkerProcessObservation::Unknown:
            default:
                out->worker = PersistentMountOperationWorkerObservation::Unknown;
                break;
            }

            out->worker_control_ready =
                worker->control_ready_for_epoch(current_service_epoch);

            RegistrationLease registration;
            bool registration_cleared = false;
            bool have_registration = load_registration(
                stable_id, &registration, &registration_cleared);

            /* copy_ready_registration_lease() must happen while the original
             * Worker is alive.  STOP clears the in-memory READY/token fields,
             * so reconstructing a lease from PID or journal data is forbidden. */
            if (out->worker == PersistentMountOperationWorkerObservation::ExactAlive &&
                !have_registration && !registration_cleared) {
                RegistrationLease captured;
                if (worker->copy_ready_registration_lease(&captured) &&
                    captured.is_valid() &&
                    captured.role == RegistrationRole::Worker &&
                    captured.service_epoch == current_service_epoch) {
                    if (remember_registration(stable_id, captured)) {
                        registration = std::move(captured);
                        registration_cleared = false;
                        have_registration = true;
                    }
                }
            }

            if (have_registration) {
                out->registration_epoch = registration.service_epoch;
                out->registration_cleared = registration_cleared;
                out->registration_matches =
                    !registration_cleared &&
                    pipe_.is_service_owned_worker_registration_active(
                        registration);
            } else if (out->worker == PersistentMountOperationWorkerObservation::ExactDead &&
                       pipe_.service_owned_worker_absent_in_current_epoch(
                           operation.worker_id, current_service_epoch)) {
                // 首启可能从未收到 READY lease；仅正向 registry 缺席可补足 claim 读回。
                out->registration_epoch = current_service_epoch;
                out->registration_cleared = true;
            }
            return true;
        } catch (...) {
            *out = PersistentMountRemovalWorkerSnapshot{};
            out->worker_id = operation.worker_id;
            out->worker_pid = operation.worker_pid;
            out->worker_creation_time = operation.worker_creation_time;
            return false;
        }
    }

    bool request_graceful_stop_and_wait(
        const PersistentMountOperationRecord &operation,
        uint64_t current_service_epoch) noexcept override
    {
        if (current_service_epoch == 0 || cancellation_requested()) return false;
        SecurityId stable_id{};
        if (!security_id_from_runtime_id(operation.worker_id, &stable_id))
            return false;
        try {
            ServiceOwnedWorkerTable::Lease worker;
            if (!workers_.acquire(stable_id, &worker) || !worker) return false;

            RegistrationLease registration;
            /* This is intentionally before request_stop_and_wait(). */
            if (!worker->copy_ready_registration_lease(&registration) ||
                !registration.is_valid() ||
                registration.role != RegistrationRole::Worker ||
                registration.service_epoch != current_service_epoch ||
                !pipe_.is_service_owned_worker_registration_active(
                    registration) ||
                !remember_registration(stable_id, registration)) {
                return false;
            }

            DWORD stop_error = ERROR_SUCCESS;
            return worker->request_stop_and_wait(
                operation.target_definition.mount_id, operation.worker_id,
                current_service_epoch, lifecycle_.stop_event(),
                k_stop_timeout_ms, &stop_error);
        } catch (...) {
            return false;
        }
    }

    bool revoke_shared_grant_or_confirm_revoking(
        const PersistentMountOperationRecord &operation,
        uint64_t current_service_epoch) noexcept override
    {
        if (current_service_epoch == 0 || cancellation_requested()) return false;
        try {
            return pipe_.revoke_machine_shared_grant_for_removal(
                operation, nullptr);
        } catch (...) {
            return false;
        }
    }

    bool deactivate_participant_or_confirm_inactive(
        const PersistentMountOperationRecord &operation,
        uint64_t current_service_epoch) noexcept override
    {
        if (current_service_epoch == 0) return false;
        SecurityId stable_id{};
        if (!security_id_from_runtime_id(operation.worker_id, &stable_id))
            return false;
        try {
            RegistrationLease registration;
            bool registration_cleared = false;
            if (!load_registration(stable_id, &registration,
                                   &registration_cleared)) {
                return false;
            }
            if (registration_cleared) return true;
            if (registration.service_epoch != current_service_epoch) return false;
            return pipe_.deactivate_service_owned_worker_participant(
                registration, nullptr);
        } catch (...) {
            return false;
        }
    }

    bool clear_registration_or_confirm_absent(
        const PersistentMountOperationRecord &operation,
        uint64_t current_service_epoch) noexcept override
    {
        if (current_service_epoch == 0) return false;
        SecurityId stable_id{};
        if (!security_id_from_runtime_id(operation.worker_id, &stable_id))
            return false;
        try {
            RegistrationLease registration;
            bool registration_cleared = false;
            if (!load_registration(stable_id, &registration,
                                   &registration_cleared)) {
                return false;
            }
            if (registration_cleared) return true;
            if (registration.service_epoch != current_service_epoch ||
                !pipe_.clear_service_owned_worker_registration_after_exit(
                    registration, nullptr)) {
                return false;
            }
            return mark_registration_cleared(stable_id);
        } catch (...) {
            return false;
        }
    }

    bool release_owner_and_prove_fence(
        const PersistentMountOperationRecord &operation,
        uint64_t current_service_epoch,
        PersistentMountRemovalOwnerFence *out) noexcept override
    {
        if (out != nullptr) *out = PersistentMountRemovalOwnerFence{};
        if (out == nullptr || current_service_epoch == 0 ||
            operation.record_revision == 0 || operation.worker_pid == 0 ||
            operation.worker_creation_time == 0) {
            return false;
        }

        if (operation.owner_disposition ==
                PersistentMountOwnerDisposition::OwnerPinRequired &&
            operation.target_definition.shared_base_section) {
            /* Shared-base REMOVE is the only path allowed to consume a durable
             * OwnerPin.  The coordinator has already proved STOP, participant
             * deactivation and registration clear; this bridge now rebuilds the
             * exact immutable intent and passes the original Service HANDLE to
             * the narrow Store helper.  No PID lookup or caller-supplied path is
             * accepted here. */
            fastfs::worker::MountWorkerPlan plan;
            fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
            std::string plan_error;
            if (!build_persistent_mount_worker_plan(
                    operation, &plan, &plan_status, &plan_error) ||
                !plan.shared_base_section ||
                !fastfs_runtime_id_equal(&plan.worker_id, &operation.worker_id) ||
                !fastfs_runtime_id_equal(&plan.shared_view_id,
                                         &operation.target_definition.shared_view_id) ||
                !fastfs_runtime_id_equal(&plan.shared_generation_id,
                                         &operation.target_definition.shared_generation_id) ||
                fastfs_runtime_id_is_zero(&plan.shared_pin_request_id) ||
                fastfs_runtime_id_is_zero(&plan.shared_unpin_request_id) ||
                plan.shared_object_descriptor.empty()) {
                return false;
            }

            fastfs::shared_content_store::ObjectDescriptor descriptor;
            if (!fastfs::shared_content_store::decode_object_descriptor(
                    plan.shared_object_descriptor.data(),
                    plan.shared_object_descriptor.size(), &descriptor,
                    &plan_error) ||
                !descriptor.valid(&plan_error) ||
                descriptor.object_domain !=
                    fastfs::shared_content_store::ObjectDomain::RawFile ||
                !fastfs_runtime_id_equal(&descriptor.cache_domain_id,
                                         &plan.shared_cache_domain_id)) {
                return false;
            }

            SecurityId stable_id{};
            if (!security_id_from_runtime_id(operation.worker_id, &stable_id))
                return false;
            RegistrationLease registration;
            bool registration_cleared = false;
            if (!load_registration(stable_id, &registration,
                                   &registration_cleared) ||
                !registration.is_valid() || registration.role !=
                    RegistrationRole::Worker || !registration_cleared ||
                registration.service_epoch != current_service_epoch ||
                registration.peer.process_id != operation.worker_pid ||
                registration.peer.process_creation_time !=
                    operation.worker_creation_time) {
                return false;
            }

            fastfs::shared_content_store::OwnerPinIntent intent;
            intent.client_id = operation.worker_id;
            intent.view_id = plan.shared_view_id;
            intent.pin_request_id = plan.shared_pin_request_id;
            intent.unpin_request_id = plan.shared_unpin_request_id;
            intent.holder_id = plan.mount_id;
            intent.generation_id = plan.shared_generation_id;
            intent.descriptor = descriptor;
            if (!owner_pin_peer_identity(registration.peer,
                                         &intent.worker_identity) ||
                !intent.valid()) return false;

            ServiceOwnedWorkerTable::Lease worker;
            if (!workers_.acquire(stable_id, &worker) || !worker ||
                worker->observe_process(
                    operation.worker_pid, operation.worker_creation_time) !=
                    ServiceOwnedWorkerProcessObservation::ExactDead) {
                return false;
            }

            fastfs::shared_content_store::OwnerPinReleaseProofState proof_state =
                fastfs::shared_content_store::OwnerPinReleaseProofState::Unproven;
            fastfs::shared_content_store::OwnerPinRecord record;
            std::string release_error;
            if (!pipe_.release_machine_store_owner_pin_after_verified_worker_exit(
                    worker->process_handle(), intent, &proof_state, &record,
                    &release_error) ||
                proof_state !=
                    fastfs::shared_content_store::OwnerPinReleaseProofState::Released ||
                record.phase != fastfs::shared_content_store::OwnerPinPhase::Released ||
                !record.proof.valid() || record.proof.fencing_revision == 0 ||
                !fastfs_runtime_id_equal(&record.intent.view_id,
                                         &intent.view_id) ||
                !fastfs_runtime_id_equal(&record.intent.generation_id,
                                         &intent.generation_id) ||
                !record.intent.worker_identity.matches(intent.worker_identity)) {
                return false;
            }

            out->fenced = true;
            out->worker_id = operation.worker_id;
            out->worker_pid = operation.worker_pid;
            out->worker_creation_time = operation.worker_creation_time;
            out->service_epoch = current_service_epoch;
            out->proof_revision = record.proof.fencing_revision;
            return true;
        }

        if (operation.owner_disposition !=
                PersistentMountOwnerDisposition::NoOwner ||
            operation.target_definition.shared_base_section) {
            return false;
        }

        /*
         * NoOwner is durable policy, not an inference from a missing journal:
         * ServicePipeServer rejects STORE_PIN_VIEW for this active Worker ID
         * before Store mutation.  Reconstruct the exact supported plan as a
         * second local invariant so a malformed/legacy operation cannot be
         * upgraded by this provider.  Shared-base/Unknown records remain
         * pending until their exact OwnerPinIntent is cross-bound.
         */
        fastfs::worker::MountWorkerPlan plan;
        fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
        std::string plan_error;
        if (!build_persistent_mount_worker_plan(
                operation, &plan, &plan_status, &plan_error) ||
            plan.shared_base_section ||
            !fastfs_runtime_id_is_zero(&plan.shared_cache_domain_id) ||
            !fastfs_runtime_id_is_zero(&plan.shared_view_id) ||
            !fastfs_runtime_id_is_zero(&plan.shared_generation_id) ||
            !fastfs_runtime_id_is_zero(&plan.shared_pin_request_id) ||
            !fastfs_runtime_id_is_zero(&plan.shared_unpin_request_id) ||
            !plan.shared_object_descriptor.empty()) {
            return false;
        }

        out->fenced = true;
        out->worker_id = operation.worker_id;
        out->worker_pid = operation.worker_pid;
        out->worker_creation_time = operation.worker_creation_time;
        out->service_epoch = current_service_epoch;
        /* The Removing record revision is the durable proof revision for this
         * immutable, explicitly NoOwner operation. */
        out->proof_revision = operation.record_revision;
        return true;
    }

    bool remove_shared_grant_or_confirm_absent(
        const PersistentMountOperationRecord &operation,
        uint64_t current_service_epoch) noexcept override
    {
        if (current_service_epoch == 0 || cancellation_requested()) return false;
        try {
            return pipe_.remove_machine_shared_grant_after_owner_fence(
                operation, nullptr);
        } catch (...) {
            return false;
        }
    }

private:
    struct RegistrationState final {
        RegistrationLease registration;
        bool registration_cleared = false;
    };

    bool load_registration(const SecurityId &stable_id,
                           RegistrationLease *registration,
                           bool *registration_cleared) const noexcept
    {
        if (registration == nullptr || registration_cleared == nullptr)
            return false;
        *registration = RegistrationLease{};
        *registration_cleared = false;
        try {
            std::lock_guard<std::mutex> lock(registration_mutex_);
            const auto it = registrations_.find(stable_id);
            if (it == registrations_.end() ||
                !it->second.registration.is_valid()) return false;
            *registration = it->second.registration;
            *registration_cleared = it->second.registration_cleared;
            return true;
        } catch (...) {
            *registration = RegistrationLease{};
            *registration_cleared = false;
            return false;
        }
    }

    bool remember_registration(const SecurityId &stable_id,
                               const RegistrationLease &registration) noexcept
    {
        try {
            std::lock_guard<std::mutex> lock(registration_mutex_);
            RegistrationState &state = registrations_[stable_id];
            if (state.registration_cleared) return false;
            state.registration = registration;
            return state.registration.is_valid();
        } catch (...) {
            return false;
        }
    }

    bool mark_registration_cleared(const SecurityId &stable_id) noexcept
    {
        try {
            std::lock_guard<std::mutex> lock(registration_mutex_);
            const auto it = registrations_.find(stable_id);
            if (it == registrations_.end() ||
                !it->second.registration.is_valid()) return false;
            it->second.registration_cleared = true;
            return true;
        } catch (...) {
            return false;
        }
    }

    static constexpr DWORD k_stop_timeout_ms = 15000;
    ServiceLifecycle &lifecycle_;
    ServiceOwnedWorkerTable &workers_;
    ServicePipeServer &pipe_;
    mutable std::mutex registration_mutex_;
    std::map<SecurityId, RegistrationState> registrations_;
};

namespace {

// 策略告警出口：追加到服务日志，让 warn 事件与服务其它记录同一处可查。
std::wstring &policy_log_path()
{
    static std::wstring path;
    return path;
}

void policy_warning_to_service_log(const std::string &message)
{
    const std::wstring &path = policy_log_path();
    if (path.empty()) return;
    HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    const std::string line = message + "\r\n";
    DWORD written = 0;
    WriteFile(file, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
    CloseHandle(file);
}

}  // namespace

bool configure_test_program_data_root(const std::wstring &root,
                                      std::string *error)
{
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    if (root.size() < 4 || root[1] != L':' ||
        (root[2] != L'\\' && root[2] != L'/')) {
        if (error != nullptr) *error = "test ProgramData root must be absolute";
        return false;
    }
    const DWORD attributes = GetFileAttributesW(root.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        if (error != nullptr) *error = "test ProgramData root must be an existing non-reparse directory";
        return false;
    }
    g_test_program_data_root = root;
    if (error != nullptr) error->clear();
    return true;
#else
    (void)root;
    if (error != nullptr)
        *error = "test ProgramData override is disabled in the production Service build";
    return false;
#endif
}

#if defined(FASTFS_TEST_STORE_PATH_HOOK)
ServiceHost::ServiceHost(const std::wstring &pipe_name,
                         fastfs_runtime_capabilities_t capabilities)
    : pipe_server_(lifecycle_, pipe_name, capabilities),
#else
ServiceHost::ServiceHost(const std::wstring &pipe_name)
    : pipe_server_(lifecycle_, pipe_name),
#endif
      fixed_service_pipe_(pipe_name.empty() ||
                          pipe_name == FASTFS_SERVICE_PIPE_NAME),
      isolated_test_pipe_(is_isolated_test_pipe_name(pipe_name)),
      authority_registry_(pipe_server_.service_epoch()),
      log_path_(default_log_path()),
      authority_recovery_directory_(default_authority_recovery_directory()),
      resource_ledger_path_(default_resource_ledger_path()),
      store_ledger_path_(default_store_ledger_path()),
      store_domain_ledger_path_(default_store_domain_ledger_path()),
      resource_configuration_path_(default_resource_configuration_path()),
      persistent_mount_catalog_directory_(
          default_persistent_mount_catalog_directory())
{
    pipe_server_.bind_generation_authority(
        &authority_registry_, authority_recovery_directory_);
    pipe_server_.bind_persistent_mount_operation_host(this);
}

ServiceHost::~ServiceHost()
{
    stop();
    if (test_worker_exit_event_ != nullptr) {
        CloseHandle(test_worker_exit_event_);
        test_worker_exit_event_ = nullptr;
    }
}

PersistentMountOperationAdmissionResult
ServiceHost::submit_persistent_mount_operation(
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid,
    const PersistentMountDefinition &definition,
    uint64_t expected_catalog_revision,
    const PeerIdentity *temporary_owner,
    HANDLE temporary_owner_process)
{
    PersistentMountOperationAdmissionResult result;
    result.queue_status = FASTFS_STATUS_UNSUPPORTED;

    /*
     * 此入口窄于 journal schema：仅接受 readonly/non-shared 产品切片。
     * 固定 Service 已在启动期和每次 launch 校验可信 Worker bundle；
     * shared-base 仍缺机器 OwnerPin 准入证明，必须在 reserve/accept 前拒绝。
     */
    if (lifecycle_.state() != LifecycleState::Running ||
        !persistent_mount_catalog_ready_ ||
        persistent_mount_operation_journal_ == nullptr ||
        persistent_mount_accepted_dispatcher_ == nullptr ||
        !worker_supervisor_.ready()) {
        return result;
    }
    if (!fastfs_request_key_is_valid(&request_key) ||
        subject_sid.empty() ||
        IsValidSid(const_cast<uint8_t *>(subject_sid.data())) == FALSE ||
        GetLengthSid(const_cast<uint8_t *>(subject_sid.data())) !=
            subject_sid.size() ||
        expected_catalog_revision == std::numeric_limits<uint64_t>::max() ||
        definition.shared_base_section) {
        result.queue_status = FASTFS_STATUS_INVALID_ARGUMENT;
        result.journal_result = PersistentMountOperationJournalResult::Invalid;
        return result;
    }

    std::shared_ptr<TemporaryMountOwner> owner;
    bool added_owner = false;
    std::unique_lock<std::mutex> owner_lock(temporary_owners_mutex_, std::defer_lock);
    try {
        if (definition.lifetime == MountLifetime::Temporary) {
            // Token 身份已在同次 pipe impersonation 中捕获并认证。撤销模拟身份后
            // LocalService 不一定能打开调用方 Token；这里只核对已持有对象的 PID/create-time。
            FILETIME created{}, exited{}, kernel{}, user{};
            ULARGE_INTEGER creation_time{};
            const bool times_ok = temporary_owner_process != nullptr &&
                GetProcessTimes(temporary_owner_process, &created, &exited, &kernel, &user);
            creation_time.LowPart = created.dwLowDateTime;
            creation_time.HighPart = created.dwHighDateTime;
            if (temporary_owner == nullptr || !temporary_owner->is_valid() ||
                temporary_owner->user_sid != subject_sid ||
                !times_ok || GetProcessId(temporary_owner_process) != temporary_owner->process_id ||
                creation_time.QuadPart != temporary_owner->process_creation_time ||
                WaitForSingleObject(temporary_owner_process, 0) != WAIT_TIMEOUT) {
                result.queue_status = FASTFS_STATUS_ACCESS_DENIED;
                result.journal_result = PersistentMountOperationJournalResult::Invalid;
                return result;
            }
            owner_lock.lock();
            for (const auto &existing : temporary_owners_) {
                if (fastfs_request_key_equal(&existing->request_key, &request_key)) {
                    if (!identity_matches_exact_peer(existing->peer, *temporary_owner)) {
                        result.queue_status = FASTFS_STATUS_ACCESS_DENIED;
                        result.journal_result = PersistentMountOperationJournalResult::Conflict;
                        return result; // 临时 owner 不因另一个 Manager 重放而转移。
                    }
                    owner = existing;
                    break;
                }
            }
            if (!owner) {
                if (temporary_owners_.size() >= k_temporary_owner_capacity) {
                    result.queue_status = FASTFS_STATUS_BUSY;
                    result.journal_result = PersistentMountOperationJournalResult::Busy;
                    return result;
                }
                owner = std::make_shared<TemporaryMountOwner>();
                owner->request_key = request_key;
                owner->peer = *temporary_owner;
                if (!DuplicateHandle(GetCurrentProcess(), temporary_owner_process,
                        GetCurrentProcess(), &owner->process,
                        SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0)) {
                    result.queue_status = FASTFS_STATUS_ACCESS_DENIED;
                    result.journal_result = PersistentMountOperationJournalResult::Invalid;
                    return result;
                }
                temporary_owners_.push_back(owner); // 在 durable Accepted 之前预留跟踪容量。
                added_owner = true;
            }
        }
        auto *dispatcher = persistent_mount_accepted_dispatcher_.get();
        const auto completion = [this](
            const PersistentMountAcceptedDispatchResult &done) {
            if (done.operation.phase != PersistentMountOperationPhase::Ready) {
                append_log("operation-key SUBMIT dispatch retained durable recovery phase");
                return;
            }
            std::vector<PersistentMountDefinition> definitions;
            std::string catalog_error;
            if (persistent_mount_catalog_ != nullptr &&
                persistent_mount_catalog_->load_all(&definitions, &catalog_error)) {
                std::lock_guard<std::mutex> lock(
                    persistent_mount_definitions_mutex_);
                persistent_mount_definitions_.swap(definitions);
            } else {
                append_log("catalog refresh after operation-key SUBMIT READY failed");
            }
        };
        const auto task_factory = [this, dispatcher, completion](
            const PersistentMountOperationRecord &accepted) {
            return [this, dispatcher, accepted, completion](
                       HANDLE stop_event) noexcept {
                try {
                    if (dispatcher == nullptr) return;
                    const PersistentMountAcceptedDispatchResult done =
                        dispatcher->dispatch_inline(
                            accepted, stop_event,
                            [this](const PersistentMountOperationRecord &armed,
                                   const std::wstring &plan_path,
                                   const std::string &control_pipe,
                                   HANDLE launch_stop_event) {
                                return launch_persistent_accepted_worker(
                                    armed, plan_path, control_pipe,
                                    launch_stop_event);
                            });
                    completion(done);
                } catch (...) {
                    /* Durable Accepted/LaunchArmed remains for recovery. */
                }
            };
        };

        PersistentMountOperationAdmission admission(
            *persistent_mount_operation_journal_,
            pipe_server_.worker_launch_queue());
        result = admission.submit_with_operation(
            pipe_server_.service_epoch(), request_key, subject_sid,
            definition, expected_catalog_revision, task_factory);
    } catch (...) {
        result.queue_status = FASTFS_STATUS_INTERNAL;
        result.journal_result = PersistentMountOperationJournalResult::Io;
    }
    if (added_owner && !result.durable_accepted) {
        // 回执异常不等于未写入：只有查明未接受才释放 owner，未知结果保留跟踪。
        PersistentMountOperationRecord persisted;
        const auto found = persistent_mount_operation_journal_->lookup(
            request_key, subject_sid, &persisted, nullptr);
        if (found == PersistentMountOperationJournalResult::NotFound ||
            (found == PersistentMountOperationJournalResult::Found &&
             (persisted.target_definition.lifetime != MountLifetime::Temporary ||
              persisted.phase == PersistentMountOperationPhase::Cancelled ||
              persisted.phase == PersistentMountOperationPhase::Removed))) {
            temporary_owners_.erase(std::remove(temporary_owners_.begin(),
                temporary_owners_.end(), owner), temporary_owners_.end());
        }
    }
    return result;
}

ServiceHost::TemporaryMountOwner::~TemporaryMountOwner()
{
    if (process != nullptr) CloseHandle(process);
}

void ServiceHost::release_terminal_temporary_mount_owner(
    const fastfs_request_key &request_key, const std::vector<uint8_t> &subject_sid)
{
    if (!persistent_mount_operation_journal_) return;
    PersistentMountOperationRecord operation;
    if (persistent_mount_operation_journal_->lookup(request_key, subject_sid, &operation,
            nullptr) != PersistentMountOperationJournalResult::Found ||
        operation.target_definition.lifetime != MountLifetime::Temporary ||
        (operation.phase != PersistentMountOperationPhase::Cancelled &&
         operation.phase != PersistentMountOperationPhase::Removed)) return;
    std::lock_guard<std::mutex> lock(temporary_owners_mutex_);
    temporary_owners_.erase(std::remove_if(temporary_owners_.begin(), temporary_owners_.end(),
        [&](const auto &owner) { return fastfs_request_key_equal(&owner->request_key, &request_key) &&
            owner->peer.user_sid == subject_sid; }), temporary_owners_.end());
}

void ServiceHost::monitor_temporary_mount_owners() noexcept
{
    // 不依赖 pipe 断线或 lease 超时；只有原始进程对象 signaled 才驱动清理。
    while (WaitForSingleObject(lifecycle_.stop_event(), 500) == WAIT_TIMEOUT) {
        try {
            std::vector<std::shared_ptr<TemporaryMountOwner>> snapshot;
            {
                std::lock_guard<std::mutex> lock(temporary_owners_mutex_);
                snapshot = temporary_owners_;
            }
            for (const auto &owner : snapshot) {
                if (WaitForSingleObject(lifecycle_.stop_event(), 0) != WAIT_TIMEOUT) return;
                // 存活 owner 只做原始 HANDLE 的非阻塞观察，不轮询磁盘 journal。
                if (WaitForSingleObject(owner->process, 0) != WAIT_OBJECT_0) continue;
                PersistentMountOperationRecord operation;
                if (persistent_mount_operation_journal_->lookup(owner->request_key,
                        owner->peer.user_sid, &operation, nullptr) !=
                        PersistentMountOperationJournalResult::Found) continue;
                if (operation.target_definition.lifetime != MountLifetime::Temporary) continue;
                if (operation.phase == PersistentMountOperationPhase::Cancelled ||
                    operation.phase == PersistentMountOperationPhase::Removed) {
                    std::lock_guard<std::mutex> lock(temporary_owners_mutex_);
                    temporary_owners_.erase(std::remove(temporary_owners_.begin(),
                        temporary_owners_.end(), owner), temporary_owners_.end());
                    continue;
                }
                if (operation.phase == PersistentMountOperationPhase::Accepted) {
                    PersistentMountOperationRecord cancelled;
                    persistent_mount_operation_journal_->cancel_accepted(
                        pipe_server_.service_epoch(), owner->request_key, owner->peer.user_sid,
                        operation.record_revision, &cancelled, nullptr);
                    continue; // 与 launch CAS 竞争失败时下次按实际阶段处理。
                }
                if (owner->removal_queued.exchange(true)) continue;
                const auto coordinator = persistent_mount_removal_coordinator_.get();
                const fastfs_status_t submitted = pipe_server_.worker_launch_queue().submit(
                    [this, owner, coordinator](HANDLE queue_stop) {
                        try {
                            if (coordinator != nullptr &&
                                WaitForSingleObject(queue_stop, 0) == WAIT_TIMEOUT) {
                                std::string detail;
                                const auto removed = coordinator->remove(
                                    owner->request_key, owner->peer.user_sid, &detail);
                                if (removed.code == PersistentMountRemovalCode::Removed)
                                    append_log("temporary exact-dead Manager owner cleanup completed");
                            }
                        } catch (...) {
                            // 未知结果仍保留 journal；不丢失 owner 跟踪，也不终止 Service 线程。
                        }
                        owner->removal_queued.store(false);
                    }, [owner] { owner->removal_queued.store(false); });
                if (submitted != FASTFS_STATUS_OK) owner->removal_queued.store(false);
            }
            if (pipe_server_.bound_temporary_routes_active()) {
                const auto bound_keys = pipe_server_.list_live_bound_operation_keys();
                for (const auto &key : bound_keys) {
                    if (WaitForSingleObject(lifecycle_.stop_event(), 0) != WAIT_TIMEOUT) return;
                    if (pipe_server_.is_bound_admission_live(key)) continue;
                    bool should_queue = false;
                    {
                        std::lock_guard<std::mutex> lock(bound_workers_mutex_);
                        auto it = bound_workers_.find(key);
                        if (it != bound_workers_.end()) {
                            if (!it->second.stopping) {
                                should_queue = true;
                            }
                        } else if (bound_orphan_cleanups_.insert(key).second) {
                            should_queue = true;
                        }
                    }
                    if (!should_queue) continue;
                    (void)pipe_server_.worker_launch_queue().submit(
                        [this, key](HANDLE queue_stop) {
                            if (queue_stop != nullptr &&
                                WaitForSingleObject(queue_stop, 0) != WAIT_TIMEOUT) {
                                std::lock_guard<std::mutex> lock(bound_workers_mutex_);
                                bound_orphan_cleanups_.erase(key);
                                return;
                            }
                            std::string stop_err;
                            (void)stop_bound_worker(key, 15000, &stop_err);
                            (void)pipe_server_.mark_bound_worker_failed(key, &stop_err);
                            append_log("bound temporary dead-Manager orphan cleanup completed");
                        },
                        [this, key] {
                            std::lock_guard<std::mutex> lock(bound_workers_mutex_);
                            bound_orphan_cleanups_.erase(key);
                        });
                }
            }
        } catch (...) {
            append_log("temporary owner monitor retained records after observation failure");
        }
    }
}

bool ServiceHost::persistent_mount_operation_ready_proven(
    const PersistentMountOperationRecord &operation,
    std::string *error) const
{
    if (error != nullptr) error->clear();
    const uint64_t current_epoch = pipe_server_.service_epoch();
    if (operation.phase != PersistentMountOperationPhase::Ready ||
        current_epoch == 0 ||
        operation.service_epoch != current_epoch ||
        operation.worker_pid == 0 ||
        operation.worker_creation_time == 0 ||
        !worker_supervisor_.ready()) {
        if (error != nullptr) *error = "current Worker READY proof prerequisites are missing";
        return false;
    }

    fastfs_worker_id stable_worker_id{};
    SecurityId stable_id{};
    if (!persistent_mount_worker_id(operation.target_definition.mount_id,
                                     &stable_worker_id) ||
        !fastfs_runtime_id_equal(&operation.worker_id, &stable_worker_id) ||
        !security_id_from_runtime_id(stable_worker_id, &stable_id)) {
        if (error != nullptr) *error = "durable Worker identity does not match stable mount ID";
        return false;
    }

    ServiceOwnedWorkerTable::Lease worker;
    if (!service_owned_workers_.acquire(stable_id, &worker) || !worker ||
        worker->process_id() != operation.worker_pid ||
        worker->process_creation_time() != operation.worker_creation_time ||
        worker->observe_process(operation.worker_pid,
                                operation.worker_creation_time) !=
            ServiceOwnedWorkerProcessObservation::ExactAlive ||
        !worker->control_ready_for_epoch(current_epoch)) {
        if (error != nullptr) *error = "exact current Worker HANDLE/READY proof is missing";
        return false;
    }

    RegistrationLease registration;
    if (!worker->copy_ready_registration_lease(&registration) ||
        registration.role != RegistrationRole::Worker ||
        registration.service_epoch != current_epoch ||
        !security_id_equal(registration.stable_id, stable_id) ||
        !identity_matches_exact_peer(registration.peer, worker->identity()) ||
        !pipe_server_.is_service_owned_worker_registration_active(registration)) {
        if (error != nullptr) *error = "current Worker registration proof is missing";
        return false;
    }
    return true;
}

bool ServiceHost::project_persistent_mount_operation_terminal(
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid,
    fastfs_service_persistent_mount_operation_terminal_reply *reply,
    std::string *error) const
{
    if (reply != nullptr)
        fastfs_service_persistent_mount_operation_terminal_reply_init(reply);
    if (error != nullptr) error->clear();
    if (reply == nullptr || persistent_mount_operation_journal_ == nullptr) {
        if (reply != nullptr) reply->status = FASTFS_STATUS_UNSUPPORTED;
        if (error != nullptr)
            *error = "persistent operation terminal projection is unavailable";
        return false;
    }
    if (!fastfs_request_key_is_valid(&request_key) || subject_sid.empty()) {
        if (reply != nullptr) reply->status = FASTFS_STATUS_INVALID_ARGUMENT;
        if (error != nullptr)
            *error = "invalid persistent operation terminal input";
        return false;
    }
    PersistentMountOperationRecord operation{};
    std::string journal_error;
    const auto result = persistent_mount_operation_journal_->lookup(
        request_key, subject_sid, &operation, &journal_error);
    if (result == PersistentMountOperationJournalResult::NotFound) {
        if (reply != nullptr) reply->status = FASTFS_STATUS_NOT_FOUND;
        if (error != nullptr) *error = journal_error;
        return false;
    }
    if (result != PersistentMountOperationJournalResult::Found) {
        if (reply != nullptr) {
            reply->status = result == PersistentMountOperationJournalResult::Invalid
                ? FASTFS_STATUS_INVALID_ARGUMENT
                : FASTFS_STATUS_IO;
        }
        if (error != nullptr) *error = journal_error;
        return false;
    }
    const uint64_t epoch = pipe_server_.service_epoch();
    bool ready_proven = false;
    if (operation.phase == PersistentMountOperationPhase::Ready) {
        std::string ready_error;
        ready_proven = persistent_mount_operation_ready_proven(operation,
                                                                 &ready_error);
    }
    const bool expired = temporary_mount_operation_expired(operation);
    PersistentMountRemovalWorkerSnapshot snapshot{};
    bool worker_observed = false;
    if (persistent_mount_removal_runtime_) {
        worker_observed = persistent_mount_removal_runtime_->observe_worker(
            operation, epoch, &snapshot);
    }
    PersistentMountOperationTerminalProjection projection{};
    if (!fastfs::service::project_persistent_mount_operation_terminal(
            operation, ready_proven, expired, snapshot, worker_observed, epoch,
            &projection)) {
        if (reply != nullptr) reply->status = FASTFS_STATUS_INTERNAL;
        if (error != nullptr)
            *error = "persistent operation terminal projection failed";
        return false;
    }
    if (reply != nullptr) {
        reply->status = FASTFS_STATUS_OK;
        reply->terminal_state = projection.terminal_state;
        reply->operation_phase = projection.operation_phase;
        reply->worker_observation = projection.worker_observation;
        reply->owner_disposition = projection.owner_disposition;
        reply->owner_released = projection.owner_released ? 1u : 0u;
        reply->claim_released = projection.claim_released ? 1u : 0u;
        reply->record_service_epoch = projection.record_service_epoch;
        reply->current_service_epoch = projection.current_service_epoch;
        reply->registration_epoch = projection.registration_epoch;
        reply->owner_fence_service_epoch = projection.owner_fence_service_epoch;
        reply->record_revision = projection.record_revision;
    }
    return true;
}

PersistentMountOperationJournalResult
ServiceHost::query_persistent_mount_operation_status(
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid,
    PersistentMountOperationRecord *out,
    bool *ready_proven,
    std::string *error) const
{
    if (out != nullptr) *out = PersistentMountOperationRecord{};
    if (ready_proven != nullptr) *ready_proven = false;
    if (error != nullptr) error->clear();
    if (out == nullptr || ready_proven == nullptr ||
        !fastfs_request_key_is_valid(&request_key) ||
        subject_sid.empty() ||
        IsValidSid(const_cast<uint8_t *>(subject_sid.data())) == FALSE ||
        GetLengthSid(const_cast<uint8_t *>(subject_sid.data())) !=
            subject_sid.size()) {
        if (error != nullptr) *error = "invalid persistent operation STATUS input";
        return PersistentMountOperationJournalResult::Invalid;
    }
    if (persistent_mount_operation_journal_ == nullptr) {
        if (error != nullptr) *error = "persistent operation journal is unavailable";
        return PersistentMountOperationJournalResult::Io;
    }
    const PersistentMountOperationJournalResult result =
        persistent_mount_operation_journal_->lookup(
            request_key, subject_sid, out, error);
    if (result == PersistentMountOperationJournalResult::Found &&
        out->phase == PersistentMountOperationPhase::Ready) {
        *ready_proven = persistent_mount_operation_ready_proven(*out, error);
    }
    return result;
}

bool ServiceHost::temporary_mount_operation_expired(
    const PersistentMountOperationRecord &operation) const
{
    if (operation.target_definition.lifetime != MountLifetime::Temporary ||
        operation.phase == PersistentMountOperationPhase::Cancelled ||
        operation.phase == PersistentMountOperationPhase::Removing ||
        operation.phase == PersistentMountOperationPhase::Removed) return false;
    if (operation.phase == PersistentMountOperationPhase::Accepted)
        return operation.service_epoch != pipe_server_.service_epoch();
    if (operation.worker_pid == 0 || operation.worker_creation_time == 0) {
        std::wstring control;
        return operation.service_epoch != pipe_server_.service_epoch() &&
            operation.launch_protocol == PersistentMountLaunchProtocol::TemporaryJobScopedV1 &&
            ascii_pipe_name_to_wide(operation.worker_control_pipe, &control) &&
            worker_supervisor_.prove_temporary_launch_quiescent(
                control, operation.launcher_pid, operation.launcher_creation_time);
    }
    std::wstring control;
    return ascii_pipe_name_to_wide(operation.worker_control_pipe, &control) &&
        worker_supervisor_.prove_exact_worker_death(
            control, operation.worker_pid, operation.worker_creation_time, nullptr);
}

bool ServiceHost::configure_test_machine_store_parent(
    const std::wstring &parent, std::string *error)
{
    return pipe_server_.configure_test_machine_store_parent(parent, error);
}

bool ServiceHost::configure_test_temporary_launch_barrier(
    const std::wstring &ready_event, const std::wstring &release_event,
    std::string *error)
{
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    if (lifecycle_.state() != LifecycleState::Created || fixed_service_pipe_ ||
        !isolated_test_pipe_ || test_catalog_broker_sid_.empty() ||
        ready_event.empty() || release_event.empty() || ready_event.size() > 240 ||
        release_event.size() > 240 || ready_event.find(L'\0') != std::wstring::npos ||
        release_event.find(L'\0') != std::wstring::npos) return false;
    test_temporary_launch_ready_event_ = ready_event;
    test_temporary_launch_release_event_ = release_event;
    if (error) error->clear();
    return true;
#else
    (void)ready_event; (void)release_event;
    if (error) *error = "temporary launch barrier is unavailable in production";
    return false;
#endif
}

#if defined(FASTFS_TEST_STORE_PATH_HOOK)
bool ServiceHost::configure_test_formal_machine_store_root(
    std::string *error)
{
    if (lifecycle_.state() != LifecycleState::Created ||
        fixed_service_pipe_ || !isolated_test_pipe_ ||
        test_formal_machine_store_root_enabled_) {
        if (error != nullptr)
            *error = "formal machine-root bootstrap requires a fresh isolated test pipe";
        return false;
    }
    std::vector<uint8_t> broker_sid;
    DWORD sid_error = ERROR_SUCCESS;
    if (!capture_test_scm_service_sid(&broker_sid, &sid_error)) {
        if (error != nullptr)
            *error = "formal machine-root bootstrap requires LocalService with enabled Service SID owner";
        return false;
    }
    test_catalog_broker_sid_ = std::move(broker_sid);
    test_formal_machine_store_root_enabled_ = true;
    if (error != nullptr) error->clear();
    return true;
}
#else
bool ServiceHost::configure_test_formal_machine_store_root(
    std::string *error)
{
    if (error != nullptr)
        *error = "formal machine-root bootstrap is disabled in the production Service build";
    return false;
}
#endif

#if defined(FASTFS_TEST_STORE_PATH_HOOK)
bool ServiceHost::configure_test_formal_catalog_fixture(
    std::string *error)
{
    if (lifecycle_.state() != LifecycleState::Created ||
        !test_formal_machine_store_root_enabled_ ||
        fixed_service_pipe_ || !isolated_test_pipe_) {
        if (error != nullptr)
            *error = "formal catalog fixture requires a fresh formal isolated ServiceHost";
        return false;
    }
    if (test_catalog_broker_sid_.empty()) {
        DWORD sid_error = ERROR_SUCCESS;
        if (!capture_test_scm_service_sid(
                &test_catalog_broker_sid_, &sid_error)) {
            if (error != nullptr)
                *error = "formal catalog fixture requires the LocalService Service SID owner";
            return false;
        }
    }
    if (persistent_mount_catalog_directory_.empty()) {
        if (error != nullptr) *error = "formal catalog fixture root is unavailable";
        return false;
    }
    try {
        PersistentMountCatalog catalog(persistent_mount_catalog_directory_);
        std::string catalog_error;
        if (!catalog.initialize(test_catalog_broker_sid_, &catalog_error)) {
            if (error != nullptr) *error = catalog_error;
            return false;
        }

        PersistentMountDefinition definition;
        definition.mount_id.struct_size =
            static_cast<uint32_t>(sizeof(definition.mount_id));
        definition.mount_id.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        for (size_t index = 0; index != sizeof(definition.mount_id.bytes); ++index)
            definition.mount_id.bytes[index] =
                static_cast<uint8_t>(0xA0u + index);
        definition.revision = 1;
        definition.frontend = FASTFS_FRONTEND_PROJFS;
        definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
        definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
        definition.source = "C:\\Windows";
        const std::wstring fixture_mount_parent =
            program_data_path() + L"\\PlyFS";
        const std::wstring fixture_mount =
            fixture_mount_parent + L"\\formal-catalog-mount";
        /* 最终 mount root 不由 catalog fixture 以继承 ACL 预创建；让正式
         * Service-owned Worker 的 ReadonlyMountRoot 按当前 Service SID 建立
         * 受保护载体，否则已有的未保护目录会在前端边界被拒绝。 */
        if (!ensure_directory(fixture_mount_parent)) {
            if (error != nullptr)
                *error = "formal catalog fixture mount root could not be created";
            return false;
        }
        const int mount_bytes = WideCharToMultiByte(
            CP_UTF8, WC_ERR_INVALID_CHARS, fixture_mount.c_str(), -1,
            nullptr, 0, nullptr, nullptr);
        if (mount_bytes <= 1) {
            if (error != nullptr)
                *error = "formal catalog fixture mount root is not valid UTF-8";
            return false;
        }
        std::string fixture_mount_utf8(static_cast<size_t>(mount_bytes), '\0');
        if (WideCharToMultiByte(
                CP_UTF8, WC_ERR_INVALID_CHARS, fixture_mount.c_str(), -1,
                fixture_mount_utf8.data(), mount_bytes, nullptr, nullptr) <= 0) {
            if (error != nullptr)
                *error = "formal catalog fixture mount root conversion failed";
            return false;
        }
        fixture_mount_utf8.resize(static_cast<size_t>(mount_bytes - 1));
        definition.mount_point = std::move(fixture_mount_utf8);
        definition.maximum_recovery_attempts = 3;

        fastfs_request_key request_key{};
        request_key.struct_size = static_cast<uint32_t>(sizeof(request_key));
        request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        request_key.client_id.struct_size =
            static_cast<uint32_t>(sizeof(request_key.client_id));
        request_key.client_id.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        request_key.request_id.struct_size =
            static_cast<uint32_t>(sizeof(request_key.request_id));
        request_key.request_id.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        for (size_t index = 0; index != sizeof(request_key.client_id.bytes); ++index)
            request_key.client_id.bytes[index] =
                static_cast<uint8_t>(0xB0u + index);
        for (size_t index = 0; index != sizeof(request_key.request_id.bytes); ++index)
            request_key.request_id.bytes[index] =
                static_cast<uint8_t>(0xC0u + index);

        PersistentMountOperationJournal journal(catalog);
        PersistentMountOperationRecord record;
        const PersistentMountOperationJournalResult result = journal.accept(
            1, request_key, test_catalog_broker_sid_, definition, 0,
            &record, &catalog_error);
        if (result != PersistentMountOperationJournalResult::Created &&
            result != PersistentMountOperationJournalResult::Replay) {
            if (error != nullptr) *error = catalog_error;
            return false;
        }
    } catch (...) {
        if (error != nullptr) *error = "formal catalog fixture allocation failed";
        return false;
    }
    if (error != nullptr) error->clear();
    return true;
}
#else
bool ServiceHost::configure_test_formal_catalog_fixture(
    std::string *error)
{
    if (error != nullptr)
        *error = "formal catalog fixture is disabled in the production Service build";
    return false;
}
#endif

bool ServiceHost::configure_test_global_section_handoff(
    std::string *error)
{
    const bool enabled =
        pipe_server_.configure_test_global_section_handoff(error);
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    if (enabled) append_log("SHARE37 Global test section namespace enabled");
#endif
    return enabled;
}

bool ServiceHost::configure_test_service_owned_worker_supervisor(
    std::string *error)
{
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && \
    defined(FASTFS_TEST_SHARE37_SCM_SERVICE)
    if (lifecycle_.state() != LifecycleState::Created ||
        fixed_service_pipe_ || !isolated_test_pipe_) {
        if (error != nullptr)
            *error = "Worker supervisor test admission requires a fresh SHARE-37 test pipe";
        return false;
    }
    test_service_owned_worker_supervisor_enabled_ = true;
    if (error != nullptr) error->clear();
    return true;
#else
    if (error != nullptr)
        *error = "Worker supervisor test admission is compiled only into the isolated SHARE-37 Service";
    return false;
#endif
}

bool ServiceHost::configure_test_persistent_mount_catalog_broker_sid(
    const std::vector<uint8_t> &broker_sid, std::string *error)
{
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    if (lifecycle_.state() != LifecycleState::Created ||
        broker_sid.empty() ||
        IsValidSid(const_cast<uint8_t *>(broker_sid.data())) == FALSE ||
        GetLengthSid(const_cast<uint8_t *>(broker_sid.data())) != broker_sid.size()) {
        if (error != nullptr)
            *error = "invalid test catalog SID or ServiceHost is no longer configurable";
        return false;
    }
    test_catalog_broker_sid_ = broker_sid;
    if (error != nullptr) error->clear();
    return true;
#else
    (void)broker_sid;
    if (error != nullptr)
        *error = "test catalog SID override is disabled in the production Service build";
    return false;
#endif
}

bool ServiceHost::configure_test_skip_persistent_worker_recovery(
    std::string *error)
{
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    if (lifecycle_.state() != LifecycleState::Created ||
        fixed_service_pipe_ || !isolated_test_pipe_ ||
        test_catalog_broker_sid_.empty()) {
        if (error != nullptr)
            *error = "persistent Worker recovery bypass requires a configured isolated test catalog and pipe";
        return false;
    }
    test_skip_persistent_worker_recovery_ = true;
    if (error != nullptr) error->clear();
    return true;
#else
    if (error != nullptr)
        *error = "persistent Worker recovery bypass is disabled in the production Service build";
    return false;
#endif
}

bool ServiceHost::configure_test_persistent_worker_supervisor(
    std::string *error,
    const std::wstring &child_exit_event_name,
    const std::wstring &worker_executable_path,
    const std::wstring &worker_runtime_root,
    const std::wstring &worker_ready_gate_event_name,
    bool gated_launch,
    const std::wstring &worker_release_gate_event_name,
    const std::wstring &worker_post_release_barrier_event_name,
    const std::wstring &worker_post_release_ready_event_name,
    const std::wstring &worker_initial_ready_barrier_event_name,
    const std::wstring &worker_initial_ready_release_event_name,
    bool synthetic_child)
{
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && \
    defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    if (lifecycle_.state() != LifecycleState::Created ||
        fixed_service_pipe_ || !isolated_test_pipe_ ||
        test_catalog_broker_sid_.empty()) {
        if (error != nullptr)
            *error = "persistent Worker supervisor test requires a configured isolated catalog and pipe";
        return false;
    }
    if (child_exit_event_name.size() > 240 ||
        child_exit_event_name.find(L'\0') != std::wstring::npos ||
        worker_executable_path.find(L'\0') != std::wstring::npos ||
        worker_runtime_root.find(L'\0') != std::wstring::npos ||
        worker_ready_gate_event_name.size() > 240 ||
        worker_ready_gate_event_name.find(L'\0') != std::wstring::npos ||
        worker_release_gate_event_name.size() > 240 ||
        worker_release_gate_event_name.find(L'\0') != std::wstring::npos ||
        worker_post_release_barrier_event_name.size() > 240 ||
        worker_post_release_barrier_event_name.find(L'\0') != std::wstring::npos ||
        worker_post_release_ready_event_name.size() > 240 ||
        worker_post_release_ready_event_name.find(L'\0') != std::wstring::npos ||
        worker_initial_ready_barrier_event_name.size() > 240 ||
        worker_initial_ready_barrier_event_name.find(L'\0') != std::wstring::npos ||
        worker_initial_ready_release_event_name.size() > 240 ||
        worker_initial_ready_release_event_name.find(L'\0') != std::wstring::npos ||
        (!worker_executable_path.empty() && child_exit_event_name.size() != 0 &&
         !synthetic_child) ||
        (!worker_executable_path.empty() && worker_runtime_root.empty() &&
         !synthetic_child) ||
        (synthetic_child &&
         (worker_executable_path.empty() || worker_runtime_root.empty() == false ||
          child_exit_event_name.empty())) ||
        (!worker_ready_gate_event_name.empty() &&
         (!worker_executable_path.empty() || child_exit_event_name.empty())) ||
        (!worker_release_gate_event_name.empty() &&
         (!gated_launch || worker_executable_path.empty())) ||
        (!worker_post_release_barrier_event_name.empty() &&
         (!gated_launch || worker_executable_path.empty())) ||
        (!worker_post_release_ready_event_name.empty() &&
         (!gated_launch || worker_executable_path.empty() ||
          worker_post_release_barrier_event_name.empty())) ||
        (worker_initial_ready_barrier_event_name.empty() !=
         worker_initial_ready_release_event_name.empty()) ||
        (!worker_initial_ready_barrier_event_name.empty() &&
         worker_executable_path.empty())) {
        if (error != nullptr)
            *error = "test Worker image/runtime configuration is invalid";
        return false;
    }
    if (synthetic_child) {
        if (test_worker_exit_event_ != nullptr) {
            if (error != nullptr)
                *error = "test Worker exit event is already configured";
            return false;
        }
        SetLastError(ERROR_SUCCESS);
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE,
                                    child_exit_event_name.c_str());
        if (event == nullptr || GetLastError() == ERROR_ALREADY_EXISTS) {
            if (event != nullptr) CloseHandle(event);
            if (error != nullptr)
                *error = "test Worker exit event could not be created uniquely";
            return false;
        }
        test_worker_exit_event_ = event;
    }
    test_worker_child_exit_event_name_ = child_exit_event_name;
    test_worker_executable_path_ = worker_executable_path;
    test_worker_runtime_root_ = worker_runtime_root;
    test_worker_ready_gate_event_name_ = worker_ready_gate_event_name;
    test_worker_release_gate_event_name_ = worker_release_gate_event_name;
    test_worker_post_release_barrier_event_name_ =
        worker_post_release_barrier_event_name;
    test_worker_post_release_ready_event_name_ =
        worker_post_release_ready_event_name;
    test_worker_initial_ready_barrier_event_name_ =
        worker_initial_ready_barrier_event_name;
    test_worker_initial_ready_release_event_name_ =
        worker_initial_ready_release_event_name;
    test_persistent_worker_supervisor_enabled_ = true;
    test_persistent_worker_gated_launch_enabled_ = gated_launch;
    test_persistent_worker_synthetic_child_ = synthetic_child;
    if (error != nullptr) error->clear();
    return true;
#else
    if (error != nullptr)
        *error = "current-user Worker supervisor is compiled only into the isolated persistent-recovery test";
    return false;
#endif
}

bool ServiceHost::configure_test_persistent_worker_stop_on_service_stop(
    std::string *error)
{
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && \
    defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    if (lifecycle_.state() != LifecycleState::Created ||
        !test_persistent_worker_supervisor_enabled_ ||
        test_persistent_worker_synthetic_child_) {
        if (error != nullptr)
            *error = "real persistent Worker shutdown cleanup requires a configured non-synthetic test supervisor";
        return false;
    }
    test_persistent_worker_stop_on_service_stop_ = true;
    if (error != nullptr) error->clear();
    return true;
#else
    if (error != nullptr)
        *error = "test persistent Worker shutdown cleanup is disabled in the production Service build";
    return false;
#endif
}

bool ServiceHost::start()
{
    if (!lifecycle_.start()) {
        fence_authority();
        return false;
    }
    append_log("service host starting");
    // 安装策略告警出口：warn 事件进入服务日志，绝不静默降级。
    policy_log_path() = log_path_;
    fastfs::security::set_policy_warning_sink(&policy_warning_to_service_log);
    if (!authority_registry_.ready() ||
        authority_registry_.service_epoch() != pipe_server_.service_epoch()) {
        lifecycle_.fail(ERROR_INVALID_STATE);
        fence_authority();
        append_log("service authority epoch is unavailable");
        return false;
    }
    if (!recover_persisted_authority()) {
        lifecycle_.fail(ERROR_INVALID_DATA);
        fence_authority();
        append_log("persisted generation authority recovery failed");
        return false;
    }
    if (!initialize_machine_store_root()) {
        lifecycle_.fail(ERROR_INVALID_DATA);
        fence_authority();
        append_log("protected machine Store root initialization failed");
        return false;
    }
    if (fixed_service_pipe_ ||
        test_service_owned_worker_supervisor_enabled_ ||
        test_persistent_worker_supervisor_enabled_) {
        DWORD worker_error = ERROR_SUCCESS;
        bool supervisor_initialized = false;
#if defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
        if (test_persistent_worker_supervisor_enabled_) {
            supervisor_initialized = worker_supervisor_.initialize_for_test(
                test_catalog_broker_sid_, &worker_error);
        } else
#endif
        {
            supervisor_initialized = worker_supervisor_.initialize(&worker_error);
        }
        if (!supervisor_initialized) {
            lifecycle_.fail(worker_error == ERROR_SUCCESS
                ? ERROR_ACCESS_DENIED : worker_error);
            fence_authority();
            append_log("service-owned Worker supervisor identity initialization failed");
            return false;
        }
        if (fixed_service_pipe_) {
            /* 生产 Service 在打开控制 pipe、恢复 catalog 或接受任何
             * operation 之前，必须先把当前 Service image、Worker image、
             * 插件闭包和祖先目录交给正式 verifier。每次实际 launch
             * 仍会再次验证并 pin；这里是启动期 fail-closed gate，避免
             * 一个已被替换的 bundle 先获得机器级控制面。 */
            worker_error = ERROR_SUCCESS;
            if (!worker_supervisor_.validate_worker_bundle(&worker_error)) {
                lifecycle_.fail(worker_error == ERROR_SUCCESS
                    ? ERROR_ACCESS_DENIED : worker_error);
                fence_authority();
                append_log("production Worker bundle launch gate failed");
                return false;
            }
            append_log("production Worker bundle launch gate passed");
        }
#if defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    if (test_persistent_worker_supervisor_enabled_ &&
        !test_worker_executable_path_.empty() &&
        !worker_supervisor_.set_worker_executable_for_test(
            test_worker_executable_path_, &worker_error)) {
        lifecycle_.fail(worker_error == ERROR_SUCCESS
            ? ERROR_INVALID_NAME : worker_error);
        fence_authority();
        append_log("isolated test Worker image could not be configured");
        return false;
    }
#endif
        if (test_service_owned_worker_supervisor_enabled_ ||
            test_persistent_worker_supervisor_enabled_) {
            if (test_service_owned_worker_supervisor_enabled_) {
                worker_error = ERROR_SUCCESS;
                if (!worker_supervisor_.validate_worker_bundle(&worker_error)) {
                    lifecycle_.fail(worker_error == ERROR_SUCCESS
                        ? ERROR_ACCESS_DENIED : worker_error);
                    fence_authority();
                    const std::string failure =
                        "SHARE94 isolated sibling Worker bundle verification failed error=" +
                        std::to_string(worker_error);
                    append_log(failure.c_str());
                    return false;
                }
                append_log("SHARE94 isolated sibling Worker bundle verifier passed; Worker launch remains disabled (no launch requested by this test mode)");
            } else {
                append_log("isolated current-user Worker supervisor enabled; production bundle trust is not exercised by this test core");
            }
        }
    }
    std::string resource_error;
    if (!pipe_server_.load_resource_ledger(
            resource_ledger_path_, &resource_error)) {
        lifecycle_.fail(ERROR_INVALID_DATA);
        fence_authority();
        append_log("resource ledger recovery failed");
        return false;
    }
    resource_ledger_loaded_ = true;
    std::string store_error;
    if (!pipe_server_.load_store_ledger(store_ledger_path_, &store_error)) {
        lifecycle_.fail(ERROR_INVALID_DATA);
        fence_authority();
        append_log("store ledger recovery failed");
        return false;
    }
    store_ledger_loaded_ = true;
    if (!pipe_server_.load_store_domain_ledger(
            store_domain_ledger_path_, &store_error)) {
        lifecycle_.fail(ERROR_INVALID_DATA);
        fence_authority();
        append_log("store domain ledger recovery failed");
        return false;
    }
    store_domain_ledger_loaded_ = true;
    const DWORD store_attributes = GetFileAttributesW(
        store_ledger_path_.c_str());
    const bool store_ledger_present =
        store_attributes != INVALID_FILE_ATTRIBUTES &&
        (store_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
        (store_attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    if (store_ledger_present && !pipe_server_.store_domain_ledger_present()) {
        /* 旧 Store ledger 没有可审计的 owner 映射时不能让首个请求
         * 抢先声明既有 domain；宁可阻止 Service 启动，交由迁移工具
         * 在明确的用户确认下建立 owner ledger。 */
        lifecycle_.fail(ERROR_INVALID_DATA);
        fence_authority();
        append_log("store ledger has no Store domain owner ledger");
        return false;
    }
    bool configuration_present = false;
    resource_error.clear();
    if (!pipe_server_.load_resource_configuration(
            resource_configuration_path_,
            &configuration_present,
            &resource_error)) {
        /* 配置损坏时保持所有 hard limit=0，预算控制面 fail closed；不
         * 让半份配置覆盖已经恢复的账本。 */
        append_log("resource budget configuration invalid; keeping fail-closed limits");
    } else if (!configuration_present) {
        append_log("resource budget configuration is absent; keeping fail-closed limits");
    }
    if (!load_persistent_mount_catalog()) {
        lifecycle_.fail(ERROR_INVALID_DATA);
        fence_authority();
        append_log("persistent mount catalog recovery failed");
        return false;
    }
    if (fixed_service_pipe_ && worker_supervisor_.ready()) {
        ServicePipeServer::BoundTemporaryRoutesConfig routes_cfg;
        routes_cfg.on_bound_submit_accepted = [this](const fastfs_request_key &key) {
            queue_bound_worker_launch(key);
        };
        routes_cfg.on_bound_remove_requested = [this](const fastfs_request_key &key) {
            (void)pipe_server_.worker_launch_queue().submit(
                [this, key](HANDLE stop_ev) {
                    if (stop_ev != nullptr &&
                        WaitForSingleObject(stop_ev, 0) != WAIT_TIMEOUT) {
                        return;
                    }
                    std::string stop_err;
                    (void)stop_bound_worker(key, 15000, &stop_err);
                },
                [] {});
        };
        routes_cfg.on_diag_log = [this](const std::string &msg) {
            append_log(msg.c_str());
        };
        std::string bound_err;
        if (pipe_server_.enable_production_bound_temporary_routes(routes_cfg, &bound_err)) {
            append_log("production bound Temporary routes enabled (v12)");
        } else {
            append_log(("production bound Temporary routes kept closed: " + bound_err).c_str());
        }
    }
    if (!pipe_server_.start()) {
        lifecycle_.fail(pipe_server_.last_platform_error());
        fence_authority();
        append_log("service pipe start failed");
        return false;
    }
    DWORD listener_error = ERROR_SUCCESS;
    if (!pipe_server_.wait_until_listening(10000, &listener_error)) {
        pipe_server_.stop();
        lifecycle_.fail(listener_error == ERROR_SUCCESS
            ? ERROR_BROKEN_PIPE : listener_error);
        fence_authority();
        append_log("service pipe listener did not become ready");
        return false;
    }
    DWORD worker_recovery_error = ERROR_SUCCESS;
    if (!recover_persistent_ready_workers(&worker_recovery_error)) {
        pipe_server_.set_persistent_mount_recovery_ready(false);
        pipe_server_.stop();
        const DWORD failure = worker_recovery_error == ERROR_SUCCESS
            ? ERROR_INVALID_DATA : worker_recovery_error;
        lifecycle_.fail(failure);
        fence_authority();
        append_log("persistent Worker startup recovery failed; operation wire remains fenced");
        return false;
    }
    if (!dispatch_persistent_accepted_workers(&worker_recovery_error)) {
        pipe_server_.set_persistent_mount_recovery_ready(false);
        pipe_server_.stop();
        const DWORD failure = worker_recovery_error == ERROR_SUCCESS
            ? ERROR_INVALID_DATA : worker_recovery_error;
        lifecycle_.fail(failure);
        fence_authority();
        append_log("persistent Accepted Worker dispatch could not be scheduled; operation wire remains fenced");
        return false;
    }
    try {
        temporary_owner_monitor_ = std::thread(&ServiceHost::monitor_temporary_mount_owners, this);
    } catch (...) {
        pipe_server_.set_persistent_mount_recovery_ready(false);
        pipe_server_.stop();
        lifecycle_.fail(ERROR_NOT_ENOUGH_MEMORY);
        fence_authority();
        append_log("temporary owner monitor start failed; operation wire remains fenced");
        return false;
    }
    pipe_server_.set_persistent_mount_recovery_ready(true);
    if (fixed_service_pipe_) {
        start_service_extensions();
    }
    append_log("service host running");
    return true;
}

void ServiceHost::start_service_extensions() noexcept
{
    try {
        const std::wstring plugins_dir = fastfs::runtime::PluginLoader::executable_plugin_directory();
        if (plugins_dir.empty()) return;

        fastfs::manifest::PluginManifest manifest;
        std::string manifest_err;
        if (!fastfs::manifest::load_plugin_manifest(plugins_dir, &manifest, &manifest_err)) {
            return;
        }

        std::vector<std::wstring> ext_dlls;
        for (const auto &entry : manifest.plugins) {
            if (entry.kind != "service-extension") continue;
            if (!fastfs::manifest::is_safe_plugin_filename(entry.plugin_dll)) continue;
            if (!fastfs::manifest::is_license_allowed_for_package(entry.license)) continue;
            ext_dlls.push_back(entry.plugin_dll);
        }
        if (ext_dlls.empty()) return;

        service_ext_loader_ = std::make_unique<fastfs::runtime::PluginLoader>(plugins_dir);
        for (const auto &dll_name : ext_dlls) {
            fastfs::runtime::PluginLoadResult res = fastfs::runtime::PluginLoadResult::Missing;
            std::string load_err;
            if (!service_ext_loader_->load_fixed(dll_name, true, &res, &load_err)) {
                append_log(("service extension rejected: " + load_err).c_str());
                continue;
            }
            if (res == fastfs::runtime::PluginLoadResult::Missing) continue;

            auto abi_fn = reinterpret_cast<FastfsServiceExtAbiVersionFn>(
                service_ext_loader_->loaded_export(dll_name, "fastfs_service_ext_abi_version"));
            auto start_fn = reinterpret_cast<FastfsServiceExtStartFn>(
                service_ext_loader_->loaded_export(dll_name, "fastfs_service_ext_start"));
            auto stop_fn = reinterpret_cast<FastfsServiceExtStopFn>(
                service_ext_loader_->loaded_export(dll_name, "fastfs_service_ext_stop"));
            auto resume_fn = reinterpret_cast<FastfsServiceExtPowerResumeFn>(
                service_ext_loader_->loaded_export(dll_name, "fastfs_service_ext_power_resume"));
            if (!abi_fn || !start_fn || !stop_fn ||
                abi_fn() != FASTFS_SERVICE_EXT_ABI_VERSION) {
                append_log("service extension ABI mismatch; skipped");
                continue;
            }

            FastfsServiceExtHostContext ctx{};
            ctx.abi_version = FASTFS_SERVICE_EXT_ABI_VERSION;
            ctx.is_production_service = fixed_service_pipe_ ? 1u : 0u;
            ctx.plugins_dir = plugins_dir.c_str();
            ctx.log_fn = [](const char *msg, void *ud) {
                if (msg && ud) static_cast<ServiceHost *>(ud)->append_log(msg);
            };
            ctx.log_user_data = this;

            void *handle = nullptr;
            char err_buf[256] = {};
            const int rc = start_fn(&ctx, &handle, err_buf, sizeof(err_buf));
            if (rc != 0 || !handle) {
                append_log(err_buf[0] ? err_buf : "service extension start failed");
                continue;
            }
            LoadedServiceExtension loaded;
            loaded.dll_name = dll_name;
            loaded.handle = handle;
            loaded.stop_fn = stop_fn;
            loaded.power_resume_fn = resume_fn;
            service_extensions_.push_back(std::move(loaded));
            append_log("service extension started");
        }
    } catch (...) {
        append_log("service extension loader threw unexpected exception");
    }
}

void ServiceHost::stop_service_extensions() noexcept
{
    for (auto it = service_extensions_.rbegin(); it != service_extensions_.rend(); ++it) {
        try {
            if (it->stop_fn && it->handle) {
                it->stop_fn(it->handle);
            }
        } catch (...) {
        }
    }
    service_extensions_.clear();
    service_ext_loader_.reset();
}

#if defined(FASTFS_TEST_STORE_PATH_HOOK) && \
    defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
bool ServiceHost::stop_test_persistent_worker(
    const fastfs_mount_id &mount_id,
    DWORD timeout_ms,
    DWORD *error)
{
    if (error != nullptr) *error = ERROR_ACCESS_DENIED;
    if (!isolated_test_pipe_ || fixed_service_pipe_ ||
        !test_persistent_worker_supervisor_enabled_ ||
        lifecycle_.state() != LifecycleState::Running || timeout_ms == 0 ||
        timeout_ms > 30000 || !fastfs_runtime_id_is_valid(&mount_id) ||
        fastfs_runtime_id_is_zero(&mount_id)) {
        if (error != nullptr) *error = ERROR_INVALID_STATE;
        return false;
    }
    fastfs_worker_id worker_id{};
    SecurityId stable_id{};
    if (!persistent_mount_worker_id(mount_id, &worker_id) ||
        !security_id_from_runtime_id(worker_id, &stable_id)) {
        if (error != nullptr) *error = ERROR_INVALID_DATA;
        return false;
    }
    ServiceOwnedWorkerTable::Lease worker;
    if (!service_owned_workers_.acquire(stable_id, &worker) || !worker) {
        if (error != nullptr) *error = ERROR_NOT_FOUND;
        return false;
    }
    PeerIdentity expected_peer;
    try {
        expected_peer = worker->identity();
    } catch (...) {
        if (error != nullptr) *error = ERROR_NOT_ENOUGH_MEMORY;
        return false;
    }
    DWORD stop_error = ERROR_SUCCESS;
    if (!worker->request_stop_and_wait(
            mount_id, worker_id, pipe_server_.service_epoch(),
            lifecycle_.stop_event(), timeout_ms, &stop_error)) {
        if (error != nullptr) *error = stop_error == ERROR_SUCCESS
            ? ERROR_GEN_FAILURE : stop_error;
        return false;
    }
    const DWORD process_id = worker->process_id();
    const uint64_t creation_time = worker->process_creation_time();
    worker = ServiceOwnedWorkerTable::Lease{};
    if (!service_owned_workers_.erase_if_exact_dead(
            stable_id, process_id, creation_time, expected_peer)) {
        if (error != nullptr) *error = ERROR_INVALID_STATE;
        return false;
    }
    if (error != nullptr) *error = ERROR_SUCCESS;
    return true;
}

void ServiceHost::stop_test_persistent_workers_for_service_shutdown() noexcept
{
    if (!test_persistent_worker_stop_on_service_stop_ ||
        persistent_mount_operation_journal_ == nullptr) {
        return;
    }
    test_persistent_worker_stop_on_service_stop_ = false;
    try {
        std::vector<PersistentMountOperationRecord> operations;
        std::string load_error;
        if (!persistent_mount_operation_journal_->load_all(
                &operations, &load_error)) {
            append_log("SHARE138 test Worker shutdown cleanup could not load operation journal");
            return;
        }
        for (const PersistentMountOperationRecord &operation : operations) {
            if (operation.phase != PersistentMountOperationPhase::Ready)
                continue;
            fastfs_worker_id worker_id{};
            SecurityId stable_id{};
            if (!persistent_mount_worker_id(operation.target_definition.mount_id,
                                             &worker_id) ||
                !security_id_from_runtime_id(worker_id, &stable_id)) {
                append_log("SHARE138 test Worker shutdown cleanup skipped invalid stable ID");
                continue;
            }
            ServiceOwnedWorkerTable::Lease worker;
            if (!service_owned_workers_.acquire(stable_id, &worker) || !worker)
                continue;
            PeerIdentity expected_peer;
            try {
                expected_peer = worker->identity();
            } catch (...) {
                append_log("SHARE138 test Worker shutdown cleanup could not copy peer identity");
                continue;
            }
            DWORD stop_error = ERROR_SUCCESS;
            if (!worker->request_stop_and_wait(
                    operation.target_definition.mount_id, worker_id,
                    pipe_server_.service_epoch(), nullptr, 15000,
                    &stop_error)) {
                append_log(("SHARE138 test Worker graceful shutdown failed error=" +
                    std::to_string(static_cast<unsigned long>(stop_error))).c_str());
                continue;
            }
            const DWORD process_id = worker->process_id();
            const uint64_t creation_time = worker->process_creation_time();
            worker = ServiceOwnedWorkerTable::Lease{};
            if (!service_owned_workers_.erase_if_exact_dead(
                    stable_id, process_id, creation_time, expected_peer)) {
                append_log("SHARE138 test Worker shutdown cleanup could not erase exact dead Worker");
            } else {
                append_log("SHARE138 test Worker graceful shutdown complete");
            }
        }
    } catch (...) {
        append_log("SHARE138 test Worker shutdown cleanup raised an exception");
    }
}

#endif

namespace {

bool write_bound_binary_file(const std::wstring &path,
                             const std::vector<uint8_t> &bytes)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    size_t offset = 0;
    bool ok = true;
    while (offset < bytes.size()) {
        const DWORD chunk = static_cast<DWORD>(
            std::min<size_t>(bytes.size() - offset, MAXDWORD));
        DWORD written = 0;
        if (WriteFile(file, bytes.data() + offset, chunk, &written,
                      nullptr) == FALSE ||
            written == 0) {
            ok = false;
            break;
        }
        offset += written;
    }
    CloseHandle(file);
    return ok;
}

} // namespace

void ServiceHost::queue_bound_worker_launch(
    const fastfs_request_key &request_key) noexcept
{
    const fastfs_status_t queued = pipe_server_.worker_launch_queue().submit(
        [this, request_key](HANDLE stop_ev) {
            if (stop_ev != nullptr &&
                WaitForSingleObject(stop_ev, 0) != WAIT_TIMEOUT) {
                std::string ignored;
                (void)pipe_server_.mark_bound_worker_failed(request_key, &ignored);
                return;
            }
            std::string launch_err;
            bool omit_fixture = true;
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && \
    defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE) && \
    defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
            if (test_bound_routes_configured_ &&
                !test_bound_carrier_fixture_root_.empty()) {
                omit_fixture = false;
            }
#endif
            if (!launch_bound_worker_impl(request_key, &launch_err, omit_fixture, 0)) {
                std::string ignored;
                (void)pipe_server_.mark_bound_worker_failed(request_key, &ignored);
                append_log(("bound Worker launch failed: " + launch_err).c_str());
            }
        },
        [this, request_key] {
            std::string ignored;
            (void)pipe_server_.mark_bound_worker_failed(request_key, &ignored);
        });
    if (queued != FASTFS_STATUS_OK) {
        std::string ignored;
        (void)pipe_server_.mark_bound_worker_failed(request_key, &ignored);
    }
}

bool ServiceHost::launch_bound_worker_impl(
    const fastfs_request_key &request_key,
    std::string *error,
    bool omit_fixture_args,
    DWORD override_expected_server_pid)
{
    if (error != nullptr) error->clear();
    const bool production_ready =
        fixed_service_pipe_ && pipe_server_.bound_temporary_routes_active() &&
        worker_supervisor_.ready();
    bool test_ready = false;
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && \
    defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE) && \
    defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    test_ready = test_bound_routes_configured_ &&
                 test_persistent_worker_supervisor_enabled_ &&
                 !test_worker_executable_path_.empty() &&
                 !test_worker_runtime_root_.empty() &&
                 worker_supervisor_.ready();
#endif
    if (lifecycle_.state() != LifecycleState::Running ||
        (!production_ready && !test_ready)) {
        if (error != nullptr) *error = "bound worker launcher is not ready";
        return false;
    }

    BoundMountOperation bound_op;
    if (!pipe_server_.lookup_bound_operation(request_key, &bound_op, error)) {
        return false;
    }
    const bool is_temporary =
        bound_op.operation.target_definition.lifetime == MountLifetime::Temporary;
    if (production_ready && !test_ready && !is_temporary) {
        if (error != nullptr) *error = "production bound launcher supports Temporary only";
        return false;
    }

    BoundMountWorkerPlanBuildResult built;
    fastfs_status_t build_status = FASTFS_STATUS_INTERNAL;
    if (!build_bound_mount_worker_plan(
            bound_op, &built, &build_status, error, {true})) {
        if (error != nullptr && error->empty()) {
            *error = "build_bound_mount_worker_plan failed";
        }
        return false;
    }

    const std::wstring plans_dir = test_worker_runtime_root_.empty()
        ? default_bound_plans_directory()
        : (test_worker_runtime_root_ + L"\\bound-plans");
    if (plans_dir.empty() || !ensure_directory(plans_dir)) {
        if (error != nullptr) *error = "failed to create bound-plans dir";
        return false;
    }
    const std::wstring plan_path =
        plans_dir + L"\\" + runtime_id_text(request_key.request_id) + L".fpln";
    if (!write_bound_binary_file(plan_path, built.canonical_plan_bytes)) {
        if (error != nullptr) *error = "failed to write bound plan file";
        return false;
    }

    SecurityId stable_id{};
    if (!security_id_from_runtime_id(built.plan.inner_plan.worker_id, &stable_id)) {
        (void)DeleteFileW(plan_path.c_str());
        if (error != nullptr) *error = "invalid bound worker id";
        return false;
    }
    ServiceOwnedWorkerTable::AdoptionReservation adoption;
    if (!service_owned_workers_.reserve_adoption(stable_id, &adoption)) {
        (void)DeleteFileW(plan_path.c_str());
        if (error != nullptr) *error = "worker stable ID already tracked or reserved";
        return false;
    }

    std::vector<std::wstring> arguments = {
        L"--plan", plan_path,
        L"--service-pipe", pipe_server_.configured_pipe_name(),
    };
    if (!test_worker_runtime_root_.empty()) {
        arguments.push_back(L"--runtime-root");
        arguments.push_back(test_worker_runtime_root_);
    }
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && \
    defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE) && \
    defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    if (!omit_fixture_args) {
        PeerIdentity self_identity;
        if (!capture_current_process_identity(&self_identity) ||
            self_identity.process_id == 0 ||
            self_identity.process_creation_time == 0) {
            (void)DeleteFileW(plan_path.c_str());
            if (error != nullptr) *error = "failed to capture ServiceHost identity";
            return false;
        }
        const DWORD expected_server_pid = override_expected_server_pid != 0
            ? override_expected_server_pid
            : self_identity.process_id;
        arguments.push_back(L"--bound-carrier-fixture-root");
        arguments.push_back(test_bound_carrier_fixture_root_);
        arguments.push_back(L"--bound-expected-server-pid");
        arguments.push_back(std::to_wstring(expected_server_pid));
        arguments.push_back(L"--bound-expected-server-create-time");
        arguments.push_back(std::to_wstring(self_identity.process_creation_time));
    }
#else
    (void)omit_fixture_args;
    (void)override_expected_server_pid;
#endif
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    if (fixed_service_pipe_ || test_formal_machine_store_root_enabled_) {
        arguments.push_back(L"--service-owned-provider");
    }
#else
    if (fixed_service_pipe_) {
        arguments.push_back(L"--service-owned-provider");
    }
#endif

    std::wstring control_pipe_name;
    DWORD pipe_err = ERROR_SUCCESS;
    if (!ServiceWorkerSupervisor::generate_control_pipe_name(
            &control_pipe_name, &pipe_err)) {
        (void)DeleteFileW(plan_path.c_str());
        if (error != nullptr) *error = "failed to generate control pipe name";
        return false;
    }

    const fastfs_worker_id worker_id = built.plan.inner_plan.worker_id;
    const fastfs_mount_id mount_id = built.plan.inner_plan.mount_id;
    const ServiceWorkerSupervisor::AdmitProcess admit_process =
        [this, worker_id](HANDLE process, const PeerIdentity &identity,
                          DWORD *admit_err) {
            return pipe_server_.admit_service_owned_worker_process(
                worker_id, process, identity, admit_err);
        };
    const ServiceWorkerSupervisor::RollbackAdmission rollback_admission =
        [this, worker_id](const PeerIdentity &identity) {
            (void)pipe_server_.rollback_service_owned_worker_process_admission(
                worker_id, identity);
        };

    ServiceOwnedWorker launched;
    DWORD launch_error = ERROR_SUCCESS;
    const bool created = is_temporary
        ? worker_supervisor_.create_admitted_temporary_worker(
              arguments, control_pipe_name, admit_process, rollback_admission,
              &launched, &launch_error)
        : worker_supervisor_.create_admitted_gated_worker(
              arguments, control_pipe_name, admit_process, rollback_admission,
              &launched, &launch_error);
    if (!created && !launched.valid() && !launched.needs_cleanup()) {
        (void)DeleteFileW(plan_path.c_str());
        if (error != nullptr) {
            *error = "failed to create admitted bound Worker process err=" +
                     std::to_string(launch_error);
        }
        return false;
    }
    if (!service_owned_workers_.adopt_reserved(&adoption, &launched)) {
        (void)DeleteFileW(plan_path.c_str());
        if (error != nullptr) *error = "failed to adopt reserved bound Worker";
        return false;
    }

    ServiceOwnedWorkerTable::Lease worker;
    if (!service_owned_workers_.acquire(stable_id, &worker) || !worker) {
        (void)DeleteFileW(plan_path.c_str());
        if (error != nullptr) *error = "failed to acquire bound Worker lease";
        return false;
    }

    const DWORD proc_id = worker->process_id();
    const uint64_t proc_ctime = worker->process_creation_time();
    const PeerIdentity worker_peer = worker->identity();
    const uint64_t epoch = pipe_server_.service_epoch();

    auto cleanup_failed_worker = [&](bool session_prepared) {
        if (worker && worker->process_handle() != nullptr &&
            worker->process_handle() != INVALID_HANDLE_VALUE) {
            if (WaitForSingleObject(worker->process_handle(), 5000) == WAIT_TIMEOUT) {
                TerminateProcess(worker->process_handle(), ERROR_CANCELLED);
                WaitForSingleObject(worker->process_handle(), 5000);
            }
        }
        if (session_prepared) {
            std::string ignored;
            (void)pipe_server_.rollback_bound_worker_launch_session(
                request_key, &ignored);
        }
        RegistrationLease ready_lease;
        if (worker && worker->copy_ready_registration_lease(&ready_lease)) {
            std::string ignored;
            (void)pipe_server_.deactivate_service_owned_worker_participant(
                ready_lease, &ignored);
            (void)pipe_server_.clear_service_owned_worker_registration_after_exit(
                ready_lease, &ignored);
        } else {
            std::string ignored;
            (void)pipe_server_.clear_failed_service_owned_worker_after_exit(
                worker_id, worker_peer, epoch, &ignored);
        }
        worker = ServiceOwnedWorkerTable::Lease{};
        (void)service_owned_workers_.erase_if_exact_dead(
            stable_id, proc_id, proc_ctime, worker_peer);
        (void)DeleteFileW(plan_path.c_str());
    };

    if (!created) {
        if (error != nullptr) {
            *error = "failed to create admitted bound Worker process err=" +
                     std::to_string(launch_error);
        }
        cleanup_failed_worker(false);
        return false;
    }

    std::vector<uint8_t> session_plan_bytes;
    if (!pipe_server_.prepare_bound_worker_launch_session(
            request_key, worker_peer, worker->process_handle(),
            &session_plan_bytes, error)) {
        cleanup_failed_worker(false);
        return false;
    }
    if (session_plan_bytes != built.canonical_plan_bytes) {
        if (error != nullptr) {
            *error = "session canonical_plan_bytes mismatch with ServiceHost built plan";
        }
        cleanup_failed_worker(true);
        return false;
    }

    bool started_ok = false;
    if (is_temporary) {
        started_ok = worker_supervisor_.release_temporary_worker_start_and_connect(
            worker.operator->(), lifecycle_.stop_event(), 10000, &launch_error);
    } else {
        started_ok =
            worker_supervisor_.release_gated_worker_start(
                worker.operator->(), &launch_error) &&
            worker_supervisor_.connect_gated_worker_control_pipe(
                worker.operator->(), lifecycle_.stop_event(), 10000, &launch_error);
    }
    if (!started_ok) {
        if (error != nullptr) {
            *error = "failed to release/connect bound Worker err=" +
                     std::to_string(launch_error);
        }
        cleanup_failed_worker(true);
        return false;
    }

    fastfs_worker_descriptor_ref zero_desc{};
    DWORD ready_err = ERROR_SUCCESS;
    if (!worker->observe_initial_ready(
            mount_id, worker_id, epoch, zero_desc,
            lifecycle_.stop_event(), 15000, &ready_err)) {
        if (error != nullptr) {
            *error = "bound Worker did not reach READY err=" +
                     std::to_string(ready_err) +
                     " last_status=" +
                     std::to_string(worker->last_reported_status()) +
                     " state=" +
                     std::to_string(worker->last_reported_state()) +
                     " phase=" +
                     std::to_string(worker->last_reported_phase());
        }
        cleanup_failed_worker(true);
        return false;
    }

    if (!pipe_server_.commit_bound_worker_ready(
            request_key, worker_peer, error)) {
        cleanup_failed_worker(false);
        return false;
    }

    RegistrationLease ready_lease;
    if (!worker->copy_ready_registration_lease(&ready_lease)) {
        if (error != nullptr) *error = "failed to copy bound Worker READY lease";
        cleanup_failed_worker(false);
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(bound_workers_mutex_);
        BoundWorkerRecord rec;
        rec.mount_id = mount_id;
        rec.worker_id = worker_id;
        rec.stable_id = stable_id;
        rec.latest_registration = ready_lease;
        rec.plan_path = plan_path;
        bound_workers_.emplace(request_key, std::move(rec));
    }
    return true;
}

bool ServiceHost::stop_bound_worker(
    const fastfs_request_key &request_key,
    DWORD timeout_ms,
    std::string *error)
{
    if (error != nullptr) error->clear();
    if (timeout_ms == 0 || timeout_ms > 30000) {
        if (error != nullptr) *error = "invalid stop timeout";
        return false;
    }

    BoundWorkerRecord rec;
    {
        std::lock_guard<std::mutex> lock(bound_workers_mutex_);
        auto it = bound_workers_.find(request_key);
        if (it == bound_workers_.end()) {
            return true;
        }
        if (it->second.stopping) {
            return true;
        }
        it->second.stopping = true;
        rec = it->second;
    }

    ServiceOwnedWorkerTable::Lease worker;
    if (!service_owned_workers_.acquire(rec.stable_id, &worker) || !worker) {
        std::lock_guard<std::mutex> lock(bound_workers_mutex_);
        bound_workers_.erase(request_key);
        if (!rec.plan_path.empty()) (void)DeleteFileW(rec.plan_path.c_str());
        return true;
    }

    const DWORD proc_id = worker->process_id();
    const uint64_t proc_ctime = worker->process_creation_time();
    const PeerIdentity worker_peer = worker->identity();
    bool dead = false;
    if (worker->observe_process(proc_id, proc_ctime) ==
        ServiceOwnedWorkerProcessObservation::ExactDead) {
        dead = true;
    } else {
        DWORD stop_error = ERROR_SUCCESS;
        dead = worker->request_stop_and_wait(
            rec.mount_id, rec.worker_id, pipe_server_.service_epoch(),
            nullptr, timeout_ms, &stop_error);
        if (!dead && error != nullptr) {
            *error = "request_stop_and_wait failed err=" +
                     std::to_string(stop_error);
        }
    }
    if (!dead) {
        std::lock_guard<std::mutex> lock(bound_workers_mutex_);
        auto it = bound_workers_.find(request_key);
        if (it != bound_workers_.end()) it->second.stopping = false;
        return false;
    }

    std::string clear_err;
    const bool reg_cleared =
        pipe_server_.deactivate_service_owned_worker_participant(
            rec.latest_registration, &clear_err) &&
        pipe_server_.clear_service_owned_worker_registration_after_exit(
            rec.latest_registration, &clear_err);
    worker = ServiceOwnedWorkerTable::Lease{};
    const bool erased = service_owned_workers_.erase_if_exact_dead(
        rec.stable_id, proc_id, proc_ctime, worker_peer);
    {
        std::lock_guard<std::mutex> lock(bound_workers_mutex_);
        bound_workers_.erase(request_key);
    }
    if (!rec.plan_path.empty()) (void)DeleteFileW(rec.plan_path.c_str());
    if (!reg_cleared || !erased) {
        if (error != nullptr && error->empty()) {
            *error = clear_err.empty() ? "failed to cleanup stopped bound Worker"
                                       : clear_err;
        }
        return false;
    }
    return true;
}

void ServiceHost::stop_bound_workers_for_service_shutdown() noexcept
{
    try {
        std::vector<fastfs_request_key> keys;
        {
            std::lock_guard<std::mutex> lock(bound_workers_mutex_);
            for (const auto &kv : bound_workers_) {
                keys.push_back(kv.first);
            }
        }
        for (const auto &key : keys) {
            std::string ignored;
            (void)stop_bound_worker(key, 15000, &ignored);
        }
    } catch (...) {
        append_log("bound Worker shutdown cleanup raised an exception");
    }
}

#if defined(FASTFS_TEST_STORE_PATH_HOOK) && \
    defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE) && \
    defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
namespace {

bool overlapped_bound_pipe_transfer(HANDLE pipe,
                                    HANDLE process,
                                    HANDLE stop_event,
                                    ULONGLONG deadline,
                                    void *buffer,
                                    size_t size,
                                    bool write,
                                    DWORD *error)
{
    auto *bytes = static_cast<uint8_t *>(buffer);
    size_t offset = 0;
    while (offset < size) {
        HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (ev == nullptr) {
            if (error != nullptr) *error = GetLastError();
            return false;
        }
        OVERLAPPED ov{};
        ov.hEvent = ev;
        const DWORD req = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD transferred = 0;
        const BOOL started = write
            ? WriteFile(pipe, bytes + offset, req, nullptr, &ov)
            : ReadFile(pipe, bytes + offset, req, nullptr, &ov);
        const DWORD start_err = started != FALSE ? ERROR_SUCCESS : GetLastError();
        if (started == FALSE && start_err != ERROR_IO_PENDING) {
            CloseHandle(ev);
            if (error != nullptr) *error = start_err;
            return false;
        }
        bool completed = false;
        if (started != FALSE) {
            completed = GetOverlappedResult(pipe, &ov, &transferred, FALSE) != FALSE;
        } else {
            HANDLE waits[3]{};
            DWORD count = 0;
            waits[count++] = ev;
            if (process != nullptr) waits[count++] = process;
            if (stop_event != nullptr) waits[count++] = stop_event;
            const ULONGLONG now = GetTickCount64();
            const DWORD rem = now >= deadline
                ? 0 : static_cast<DWORD>(deadline - now);
            const DWORD wr = rem == 0
                ? WAIT_TIMEOUT
                : WaitForMultipleObjects(count, waits, FALSE, rem);
            if (wr == WAIT_OBJECT_0) {
                completed = GetOverlappedResult(pipe, &ov, &transferred, FALSE) != FALSE;
            } else {
                CancelIoEx(pipe, &ov);
                DWORD cancelled_bytes = 0;
                (void)GetOverlappedResult(pipe, &ov, &cancelled_bytes, TRUE);
                CloseHandle(ev);
                if (error != nullptr) {
                    *error = (wr == WAIT_TIMEOUT)
                        ? ERROR_TIMEOUT
                        : ((process != nullptr && wr == WAIT_OBJECT_0 + 1)
                               ? ERROR_PROCESS_ABORTED
                               : ERROR_CANCELLED);
                }
                return false;
            }
        }
        const DWORD done_err = completed ? ERROR_SUCCESS : GetLastError();
        CloseHandle(ev);
        if (!completed || transferred == 0) {
            if (error != nullptr) {
                *error = done_err == ERROR_SUCCESS ? ERROR_BROKEN_PIPE : done_err;
            }
            return false;
        }
        offset += transferred;
    }
    if (error != nullptr) *error = ERROR_SUCCESS;
    return true;
}

bool send_bound_control_command(HANDLE pipe,
                                HANDLE process,
                                HANDLE stop_event,
                                ULONGLONG deadline,
                                uint32_t message_type,
                                DWORD *error)
{
    fastfs_ipc_frame_header hdr;
    fastfs_ipc_frame_header_init(&hdr);
    hdr.message_type = message_type;
    hdr.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    hdr.payload_size = 0;
    LARGE_INTEGER qpc{};
    QueryPerformanceCounter(&qpc);
    const ULONGLONG tick = GetTickCount64();
    const DWORD pid = GetCurrentProcessId();
    std::memcpy(hdr.request_id.bytes, &qpc.QuadPart, 8);
    std::memcpy(hdr.request_id.bytes + 8, &tick, 4);
    std::memcpy(hdr.request_id.bytes + 12, &pid, 4);
    hdr.request_id.bytes[0] |= 1u;
    return overlapped_bound_pipe_transfer(
        pipe, process, stop_event, deadline, &hdr, sizeof(hdr), true, error);
}

bool read_bound_status_frame(HANDLE pipe,
                             HANDLE process,
                             HANDLE stop_event,
                             ULONGLONG deadline,
                             fastfs_worker_status *out,
                             DWORD *error)
{
    if (out == nullptr) return false;
    fastfs_ipc_frame_header hdr{};
    if (!overlapped_bound_pipe_transfer(
            pipe, process, stop_event, deadline, &hdr, sizeof(hdr), false, error) ||
        hdr.header_size != sizeof(hdr) ||
        hdr.message_type != FASTFS_WORKER_MESSAGE_STATUS ||
        (hdr.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        hdr.payload_size != sizeof(*out) ||
        !fastfs_ipc_frame_is_valid(&hdr, sizeof(hdr) + hdr.payload_size,
                                    FASTFS_IPC_MAX_PAYLOAD_DEFAULT)) {
        if (error != nullptr && *error == ERROR_SUCCESS) {
            *error = ERROR_INVALID_DATA;
        }
        return false;
    }
    return overlapped_bound_pipe_transfer(
        pipe, process, stop_event, deadline, out, sizeof(*out), false, error);
}

} // namespace

bool ServiceHost::configure_test_bound_mount_routes(
    const ServicePipeServer::TestBoundMountRoutesConfig &config,
    std::string *error)
{
    if (error != nullptr) error->clear();
    if (lifecycle_.state() != LifecycleState::Created ||
        fixed_service_pipe_ || !isolated_test_pipe_) {
        if (error != nullptr) {
            *error = "bound mount routes require Created isolated ServiceHost";
        }
        return false;
    }
    ServicePipeServer::TestBoundMountRoutesConfig wired = config;
    if (config.auto_launch_on_submit && !wired.on_bound_submit_accepted) {
        wired.on_bound_submit_accepted = [this](const fastfs_request_key &key) {
            queue_bound_worker_launch(key);
        };
    }
    if (!wired.on_bound_remove_requested) {
        wired.on_bound_remove_requested = [this](const fastfs_request_key &key) {
            (void)pipe_server_.worker_launch_queue().submit(
                [this, key](HANDLE stop_ev) {
                    if (stop_ev != nullptr &&
                        WaitForSingleObject(stop_ev, 0) != WAIT_TIMEOUT) {
                        return;
                    }
                    std::string stop_err;
                    (void)stop_test_bound_worker(key, 15000, &stop_err);
                },
                [] {});
        };
    }
    if (!pipe_server_.configure_test_bound_mount_routes(wired, error)) {
        return false;
    }
    test_bound_carrier_fixture_root_ = config.carrier_fixture_root;
    test_bound_routes_configured_ = true;
    return true;
}

bool ServiceHost::launch_test_bound_worker(
    const fastfs_request_key &request_key,
    std::string *error,
    bool omit_fixture_args,
    DWORD override_expected_server_pid)
{
    return launch_bound_worker_impl(
        request_key, error, omit_fixture_args, override_expected_server_pid);
}

bool ServiceHost::trigger_test_bound_worker_reconnect(
    const fastfs_request_key &request_key,
    uint32_t *final_state_out,
    fastfs_status_t *final_status_out,
    std::string *error)
{
    if (final_state_out != nullptr) *final_state_out = 0;
    if (final_status_out != nullptr) *final_status_out = FASTFS_STATUS_INTERNAL;
    if (error != nullptr) error->clear();

    BoundWorkerRecord rec;
    {
        std::lock_guard<std::mutex> lock(bound_workers_mutex_);
        auto it = bound_workers_.find(request_key);
        if (it == bound_workers_.end() || it->second.stopping) {
            if (error != nullptr) *error = "bound Worker not found or stopping";
            return false;
        }
        rec = it->second;
    }

    ServiceOwnedWorkerTable::Lease worker;
    if (!service_owned_workers_.acquire(rec.stable_id, &worker) || !worker ||
        worker->control_pipe() == INVALID_HANDLE_VALUE) {
        if (error != nullptr) *error = "bound Worker control pipe unavailable";
        return false;
    }

    const ULONGLONG deadline = GetTickCount64() + 15000;
    DWORD io_err = ERROR_SUCCESS;
    if (!send_bound_control_command(
            worker->control_pipe(), worker->process_handle(),
            lifecycle_.stop_event(), deadline,
            FASTFS_WORKER_MESSAGE_RECONNECT, &io_err)) {
        if (error != nullptr) {
            *error = "failed to send RECONNECT command err=" +
                     std::to_string(io_err);
        }
        return false;
    }

    fastfs_worker_status first{};
    if (!read_bound_status_frame(
            worker->control_pipe(), worker->process_handle(),
            lifecycle_.stop_event(), deadline, &first, &io_err) ||
        first.state != FASTFS_WORKER_STATE_REGISTERING) {
        if (error != nullptr) {
            *error = "missing REGISTERING status during RECONNECT err=" +
                     std::to_string(io_err);
        }
        return false;
    }

    fastfs_worker_status second{};
    if (!read_bound_status_frame(
            worker->control_pipe(), worker->process_handle(),
            lifecycle_.stop_event(), deadline, &second, &io_err)) {
        if (error != nullptr) {
            *error = "missing final status during RECONNECT err=" +
                     std::to_string(io_err);
        }
        return false;
    }
    if (final_state_out != nullptr) *final_state_out = second.state;
    if (final_status_out != nullptr) *final_status_out = second.status;

    if (second.state == FASTFS_WORKER_STATE_READY &&
        second.status == FASTFS_STATUS_OK &&
        second.registration_valid != 0 &&
        second.ready != 0) {
        RegistrationLease rotated = rec.latest_registration;
        rotated.service_epoch = second.service_epoch;
        std::memcpy(rotated.registration_token.data(),
                    second.registration_token.bytes, 16);
        std::lock_guard<std::mutex> lock(bound_workers_mutex_);
        auto it = bound_workers_.find(request_key);
        if (it != bound_workers_.end()) {
            it->second.latest_registration = rotated;
        }
        return true;
    }

    // 重连失败或被永久锁闭：等待 Worker 退出并清理 registration 与表项。
    if (worker->process_handle() != nullptr &&
        worker->process_handle() != INVALID_HANDLE_VALUE) {
        (void)WaitForSingleObject(worker->process_handle(), 10000);
    }
    const DWORD proc_id = worker->process_id();
    const uint64_t proc_ctime = worker->process_creation_time();
    const PeerIdentity worker_peer = worker->identity();
    {
        std::string ignored;
        (void)pipe_server_.deactivate_service_owned_worker_participant(
            rec.latest_registration, &ignored);
        (void)pipe_server_.clear_service_owned_worker_registration_after_exit(
            rec.latest_registration, &ignored);
        (void)pipe_server_.clear_failed_service_owned_worker_after_exit(
            rec.worker_id, worker_peer, pipe_server_.service_epoch(), &ignored);
    }
    worker = ServiceOwnedWorkerTable::Lease{};
    (void)service_owned_workers_.erase_if_exact_dead(
        rec.stable_id, proc_id, proc_ctime, worker_peer);
    {
        std::lock_guard<std::mutex> lock(bound_workers_mutex_);
        bound_workers_.erase(request_key);
    }
    if (!rec.plan_path.empty()) (void)DeleteFileW(rec.plan_path.c_str());
    if (error != nullptr) {
        *error = "bound Worker reconnect rejected state=" +
                 std::to_string(second.state) +
                 " status=" + std::to_string(second.status);
    }
    return false;
}

bool ServiceHost::invalidate_test_bound_worker_session(
    const fastfs_request_key &request_key,
    std::string *error)
{
    return pipe_server_.invalidate_bound_worker_launch_session(
        request_key, error);
}

bool ServiceHost::disconnect_test_bound_worker_control_pipe(
    const fastfs_request_key &request_key,
    DWORD wait_exit_ms,
    std::string *error)
{
    if (error != nullptr) error->clear();
    BoundWorkerRecord rec;
    {
        std::lock_guard<std::mutex> lock(bound_workers_mutex_);
        auto it = bound_workers_.find(request_key);
        if (it == bound_workers_.end() || it->second.stopping) {
            if (error != nullptr) *error = "bound Worker not found or stopping";
            return false;
        }
        it->second.stopping = true;
        rec = it->second;
    }

    ServiceOwnedWorkerTable::Lease worker;
    if (!service_owned_workers_.acquire(rec.stable_id, &worker) || !worker) {
        std::lock_guard<std::mutex> lock(bound_workers_mutex_);
        bound_workers_.erase(request_key);
        if (error != nullptr) *error = "bound Worker lease unavailable";
        return false;
    }

    if (worker->control_pipe() != INVALID_HANDLE_VALUE) {
        (void)DisconnectNamedPipe(worker->control_pipe());
    }
    const DWORD wait_rc =
        WaitForSingleObject(worker->process_handle(), wait_exit_ms);
    if (wait_rc != WAIT_OBJECT_0) {
        std::lock_guard<std::mutex> lock(bound_workers_mutex_);
        auto it = bound_workers_.find(request_key);
        if (it != bound_workers_.end()) it->second.stopping = false;
        if (error != nullptr) *error = "Worker did not exit after control disconnect";
        return false;
    }

    const DWORD proc_id = worker->process_id();
    const uint64_t proc_ctime = worker->process_creation_time();
    const PeerIdentity worker_peer = worker->identity();
    {
        std::string ignored;
        (void)pipe_server_.deactivate_service_owned_worker_participant(
            rec.latest_registration, &ignored);
        (void)pipe_server_.clear_service_owned_worker_registration_after_exit(
            rec.latest_registration, &ignored);
    }
    worker = ServiceOwnedWorkerTable::Lease{};
    const bool erased = service_owned_workers_.erase_if_exact_dead(
        rec.stable_id, proc_id, proc_ctime, worker_peer);
    {
        std::lock_guard<std::mutex> lock(bound_workers_mutex_);
        bound_workers_.erase(request_key);
    }
    if (!rec.plan_path.empty()) (void)DeleteFileW(rec.plan_path.c_str());
    if (!erased && error != nullptr) {
        *error = "failed to erase exited temporary bound Worker";
    }
    return erased;
}

bool ServiceHost::stop_test_bound_worker(
    const fastfs_request_key &request_key,
    DWORD timeout_ms,
    std::string *error)
{
    return stop_bound_worker(request_key, timeout_ms, error);
}

void ServiceHost::stop_test_bound_workers_for_service_shutdown() noexcept
{
    stop_bound_workers_for_service_shutdown();
}
#endif

PersistentMountRemovalResult ServiceHost::remove_expired_temporary_mount_or_coordinate(
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid, std::string *error) noexcept
{
    try {
    PersistentMountOperationRecord operation;
    const auto lookup = persistent_mount_operation_journal_->lookup(
        request_key, subject_sid, &operation, error);
    const uint64_t epoch = pipe_server_.service_epoch();
    if (lookup == PersistentMountOperationJournalResult::Found &&
        operation.service_epoch != epoch &&
        operation.phase == PersistentMountOperationPhase::LaunchArmed &&
        operation.launch_protocol == PersistentMountLaunchProtocol::TemporaryJobScopedV1) {
        PersistentMountRemovalResult pending;
        pending.code = PersistentMountRemovalCode::Pending;
        pending.phase = operation.phase;
        pending.record_revision = operation.record_revision;
        std::wstring control;
        TemporaryLaunchQuiescenceProof proof;
        if (lifecycle_.state() != LifecycleState::Running ||
            !ascii_pipe_name_to_wide(operation.worker_control_pipe, &control) ||
            !worker_supervisor_.prove_temporary_launch_quiescent(control,
                operation.launcher_pid, operation.launcher_creation_time, nullptr, &proof) ||
            !pipe_server_.service_owned_worker_absent_in_current_epoch(operation.worker_id, epoch))
            return pending;
        PersistentMountOperationRecoveryEvidence evidence;
        evidence.current_service_epoch = epoch;
        evidence.worker = PersistentMountOperationWorkerObservation::None;
        evidence.observed_worker_id = operation.worker_id;
        evidence.worker_registration_cleared = true;
        evidence.registration_epoch = epoch;
        PersistentMountOperationRecord removed;
        const auto completed = persistent_mount_operation_journal_->complete_quiescent_temporary_launch(
            epoch, request_key, subject_sid, operation.record_revision, evidence, proof, &removed, error);
        if (completed == PersistentMountOperationJournalResult::Updated ||
            completed == PersistentMountOperationJournalResult::Io)
            return persistent_mount_removal_coordinator_->remove(request_key, subject_sid, error);
        if (completed == PersistentMountOperationJournalResult::Conflict)
            pending.code = PersistentMountRemovalCode::Conflict;
        return pending;
    }
    const bool expired_identified = lookup == PersistentMountOperationJournalResult::Found &&
        operation.target_definition.lifetime == MountLifetime::Temporary &&
        operation.service_epoch != epoch &&
        (operation.phase == PersistentMountOperationPhase::Ready ||
         operation.phase == PersistentMountOperationPhase::CatalogCommitted ||
         operation.phase == PersistentMountOperationPhase::Removing ||
         operation.phase == PersistentMountOperationPhase::WorkerIdentified);
    const bool failed_current_launch = lookup == PersistentMountOperationJournalResult::Found &&
        operation.service_epoch == epoch &&
        persistent_mount_supports_temporary_job_scope(operation) &&
        operation.phase == PersistentMountOperationPhase::WorkerIdentified &&
        operation.launch_protocol == PersistentMountLaunchProtocol::TemporaryJobScopedV1 &&
        operation.launch_attempts == 1 && operation.retry_history.empty() &&
        operation.committed_catalog_revision == 0 && operation.expected_catalog_revision == 0;
    if (!expired_identified && !failed_current_launch)
        return persistent_mount_removal_coordinator_->remove(request_key, subject_sid, error);

    PersistentMountRemovalResult result;
    result.code = PersistentMountRemovalCode::Pending;
    result.phase = operation.phase;
    result.record_revision = operation.record_revision;
    std::wstring control;
    if (lifecycle_.state() != LifecycleState::Running ||
        operation.owner_disposition != PersistentMountOwnerDisposition::NoOwner ||
        operation.target_definition.shared_base_section ||
        (operation.launch_protocol != PersistentMountLaunchProtocol::LegacyUnpinned &&
         operation.launch_protocol != PersistentMountLaunchProtocol::TemporaryJobScopedV1) ||
        !ascii_pipe_name_to_wide(operation.worker_control_pipe, &control)) {
        if (error != nullptr) *error = "temporary Worker lacks eligible NoOwner launch proof";
        return result;
    }
    if (failed_current_launch) {
        SecurityId stable_id{};
        ServiceOwnedWorkerTable::Lease worker;
        if (!security_id_from_runtime_id(operation.worker_id, &stable_id) ||
            !service_owned_workers_.acquire(stable_id, &worker) || !worker ||
            worker->observe_process(operation.worker_pid, operation.worker_creation_time) !=
                ServiceOwnedWorkerProcessObservation::ExactDead ||
            !pipe_server_.clear_failed_service_owned_worker_after_exit(
                operation.worker_id, worker->identity(), epoch, error)) {
            if (error != nullptr && error->empty())
                *error = "failed temporary launch lacks retained exact-dead HANDLE or claim clearance";
            return result;
        }
    } else if (!worker_supervisor_.prove_exact_worker_death(control,
                   operation.worker_pid, operation.worker_creation_time, nullptr)) {
        if (error != nullptr) *error = "expired temporary Worker lacks exact-death proof";
        return result;
    }
    if (!pipe_server_.service_owned_worker_absent_in_current_epoch(operation.worker_id, epoch))
        return result;
    // 不从 journal 伪造 READY/token；真实 claim 已清除且没有共享 pin。
    PersistentMountOperationRecoveryEvidence evidence;
    evidence.current_service_epoch = epoch;
    evidence.worker = PersistentMountOperationWorkerObservation::ExactDead;
    evidence.observed_worker_id = operation.worker_id;
    evidence.observed_worker_pid = operation.worker_pid;
    evidence.observed_worker_creation_time = operation.worker_creation_time;
    evidence.worker_registration_cleared = true;
    evidence.registration_epoch = epoch;
    evidence.owner_fenced = true;
    evidence.fenced_worker_id = operation.worker_id;
    evidence.fenced_worker_pid = operation.worker_pid;
    evidence.fenced_worker_creation_time = operation.worker_creation_time;
    evidence.owner_fence_service_epoch = epoch;
    evidence.owner_fence_revision = operation.record_revision;
    if (failed_current_launch)
        evidence.catalog = PersistentMountOperationCatalogObservation::AtExpectedRevision;
    PersistentMountOperationRecord removed;
    const auto completed = failed_current_launch
        ? persistent_mount_operation_journal_->complete_failed_temporary_mount(
            epoch, request_key, subject_sid, operation.record_revision, evidence, &removed, error)
        : persistent_mount_operation_journal_->complete_expired_temporary_mount(
            epoch, request_key, subject_sid, operation.record_revision, evidence, &removed, error);
    if (completed == PersistentMountOperationJournalResult::Updated)
        return persistent_mount_removal_coordinator_->remove(request_key, subject_sid, error);
    // 原子发布可能已到盘但回报 IO；通用 coordinator 重读 Removed 并幂等 finalizer。
    if (completed == PersistentMountOperationJournalResult::Io)
        return persistent_mount_removal_coordinator_->remove(request_key, subject_sid, error);
    if (completed == PersistentMountOperationJournalResult::Conflict)
        result.code = PersistentMountRemovalCode::Conflict;
    return result;
    } catch (...) {
        PersistentMountRemovalResult result;
        result.code = PersistentMountRemovalCode::Pending;
        return result; // 保留 receipt，不让 executor 丢失 completion 或终止进程。
    }
}

PersistentMountRemovalResult ServiceHost::remove_persistent_mount_operation(
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid,
    std::string *error)
{
    PersistentMountRemovalResult unavailable{};
    unavailable.code = PersistentMountRemovalCode::Invalid;
    if (error != nullptr) error->clear();
    if (lifecycle_.state() != LifecycleState::Running ||
        !persistent_mount_catalog_ready_ ||
        persistent_mount_operation_journal_ == nullptr ||
        persistent_mount_removal_coordinator_ == nullptr ||
        !fastfs_request_key_is_valid(&request_key) || subject_sid.empty()) {
        if (error != nullptr)
            *error = "persistent operation REMOVE bridge is unavailable";
        return unavailable;
    }

    /* The coordinator may synchronously touch the Worker control pipe,
     * registry and machine Store.  Submit it to the same bounded executor as
     * launch work and never run it under the pipe dispatch mutex. */
    struct CompletionState final {
        std::mutex mutex;
        std::condition_variable condition;
        bool complete = false;
        PersistentMountRemovalResult result{};
        std::string error;
    };
    const auto completion = std::make_shared<CompletionState>();
    const auto finish = [completion](
                            const PersistentMountRemovalResult &result,
                            const std::string &detail) noexcept {
        try {
            {
                std::lock_guard<std::mutex> lock(completion->mutex);
                completion->result = result;
                completion->error = detail;
                completion->complete = true;
            }
            completion->condition.notify_one();
        } catch (...) {
            /* The queue task must not unwind or terminate the Service thread. */
        }
    };
    const auto coordinator = persistent_mount_removal_coordinator_.get();
    const fastfs_status_t submitted = pipe_server_.worker_launch_queue().submit(
        [this, coordinator, request_key, subject_sid, finish](HANDLE queue_stop) mutable {
            PersistentMountRemovalResult result{};
            std::string detail;
            if (queue_stop != nullptr &&
                WaitForSingleObject(queue_stop, 0) != WAIT_TIMEOUT) {
                result.code = PersistentMountRemovalCode::Pending;
                detail = "Removing task cancelled by Service launch queue";
            } else if (coordinator == nullptr) {
                result.code = PersistentMountRemovalCode::Io;
                detail = "Host Removing coordinator disappeared before task execution";
            } else {
                result = remove_expired_temporary_mount_or_coordinate(request_key, subject_sid, &detail);
                if (result.code == PersistentMountRemovalCode::Removed)
                    release_terminal_temporary_mount_owner(request_key, subject_sid);
            }
            finish(result, detail);
        },
        [finish] {
            PersistentMountRemovalResult result{};
            result.code = PersistentMountRemovalCode::Busy;
            finish(result, "Removing task discarded by Service launch queue");
        });
    if (submitted != FASTFS_STATUS_OK) {
        if (error != nullptr)
            *error = "could not submit persistent operation REMOVE to Service queue";
        unavailable.code = submitted == FASTFS_STATUS_BUSY
            ? PersistentMountRemovalCode::Busy
            : PersistentMountRemovalCode::Io;
        return unavailable;
    }

    std::unique_lock<std::mutex> lock(completion->mutex);
    if (!completion->condition.wait_for(
            lock, std::chrono::seconds(20),
            [&completion] { return completion->complete; })) {
        if (error != nullptr)
            *error = "persistent operation REMOVE completion timed out";
        unavailable.code = PersistentMountRemovalCode::Pending;
        return unavailable;
    }
    if (error != nullptr) *error = completion->error;
    return completion->result;
}

#if defined(FASTFS_TEST_STORE_PATH_HOOK) && \
    defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
bool ServiceHost::run_test_persistent_mount_remove(
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid,
    PersistentMountRemovalResult *out,
    std::string *error)
{
    if (out != nullptr) *out = PersistentMountRemovalResult{};
    if (error != nullptr) error->clear();
    if (!isolated_test_pipe_ || fixed_service_pipe_ ||
        lifecycle_.state() != LifecycleState::Running ||
        !persistent_mount_catalog_ready_ ||
        persistent_mount_operation_journal_ == nullptr ||
        persistent_mount_removal_coordinator_ == nullptr || out == nullptr) {
        if (error != nullptr)
            *error = "isolated Host Removing coordinator hook is unavailable";
        return false;
    }

    *out = remove_persistent_mount_operation(request_key, subject_sid, error);
    return true;
}

bool ServiceHost::dispatch_test_persistent_mount_accept(
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid,
    PersistentMountAcceptedDispatchResult *out,
    std::string *error,
    const fastfs_runtime_id *shared_grant_id,
    uint64_t shared_grant_revision)
{
    if (out != nullptr) *out = PersistentMountAcceptedDispatchResult{};
    if (error != nullptr) error->clear();
    if (!isolated_test_pipe_ || fixed_service_pipe_ ||
        lifecycle_.state() != LifecycleState::Running ||
        !persistent_mount_catalog_ready_ ||
        persistent_mount_operation_journal_ == nullptr ||
        persistent_mount_accepted_dispatcher_ == nullptr ||
        !worker_supervisor_.ready() || out == nullptr ||
        !fastfs_request_key_is_valid(&request_key) || subject_sid.empty()) {
        if (error != nullptr)
            *error = "isolated Accepted dispatch hook is unavailable";
        return false;
    }

    PersistentMountOperationRecord accepted;
    std::string lookup_error;
    if (persistent_mount_operation_journal_->lookup(
            request_key, subject_sid, &accepted, &lookup_error) !=
            PersistentMountOperationJournalResult::Found ||
        accepted.phase != PersistentMountOperationPhase::Accepted) {
        if (error != nullptr) {
            *error = lookup_error.empty()
                ? "test Accepted dispatch requires an exact durable Accepted operation"
                : lookup_error;
        }
        return false;
    }

    struct CompletionState final {
        std::mutex mutex;
        std::condition_variable condition;
        bool complete = false;
        PersistentMountAcceptedDispatchResult result;
    };
    const auto completion = std::make_shared<CompletionState>();
    const auto finish = [completion](
                            const PersistentMountAcceptedDispatchResult &result)
        noexcept {
        try {
            {
                std::lock_guard<std::mutex> lock(completion->mutex);
                completion->result = result;
                completion->complete = true;
            }
            completion->condition.notify_one();
        } catch (...) {
            /* The queue task must not unwind or terminate the Service thread. */
        }
    };

    const fastfs_status_t submitted =
        persistent_mount_accepted_dispatcher_->enqueue(
            accepted,
            [this](const PersistentMountOperationRecord &armed,
                   const std::wstring &plan_path,
                   const std::string &control_pipe,
                   HANDLE stop_event) {
                return launch_persistent_accepted_worker(
                    armed, plan_path, control_pipe, stop_event);
            },
            [finish](const PersistentMountAcceptedDispatchResult &result) {
                finish(result);
            },
            shared_grant_id, shared_grant_revision);
    if (submitted != FASTFS_STATUS_OK) {
        if (error != nullptr)
            *error = "could not submit isolated Accepted dispatch task";
        return false;
    }

    std::unique_lock<std::mutex> lock(completion->mutex);
    if (!completion->condition.wait_for(
            lock, std::chrono::seconds(30),
            [&completion] { return completion->complete; })) {
        if (error != nullptr)
            *error = "isolated Accepted dispatch task completion timed out";
        return false;
    }
    *out = completion->result;
    if (error != nullptr) *error = out->error;
    return true;
}
#endif

bool ServiceHost::initialize_machine_store_root()
{
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    /* 普通 test pipe 仍不能隐式触及产品根；SHARE-135 仅由显式隔离
     * SCM/test Service 开关让 Host 自身复用正式 bootstrap。 */
    if (!test_formal_machine_store_root_enabled_) return true;
    if (!isolated_test_pipe_) {
        append_log("formal machine Store bootstrap requires an isolated test pipe");
        return false;
    }
    std::vector<uint8_t> broker_sid;
    DWORD sid_error = ERROR_SUCCESS;
    if (!capture_test_scm_service_sid(&broker_sid, &sid_error)) {
        append_log("formal test machine Store requires LocalService with enabled Service SID owner");
        return false;
    }
    /* SHARE-136：formal LocalService seam 使用同一份已验证的 Service SID
     * 作为 persistent catalog broker。普通 test pipe 不设置该字段，因此
     * 仍不会隐式打开 ProgramData/catalog。 */
    test_catalog_broker_sid_ = broker_sid;
#else
    /* 非固定控制 pipe 的 console/协议测试不创建机器级 Store。 */
    if (!fixed_service_pipe_) return true;

    std::vector<uint8_t> broker_sid;
    DWORD sid_error = ERROR_SUCCESS;
    if (!capture_fastfs_service_owner_sid(&broker_sid, &sid_error)) {
        append_log("machine Store requires LocalService with the enabled FastFS Service SID owner");
        return false;
    }
#endif
    const std::wstring program_data = known_program_data_path();
    if (program_data.empty()) {
        append_log("Known Folder ProgramData is unavailable for machine Store");
        return false;
    }
    const std::wstring parent = program_data + L"\\PlyFS\\service";
    std::shared_ptr<fastfs::shared_content_store::MachineStoreRoot> root;
    try {
        root = std::make_shared<fastfs::shared_content_store::MachineStoreRoot>();
    } catch (...) {
        append_log("cannot allocate protected machine Store root handle");
        return false;
    }
    std::string error;
    if (!fastfs::shared_content_store::open_machine_store_root(
            parent, broker_sid.data(), root.get(), &error)) {
        append_log("protected machine Store parent/root validation failed");
        return false;
    }
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::unique_ptr<fastfs::shared_content_store::Store> store =
        fastfs::shared_content_store::Store::open(
            root->path, root->domain_id, &status, &error);
    if (!store || status != FASTFS_STATUS_OK) {
        append_log("protected machine Store domain open failed");
        return false;
    }
#if !defined(FASTFS_TEST_STORE_PATH_HOOK)
    if (!pipe_server_.bind_machine_store_owner_proof_root(root)) {
        append_log("protected machine Store owner proof provider binding failed");
        return false;
    }
#endif
    machine_store_root_ = std::move(root);
    machine_store_ = std::move(store);
    machine_store_root_ready_ = true;
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    append_log("SHARE135_FORMAL_MACHINE_ROOT_READY=1");
#endif
    append_log("protected machine Store root validated and held; wire access remains gated");
    return true;
}

bool ServiceHost::request_stop()
{
    const LifecycleState before = lifecycle_.state();
    const bool result = lifecycle_.request_stop();
    if (result || before == LifecycleState::Failed) {
        /* Fence new/active launch work in the control handler without waiting
         * for the queue thread; ServiceHost::stop performs the eventual join. */
        pipe_server_.request_worker_launch_queue_stop();
        fence_authority();
        pipe_server_.fence_resource_control();
    }
    if (result && before != LifecycleState::Draining &&
        before != LifecycleState::Stopped) {
        append_log("service host draining");
    }
    return result;
}

void ServiceHost::wait_for_stop() const
{
    lifecycle_.wait_for_stop();
}

void ServiceHost::stop()
{
    const LifecycleState current = lifecycle_.state();
    if (current == LifecycleState::Running ||
        current == LifecycleState::Starting) {
        lifecycle_.request_stop();
    }
    fence_authority();
    pipe_server_.fence_resource_control();
    if (temporary_owner_monitor_.joinable()) temporary_owner_monitor_.join();
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && \
    defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    /* formal real-Worker 验收显式要求优雅清理；生产持久 Worker 仍保留
     * Service stop 后的原有生命周期语义。必须在关闭 Service pipe 前发送 STOP。 */
    stop_test_persistent_workers_for_service_shutdown();
#endif
    stop_bound_workers_for_service_shutdown();
    stop_service_extensions();
    if (test_worker_exit_event_ != nullptr)
        SetEvent(test_worker_exit_event_);
    pipe_server_.stop();
    {
        std::lock_guard<std::mutex> lock(temporary_owners_mutex_);
        temporary_owners_.clear();
    }
    std::string resource_error;
    if (resource_ledger_loaded_ &&
        !pipe_server_.flush_resource_ledger(&resource_error)) {
        append_log(("resource ledger flush failed: " + resource_error).c_str());
    }
    std::string store_error;
    if (store_ledger_loaded_ &&
        !pipe_server_.flush_store_ledger(&store_error)) {
        append_log(("store ledger flush failed: " + store_error).c_str());
    }
    if (store_domain_ledger_loaded_ &&
        !pipe_server_.flush_store_domain_ledger(&store_error)) {
        append_log(("store domain ledger flush failed: " + store_error).c_str());
    }
    if (current != LifecycleState::Stopped && lifecycle_.finish()) {
        append_log("service host stopped");
    }
}

void ServiceHost::fence_authority() noexcept
{
    authority_registry_.fence();
}

bool ServiceHost::ensure_directory(const std::wstring &path)
{
    if (path.empty()) return false;
    if (CreateDirectoryW(path.c_str(), nullptr) != FALSE) return true;
    if (GetLastError() != ERROR_ALREADY_EXISTS) return false;
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

std::wstring ServiceHost::default_log_path()
{
    const std::wstring root = program_data_path();
    const std::wstring fastfs_dir = root + L"\\PlyFS";
    const std::wstring log_dir = fastfs_dir + L"\\logs";
    ensure_directory(fastfs_dir);
    ensure_directory(log_dir);
    return log_dir + L"\\plyfs-service.log";
}

std::wstring ServiceHost::default_authority_recovery_directory()
{
    const std::wstring root = program_data_path();
    const std::wstring fastfs_dir = root + L"\\PlyFS";
    const std::wstring service_dir = fastfs_dir + L"\\service";
    const std::wstring recovery_dir = service_dir + L"\\recovery";
    ensure_directory(fastfs_dir);
    ensure_directory(service_dir);
    ensure_directory(recovery_dir);
    return recovery_dir;
}

std::wstring ServiceHost::default_persistent_mount_catalog_directory()
{
    const std::wstring root = known_program_data_path();
    if (root.empty()) return {};
    return root + L"\\PlyFS\\service\\mount-catalog";
}

std::wstring ServiceHost::default_bound_plans_directory()
{
    const std::wstring root = program_data_path();
    if (root.empty()) return {};
    const std::wstring fastfs_dir = root + L"\\PlyFS";
    const std::wstring service_dir = fastfs_dir + L"\\service";
    if (!ensure_directory(fastfs_dir) || !ensure_directory(service_dir)) {
        return {};
    }
    return service_dir + L"\\bound-plans";
}

bool ServiceHost::load_persistent_mount_catalog()
{
    std::vector<uint8_t> broker_sid;
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    /* 测试 Service 不隐式碰 ProgramData 或产品 Service SID；仅显式启用才读 catalog。 */
    if (test_catalog_broker_sid_.empty()) return true;
    broker_sid = test_catalog_broker_sid_;
#else
    DWORD sid_error = ERROR_SUCCESS;
    if (!derive_fastfs_service_sid(&broker_sid, &sid_error)) {
        append_log("FastFS Service SID derivation failed for persistent catalog");
        return false;
    }
#endif
    if (persistent_mount_catalog_directory_.empty()) return false;
    std::unique_ptr<PersistentMountCatalog> candidate;
    try {
        candidate = std::make_unique<PersistentMountCatalog>(
            persistent_mount_catalog_directory_);
    } catch (...) {
        return false;
    }
    std::string error;
    if (!candidate->initialize(broker_sid, &error)) {
        append_log(("persistent mount catalog initialization failed: " + error).c_str());
        return false;
    }
    std::vector<PersistentMountDefinition> definitions;
    if (!candidate->load_all(&definitions, &error)) {
        append_log(("persistent mount catalog load failed: " + error).c_str());
        return false;
    }
    /* 机器级共享授权尚无消费 wire；此阶段先保证 Service 重启时也会完整
     * 校验受保护 grant 注册表，任何坏记录都不得被静默忽略。 */
    MachineSharedGrantRegistry grant_registry(*candidate);
    std::vector<MachineSharedGrantV1> grants;
    if (!grant_registry.load_all(&grants, &error)) {
        append_log("machine shared grant registry recovery failed");
        return false;
    }
    std::unique_ptr<PersistentMountOperationJournal> operation_journal;
    std::vector<PersistentMountOperationRecord> operation_records;
    try {
        operation_journal =
            std::make_unique<PersistentMountOperationJournal>(*candidate);
    } catch (...) {
        append_log("persistent mount operation journal allocation failed");
        return false;
    }
    if (!operation_journal->load_all(&operation_records, &error)) {
        append_log(("persistent mount operation journal load failed: " + error).c_str());
        append_log("persistent mount operation journal recovery failed");
        return false;
    }
    /* Removed 是已在 durable journal 中确认 Worker Dead、当前 epoch
     * registration-clear 与 owner fence 后提交的终态。若上次在写入 Removed
     * 后、删除 .fpm 前崩溃，启动时只按原 request/SID/revision 重试精确 CAS。
     * pipe 尚未启动，因此没有并发 Manager/Worker 可观察中间状态；Removing
     * 或其它阶段绝不能被推断为已卸载。 */
    for (const PersistentMountOperationRecord &operation : operation_records) {
        if (operation.phase != PersistentMountOperationPhase::Removed) continue;
        const fastfs_status_t finalized = operation_journal->finalize_removed_mount(
            operation.request_key, operation.subject_sid,
            operation.record_revision, &error);
        if (finalized != FASTFS_STATUS_OK) {
            append_log("durable Removed mount catalog finalization failed");
            return false;
        }
    }
    /* Removed finalizer 可能收口了 crash window；ServiceHost 对外报告的
     * 当前 catalog 数必须从收口后的真实 .fpm 集重新读取。 */
    definitions.clear();
    if (!candidate->load_all(&definitions, &error)) {
        append_log(("persistent mount catalog reload failed: " + error).c_str());
        append_log("persistent mount catalog reload after Removed recovery failed");
        return false;
    }
    persistent_mount_catalog_ = std::move(candidate);
    persistent_mount_operation_journal_ = std::move(operation_journal);
    {
        std::lock_guard<std::mutex> lock(persistent_mount_definitions_mutex_);
        persistent_mount_definitions_.swap(definitions);
    }
    pipe_server_.bind_persistent_mount_catalog(
        persistent_mount_catalog_.get());
    pipe_server_.bind_persistent_mount_operation_journal(
        persistent_mount_operation_journal_.get());
    try {
        persistent_mount_removal_runtime_ =
            std::make_unique<PersistentMountRemovalRuntimeAdapter>(
                lifecycle_, service_owned_workers_, pipe_server_);
        persistent_mount_removal_coordinator_ =
            std::make_unique<PersistentMountRemovalCoordinator>(
                *persistent_mount_operation_journal_,
                *persistent_mount_removal_runtime_,
                pipe_server_.service_epoch());
        persistent_mount_accepted_dispatcher_ =
            std::make_unique<PersistentMountAcceptedDispatcher>(
                *persistent_mount_operation_journal_,
                pipe_server_.worker_launch_queue(), pipe_server_.service_epoch(),
                test_persistent_worker_gated_launch_enabled_
                    ? PersistentMountLaunchProtocol::JobPinnedGateV1
                    : PersistentMountLaunchProtocol::LegacyUnpinned);
    } catch (...) {
        persistent_mount_accepted_dispatcher_.reset();
        persistent_mount_removal_coordinator_.reset();
        persistent_mount_removal_runtime_.reset();
        append_log("persistent mount lifecycle coordinator allocation failed");
        return false;
    }
    persistent_mount_catalog_ready_ = true;
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    if (test_formal_machine_store_root_enabled_) {
        try {
            const std::string detail =
                "SHARE136_FORMAL_CATALOG_READY=1 definitions=" +
                std::to_string(definitions.size()) +
                " operations=" + std::to_string(operation_records.size());
            append_log(detail.c_str());
        } catch (...) {
            append_log("SHARE136_FORMAL_CATALOG_READY=1");
        }
    }
#endif
    return true;
}

bool ServiceHost::dispatch_persistent_accepted_workers(DWORD *error)
{
    if (error != nullptr) *error = ERROR_SUCCESS;
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    if (test_skip_persistent_worker_recovery_) {
        append_log("test-only persistent Worker recovery/dispatch bypass enabled");
        return true;
    }
#endif
    if (persistent_mount_operation_journal_ == nullptr) return true;

    std::vector<PersistentMountOperationRecord> operations;
    std::string journal_error;
    if (!persistent_mount_operation_journal_->load_all(
            &operations, &journal_error)) {
        if (error != nullptr) *error = ERROR_INVALID_DATA;
        append_log("persistent operation journal reload before Accepted dispatch failed");
        return false;
    }
    const bool has_accepted = std::any_of(
        operations.begin(), operations.end(), [](const auto &operation) {
            return operation.phase == PersistentMountOperationPhase::Accepted;
        });
    if (!has_accepted) return true;
    const size_t accepted_count = static_cast<size_t>(std::count_if(
        operations.begin(), operations.end(), [](const auto &operation) {
            return operation.phase == PersistentMountOperationPhase::Accepted;
        }));
    if (accepted_count > ServiceWorkerLaunchQueue::kCapacity) {
        if (error != nullptr) *error = ERROR_BUSY;
        append_log("durable Accepted count exceeds the bounded launch queue; no Worker dispatch was started");
        return false;
    }
    if (persistent_mount_accepted_dispatcher_ == nullptr ||
        !worker_supervisor_.ready()) {
        if (error != nullptr) *error = ERROR_INVALID_STATE;
        return false;
    }
    for (const PersistentMountOperationRecord &operation : operations) {
        if (operation.phase != PersistentMountOperationPhase::Accepted)
            continue;
        if (operation.target_definition.lifetime == MountLifetime::Temporary &&
            operation.service_epoch != pipe_server_.service_epoch()) {
            append_log("temporary Accepted operation expired; no restart launch");
            continue;
        }
        const fastfs_status_t queued =
            persistent_mount_accepted_dispatcher_->enqueue(
                operation,
                [this](const PersistentMountOperationRecord &armed,
                       const std::wstring &plan_path,
                       const std::string &control_pipe,
                       HANDLE stop_event) {
                    return launch_persistent_accepted_worker(
                        armed, plan_path, control_pipe, stop_event);
                },
                [this](const PersistentMountAcceptedDispatchResult &result) {
                    if (result.operation.phase ==
                        PersistentMountOperationPhase::Ready) {
                        std::vector<PersistentMountDefinition> definitions;
                        std::string catalog_error;
                        if (persistent_mount_catalog_ != nullptr &&
                            persistent_mount_catalog_->load_all(
                                &definitions, &catalog_error)) {
                            std::lock_guard<std::mutex> lock(
                                persistent_mount_definitions_mutex_);
                            persistent_mount_definitions_.swap(definitions);
                        } else {
                            append_log("persistent catalog refresh after Worker READY failed");
                        }
                        append_log("persistent Accepted Worker reached durable Ready");
                    } else {
                        append_log("persistent Accepted Worker dispatch retained its durable recovery phase");
                    }
                });
        if (queued != FASTFS_STATUS_OK) {
            if (error != nullptr) *error =
                queued == FASTFS_STATUS_BUSY ? ERROR_BUSY : ERROR_GEN_FAILURE;
            append_log("persistent Accepted Worker could not reserve launch queue capacity");
            return false;
        }
    }
    return true;
}

PersistentMountWorkerLaunchOutcome
ServiceHost::launch_persistent_accepted_worker(
    const PersistentMountOperationRecord &armed_operation,
    const std::wstring &worker_plan_path,
    const std::string &worker_control_pipe,
    HANDLE stop_event,
    bool retire_exact_dead_worker_session)
{
    if (!worker_supervisor_.ready() ||
        persistent_mount_operation_journal_ == nullptr ||
        worker_plan_path.empty() || worker_control_pipe.empty() ||
        armed_operation.phase != PersistentMountOperationPhase::LaunchArmed ||
        armed_operation.record_revision == 0 ||
        WaitForSingleObject(stop_event, 0) != WAIT_TIMEOUT) {
        return PersistentMountWorkerLaunchOutcome::NoWorkerCreated;
    }
    const bool gated_launch =
        armed_operation.launch_protocol ==
        PersistentMountLaunchProtocol::JobPinnedGateV1;
    const bool temporary_scoped = armed_operation.launch_protocol ==
        PersistentMountLaunchProtocol::TemporaryJobScopedV1;
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && \
    defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    if (gated_launch && !test_persistent_worker_gated_launch_enabled_) {
        append_log("JobPinnedGateV1 launch is disabled outside the isolated gated test seam");
        return PersistentMountWorkerLaunchOutcome::NoWorkerCreated;
    }
#else
    if (gated_launch) {
        append_log("JobPinnedGateV1 launch is not compiled into the production Host");
        return PersistentMountWorkerLaunchOutcome::NoWorkerCreated;
    }
#endif

    fastfs::worker::MountWorkerPlan plan;
    fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
    std::string plan_error;
    if (!build_persistent_mount_worker_plan(
            armed_operation, &plan, &plan_status, &plan_error) ||
        !fastfs_runtime_id_equal(&plan.mount_id,
                                 &armed_operation.target_definition.mount_id) ||
        !fastfs_runtime_id_equal(&plan.worker_id,
                                 &armed_operation.worker_id)) {
        append_log("persistent Accepted Worker plan derivation failed after launch arm");
        return PersistentMountWorkerLaunchOutcome::NoWorkerCreated;
    }

    std::wstring control_pipe_name;
    if (!ascii_pipe_name_to_wide(worker_control_pipe, &control_pipe_name))
        return PersistentMountWorkerLaunchOutcome::NoWorkerCreated;
    SecurityId stable_id{};
    if (!security_id_from_runtime_id(armed_operation.worker_id, &stable_id))
        return PersistentMountWorkerLaunchOutcome::NoWorkerCreated;

    if (retire_exact_dead_worker_session) {
        /*
         * MountWorkerHost intentionally rejects an existing session directory:
         * it prevents two Workers from claiming the same mount identity.  The
         * only safe exception is this narrow path, reached after the caller
         * has durably fenced the old owner and proved its exact PID/create-time
         * dead.  Keep retirement here, immediately before replacement launch,
         * so ordinary initial launches and uncertain recovery never delete a
         * session directory.  The worker-session helper rejects reparse points
         * and unsafe parents and fails closed on any undeletable entry.
         */
        fastfs::worker::WorkerSessionPaths session_paths;
        fastfs_status_t session_status = FASTFS_STATUS_INTERNAL;
        std::string session_error;
        const bool resolved = test_worker_runtime_root_.empty()
            ? fastfs::worker::resolve_worker_session_paths(
                  armed_operation.target_definition.mount_id,
                  &session_paths, &session_status, &session_error)
            : fastfs::worker::resolve_worker_session_paths(
                  test_worker_runtime_root_,
                  armed_operation.target_definition.mount_id,
                  &session_paths, &session_status, &session_error);
        if (!resolved ||
            !fastfs::worker::retire_worker_session_after_exact_death(
                session_paths, &session_status, &session_error)) {
            const std::string detail =
                "persistent exact-death replacement could not retire old Worker session: " +
                (session_error.empty() ? std::string("unknown error") : session_error);
            append_log(detail.c_str());
            return PersistentMountWorkerLaunchOutcome::NoWorkerCreated;
        }
    }

    ServiceOwnedWorkerTable::AdoptionReservation adoption;
    if (!service_owned_workers_.reserve_adoption(stable_id, &adoption)) {
        append_log("persistent Accepted Worker stable ID is already tracked or reserved");
        return PersistentMountWorkerLaunchOutcome::NoWorkerCreated;
    }

    std::vector<std::wstring> arguments;
    try {
        arguments = {L"--plan", worker_plan_path,
                     L"--service-pipe",
                     pipe_server_.configured_pipe_name()};
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && \
    defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
        if (test_persistent_worker_supervisor_enabled_) {
            if (test_worker_executable_path_.empty()) {
                if (test_worker_child_exit_event_name_.empty()) {
                    append_log("isolated synthetic Worker has no test child exit event");
                    return PersistentMountWorkerLaunchOutcome::NoWorkerCreated;
                }
                arguments.push_back(L"--host-recovery-child");
                arguments.push_back(L"--exit-event");
                arguments.push_back(test_worker_child_exit_event_name_);
                arguments.push_back(L"--mount-id");
                arguments.push_back(runtime_id_text(plan.mount_id));
                arguments.push_back(L"--worker-id");
                arguments.push_back(runtime_id_text(plan.worker_id));
                if (!test_worker_ready_gate_event_name_.empty()) {
                    arguments.push_back(L"--ready-gate-event");
                    arguments.push_back(test_worker_ready_gate_event_name_);
                }
            } else if (test_persistent_worker_synthetic_child_) {
                if (test_worker_child_exit_event_name_.empty()) {
                    append_log("isolated synthetic Worker image has no test child exit event");
                    return PersistentMountWorkerLaunchOutcome::NoWorkerCreated;
                }
                arguments.push_back(L"--host-recovery-child");
                arguments.push_back(L"--exit-event");
                arguments.push_back(test_worker_child_exit_event_name_);
                arguments.push_back(L"--mount-id");
                arguments.push_back(runtime_id_text(plan.mount_id));
                arguments.push_back(L"--worker-id");
                arguments.push_back(runtime_id_text(plan.worker_id));
                if (!test_worker_ready_gate_event_name_.empty()) {
                    arguments.push_back(L"--ready-gate-event");
                    arguments.push_back(test_worker_ready_gate_event_name_);
                }
            } else {
                arguments.push_back(L"--runtime-root");
                arguments.push_back(test_worker_runtime_root_);
                if (!test_worker_initial_ready_barrier_event_name_.empty()) {
                    arguments.push_back(L"--initial-ready-barrier");
                    arguments.push_back(test_worker_initial_ready_barrier_event_name_);
                    arguments.push_back(L"--initial-ready-release");
                    arguments.push_back(test_worker_initial_ready_release_event_name_);
                }
            }
        }
#endif
        /* Service-owned image/loader admission 与 readonly carrier 的 provider
         * 身份分开：普通隔离 test Worker 使用当前用户 token，但不应冒充
         * LocalService；固定生产 pipe 或已显式启用 formal machine-root 的
         * Service 才把当前 Service SID 传给 Worker。 */
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
        if (fixed_service_pipe_ || test_formal_machine_store_root_enabled_)
#else
        if (fixed_service_pipe_)
#endif
            arguments.push_back(L"--service-owned-provider");
    } catch (...) {
        return PersistentMountWorkerLaunchOutcome::NoWorkerCreated;
    }

#if defined(FASTFS_TEST_STORE_PATH_HOOK) && \
    defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    if (!test_worker_executable_path_.empty()) {
        const DWORD worker_attributes = GetFileAttributesW(
            test_worker_executable_path_.c_str());
        const DWORD runtime_attributes = test_worker_runtime_root_.empty()
            ? INVALID_FILE_ATTRIBUTES
            : GetFileAttributesW(test_worker_runtime_root_.c_str());
        const std::string diagnostic =
            "SHARE138_REAL_WORKER_CONFIG exe_attr=" +
            std::to_string(static_cast<unsigned long>(worker_attributes)) +
            " runtime_attr=" +
            std::to_string(static_cast<unsigned long>(runtime_attributes)) +
            " synthetic=" +
            std::to_string(test_persistent_worker_synthetic_child_ ? 1 : 0) +
            " plan_present=" +
            std::to_string(GetFileAttributesW(worker_plan_path.c_str()) ==
                           INVALID_FILE_ATTRIBUTES ? 0 : 1) +
            " control_pipe=" + worker_control_pipe;
        append_log(diagnostic.c_str());
    }
#endif

    ServiceOwnedWorker launched;
    DWORD launch_error = ERROR_SUCCESS;
    const ServiceWorkerSupervisor::AdmitProcess admit_process =
        [this, &plan](HANDLE process, const PeerIdentity &identity,
                      DWORD *error) {
            return pipe_server_.admit_service_owned_worker_process(
                plan.worker_id, process, identity, error);
        };
    const ServiceWorkerSupervisor::RollbackAdmission rollback_admission =
        [this, &plan](const PeerIdentity &identity) {
            (void)pipe_server_.rollback_service_owned_worker_process_admission(
                plan.worker_id, identity);
        };
    const bool launch_succeeded = gated_launch
        ? worker_supervisor_.create_admitted_gated_worker(
            arguments, control_pipe_name, admit_process, rollback_admission,
            &launched, &launch_error)
        : temporary_scoped ? worker_supervisor_.create_admitted_temporary_worker(
            arguments, control_pipe_name, admit_process, rollback_admission,
            &launched, &launch_error)
        : worker_supervisor_.launch_worker(
            arguments, control_pipe_name, stop_event, 10000,
            admit_process, rollback_admission, &launched, &launch_error);

    if (!launch_succeeded && !launched.needs_cleanup() && !launched.valid()) {
        const std::string launch_detail =
            "persistent Accepted Worker launch proved no live child; durable arm may be retried error=" +
            std::to_string(launch_error);
        append_log(launch_detail.c_str());
        return PersistentMountWorkerLaunchOutcome::NoWorkerCreated;
    }
    if (!launched.valid() && !launched.needs_cleanup()) {
        append_log("persistent Accepted Worker launch returned an unowned process result");
        return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
    }
    if (!service_owned_workers_.adopt_reserved(&adoption, &launched)) {
        /* 预留成功、对象也来自本 Supervisor 时该分支表示 Host 所有权不变量损坏。 */
        append_log("persistent Accepted Worker could not enter its reserved Host quarantine slot");
        return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
    }

    ServiceOwnedWorkerTable::Lease worker;
    if (!service_owned_workers_.acquire(stable_id, &worker) || !worker) {
        append_log("persistent Accepted Worker table lease could not be acquired");
        return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
    }

    if (temporary_scoped && !test_temporary_launch_ready_event_.empty()) {
        HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, test_temporary_launch_ready_event_.c_str());
        HANDLE release = OpenEventW(SYNCHRONIZE, FALSE, test_temporary_launch_release_event_.c_str());
        const bool signaled = ready && release && SetEvent(ready);
        if (ready) CloseHandle(ready);
        if (!signaled) {
            if (release) CloseHandle(release);
            return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
        }
        HANDLE waits[] = {stop_event, release};
        const DWORD wait = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        CloseHandle(release);
        if (wait != WAIT_OBJECT_0 + 1) return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
    }
    PersistentMountOperationRecord identified;
    const auto identity_result =
        persistent_mount_operation_journal_->record_worker_identity(
            pipe_server_.service_epoch(), armed_operation.request_key,
            armed_operation.record_revision, worker->process_id(),
            worker->process_creation_time(), &identified, &plan_error);
    const bool identity_committed =
        identity_result == PersistentMountOperationJournalResult::Updated ||
        (identity_result == PersistentMountOperationJournalResult::Busy &&
         identified.phase == PersistentMountOperationPhase::WorkerIdentified &&
         identified.worker_pid == worker->process_id() &&
         identified.worker_creation_time ==
             worker->process_creation_time());
    if (!identity_committed) {
        append_log("persistent Accepted Worker PID/create-time could not be committed; exact HANDLE retained");
        return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
    }
    if (!launch_succeeded) {
        append_log("persistent Accepted Worker launch outcome is uncertain; exact HANDLE retained");
        return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
    }
    if (temporary_scoped &&
        !worker_supervisor_.release_temporary_worker_start_and_connect(
            worker.operator->(), stop_event, 10000, &launch_error)) {
        append_log("temporary Worker start/connect failed after durable identity; exact HANDLE retained");
        return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
    }
    if (gated_launch) {
        if (!test_worker_release_gate_event_name_.empty()) {
            /* SHARE-118 test-only cut point: keep the real Worker before the
             * Supervisor releases its inherited start gate, after the exact
             * PID/create-time is durable.  The stop event is deliberately a
             * second wake source so a test Host can leave the operation in
             * WorkerIdentified without ever opening the gate. */
            HANDLE release_gate = OpenEventW(
                SYNCHRONIZE, FALSE,
                test_worker_release_gate_event_name_.c_str());
            if (release_gate == nullptr) {
                append_log("persistent gated Worker release barrier could not be opened");
                return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
            }
            HANDLE wait_handles[] = {stop_event, release_gate};
            const DWORD barrier_wait = WaitForMultipleObjects(
                static_cast<DWORD>(std::size(wait_handles)), wait_handles,
                FALSE, INFINITE);
            CloseHandle(release_gate);
            if (barrier_wait != WAIT_OBJECT_0 + 1) {
                append_log("persistent gated Worker release barrier stopped before gate release");
                return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
            }
        }
        PersistentMountOperationRecord release_armed;
        if (persistent_mount_operation_journal_->arm_worker_start_release(
                pipe_server_.service_epoch(), identified.request_key,
                identified.record_revision, worker->process_id(),
                worker->process_creation_time(), &release_armed,
                &plan_error) != PersistentMountOperationJournalResult::Updated ||
            release_armed.phase != PersistentMountOperationPhase::WorkerStartArmed) {
            append_log("persistent gated Worker release intent could not be durably armed; exact HANDLE retained");
            return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
        }
        identified = std::move(release_armed);
        /* A barrier wake and Service STOP may race after the wait returns;
         * do not open the gate once the launch queue has entered draining. */
        if (stop_event != nullptr &&
            WaitForSingleObject(stop_event, 0) != WAIT_TIMEOUT) {
            append_log("persistent gated Worker release skipped after Service STOP");
            return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
        }
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && \
    defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
        const bool release_ok = !test_worker_post_release_barrier_event_name_.empty()
            ? worker_supervisor_.release_gated_worker_start_without_control_listener_for_test(
                  worker.operator->(), &launch_error)
            : worker_supervisor_.release_gated_worker_start(
                  worker.operator->(), &launch_error);
#else
        const bool release_ok = worker_supervisor_.release_gated_worker_start(
            worker.operator->(), &launch_error);
#endif
        if (!release_ok) {
            append_log("persistent gated Worker could not release its exact start gate");
            return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
        }
        if (!test_worker_post_release_barrier_event_name_.empty()) {
            /* SHARE-119 test-only cut point: release intent is durable and the
             * named gate is signaled, but the first private pipe listener is
             * still held by this Host. */
            HANDLE post_release = OpenEventW(
                SYNCHRONIZE, FALSE,
                test_worker_post_release_barrier_event_name_.c_str());
            if (post_release == nullptr) {
                append_log("persistent gated Worker post-release barrier could not be opened");
                return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
            }
            if (!test_worker_post_release_ready_event_name_.empty()) {
                HANDLE post_release_ready = OpenEventW(
                    EVENT_MODIFY_STATE, FALSE,
                    test_worker_post_release_ready_event_name_.c_str());
                DWORD ready_error = ERROR_SUCCESS;
                if (post_release_ready == nullptr) {
                    ready_error = GetLastError();
                } else if (SetEvent(post_release_ready) == FALSE) {
                    ready_error = GetLastError();
                }
                if (ready_error != ERROR_SUCCESS) {
                    if (post_release_ready != nullptr)
                        CloseHandle(post_release_ready);
                    CloseHandle(post_release);
                    append_log(("persistent gated Worker post-release ready signal failed (win32=" +
                        std::to_string(static_cast<unsigned long>(ready_error)) + ")").c_str());
                    return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
                }
                CloseHandle(post_release_ready);
            }
            HANDLE wait_handles[] = {stop_event, post_release};
            const DWORD barrier_wait = WaitForMultipleObjects(
                static_cast<DWORD>(std::size(wait_handles)), wait_handles,
                FALSE, INFINITE);
            CloseHandle(post_release);
            if (barrier_wait != WAIT_OBJECT_0 + 1) {
                append_log("persistent gated Worker post-release barrier stopped before control attach");
                return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
            }
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && \
    defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
            if (!worker_supervisor_.create_gated_worker_control_listener_for_test(
                    worker.operator->(), &launch_error)) {
                append_log("persistent gated Worker test listener recreation failed after release barrier");
                return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
            }
#endif
        }
        if (!worker_supervisor_.connect_gated_worker_control_pipe(
                worker.operator->(), stop_event, 10000, &launch_error)) {
            append_log("persistent gated Worker could not connect its exact control pipe");
            return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
        }
    }

    DWORD ready_error = ERROR_SUCCESS;
    /* 在精确进程 HANDLE 已归 Host、且 PID/create-time 已持久化后，取消
     * 不再代表“未启动”。继续有界 READY/receipt 事务，避免常规 Service
     * STOP 把仍可接管的启动留在无恢复策略的 WorkerIdentified 中间态。 */
    if (!worker->observe_initial_ready(
            plan.mount_id, plan.worker_id, pipe_server_.service_epoch(),
            fastfs_worker_descriptor_ref{}, nullptr, 15000, &ready_error)) {
        append_log(("persistent Accepted Worker initial READY handshake failed; exact HANDLE retained error=" +
            std::to_string(static_cast<unsigned long>(ready_error)) +
            " worker_status=" +
            std::to_string(static_cast<unsigned long>(
                worker->last_reported_status())) +
            " worker_state=" +
            std::to_string(worker->last_reported_state()) +
            " worker_phase=" +
            std::to_string(worker->last_reported_phase()) +
            " registration_denial=" +
            pipe_server_.last_registration_denial()).c_str());
        return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
    }
    RegistrationLease registration;
    const bool registration_copied =
        worker->copy_ready_registration_lease(&registration);
    const bool registration_epoch_matches = registration_copied &&
        registration.service_epoch == pipe_server_.service_epoch();
    DWORD registration_error = ERROR_SUCCESS;
    const bool registration_active = registration_epoch_matches &&
        pipe_server_.is_service_owned_worker_registration_active_for_launch_commit(
            registration, &registration_error);
    const bool registration_peer_matches = registration_copied &&
        identity_matches_exact_peer(registration.peer, worker->identity());
    if (!registration_copied || !registration_epoch_matches ||
        !registration_active || !registration_peer_matches) {
        const std::string detail =
            "persistent Accepted Worker READY registration proof failed: copied=" +
            std::to_string(registration_copied ? 1 : 0) +
            " epoch=" + std::to_string(registration_epoch_matches ? 1 : 0) +
            " active=" + std::to_string(registration_active ? 1 : 0) +
            " registration_error=" + std::to_string(registration_error) +
            " peer=" + std::to_string(registration_peer_matches ? 1 : 0) +
            " host_state=" + std::to_string(static_cast<unsigned>(state()));
        append_log(detail.c_str());
        return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
    }

    PersistentMountOperationRecoveryEvidence evidence;
    evidence.current_service_epoch = pipe_server_.service_epoch();
    evidence.worker = PersistentMountOperationWorkerObservation::ExactAlive;
    evidence.observed_worker_id = identified.worker_id;
    evidence.observed_worker_pid = identified.worker_pid;
    evidence.observed_worker_creation_time =
        identified.worker_creation_time;
    evidence.worker_registration_matches = true;
    evidence.registration_epoch = registration.service_epoch;
    evidence.worker_control_ready =
        worker->control_ready_for_epoch(pipe_server_.service_epoch());
    const bool catalog_already_committed =
        identified.committed_catalog_revision ==
            identified.target_definition.revision;
    evidence.catalog = catalog_already_committed
        ? PersistentMountOperationCatalogObservation::ExactTargetCommitted
        : PersistentMountOperationCatalogObservation::AtExpectedRevision;
    evidence.observed_catalog_revision = catalog_already_committed
        ? identified.target_definition.revision
        : identified.expected_catalog_revision;
    PersistentMountOperationRecord catalog_committed;
    if (!evidence.worker_control_ready ||
        persistent_mount_operation_journal_->publish_ready_worker_mount_target(
            pipe_server_.service_epoch(), identified.request_key,
            identified.record_revision, evidence, &catalog_committed,
            &plan_error) !=
            PersistentMountOperationJournalResult::CatalogPublished) {
        append_log("persistent Accepted Worker READY could not publish exact catalog target");
        return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
    }

    evidence.catalog =
        PersistentMountOperationCatalogObservation::ExactTargetCommitted;
    evidence.observed_catalog_revision =
        catalog_committed.target_definition.revision;
    PersistentMountOperationRecord committed;
    const auto commit_result = persistent_mount_operation_journal_->record_catalog_commit(
            pipe_server_.service_epoch(), catalog_committed.request_key,
            catalog_committed.record_revision, evidence, &committed,
            &plan_error);
    if (commit_result != PersistentMountOperationJournalResult::Updated) {
        const std::string detail =
            "persistent Accepted Worker catalog commit receipt failed; exact Worker retained result=" +
            std::to_string(static_cast<unsigned>(commit_result)) +
            " error=" + plan_error + " platform=" + std::to_string(GetLastError());
        append_log(detail.c_str());
        return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
    }
    PersistentMountOperationRecord ready;
    const PersistentMountOperationJournalResult ready_result =
        persistent_mount_operation_journal_->confirm_ready(
            pipe_server_.service_epoch(), committed.request_key,
            committed.record_revision, evidence, &ready, &plan_error);
    if (ready_result != PersistentMountOperationJournalResult::Updated ||
        ready.phase != PersistentMountOperationPhase::Ready) {
        const std::string detail =
            "persistent Accepted Worker Ready receipt failed; exact Worker retained result=" +
            std::to_string(static_cast<unsigned>(ready_result)) +
            " phase=" + std::to_string(static_cast<unsigned>(ready.phase)) +
            " revision=" + std::to_string(ready.record_revision) +
            " error=" + plan_error;
        append_log(detail.c_str());
        return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
    }
    return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
}

bool ServiceHost::recover_persistent_ready_workers(DWORD *error)
{
    if (error != nullptr) *error = ERROR_SUCCESS;
    auto fail = [this, error](DWORD code, const char *message) {
        try {
            std::string detail = message == nullptr ? std::string() : message;
            detail += " error=" + std::to_string(code);
            append_log(detail.c_str());
        } catch (...) {
            append_log(message);
        }
        if (error != nullptr) *error = code;
        SetLastError(code);
        return false;
    };
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    if (test_skip_persistent_worker_recovery_) {
        append_log("test-only persistent Worker recovery bypass enabled");
        return true;
    }
#endif
    if (persistent_mount_operation_journal_ == nullptr) return true;

    std::vector<PersistentMountOperationRecord> operations;
    std::string journal_error;
    if (!persistent_mount_operation_journal_->load_all(
            &operations, &journal_error)) {
        return fail(ERROR_INVALID_DATA,
                    "persistent mount journal reload before Worker recovery failed");
    }
    constexpr DWORD k_ready_worker_recovery_total_budget_ms = 120000;
    constexpr DWORD k_ready_worker_recovery_step_timeout_ms = 10000;
    const ULONGLONG recovery_deadline =
        GetTickCount64() + k_ready_worker_recovery_total_budget_ms;
    const auto remaining_timeout = [recovery_deadline]() noexcept {
        const ULONGLONG now = GetTickCount64();
        if (now >= recovery_deadline) return DWORD{0};
        return static_cast<DWORD>(std::min<ULONGLONG>(
            k_ready_worker_recovery_step_timeout_ms,
            recovery_deadline - now));
    };

    for (const PersistentMountOperationRecord &operation : operations) {
        // 临时模式没有自动恢复期望：Service 重启后只保留诊断 receipt。
        // 不启动 replacement，也不让一次临时首启失败令整个 Service 无法启动。
        // 存活旧 Worker 的可选 exact rebind 未准入，不在这里猜测接管。
        if (operation.target_definition.lifetime == MountLifetime::Temporary) {
            append_log("temporary operation retained for diagnosis; epoch recovery skipped");
            continue;
        }
        if (operation.phase == PersistentMountOperationPhase::Accepted ||
            operation.phase == PersistentMountOperationPhase::Cancelled ||
            operation.phase == PersistentMountOperationPhase::Removed) {
            continue;
        }
        if (operation.phase == PersistentMountOperationPhase::Removing) {
            /* Removing is already a durable teardown fence.  A new Service
             * epoch has no original Worker HANDLE/registration lease, so it
             * must leave the operation and .fpm in place and start with the
             * operation wire still fenced; the coordinator may retry later
             * only after obtaining a new exact proof.  Never reinterpret a
             * missing table entry or a stale PID as ExactDead here. */
            append_log("persistent Removing operation retained for a later exact-identity retry");
            continue;
        }
        const bool gated_launch =
            operation.launch_protocol ==
            PersistentMountLaunchProtocol::JobPinnedGateV1;
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && \
    defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
        /* The gated recovery seam is intentionally test-only until the
         * production Service has an independently verified worker bundle and
         * Job namespace.  WorkerIdentified is the closed-gate legacy cutpoint;
         * WorkerStartArmed is the durable release-intent cutpoint. */
        if (gated_launch && !test_persistent_worker_gated_launch_enabled_) {
            return fail(ERROR_NOT_SUPPORTED,
                        "persistent Worker uses a gated recovery protocol outside the isolated test seam");
        }
#else
        if (gated_launch) {
            return fail(ERROR_NOT_SUPPORTED,
                        "persistent Worker uses an unsupported JobPinnedGateV1 recovery protocol");
        }
#endif
        if (gated_launch &&
            operation.phase != PersistentMountOperationPhase::WorkerIdentified &&
            operation.phase != PersistentMountOperationPhase::WorkerStartArmed &&
            operation.phase != PersistentMountOperationPhase::CatalogCommitted &&
            operation.phase != PersistentMountOperationPhase::Ready) {
            return fail(ERROR_NOT_SUPPORTED,
                        "persistent gated recovery requires a durable Worker lifecycle phase");
        }
        const bool already_ready =
            operation.phase == PersistentMountOperationPhase::Ready;
        const bool catalog_committed =
            operation.phase == PersistentMountOperationPhase::CatalogCommitted;
        const bool worker_identified =
            operation.phase == PersistentMountOperationPhase::WorkerIdentified;
        const bool worker_start_armed =
            operation.phase == PersistentMountOperationPhase::WorkerStartArmed;
        const bool precommit_worker = worker_identified || worker_start_armed;
        if (!already_ready && !catalog_committed && !precommit_worker) {
            /* LaunchArmed has no durable PID; removal phases need their own
             * coordinator and must not be guessed. */
            const std::string detail =
                "persistent mount operation phase=" +
                std::to_string(static_cast<unsigned>(operation.phase)) +
                " requires an unsupported recovery phase";
            return fail(ERROR_RETRY, detail.c_str());
        }
        if (WaitForSingleObject(lifecycle_.stop_event(), 0) != WAIT_TIMEOUT) {
            return fail(ERROR_CANCELLED,
                        "Service stop cancelled persistent Worker recovery");
        }
        if (remaining_timeout() == 0) {
            return fail(ERROR_TIMEOUT,
                        "persistent Worker startup recovery budget expired");
        }
        /* WorkerIdentified/WorkerStartArmed 有两种合法 catalog 状态：普通首启
         * 尚未发布 target（committed=0），以及 strict retry 已复用旧 Ready 的
         * 精确 target（committed=target revision）但尚未写新的 Ready receipt。
         * 其他非零 revision 不能被当作当前 operation 的提交证明。 */
        const bool precommit_catalog_state_valid =
            !precommit_worker || operation.committed_catalog_revision == 0 ||
            operation.committed_catalog_revision ==
                operation.target_definition.revision;
        if (!worker_supervisor_.ready() ||
            !persistent_mount_catalog_ready_ ||
            operation.record_revision == 0 || operation.worker_pid == 0 ||
            operation.worker_creation_time == 0 ||
            !precommit_catalog_state_valid ||
            (!precommit_worker && operation.committed_catalog_revision !=
                operation.target_definition.revision) ||
            operation.target_definition.revision <=
                operation.expected_catalog_revision) {
            return fail(ERROR_INVALID_DATA,
                        "persistent Worker identity or catalog receipt is invalid");
        }

        fastfs_worker_id stable_worker_id{};
        if (!persistent_mount_worker_id(
                operation.target_definition.mount_id, &stable_worker_id) ||
            !fastfs_runtime_id_equal(&stable_worker_id,
                                     &operation.worker_id)) {
            return fail(ERROR_INVALID_DATA,
                        "persistent committed Worker ID does not match its mount ID");
        }
        fastfs::worker::MountWorkerPlan plan;
        fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
        std::string plan_error;
        if (!build_persistent_mount_worker_plan(
                operation, &plan, &plan_status, &plan_error)) {
            return fail(ERROR_NOT_SUPPORTED,
                        "persistent committed Worker plan cannot be reconstructed");
        }
        if (plan.shared_base_section) {
            /* shared-base 的 Host 恢复只接回仍存活的原 Worker。Worker
             * 在 READY handshake 前会用新 registration 调用
             * STORE_RECONCILE_VIEW；该请求由 Service 以 OwnerPin journal、
             * 原 proof、当前精确 pipe peer 和 Store ledger 交叉核对，不能
             * 走 NoOwner 的 exact-death/new-PID retry 分支。 */
            if (operation.owner_disposition !=
                    PersistentMountOwnerDisposition::OwnerPinRequired ||
                !operation.target_definition.shared_base_section) {
                return fail(ERROR_NOT_SUPPORTED,
                            "persistent shared Worker lacks OwnerPinRequired disposition");
            }
        } else if (!plan.shared_object_descriptor.empty()) {
            return fail(ERROR_NOT_SUPPORTED,
                        "persistent non-shared Worker has an unexpected shared descriptor");
        }

        std::vector<PersistentMountDefinition> catalog_definitions;
        if (!persistent_mount_catalog_->load_all(
                &catalog_definitions, &journal_error)) {
            return fail(ERROR_INVALID_DATA,
                        "persistent catalog reload before Worker reattach failed");
        }
        const auto definition = std::find_if(
            catalog_definitions.begin(), catalog_definitions.end(),
            [&operation](const PersistentMountDefinition &candidate) {
                return fastfs_runtime_id_equal(
                    &candidate.mount_id,
                    &operation.target_definition.mount_id);
            });
        const bool catalog_target = definition != catalog_definitions.end() &&
            definition->revision == operation.target_definition.revision &&
            same_persistent_mount_definition(
                *definition, operation.target_definition);
        const bool catalog_expected =
            (definition == catalog_definitions.end() &&
             operation.expected_catalog_revision == 0) ||
            (definition != catalog_definitions.end() &&
             definition->revision == operation.expected_catalog_revision);
        if ((precommit_worker && !catalog_target && !catalog_expected) ||
            (!precommit_worker && !catalog_target)) {
            return fail(ERROR_REVISION_MISMATCH,
                        "persistent committed Worker catalog target is not exact");
        }

        PersistentMountOperationRecord latest;
        const bool journal_identity_matches =
            persistent_mount_operation_journal_->lookup(
                operation.request_key, operation.subject_sid,
                &latest, &journal_error) ==
                PersistentMountOperationJournalResult::Found &&
            (already_ready
                 ? same_ready_operation_identity(operation, latest)
                 : (catalog_committed
                        ? same_catalog_committed_operation_identity(
                              operation, latest)
                        : (worker_start_armed
                               ? same_worker_start_armed_operation_identity(
                                     operation, latest)
                               : same_worker_identified_operation_identity(
                                     operation, latest))));
        if (!journal_identity_matches) {
            return fail(ERROR_REVISION_MISMATCH,
                        "persistent committed Worker journal changed before reattach");
        }

        std::wstring control_pipe_name;
        if (!ascii_pipe_name_to_wide(operation.worker_control_pipe,
                                     &control_pipe_name)) {
            return fail(ERROR_INVALID_NAME,
                        "persistent committed Worker pipe name is invalid");
        }

        /*
         * A durable Ready record, or the narrower CatalogCommitted cutpoint
         * before its final Ready receipt, may admit a new PID only after the
         * Supervisor proves the old PID/create-time dead.  Both paths require
         * explicit NoOwner, non-shared, legacy protocol, exact target commit,
         * current owner fence and bounded retry CAS.  Shared/gated/unknown
         * records remain fail-closed until their own proof contract exists.
         */
        if ((already_ready || catalog_committed) && !gated_launch &&
            operation.owner_disposition == PersistentMountOwnerDisposition::NoOwner &&
            !operation.target_definition.shared_base_section &&
            catalog_target) {
            DWORD death_error = ERROR_SUCCESS;
            const bool exact_dead = worker_supervisor_.prove_exact_worker_death(
                control_pipe_name, operation.worker_pid,
                operation.worker_creation_time, &death_error);
            if (!exact_dead && death_error != ERROR_PROCESS_ABORTED) {
                append_log(("persistent Ready Worker death proof detail pid=" +
                    std::to_string(static_cast<unsigned long>(operation.worker_pid)) +
                    " creation=" + std::to_string(
                        static_cast<unsigned long long>(operation.worker_creation_time)) +
                    " pipe_bytes=" + std::to_string(
                        static_cast<unsigned long long>(control_pipe_name.size())) +
                    " supervisor_ready=" + std::to_string(
                        worker_supervisor_.ready() ? 1 : 0) +
                    " error=" + std::to_string(static_cast<unsigned long>(death_error))).c_str());
                return fail(death_error == ERROR_SUCCESS
                                ? ERROR_ACCESS_DENIED : death_error,
                            "persistent Ready Worker death could not be proved exactly");
            }
            if (exact_dead) {
                if (operation.target_definition.lifetime == MountLifetime::Temporary) {
                    append_log("temporary Worker exact-dead; replacement recovery forbidden");
                    continue;
                }
                std::wstring retry_pipe_name;
                DWORD pipe_error = ERROR_SUCCESS;
                if (!ServiceWorkerSupervisor::generate_control_pipe_name(
                        &retry_pipe_name, &pipe_error)) {
                    return fail(pipe_error == ERROR_SUCCESS
                                    ? ERROR_INVALID_NAME : pipe_error,
                                "persistent Ready Worker retry pipe could not be generated");
                }
                std::string retry_pipe;
                if (!wide_pipe_name_to_ascii(retry_pipe_name, &retry_pipe)) {
                    return fail(ERROR_INVALID_NAME,
                                "persistent Ready Worker retry pipe name could not be encoded");
                }

                PersistentMountOperationRecoveryEvidence retry_evidence;
                retry_evidence.current_service_epoch = pipe_server_.service_epoch();
                retry_evidence.worker =
                    PersistentMountOperationWorkerObservation::ExactDead;
                retry_evidence.observed_worker_id = operation.worker_id;
                retry_evidence.observed_worker_pid = operation.worker_pid;
                retry_evidence.observed_worker_creation_time =
                    operation.worker_creation_time;
                /* New epoch has no active registration for the old exact
                 * Worker; this is a positive local fence, not an inference
                 * from a missing PID. */
                retry_evidence.worker_registration_cleared = true;
                retry_evidence.catalog =
                    PersistentMountOperationCatalogObservation::ExactTargetCommitted;
                retry_evidence.observed_catalog_revision =
                    operation.target_definition.revision;
                retry_evidence.owner_fenced = true;
                retry_evidence.fenced_worker_id = operation.worker_id;
                retry_evidence.fenced_worker_pid = operation.worker_pid;
                retry_evidence.fenced_worker_creation_time =
                    operation.worker_creation_time;
                retry_evidence.owner_fence_service_epoch =
                    pipe_server_.service_epoch();
                retry_evidence.owner_fence_revision = operation.record_revision;

                PersistentMountOperationRecord armed;
                std::wstring retry_plan_path;
                const PersistentMountOperationJournalResult retry_result =
                    catalog_committed
                        ? persistent_mount_operation_journal_->
                              retry_catalog_committed_no_owner_after_fenced_death(
                                  pipe_server_.service_epoch(),
                                  operation.request_key,
                                  operation.record_revision,
                                  retry_evidence, retry_pipe, &armed,
                                  &journal_error, &retry_plan_path)
                        : persistent_mount_operation_journal_->
                              retry_ready_no_owner_after_fenced_death(
                                  pipe_server_.service_epoch(),
                                  operation.request_key,
                                  operation.record_revision,
                                  retry_evidence, retry_pipe, &armed,
                                  &journal_error, &retry_plan_path);
                if (retry_result !=
                        PersistentMountOperationJournalResult::Updated ||
                    armed.phase != PersistentMountOperationPhase::LaunchArmed ||
                    retry_plan_path.empty()) {
                    return fail(retry_result ==
                                    PersistentMountOperationJournalResult::Busy
                                    ? ERROR_BUSY : ERROR_INVALID_DATA,
                                "persistent Ready Worker exact-death retry could not be armed");
                }

                const PersistentMountWorkerLaunchOutcome launch_outcome =
                        launch_persistent_accepted_worker(
                            armed, retry_plan_path, retry_pipe,
                            lifecycle_.stop_event(), true);
                if (launch_outcome ==
                    PersistentMountWorkerLaunchOutcome::NoWorkerCreated) {
                    return fail(ERROR_PROCESS_ABORTED,
                                "persistent committed Worker exact-death retry created no owned Worker");
                }

                PersistentMountOperationRecord retried;
                if (persistent_mount_operation_journal_->lookup(
                        operation.request_key, operation.subject_sid,
                        &retried, &journal_error) !=
                        PersistentMountOperationJournalResult::Found ||
                    retried.phase != PersistentMountOperationPhase::Ready ||
                    retried.service_epoch != pipe_server_.service_epoch() ||
                    retried.worker_pid == 0 ||
                    retried.worker_creation_time == 0 ||
                    (retried.worker_pid == operation.worker_pid &&
                     retried.worker_creation_time ==
                         operation.worker_creation_time)) {
                    return fail(ERROR_INVALID_DATA,
                                "persistent committed Worker exact-death retry did not reach a new durable Ready identity");
                }
                append_log("persistent committed Worker exact-death retry launched a new PID and reached Ready");
                continue;
            }
        }

        SecurityId stable_security_id{};
        if (!security_id_from_runtime_id(operation.worker_id,
                                         &stable_security_id)) {
            return fail(ERROR_INVALID_DATA,
                        "persistent committed Worker table ID is invalid");
        }
        ServiceOwnedWorkerTable::AdoptionReservation adoption;
        if (!service_owned_workers_.reserve_adoption(
                stable_security_id, &adoption)) {
            return fail(ERROR_ALREADY_EXISTS,
                        "persistent committed Worker table ID is already reserved");
        }

        DWORD worker_error = ERROR_SUCCESS;
        ServiceOwnedWorker process_only;
        bool gate_released = false;
        const DWORD attach_timeout = remaining_timeout();
        if (attach_timeout == 0) {
            return fail(ERROR_TIMEOUT,
                        "persistent Worker startup recovery budget expired before process attach");
        }
        const bool prepared = gated_launch
            ? (worker_identified
                   ? worker_supervisor_.prepare_unreleased_gated_worker_for_recovery(
                         control_pipe_name, operation.worker_pid,
                         operation.worker_creation_time, &process_only,
                         &worker_error)
                   : worker_supervisor_.prepare_gated_worker_for_recovery(
                         control_pipe_name, operation.worker_pid,
                         operation.worker_creation_time, &gate_released,
                         &process_only, &worker_error))
            : worker_supervisor_.prepare_existing_worker_for_reattach(
                control_pipe_name, operation.worker_pid,
                operation.worker_creation_time, &process_only,
                &worker_error);
        if (!prepared) {
            return fail(worker_error == ERROR_SUCCESS
                            ? ERROR_ACCESS_DENIED : worker_error,
                        "persistent committed Worker process identity could not be reopened");
        }
        if (gated_launch &&
            (worker_identified
                 ? !process_only.gated_launch_pending()
                 : !process_only.gated_start_released() &&
                       !process_only.gated_launch_pending())) {
            return fail(ERROR_NOT_SUPPORTED,
                        "persistent gated recovery did not prove a valid gate state");
        }
        if (!process_only.needs_cleanup() ||
            !service_owned_workers_.adopt_reserved(&adoption,
                                                    &process_only)) {
            return fail(ERROR_INVALID_STATE,
                        "persistent committed Worker process handle could not enter quarantine table");
        }

        ServiceOwnedWorkerTable::Lease worker;
        if (!service_owned_workers_.acquire(stable_security_id, &worker) ||
            !worker || worker->observe_process(
                operation.worker_pid, operation.worker_creation_time) !=
                ServiceOwnedWorkerProcessObservation::ExactAlive) {
            return fail(ERROR_INVALID_STATE,
                        "persistent committed Worker table lease is not exact alive");
        }
        if (!pipe_server_.admit_service_owned_worker_process(
                operation.worker_id, worker->process_handle(),
                worker->identity(), &worker_error)) {
            return fail(worker_error == ERROR_SUCCESS
                            ? ERROR_ACCESS_DENIED : worker_error,
                        "persistent committed Worker current-epoch admission failed");
        }
        const DWORD pipe_timeout = std::min(attach_timeout,
                                            remaining_timeout());
        if (pipe_timeout == 0) {
            return fail(ERROR_TIMEOUT,
                        "persistent Worker startup recovery budget expired before private pipe attach");
        }
        bool gated_pipe_attached = !gated_launch;
        if (gated_launch) {
            if (worker->gated_launch_pending()) {
                gated_pipe_attached = worker_supervisor_.release_gated_worker_start(
                    worker.operator->(), &worker_error);
            } else {
                /* CatalogCommitted/Ready and an already-consumed
                 * WorkerStartArmed gate are mature reconnect states.  The
                 * generic supervisor proof has already established that the
                 * gate was released; do not call SetEvent again. */
                gated_pipe_attached = worker->gated_start_released();
            }
            if (gated_pipe_attached) {
                gated_pipe_attached =
                    worker_supervisor_.connect_gated_worker_control_pipe(
                        worker.operator->(), lifecycle_.stop_event(),
                        pipe_timeout, &worker_error);
            }
        }
        const bool pipe_attached = gated_launch
            ? gated_pipe_attached
            : worker_supervisor_.reattach_tracked_worker_control_pipe(
                  &*worker, lifecycle_.stop_event(), pipe_timeout,
                  &worker_error);
        if (!pipe_attached) {
            return fail(worker_error == ERROR_SUCCESS
                            ? ERROR_BROKEN_PIPE : worker_error,
                        "persistent committed Worker private pipe reattach failed");
        }
        const DWORD handshake_timeout = remaining_timeout();
        if (handshake_timeout == 0) {
            return fail(ERROR_TIMEOUT,
                        "persistent Worker recovery budget expired before READY handshake");
        }
        const bool handshake_ok = gated_launch
            ? (precommit_worker
                   ? worker->observe_initial_ready(
                         operation.target_definition.mount_id,
                         operation.worker_id, pipe_server_.service_epoch(),
                         fastfs_worker_descriptor_ref{}, lifecycle_.stop_event(),
                         handshake_timeout, &worker_error)
                   : worker->complete_control_reconnect(
                         operation.target_definition.mount_id,
                         operation.worker_id, pipe_server_.service_epoch(),
                         fastfs_worker_descriptor_ref{}, lifecycle_.stop_event(),
                         handshake_timeout, &worker_error))
            : worker->complete_control_reconnect(
                  operation.target_definition.mount_id,
                  operation.worker_id, pipe_server_.service_epoch(),
                  fastfs_worker_descriptor_ref{}, lifecycle_.stop_event(),
                  handshake_timeout, &worker_error);
        if (!handshake_ok) {
            return fail(worker_error == ERROR_SUCCESS
                            ? ERROR_ACCESS_DENIED : worker_error,
                        "persistent committed Worker reconnect READY handshake failed");
        }

        RegistrationLease registration;
        if (!worker->copy_ready_registration_lease(&registration) ||
            registration.service_epoch != pipe_server_.service_epoch() ||
            !pipe_server_.is_service_owned_worker_registration_active(
                registration) ||
            !identity_matches_exact_peer(registration.peer,
                                         worker->identity())) {
            return fail(ERROR_ACCESS_DENIED,
                        "persistent committed Worker current registration token is not active");
        }

        catalog_definitions.clear();
        if (!persistent_mount_catalog_->load_all(
                &catalog_definitions, &journal_error)) {
            return fail(ERROR_INVALID_DATA,
                        "persistent catalog reload after Worker READY failed");
        }
        const auto ready_definition = std::find_if(
            catalog_definitions.begin(), catalog_definitions.end(),
            [&operation](const PersistentMountDefinition &candidate) {
                return fastfs_runtime_id_equal(
                    &candidate.mount_id,
                    &operation.target_definition.mount_id);
            });
        const bool target_committed =
            ready_definition != catalog_definitions.end() &&
            ready_definition->revision == operation.target_definition.revision &&
            same_persistent_mount_definition(
                *ready_definition, operation.target_definition);
        const bool expected_revision_unchanged =
            (ready_definition == catalog_definitions.end() &&
             operation.expected_catalog_revision == 0) ||
            (ready_definition != catalog_definitions.end() &&
             ready_definition->revision == operation.expected_catalog_revision);
        if ((precommit_worker && !target_committed &&
             !expected_revision_unchanged) ||
            (!precommit_worker && !target_committed)) {
            return fail(ERROR_REVISION_MISMATCH,
                        "persistent Worker target/catalog revision changed during reattach");
        }
        latest = PersistentMountOperationRecord{};
        if (persistent_mount_operation_journal_->lookup(
                operation.request_key, operation.subject_sid,
                &latest, &journal_error) !=
                PersistentMountOperationJournalResult::Found ||
                !(already_ready
                      ? same_ready_operation_identity(operation, latest)
                      : (catalog_committed
                             ? same_catalog_committed_operation_identity(
                                   operation, latest)
                             : (worker_start_armed
                                    ? same_worker_start_armed_operation_identity(
                                          operation, latest)
                                    : same_worker_identified_operation_identity(
                                          operation, latest))))) {
            return fail(ERROR_REVISION_MISMATCH,
                        "persistent committed Worker journal changed during reattach");
        }

        PersistentMountOperationRecoveryEvidence evidence;
        evidence.current_service_epoch = pipe_server_.service_epoch();
        evidence.worker = PersistentMountOperationWorkerObservation::ExactAlive;
        evidence.observed_worker_id = operation.worker_id;
        evidence.observed_worker_pid = operation.worker_pid;
        evidence.observed_worker_creation_time =
            operation.worker_creation_time;
        evidence.worker_registration_matches = true;
        evidence.registration_epoch = registration.service_epoch;
        evidence.worker_control_ready =
            worker->control_ready_for_epoch(pipe_server_.service_epoch());
        evidence.catalog = target_committed
            ? PersistentMountOperationCatalogObservation::ExactTargetCommitted
            : PersistentMountOperationCatalogObservation::AtExpectedRevision;
        evidence.observed_catalog_revision = target_committed
            ? operation.target_definition.revision
            : operation.expected_catalog_revision;
        if (already_ready) {
            if (reconcile_persistent_mount_operation(operation, evidence) !=
                PersistentMountOperationRecoveryAction::ReadyByCurrentEvidence) {
                return fail(ERROR_INVALID_DATA,
                            "persistent Ready Worker recovery evidence is incomplete");
            }
        } else if (catalog_committed) {
            if (reconcile_persistent_mount_operation(operation, evidence) !=
                PersistentMountOperationRecoveryAction::ReadyTransitionAdmissible) {
                return fail(ERROR_INVALID_DATA,
                            "CatalogCommitted operation lacks exact READY transition evidence");
            }
            PersistentMountOperationRecord ready;
            if (persistent_mount_operation_journal_->confirm_ready(
                    pipe_server_.service_epoch(), operation.request_key,
                    latest.record_revision, evidence, &ready,
                    &journal_error) !=
                    PersistentMountOperationJournalResult::Updated ||
                ready.phase != PersistentMountOperationPhase::Ready ||
                ready.worker_pid != operation.worker_pid ||
                ready.worker_creation_time != operation.worker_creation_time ||
                ready.committed_catalog_revision !=
                    operation.committed_catalog_revision) {
                return fail(ERROR_INVALID_DATA,
                            "CatalogCommitted operation could not atomically enter Ready");
            }
            append_log("persistent CatalogCommitted Worker finalized Ready by current epoch evidence");
        } else if (target_committed &&
                   operation.committed_catalog_revision ==
                       operation.target_definition.revision) {
            /* strict retry may leave WorkerIdentified after the exact .fpm
             * target was already committed.  Do not publish or receipt the
             * same target a second time; consume the current READY proof and
             * advance directly to Ready. */
            if (reconcile_persistent_mount_operation(operation, evidence) !=
                PersistentMountOperationRecoveryAction::ReadyTransitionAdmissible) {
                return fail(ERROR_INVALID_DATA,
                            "committed retry Worker lacks exact READY transition evidence");
            }
            PersistentMountOperationRecord ready;
            if (persistent_mount_operation_journal_->confirm_ready(
                    pipe_server_.service_epoch(), operation.request_key,
                    latest.record_revision, evidence, &ready,
                    &journal_error) !=
                    PersistentMountOperationJournalResult::Updated ||
                ready.phase != PersistentMountOperationPhase::Ready ||
                ready.worker_pid != operation.worker_pid ||
                ready.worker_creation_time != operation.worker_creation_time ||
                ready.committed_catalog_revision !=
                    operation.committed_catalog_revision) {
                return fail(ERROR_INVALID_DATA,
                            "committed retry Worker could not atomically enter Ready");
            }
            append_log("persistent retry WorkerIdentified with committed target finalized Ready");
        } else {
            PersistentMountOperationRecord published;
            if (persistent_mount_operation_journal_->publish_ready_worker_mount_target(
                    pipe_server_.service_epoch(), operation.request_key,
                    latest.record_revision, evidence, &published,
                    &journal_error) !=
                    PersistentMountOperationJournalResult::CatalogPublished ||
                published.phase != operation.phase) {
                return fail(ERROR_INVALID_DATA,
                            "pre-commit Worker operation could not publish/verify its exact catalog target");
            }
            evidence.catalog =
                PersistentMountOperationCatalogObservation::ExactTargetCommitted;
            evidence.observed_catalog_revision =
                operation.target_definition.revision;
            if (reconcile_persistent_mount_operation(operation, evidence) !=
                PersistentMountOperationRecoveryAction::CatalogCommitReceiptPending) {
                return fail(ERROR_INVALID_DATA,
                            "pre-commit Worker operation lacks exact catalog commit evidence");
            }
            PersistentMountOperationRecord committed;
            if (persistent_mount_operation_journal_->record_catalog_commit(
                    pipe_server_.service_epoch(), operation.request_key,
                    latest.record_revision, evidence, &committed,
                    &journal_error) !=
                    PersistentMountOperationJournalResult::Updated ||
                committed.phase != PersistentMountOperationPhase::CatalogCommitted) {
                return fail(ERROR_INVALID_DATA,
                            "pre-commit Worker operation could not persist catalog commit receipt");
            }
            PersistentMountOperationRecord ready;
            if (persistent_mount_operation_journal_->confirm_ready(
                    pipe_server_.service_epoch(), operation.request_key,
                    committed.record_revision, evidence, &ready,
                    &journal_error) !=
                    PersistentMountOperationJournalResult::Updated ||
                ready.phase != PersistentMountOperationPhase::Ready ||
                ready.worker_pid != operation.worker_pid ||
                ready.worker_creation_time != operation.worker_creation_time) {
                return fail(ERROR_INVALID_DATA,
                            "pre-commit Worker operation could not atomically enter Ready");
            }
            append_log("persistent pre-commit Worker published catalog and finalized Ready by current epoch evidence");
        }
        if (already_ready)
            append_log("persistent Ready Worker reattached with current registration and catalog proof");
    }

    /* WorkerIdentified 恢复可能在此轮把目标 .fpm 从 expected revision
     * 发布到 committed revision。初始清单在 recovery 前加载；在 wire 解封前
     * 再读一次，确保 ServiceHost 的内存视图与刚收口的持久 catalog 一致。 */
    std::vector<PersistentMountDefinition> recovered_definitions;
    if (!persistent_mount_catalog_->load_all(
            &recovered_definitions, &journal_error)) {
        return fail(ERROR_INVALID_DATA,
                    "persistent mount catalog reload after Worker recovery failed");
    }
    {
        std::lock_guard<std::mutex> lock(persistent_mount_definitions_mutex_);
        persistent_mount_definitions_.swap(recovered_definitions);
    }

    return true;
}

std::wstring ServiceHost::default_resource_ledger_path()
{
    const std::wstring root = program_data_path();
    const std::wstring fastfs_dir = root + L"\\PlyFS";
    const std::wstring service_dir = fastfs_dir + L"\\service";
    if (!ensure_directory(fastfs_dir) || !ensure_directory(service_dir)) {
        return {};
    }
    return service_dir + L"\\resource-ledger.frl";
}

std::wstring ServiceHost::default_store_ledger_path()
{
    const std::wstring root = program_data_path();
    const std::wstring fastfs_dir = root + L"\\PlyFS";
    const std::wstring service_dir = fastfs_dir + L"\\service";
    if (!ensure_directory(fastfs_dir) || !ensure_directory(service_dir)) {
        return {};
    }
    return service_dir + L"\\store-ledger.fsl";
}

std::wstring ServiceHost::default_store_domain_ledger_path()
{
    const std::wstring root = program_data_path();
    const std::wstring fastfs_dir = root + L"\\PlyFS";
    const std::wstring service_dir = fastfs_dir + L"\\service";
    if (!ensure_directory(fastfs_dir) || !ensure_directory(service_dir)) {
        return {};
    }
    return service_dir + L"\\store-domain-ledger.fdl";
}

std::wstring ServiceHost::default_resource_configuration_path()
{
    const std::wstring root = program_data_path();
    const std::wstring fastfs_dir = root + L"\\PlyFS";
    const std::wstring service_dir = fastfs_dir + L"\\service";
    if (!ensure_directory(fastfs_dir) || !ensure_directory(service_dir)) {
        return {};
    }
    return service_dir + L"\\resource-budget.cfg";
}

bool ServiceHost::recover_persisted_authority()
{
    const std::wstring &directory = authority_recovery_directory_;
    const DWORD directory_attributes = GetFileAttributesW(directory.c_str());
    if (directory_attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD detail = GetLastError();
        return detail == ERROR_FILE_NOT_FOUND || detail == ERROR_PATH_NOT_FOUND;
    }
    if ((directory_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (directory_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }

    struct Candidate final {
        std::wstring path;
        VerifiedGenerationAuthorityRecord record;
    };
    std::vector<Candidate> candidates;
    const std::wstring pattern = directory + L"\\*.fga";
    WIN32_FIND_DATAW find_data{};
    HANDLE finder = FindFirstFileW(pattern.c_str(), &find_data);
    if (finder == INVALID_HANDLE_VALUE) {
        return GetLastError() == ERROR_FILE_NOT_FOUND;
    }

    bool success = true;
    do {
        if ((find_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
            (find_data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            success = false;
            break;
        }
        Candidate candidate;
        candidate.path = directory + L"\\" + find_data.cFileName;
        if (!read_verified_generation_authority_manifest(
                candidate.path, &candidate.record) ||
            candidate.record.manifest().state != GenerationAuthorityState::Active) {
            success = false;
            break;
        }
        const GenerationAuthorityManifest &manifest = candidate.record.manifest();
        const GenerationAuthorityKey key{manifest.mount_id, manifest.view_id};
        std::wstring expected_path;
        if (!generation_authority_record_path(
                directory, key, &expected_path) ||
            _wcsicmp(candidate.path.c_str(), expected_path.c_str()) != 0) {
            success = false;
            break;
        }
        const bool duplicate = std::any_of(
            candidates.begin(),
            candidates.end(),
            [&key](const Candidate &existing) {
                const GenerationAuthorityManifest &existing_manifest =
                    existing.record.manifest();
                return generation_authority_key_equal(
                    key,
                    GenerationAuthorityKey{existing_manifest.mount_id,
                                           existing_manifest.view_id});
            });
        if (duplicate) {
            success = false;
            break;
        }
        candidates.push_back(std::move(candidate));
    } while (FindNextFileW(finder, &find_data) != FALSE);
    const DWORD enumeration_error = GetLastError();
    FindClose(finder);
    if (!success || enumeration_error != ERROR_NO_MORE_FILES) return false;

    for (const Candidate &candidate : candidates) {
        const GenerationAuthorityManifest persisted =
            candidate.record.manifest();
        if (!authority_registry_.restore_verified_persisted(candidate.record) ||
            persisted.revision == UINT64_MAX) {
            return false;
        }
        GenerationAuthorityManifest rebound = persisted;
        rebound.revision = persisted.revision + 1;
        rebound.service_epoch = authority_registry_.service_epoch();
        if (!make_generation_authority_owner_lease_id(
                &rebound.owner_lease_id) ||
            !authority_registry_.commit_persisted_current(
                candidate.path,
                rebound,
                persisted.revision,
                authority_registry_.service_epoch())) {
            return false;
        }
    }
    return true;
}

void ServiceHost::append_log(const char *message) const
{
    if (message == nullptr || log_path_.empty()) return;
    HANDLE file = CreateFileW(
        log_path_.c_str(),
        FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    const DWORD length = static_cast<DWORD>(std::strlen(message));
    DWORD written = 0;
    if (length != 0) WriteFile(file, message, length, &written, nullptr);
    WriteFile(file, "\r\n", 2, &written, nullptr);
    CloseHandle(file);
}

} // namespace fastfs::service
