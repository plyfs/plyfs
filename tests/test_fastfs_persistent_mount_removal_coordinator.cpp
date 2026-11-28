#include "runtime/service/persistent_mount_catalog.h"
#include "runtime/service/persistent_mount_removal_coordinator.h"

#include <aclapi.h>

#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <future>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace fastfs::service;

unsigned g_passed = 0;
unsigned g_failed = 0;
constexpr uint64_t kEpoch = 810;

struct JournalFaultPlan final {
    bool armed = false;
    unsigned hits = 0;
};

bool inject_journal_fault(
    void *context,
    PersistentMountOperationJournalWritePoint point) noexcept
{
    auto *plan = static_cast<JournalFaultPlan *>(context);
    if (plan == nullptr || !plan->armed ||
        point != PersistentMountOperationJournalWritePoint::AfterReplaceBeforeVerify)
        return false;
    plan->armed = false;
    ++plan->hits;
    return true;
}

void check(const char *name, bool passed)
{
    std::printf("%s %s\n", passed ? "PASS" : "FAIL", name);
    if (passed) ++g_passed;
    else ++g_failed;
}

void make_id(fastfs_runtime_id *id, uint8_t seed)
{
    fastfs_runtime_id_init(id);
    for (size_t index = 0; index != sizeof(id->bytes); ++index)
        id->bytes[index] = static_cast<uint8_t>(seed + index);
}

bool current_user_sid(std::vector<uint8_t> *out)
{
    if (out == nullptr) return false;
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE)
        return false;
    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    if (needed == 0) {
        CloseHandle(token);
        return false;
    }
    std::vector<uint8_t> buffer(needed);
    const bool queried = GetTokenInformation(token, TokenUser, buffer.data(),
        needed, &needed) != FALSE;
    CloseHandle(token);
    if (!queried) return false;
    const auto *user = reinterpret_cast<const TOKEN_USER *>(buffer.data());
    const DWORD sid_size = GetLengthSid(user->User.Sid);
    try { out->resize(sid_size); }
    catch (...) { return false; }
    return CopySid(sid_size, out->data(), user->User.Sid) != FALSE;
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
                            administrators.data(), &administrators_size))
        return false;
    system.resize(system_size);
    administrators.resize(administrators_size);
    PSID principals[] = {system.data(), administrators.data(),
        const_cast<uint8_t *>(broker_sid.data())};
    std::array<EXPLICIT_ACCESSW, 3> entries{};
    for (size_t index = 0; index != entries.size(); ++index) {
        entries[index].grfAccessPermissions = FILE_ALL_ACCESS;
        entries[index].grfAccessMode = SET_ACCESS;
        entries[index].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        entries[index].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[index].Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        entries[index].Trustee.ptstrName =
            reinterpret_cast<LPWSTR>(principals[index]);
    }
    PACL dacl = nullptr;
    if (SetEntriesInAclW(static_cast<ULONG>(entries.size()), entries.data(),
            nullptr, &dacl) != ERROR_SUCCESS || dacl == nullptr) return false;
    const DWORD result = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, dacl, nullptr);
    LocalFree(dacl);
    return result == ERROR_SUCCESS;
}

std::wstring unique_parent()
{
    wchar_t temp[MAX_PATH]{};
    const DWORD length = GetTempPathW(MAX_PATH, temp);
    if (length == 0 || length >= MAX_PATH) return {};
    std::wstring path(temp, length);
    if (!path.empty() && path.back() == L'\\') path.pop_back();
    path += L"\\fastfs-share81-remove-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    return CreateDirectoryW(path.c_str(), nullptr) != FALSE ? path : L"";
}

struct RemovalFixture final {
    std::wstring parent;
    std::wstring service_parent;
    std::wstring root;
    std::vector<uint8_t> sid;
    PersistentMountDefinition target;
    fastfs_request_key key{};
    PersistentMountCatalog catalog;
    JournalFaultPlan journal_fault;
    PersistentMountOperationJournal journal;
    bool ready = false;

    explicit RemovalFixture(uint8_t seed)
        : parent(unique_parent()),
          service_parent(parent.empty() ? std::wstring{} : parent + L"\\service"),
          root(service_parent.empty() ? std::wstring{} :
               service_parent + L"\\mount-catalog"),
          target(), catalog(root), journal(catalog, inject_journal_fault,
                                             &journal_fault)
    {
        if (parent.empty() ||
            CreateDirectoryW(service_parent.c_str(), nullptr) == FALSE ||
            !current_user_sid(&sid) || !set_service_parent_acl(service_parent, sid) ||
            !catalog.initialize(sid)) return;

        key.struct_size = static_cast<uint32_t>(sizeof(key));
        key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        make_id(&key.client_id, seed);
        make_id(&key.request_id, static_cast<uint8_t>(seed + 1));
        make_id(&target.mount_id, static_cast<uint8_t>(seed + 2));
        target.revision = 1;
        target.frontend = FASTFS_FRONTEND_PROJFS;
        target.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
        target.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
        target.maximum_recovery_attempts = 3;
        target.source = "C:\\FastFS\\share81\\base.dwarfs";
        target.mount_point = "C:\\FastFS\\share81\\mount";

        std::string error;
        PersistentMountOperationRecord accepted{};
        if (journal.accept(kEpoch, key, sid, target, 0,
                &accepted, &error) != PersistentMountOperationJournalResult::Created)
            return;

        PersistentMountOperationRecoveryEvidence evidence{};
        evidence.current_service_epoch = kEpoch;
        evidence.worker = PersistentMountOperationWorkerObservation::None;
        evidence.catalog =
            PersistentMountOperationCatalogObservation::AtExpectedRevision;
        evidence.observed_catalog_revision = 0;
        PersistentMountOperationRecord armed{};
        const std::string pipe =
            "\\\\.\\pipe\\fastfs-mount-0123456789abcdef0123456789abcdef";
        if (journal.arm_launch(kEpoch, key, accepted.record_revision,
                evidence, pipe, &armed, &error) !=
            PersistentMountOperationJournalResult::Updated) return;

        PersistentMountOperationRecord identified{};
        if (journal.record_worker_identity(kEpoch, key, armed.record_revision,
                81001, 0x81001001, &identified, &error) !=
            PersistentMountOperationJournalResult::Updated) return;

        uint64_t catalog_revision = 0;
        if (catalog.save_next_revision(target, 0, &catalog_revision, &error) !=
                FASTFS_STATUS_OK || catalog_revision != 1) return;

        evidence.worker = PersistentMountOperationWorkerObservation::ExactAlive;
        evidence.observed_worker_id = identified.worker_id;
        evidence.observed_worker_pid = identified.worker_pid;
        evidence.observed_worker_creation_time =
            identified.worker_creation_time;
        evidence.worker_registration_matches = true;
        evidence.registration_epoch = kEpoch;
        evidence.worker_control_ready = true;
        evidence.catalog =
            PersistentMountOperationCatalogObservation::ExactTargetCommitted;
        evidence.observed_catalog_revision = catalog_revision;
        PersistentMountOperationRecord committed{};
        if (journal.record_catalog_commit(kEpoch, key,
                identified.record_revision, evidence, &committed, &error) !=
            PersistentMountOperationJournalResult::Updated) return;
        PersistentMountOperationRecord confirmed{};
        if (journal.confirm_ready(kEpoch, key, committed.record_revision,
                evidence, &confirmed, &error) !=
            PersistentMountOperationJournalResult::Updated) return;
        ready = confirmed.phase == PersistentMountOperationPhase::Ready &&
                confirmed.record_revision != 0;
    }
};

class FakeRemovalRuntime final : public PersistentMountRemovalRuntime {
public:
    explicit FakeRemovalRuntime(bool block_stop = false,
                                bool lose_first_stop_reply = false,
                                bool inject_lifecycle_failures = false,
                                bool mismatch_first_owner_proof = false)
        : block_stop_(block_stop),
          lose_first_stop_reply_(lose_first_stop_reply),
          lose_first_deactivation_(inject_lifecycle_failures),
          lose_first_registration_clear_(inject_lifecycle_failures),
          lose_first_owner_reply_(inject_lifecycle_failures),
          fail_final_observation_after_clear_(inject_lifecycle_failures),
          mismatch_first_owner_proof_(mismatch_first_owner_proof) {}

    bool observe_worker(const PersistentMountOperationRecord &operation,
                       uint64_t epoch,
                       PersistentMountRemovalWorkerSnapshot *out) noexcept override
    {
        if (out == nullptr || epoch == 0) return false;
        std::lock_guard<std::mutex> lock(mutex_);
        events_.push_back("observe");
        if (fail_next_observation_) {
            fail_next_observation_ = false;
            return false;
        }
        out->worker_id = operation.worker_id;
        out->worker_pid = operation.worker_pid;
        out->worker_creation_time = operation.worker_creation_time;
        out->worker = stopped_
            ? PersistentMountOperationWorkerObservation::ExactDead
            : PersistentMountOperationWorkerObservation::ExactAlive;
        out->registration_matches = !registration_cleared_;
        out->registration_cleared = registration_cleared_;
        out->registration_epoch = epoch;
        out->worker_control_ready = !stopped_;
        return true;
    }

    bool request_graceful_stop_and_wait(
        const PersistentMountOperationRecord &, uint64_t epoch) noexcept override
    {
        if (epoch == 0) return false;
        std::unique_lock<std::mutex> lock(mutex_);
        ++stop_count_;
        events_.push_back("stop");
        stop_entered_ = true;
        condition_.notify_all();
        while (block_stop_ && !release_stop_)
            condition_.wait(lock);
        stopped_ = true;
        const bool acknowledged = !lose_first_stop_reply_;
        lose_first_stop_reply_ = false;
        return acknowledged;
    }

    bool revoke_shared_grant_or_confirm_revoking(
        const PersistentMountOperationRecord &operation,
        uint64_t epoch) noexcept override
    {
        if (epoch == 0) return false;
        if (fastfs_runtime_id_is_zero(&operation.shared_grant_id) &&
            operation.shared_grant_revision == 0) return true;
        std::lock_guard<std::mutex> lock(mutex_);
        events_.push_back("revoke-grant");
        return true;
    }

    bool deactivate_participant_or_confirm_inactive(
        const PersistentMountOperationRecord &, uint64_t epoch) noexcept override
    {
        if (epoch == 0) return false;
        std::lock_guard<std::mutex> lock(mutex_);
        events_.push_back("deactivate");
        if (!stopped_) return false;
        if (lose_first_deactivation_) {
            lose_first_deactivation_ = false;
            return false;
        }
        participant_inactive_ = true;
        return true;
    }

    bool clear_registration_or_confirm_absent(
        const PersistentMountOperationRecord &, uint64_t epoch) noexcept override
    {
        if (epoch == 0) return false;
        std::lock_guard<std::mutex> lock(mutex_);
        events_.push_back("clear-registration");
        if (!stopped_ || !participant_inactive_) return false;
        if (lose_first_registration_clear_) {
            lose_first_registration_clear_ = false;
            return false;
        }
        registration_cleared_ = true;
        return true;
    }

    bool release_owner_and_prove_fence(
        const PersistentMountOperationRecord &operation,
        uint64_t epoch,
        PersistentMountRemovalOwnerFence *out) noexcept override
    {
        if (out == nullptr || epoch == 0) return false;
        std::lock_guard<std::mutex> lock(mutex_);
        events_.push_back("release-owner");
        if (!registration_cleared_) return false;
        ++owner_release_count_;
        if (!owner_released_) {
            owner_released_ = true;
            ++owner_commit_count_;
        }
        if (lose_first_owner_reply_) {
            lose_first_owner_reply_ = false;
            return false;
        }
        out->fenced = true;
        out->worker_id = operation.worker_id;
        out->worker_pid = operation.worker_pid;
        out->worker_creation_time = operation.worker_creation_time;
        out->service_epoch = epoch;
        out->proof_revision = 0x81001;
        if (mismatch_first_owner_proof_) {
            mismatch_first_owner_proof_ = false;
            ++out->worker_pid;
        }
        if (fail_final_observation_after_clear_) {
            fail_final_observation_after_clear_ = false;
            fail_next_observation_ = true;
        }
        if (complete_fault_plan_ != nullptr && complete_fault_plan_->hits == 0)
            complete_fault_plan_->armed = true;
        if (cancel_after_owner_commit_) cancellation_requested_ = true;
        return true;
    }

    bool remove_shared_grant_or_confirm_absent(
        const PersistentMountOperationRecord &operation,
        uint64_t epoch) noexcept override
    {
        if (epoch == 0) return false;
        if (fastfs_runtime_id_is_zero(&operation.shared_grant_id) &&
            operation.shared_grant_revision == 0) return true;
        std::lock_guard<std::mutex> lock(mutex_);
        events_.push_back("remove-grant");
        return true;
    }

    bool cancellation_requested() const noexcept override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return cancellation_requested_;
    }

    void cancel_after_owner_commit()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        cancel_after_owner_commit_ = true;
    }

    void resume_after_cancel()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        cancel_after_owner_commit_ = false;
        cancellation_requested_ = false;
    }

    bool wait_until_stop_entered(DWORD timeout_ms)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        return condition_.wait_for(lock,
            std::chrono::milliseconds(timeout_ms), [this] { return stop_entered_; });
    }

    void release_blocked_stop()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        release_stop_ = true;
        condition_.notify_all();
    }

    unsigned stop_count()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return stop_count_;
    }

    unsigned owner_release_count()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return owner_release_count_;
    }

    unsigned owner_commit_count()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return owner_commit_count_;
    }

    void inject_complete_replace_fault(JournalFaultPlan *plan)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        complete_fault_plan_ = plan;
    }

    std::vector<std::string> events()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return events_;
    }

private:
    mutable std::mutex mutex_;
    std::condition_variable condition_;
    bool block_stop_ = false;
    bool release_stop_ = false;
    bool stop_entered_ = false;
    bool lose_first_stop_reply_ = false;
    bool lose_first_deactivation_ = false;
    bool lose_first_registration_clear_ = false;
    bool lose_first_owner_reply_ = false;
    bool fail_final_observation_after_clear_ = false;
    bool fail_next_observation_ = false;
    bool mismatch_first_owner_proof_ = false;
    bool cancel_after_owner_commit_ = false;
    bool cancellation_requested_ = false;
    bool stopped_ = false;
    bool participant_inactive_ = false;
    bool registration_cleared_ = false;
    bool owner_released_ = false;
    unsigned stop_count_ = 0;
    unsigned owner_release_count_ = 0;
    unsigned owner_commit_count_ = 0;
    std::vector<std::string> events_;
    JournalFaultPlan *complete_fault_plan_ = nullptr;
};

bool catalog_is_empty(PersistentMountCatalog &catalog)
{
    std::vector<PersistentMountDefinition> definitions;
    return catalog.load_all(&definitions) && definitions.empty();
}

bool operation_phase_is(PersistentMountOperationJournal &journal,
                        const fastfs_request_key &key,
                        const std::vector<uint8_t> &sid,
                        PersistentMountOperationPhase phase,
                        uint64_t revision)
{
    PersistentMountOperationRecord operation{};
    return journal.lookup(key, sid, &operation) ==
            PersistentMountOperationJournalResult::Found &&
        operation.phase == phase && operation.record_revision == revision;
}

void test_single_flight_success()
{
    RemovalFixture fixture(51);
    check("fixture 在受保护临时根中建立 Ready Worker 与唯一 .fpm", fixture.ready);
    if (!fixture.ready) return;

    FakeRemovalRuntime runtime(true);
    PersistentMountRemovalCoordinator coordinator(
        fixture.journal, runtime, kEpoch);
    PersistentMountRemovalCoordinator second_coordinator(
        fixture.journal, runtime, kEpoch);
    PersistentMountRemovalResult first{};
    std::thread worker([&] {
        first = coordinator.remove(fixture.key, fixture.sid);
    });

    const bool entered = runtime.wait_until_stop_entered(5000);
    std::promise<PersistentMountRemovalResult> concurrent_promise;
    std::future<PersistentMountRemovalResult> concurrent_future =
        concurrent_promise.get_future();
    std::thread duplicate;
    bool returned_while_stop_blocked = false;
    if (entered) {
        duplicate = std::thread([&] {
            concurrent_promise.set_value(
                second_coordinator.remove(fixture.key, fixture.sid));
        });
        returned_while_stop_blocked = concurrent_future.wait_for(
            std::chrono::seconds(1)) == std::future_status::ready;
    }
    const PersistentMountRemovalResult concurrent =
        returned_while_stop_blocked
            ? concurrent_future.get() : PersistentMountRemovalResult{};
    const bool rejected_duplicate = entered && returned_while_stop_blocked &&
        concurrent.code == PersistentMountRemovalCode::Busy &&
        runtime.stop_count() == 1 &&
        operation_phase_is(fixture.journal, fixture.key, fixture.sid,
            PersistentMountOperationPhase::Removing, 6) &&
        !catalog_is_empty(fixture.catalog);
    runtime.release_blocked_stop();
    worker.join();
    if (duplicate.joinable()) duplicate.join();
    if (!rejected_duplicate) {
        std::printf("DETAIL single-flight entered=%u returned=%u code=%u stops=%u phase6=%u catalog_empty=%u\n",
            entered ? 1u : 0u, returned_while_stop_blocked ? 1u : 0u,
            static_cast<unsigned>(concurrent.code), runtime.stop_count(),
            operation_phase_is(fixture.journal, fixture.key, fixture.sid,
                PersistentMountOperationPhase::Removing, 6) ? 1u : 0u,
            catalog_is_empty(fixture.catalog) ? 1u : 0u);
    }

    const std::vector<std::string> events = runtime.events();
    const bool ordered = events.size() == 8 && events[0] == "observe" &&
        events[1] == "observe" && events[2] == "stop" &&
        events[3] == "observe" && events[4] == "deactivate" &&
        events[5] == "clear-registration" && events[6] == "release-owner" &&
        events[7] == "observe";
    check("不同 coordinator 实例对同一 stable Worker 仍 single-flight 且只发一次 STOP",
          rejected_duplicate);
    check("成功路径严格 STOP/ExactDead → participant → registration → owner 顺序",
          ordered && first.code == PersistentMountRemovalCode::Removed &&
              first.stop_attempted);
    check("Removed tombstone 持久化后才 finalizer 删除 .fpm",
          first.catalog_finalized && catalog_is_empty(fixture.catalog) &&
          operation_phase_is(fixture.journal, fixture.key, fixture.sid,
              PersistentMountOperationPhase::Removed, 7));
}

void test_retry_after_lost_stop_reply_and_owner_failure()
{
    RemovalFixture fixture(91);
    check("恢复 fixture 可建立独立 Ready Worker", fixture.ready);
    if (!fixture.ready) return;

    FakeRemovalRuntime runtime(false, true, true);
    PersistentMountRemovalCoordinator coordinator(
        fixture.journal, runtime, kEpoch);
    const PersistentMountRemovalResult lost_reply =
        coordinator.remove(fixture.key, fixture.sid);
    const bool removing_retained =
        lost_reply.code == PersistentMountRemovalCode::Pending &&
        lost_reply.stop_attempted && runtime.stop_count() == 1 &&
        operation_phase_is(fixture.journal, fixture.key, fixture.sid,
            PersistentMountOperationPhase::Removing, 6) &&
        !catalog_is_empty(fixture.catalog);

    const PersistentMountRemovalResult participant_failed =
        coordinator.remove(fixture.key, fixture.sid);
    const bool participant_failure_retained =
        participant_failed.code == PersistentMountRemovalCode::Pending &&
        !participant_failed.stop_attempted && runtime.stop_count() == 1 &&
        operation_phase_is(fixture.journal, fixture.key, fixture.sid,
            PersistentMountOperationPhase::Removing, 6) &&
        !catalog_is_empty(fixture.catalog);

    const PersistentMountRemovalResult registration_failed =
        coordinator.remove(fixture.key, fixture.sid);
    const bool registration_failure_retained =
        registration_failed.code == PersistentMountRemovalCode::Pending &&
        runtime.stop_count() == 1 && runtime.owner_release_count() == 0 &&
        operation_phase_is(fixture.journal, fixture.key, fixture.sid,
            PersistentMountOperationPhase::Removing, 6) &&
        !catalog_is_empty(fixture.catalog);

    const PersistentMountRemovalResult owner_reply_lost =
        coordinator.remove(fixture.key, fixture.sid);
    const bool owner_failure_retained =
        owner_reply_lost.code == PersistentMountRemovalCode::Pending &&
        runtime.owner_release_count() == 1 && runtime.owner_commit_count() == 1 &&
        operation_phase_is(fixture.journal, fixture.key, fixture.sid,
            PersistentMountOperationPhase::Removing, 6) &&
        !catalog_is_empty(fixture.catalog);

    const PersistentMountRemovalResult final_observation_lost =
        coordinator.remove(fixture.key, fixture.sid);
    const bool final_observation_required =
        final_observation_lost.code == PersistentMountRemovalCode::Pending &&
        runtime.owner_release_count() == 2 && runtime.owner_commit_count() == 1 &&
        operation_phase_is(fixture.journal, fixture.key, fixture.sid,
            PersistentMountOperationPhase::Removing, 6) &&
        !catalog_is_empty(fixture.catalog);

    const PersistentMountRemovalResult recovered =
        coordinator.remove(fixture.key, fixture.sid);
    check("STOP 回包丢失时保留 Removing/.fpm，不把未知状态当作成功",
          removing_retained);
    check("participant deactivation 失败会保留 Removing/.fpm",
          participant_failure_retained);
    check("registration clear 失败会保留 Removing/.fpm，且不会提前查 owner",
          registration_failure_retained);
    check("owner Released 已提交但回包丢失后保持 Removing/.fpm",
          owner_failure_retained);
    check("最终 exact-dead/registration-clear 复核失败仍不发布 Removed",
          final_observation_required);
    check("所有 proof 恢复后幂等收口，STOP 一次、owner release 只提交一次",
          recovered.code == PersistentMountRemovalCode::Removed &&
          recovered.catalog_finalized && runtime.stop_count() == 1 &&
          runtime.owner_release_count() == 3 && runtime.owner_commit_count() == 1 &&
          catalog_is_empty(fixture.catalog) &&
          operation_phase_is(fixture.journal, fixture.key, fixture.sid,
              PersistentMountOperationPhase::Removed, 7));
}

void test_reject_mismatched_owner_fence()
{
    RemovalFixture fixture(131);
    check("owner fence 负测 fixture 可建立 Ready Worker", fixture.ready);
    if (!fixture.ready) return;

    FakeRemovalRuntime runtime(false, false, false, true);
    PersistentMountRemovalCoordinator coordinator(
        fixture.journal, runtime, kEpoch);
    const PersistentMountRemovalResult mismatched =
        coordinator.remove(fixture.key, fixture.sid);
    const bool rejected = mismatched.code == PersistentMountRemovalCode::Pending &&
        operation_phase_is(fixture.journal, fixture.key, fixture.sid,
            PersistentMountOperationPhase::Removing, 6) &&
        !catalog_is_empty(fixture.catalog);
    const PersistentMountRemovalResult retried =
        coordinator.remove(fixture.key, fixture.sid);
    check("owner fence 返回成功但 PID 不匹配时不得发布 Removed 或删除 .fpm",
          rejected);
    check("修复/重读同一 Released fence 后可幂等完成而不重复 STOP",
          retried.code == PersistentMountRemovalCode::Removed &&
          retried.catalog_finalized && runtime.stop_count() == 1 &&
          runtime.owner_release_count() == 2 &&
          catalog_is_empty(fixture.catalog));
}

void test_complete_replace_reply_loss()
{
    RemovalFixture fixture(171);
    check("journal replace fault fixture 可建立 Ready Worker", fixture.ready);
    if (!fixture.ready) return;

    FakeRemovalRuntime runtime;
    runtime.inject_complete_replace_fault(&fixture.journal_fault);
    PersistentMountRemovalCoordinator coordinator(
        fixture.journal, runtime, kEpoch);
    const PersistentMountRemovalResult result =
        coordinator.remove(fixture.key, fixture.sid);
    check("Removed 原子 replace 回报 IO 时 coordinator 按 key 重读再 finalizer",
          fixture.journal_fault.hits == 1 &&
          result.code == PersistentMountRemovalCode::Removed &&
          result.catalog_finalized && catalog_is_empty(fixture.catalog) &&
          operation_phase_is(fixture.journal, fixture.key, fixture.sid,
              PersistentMountOperationPhase::Removed, 7));
}

void test_begin_removal_replace_reply_loss()
{
    RemovalFixture fixture(191);
    check("Removing replace fault fixture 可建立 Ready Worker", fixture.ready);
    if (!fixture.ready) return;

    FakeRemovalRuntime runtime;
    fixture.journal_fault.armed = true;
    PersistentMountRemovalCoordinator coordinator(
        fixture.journal, runtime, kEpoch);
    const PersistentMountRemovalResult result =
        coordinator.remove(fixture.key, fixture.sid);
    check("Removing 原子 replace 回报 IO 时按 key 重读并只 STOP 一次后完成",
          fixture.journal_fault.hits == 1 &&
          result.code == PersistentMountRemovalCode::Removed &&
          result.catalog_finalized && runtime.stop_count() == 1 &&
          catalog_is_empty(fixture.catalog) &&
          operation_phase_is(fixture.journal, fixture.key, fixture.sid,
              PersistentMountOperationPhase::Removed, 7));
}

void test_cancel_after_owner_release()
{
    RemovalFixture fixture(221);
    check("cancel fixture 可建立 Ready Worker", fixture.ready);
    if (!fixture.ready) return;

    FakeRemovalRuntime runtime;
    runtime.cancel_after_owner_commit();
    PersistentMountRemovalCoordinator coordinator(
        fixture.journal, runtime, kEpoch);
    const PersistentMountRemovalResult cancelled =
        coordinator.remove(fixture.key, fixture.sid);
    const bool removal_fenced =
        cancelled.code == PersistentMountRemovalCode::Pending &&
        cancelled.stop_attempted &&
        cancelled.phase == PersistentMountOperationPhase::Removing &&
        runtime.stop_count() == 1 && runtime.owner_commit_count() == 1 &&
        operation_phase_is(fixture.journal, fixture.key, fixture.sid,
            PersistentMountOperationPhase::Removing, 6) &&
        !catalog_is_empty(fixture.catalog);

    runtime.resume_after_cancel();
    const PersistentMountRemovalResult resumed =
        coordinator.remove(fixture.key, fixture.sid);
    check("Service cancel 在 owner release 后保留 Removing/.fpm，不提交 Removed",
          removal_fenced);
    check("取消后的 durable Removing 可幂等续做且不重复 STOP/owner commit",
          resumed.code == PersistentMountRemovalCode::Removed &&
          resumed.catalog_finalized && runtime.stop_count() == 1 &&
          runtime.owner_commit_count() == 1 &&
          operation_phase_is(fixture.journal, fixture.key, fixture.sid,
              PersistentMountOperationPhase::Removed, 7) &&
          catalog_is_empty(fixture.catalog));
}

} // namespace

int main()
{
    test_single_flight_success();
    test_retry_after_lost_stop_reply_and_owner_failure();
    test_reject_mismatched_owner_fence();
    test_complete_replace_reply_loss();
    test_begin_removal_replace_reply_loss();
    test_cancel_after_owner_release();
    std::printf("RESULT %u passed, %u failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
