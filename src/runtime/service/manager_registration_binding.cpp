#include "manager_registration_binding.h"

#include <utility>

namespace fastfs::service {
namespace {
bool reject(ManagerRegistrationBindingFailure *failure, const char *stage,
            DWORD error = ERROR_ACCESS_DENIED) noexcept
{
    if (failure != nullptr) *failure = {error, stage};
    return false;
}

bool validate_binding_inputs(
    const CapturedManagerPeer *capture,
    const ServiceSecurityRegistry *registry,
    const RegistrationLease &lease, const SecurityId &expected_manager_id,
    uint64_t expected_epoch, bool enabled,
    ManagerRegistrationBindingFailure *failure) noexcept
{
    if (failure != nullptr) *failure = {};
    const auto fail = [failure](const char *stage, DWORD error = ERROR_ACCESS_DENIED) {
        return reject(failure, stage, error);
    };
    if (!enabled) return fail("disabled", ERROR_NOT_SUPPORTED);
    if (!capture || !registry) return fail("binding-input", ERROR_INVALID_PARAMETER);
    if (!lease.is_valid() || lease.role != RegistrationRole::Manager ||
        !security_id_is_zero(lease.previous_registration_token)) return fail("manager-lease");
    if (security_id_is_zero(expected_manager_id) ||
        !security_id_equal(expected_manager_id, lease.stable_id)) return fail("manager-id");
    if (expected_epoch == 0 || expected_epoch != lease.service_epoch) return fail("expected-epoch");
    if (!identity_matches_exact_peer(lease.peer, capture->identity())) return fail("exact-peer");
    return true;
}
} // namespace

RegisteredManagerPeer::RegisteredManagerPeer(
    std::unique_ptr<CapturedManagerPeer> capture,
    std::shared_ptr<const ServiceSecurityRegistry> registry,
    const RegistrationLease &lease)
    : capture_(std::move(capture)), registry_(std::move(registry)), lease_(lease) {}

bool RegisteredManagerPeer::is_current(ManagerRegistrationBindingFailure *failure) const noexcept
{
    const auto fail = [this, failure](const char *stage) {
        invalidated_.store(true);
        return reject(failure, stage);
    };
    if (invalidated_.load()) return reject(failure, "binding-invalidated");
    try {
        if (registry_->service_epoch() != lease_.service_epoch) return fail("registry-epoch");
        if (!registry_->is_active(lease_)) return fail("registration-inactive");
        if (!identity_matches_exact_peer(lease_.peer, capture_->identity())) return fail("exact-peer");
        if (!capture_->matches_live_identity()) return fail("capture-not-live");
        // registry 在原进程/token 复查期间可能发生变化，返回前再次查询原实例。
        if (!registry_->is_active(lease_)) return fail("registration-inactive-after");
        if (invalidated_.load()) return reject(failure, "binding-invalidated");
        if (failure != nullptr) *failure = {ERROR_SUCCESS, "current"};
        return true;
    } catch (...) {
        return fail("validation-exception");
    }
}

bool RegisteredManagerPeer::is_current_synchronized(ManagerRegistrationBindingFailure *failure) const noexcept
{
    const auto fail = [this, failure](const char *stage) {
        invalidated_.store(true);
        return reject(failure, stage);
    };
    if (invalidated_.load()) return reject(failure, "binding-invalidated");
    try {
        if (!registry_->is_manager_registration_current(lease_, capture_->identity(), lease_.service_epoch))
            return fail("synchronized-registration");
        if (!capture_->matches_live_identity()) return fail("capture-not-live");
        if (!registry_->is_manager_registration_current(lease_, capture_->identity(), lease_.service_epoch))
            return fail("synchronized-registration-after");
        if (invalidated_.load()) return reject(failure, "binding-invalidated");
        if (failure != nullptr) *failure = {ERROR_SUCCESS, "synchronized-current"};
        return true;
    } catch (...) {
        return fail("synchronized-validation-exception");
    }
}

std::unique_ptr<RegisteredManagerPeer> detail::SourceOwnerCompositionAccess::bind_synchronized(
    std::unique_ptr<CapturedManagerPeer> capture,
    std::shared_ptr<const ServiceSecurityRegistry> registry,
    const RegistrationLease &lease, const SecurityId &expected_manager_id,
    uint64_t expected_epoch, ManagerRegistrationBindingFailure *failure) noexcept
{
    if (!validate_binding_inputs(
            capture.get(), registry.get(), lease, expected_manager_id, expected_epoch, true, failure)) {
        return {};
    }
    try {
        auto result = std::unique_ptr<RegisteredManagerPeer>(
            new RegisteredManagerPeer(std::move(capture), std::move(registry), lease));
        if (!result->is_current_synchronized(failure)) return {};
        if (failure != nullptr) *failure = {ERROR_SUCCESS, "synchronized-bound"};
        return result;
    } catch (...) {
        reject(failure, "binding-exception", ERROR_NOT_ENOUGH_MEMORY);
        return {};
    }
}

std::unique_ptr<RegisteredManagerPeer> bind_manager_registration(
    std::unique_ptr<CapturedManagerPeer> capture,
    std::shared_ptr<const ServiceSecurityRegistry> registry,
    const RegistrationLease &lease, const SecurityId &expected_manager_id,
    uint64_t expected_epoch, const ManagerRegistrationBindingOptions &options,
    ManagerRegistrationBindingFailure *failure) noexcept
{
    if (!validate_binding_inputs(
            capture.get(), registry.get(), lease, expected_manager_id, expected_epoch,
            options.enabled, failure)) {
        return {};
    }
    try {
        auto result = std::unique_ptr<RegisteredManagerPeer>(
            new RegisteredManagerPeer(std::move(capture), std::move(registry), lease));
        if (!result->is_current(failure)) return {};
        if (failure != nullptr) *failure = {ERROR_SUCCESS, "bound"};
        return result;
    } catch (...) {
        reject(failure, "binding-exception", ERROR_NOT_ENOUGH_MEMORY);
        return {};
    }
}

} // namespace fastfs::service
