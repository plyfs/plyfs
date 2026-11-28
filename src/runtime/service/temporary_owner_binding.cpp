#include "temporary_owner_binding.h"

#include <utility>

namespace fastfs::service {
namespace {
bool reject(TemporaryOwnerBindingFailure *failure, const char *stage,
            DWORD error = ERROR_ACCESS_DENIED) noexcept
{
    if (failure != nullptr) *failure = {error, stage};
    return false;
}
bool valid_key(const fastfs_request_key &key) noexcept
{
    return fastfs_request_key_is_valid(&key) && key.struct_size == sizeof(key) &&
           key.client_id.struct_size == sizeof(key.client_id) &&
           key.request_id.struct_size == sizeof(key.request_id);
}
void success(TemporaryOwnerBindingFailure *failure, const char *stage) noexcept
{
    if (failure != nullptr) *failure = {ERROR_SUCCESS, stage};
}
}

BoundTemporaryOwner::BoundTemporaryOwner(
    const fastfs_request_key &key, std::unique_ptr<RegisteredManagerPeer> registration)
    : request_key_(key), registration_(std::move(registration)) {}

TemporaryOwnerBindReceipt::TemporaryOwnerBindReceipt(
    const std::shared_ptr<const BoundTemporaryOwner> &owner, TemporaryOwnerBindDisposition disposition) noexcept
    : owner_(owner), disposition_(disposition) {}

TemporaryOwnerRegistry::TemporaryOwnerRegistry(std::shared_ptr<const ServiceSecurityRegistry> registry,
                                               const TemporaryOwnerBindingOptions &options) noexcept
    : enabled_(options.enabled), registry_(std::move(registry)) {}

std::shared_ptr<const BoundTemporaryOwner> TemporaryOwnerRegistry::bind(
    const fastfs_request_key &key, std::unique_ptr<RegisteredManagerPeer> registration,
    TemporaryOwnerBindingFailure *failure) noexcept
{
    return bind_impl(key, std::move(registration), nullptr, failure);
}

std::unique_ptr<TemporaryOwnerBindReceipt> TemporaryOwnerRegistry::bind_with_receipt(
    const fastfs_request_key &key, std::unique_ptr<RegisteredManagerPeer> registration,
    TemporaryOwnerBindingFailure *failure) noexcept
{
    std::unique_ptr<TemporaryOwnerBindReceipt> receipt;
    (void)bind_impl(key, std::move(registration), &receipt, failure);
    return receipt;
}

std::shared_ptr<const BoundTemporaryOwner> TemporaryOwnerRegistry::bind_impl(
    const fastfs_request_key &key, std::unique_ptr<RegisteredManagerPeer> registration,
    std::unique_ptr<TemporaryOwnerBindReceipt> *receipt, TemporaryOwnerBindingFailure *failure) noexcept
{
    if (!enabled_) { reject(failure, "disabled", ERROR_NOT_SUPPORTED); return {}; }
    if (!valid_key(key) || !registration || !registry_) {
        reject(failure, "owner-input", ERROR_INVALID_PARAMETER); return {};
    }
    if (registration->registry_ != registry_) {
        reject(failure, "owner-registry"); return {};
    }
    try {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!registration->is_current_synchronized()) {
            reject(failure, "registration-not-current"); return {};
        }
        for (auto &entry : entries_) {
            const auto &owner = entry.owner;
            if (!fastfs_request_key_equal(&owner->request_key_, &key)) continue;
            const auto &original = *owner->registration_;
            if (original.registry_ != registration->registry_ ||
                original.lease_.stable_id != registration->lease_.stable_id ||
                original.lease_.registration_token != registration->lease_.registration_token ||
                original.lease_.service_epoch != registration->lease_.service_epoch ||
                !identity_matches_exact_peer(original.peer().identity(), registration->peer().identity())) {
                reject(failure, "owner-conflict"); return {};
            }
            if (entry.revoked || !original.is_current_synchronized()) {
                entry.revoked = true;
                reject(failure, "owner-revoked"); return {};
            }
            if (receipt) receipt->reset(new TemporaryOwnerBindReceipt(owner, TemporaryOwnerBindDisposition::Replayed));
            success(failure, "replayed");
            return owner; // 原 entry/原 pin；失败输入或冗余 capture 由 RAII 关闭。
        }
        if (entries_.size() >= 256) {
            reject(failure, "owner-capacity", ERROR_BUSY); return {};
        }
        auto owner = std::shared_ptr<const BoundTemporaryOwner>(
            new BoundTemporaryOwner(key, std::move(registration)));
        std::unique_ptr<TemporaryOwnerBindReceipt> prepared;
        if (receipt) prepared.reset(new TemporaryOwnerBindReceipt(owner, TemporaryOwnerBindDisposition::Created));
        entries_.push_back({owner, false});
        if (receipt) *receipt = std::move(prepared); // 发布后移交不分配、不抛出。
        success(failure, "bound");
        return owner;
    } catch (...) {
        reject(failure, "owner-exception", ERROR_NOT_ENOUGH_MEMORY); return {};
    }
}

bool TemporaryOwnerRegistry::compensate_created(
    const TemporaryOwnerBindReceipt &receipt, TemporaryOwnerBindingFailure *failure) noexcept
{
    if (!enabled_) return reject(failure, "disabled", ERROR_NOT_SUPPORTED);
    if (receipt.disposition_ != TemporaryOwnerBindDisposition::Created)
        return reject(failure, "receipt-replayed");
    try {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto &entry : entries_) {
            // 原 owner 在其他 table 无插入入口；其强引用也阻止地址复用伪装同一 owner。
            if (entry.owner != receipt.owner_ ||
                !fastfs_request_key_equal(&entry.owner->request_key_, &receipt.request_key())) continue;
            entry.revoked = true;
            success(failure, "compensated-created");
            return true;
        }
        return reject(failure, "receipt-unrecognized");
    } catch (...) {
        return reject(failure, "receipt-compensation-exception");
    }
}

bool TemporaryOwnerRegistry::is_current(
    const fastfs_request_key &key, const std::shared_ptr<const BoundTemporaryOwner> &owner,
    TemporaryOwnerBindingFailure *failure) const noexcept
{
    if (!enabled_) return reject(failure, "disabled", ERROR_NOT_SUPPORTED);
    if (!valid_key(key) || !owner) return reject(failure, "owner-input", ERROR_INVALID_PARAMETER);
    try {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto &entry : entries_) {
            if (entry.owner != owner || !fastfs_request_key_equal(&owner->request_key_, &key)) continue;
            if (entry.revoked || !owner->registration_->is_current_synchronized()) {
                entry.revoked = true;
                return reject(failure, "owner-revoked");
            }
            success(failure, "current");
            return true;
        }
        return reject(failure, "owner-unrecognized");
    } catch (...) {
        return reject(failure, "owner-query-exception");
    }
}

bool TemporaryOwnerRegistry::revoke(
    const fastfs_request_key &key, const std::shared_ptr<const BoundTemporaryOwner> &owner,
    TemporaryOwnerBindingFailure *failure) noexcept
{
    if (!enabled_) return reject(failure, "disabled", ERROR_NOT_SUPPORTED);
    if (!valid_key(key) || !owner) return reject(failure, "owner-input", ERROR_INVALID_PARAMETER);
    try {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto &entry : entries_) {
            if (entry.owner != owner || !fastfs_request_key_equal(&owner->request_key_, &key)) continue;
            entry.revoked = true;
            success(failure, "revoked");
            return true;
        }
        return reject(failure, "owner-unrecognized");
    } catch (...) {
        return reject(failure, "owner-revoke-exception");
    }
}

} // namespace fastfs::service
