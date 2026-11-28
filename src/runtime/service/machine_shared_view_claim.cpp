#include "machine_shared_view_claim.h"

#include <climits>
#include <cstring>
#include <exception>
#include <utility>

namespace fastfs::service {
namespace {

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? "" : message;
}

bool valid_runtime_id(const fastfs_runtime_id &value)
{
    return fastfs_runtime_id_is_valid(&value) &&
           !fastfs_runtime_id_is_zero(&value);
}

bool utf8_to_wide_path(const std::string &input, std::wstring *output)
{
    if (output == nullptr || input.empty() || input.size() > 128 * 1024 ||
        input.find('\0') != std::string::npos || input.size() > INT_MAX)
        return false;
    const int count = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, input.data(),
        static_cast<int>(input.size()), nullptr, 0);
    if (count <= 0 || count >= 32767) return false;
    try {
        output->resize(static_cast<size_t>(count));
    } catch (...) {
        return false;
    }
    return MultiByteToWideChar(
               CP_UTF8, MB_ERR_INVALID_CHARS, input.data(),
               static_cast<int>(input.size()), output->data(), count) == count;
}

bool capture_view_root_as_caller(HANDLE caller_token,
                                 const std::wstring &path,
                                 uint32_t *volume_serial,
                                 uint64_t *file_id)
{
    if (volume_serial == nullptr || file_id == nullptr ||
        caller_token == nullptr || caller_token == INVALID_HANDLE_VALUE ||
        path.size() < 3 || path.size() >= 32767 ||
        !((path[0] >= L'A' && path[0] <= L'Z') ||
          (path[0] >= L'a' && path[0] <= L'z')) ||
        path[1] != L':' || (path[2] != L'\\' && path[2] != L'/')) {
        return false;
    }

    HANDLE prior_token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &prior_token)) {
        CloseHandle(prior_token);
        return false;
    }
    if (GetLastError() != ERROR_NO_TOKEN ||
        !ImpersonateLoggedOnUser(caller_token)) {
        return false;
    }

    HANDLE object = CreateFileW(
        path.c_str(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    BY_HANDLE_FILE_INFORMATION info{};
    const bool captured = object != INVALID_HANDLE_VALUE &&
        GetFileInformationByHandle(object, &info) != FALSE &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
        info.dwVolumeSerialNumber != 0 &&
        (info.nFileIndexHigh != 0 || info.nFileIndexLow != 0);
    if (object != INVALID_HANDLE_VALUE) CloseHandle(object);
    if (RevertToSelf() == FALSE) std::terminate();
    if (!captured) return false;

    *volume_serial = info.dwVolumeSerialNumber;
    *file_id = (static_cast<uint64_t>(info.nFileIndexHigh) << 32) |
               info.nFileIndexLow;
    return *file_id != 0;
}

bool same_id(const fastfs_runtime_id &left, const fastfs_runtime_id &right)
{
    return fastfs_runtime_id_equal(&left, &right) != FALSE;
}

bool grant_matches_operation(const MachineSharedGrantV1 &grant,
                             const PersistentMountOperationRecord &operation,
                             const fastfs::worker::MountWorkerPlan &plan,
                             bool allow_revoking_for_existing_owner)
{
    const PersistentMountDefinition &definition = operation.target_definition;
    const bool operation_grant_zero =
        fastfs_runtime_id_is_zero(&operation.shared_grant_id) != FALSE;
    const bool operation_grant_matches = operation_grant_zero
        ? operation.shared_grant_revision == 0
        : fastfs_runtime_id_equal(&operation.shared_grant_id, &grant.grant_id) &&
          (operation.shared_grant_revision == grant.revision ||
           (grant.state == MachineSharedGrantState::Active &&
            operation.shared_grant_revision != UINT64_MAX &&
            operation.shared_grant_revision + 1 == grant.revision) ||
           (allow_revoking_for_existing_owner &&
            grant.state == MachineSharedGrantState::Revoking &&
            operation.shared_grant_revision <= UINT64_MAX - 2 &&
            operation.shared_grant_revision + 2 == grant.revision));
    return definition.shared_base_section &&
        operation_grant_matches &&
        same_id(definition.mount_id, grant.mount_id) &&
        same_id(definition.shared_view_id, grant.view_id) &&
        same_id(definition.shared_generation_id, grant.generation_id) &&
        same_id(definition.shared_cache_domain_id, grant.cache_domain_id) &&
        definition.shared_object_descriptor == grant.canonical_object_descriptor &&
        same_id(plan.mount_id, grant.mount_id) &&
        same_id(plan.shared_view_id, grant.view_id) &&
        same_id(plan.shared_generation_id, grant.generation_id) &&
        same_id(plan.shared_cache_domain_id, grant.cache_domain_id) &&
        plan.shared_object_descriptor == grant.canonical_object_descriptor;
}

} // namespace

fastfs_status_t validate_machine_shared_view_claim(
    const MachineSharedGrantRegistry &grant_registry,
    const fastfs_runtime_id &grant_id,
    uint64_t expected_grant_revision,
    HANDLE caller_impersonation_token,
    const PersistentMountOperationRecord &operation,
    const fastfs::worker::MountWorkerPlan &plan,
    const fastfs::shared_content_store::OwnerPinIntent &intent,
    const fastfs::shared_content_store::OwnerPinPeerIdentity &expected_worker,
    MachineSharedGrantV1 *matched_grant,
    std::string *error,
    bool allow_revoking_for_existing_owner)
{
    if (matched_grant != nullptr) *matched_grant = MachineSharedGrantV1{};
    if (!valid_runtime_id(grant_id) || expected_grant_revision == 0 ||
        caller_impersonation_token == nullptr ||
        caller_impersonation_token == INVALID_HANDLE_VALUE ||
        !expected_worker.valid()) {
        set_error(error, "machine shared view claim input is invalid");
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }

    MachineSharedGrantV1 grant;
    if (!grant_registry.find_by_id(grant_id, &grant, error))
        return FASTFS_STATUS_NOT_FOUND;
    if (grant.revision != expected_grant_revision)
        return FASTFS_STATUS_BUSY;
    if (!validate_machine_shared_grant_v1(grant, error) ||
        (grant.state != MachineSharedGrantState::Prepared &&
         grant.state != MachineSharedGrantState::Active &&
         (!allow_revoking_for_existing_owner ||
          grant.state != MachineSharedGrantState::Revoking))) {
        set_error(error, "machine shared grant is not claimable");
        return FASTFS_STATUS_ACCESS_DENIED;
    }
    if (!grant_matches_operation(grant, operation, plan,
                                 allow_revoking_for_existing_owner)) {
        set_error(error, "machine shared grant does not match operation or plan");
        return FASTFS_STATUS_ACCESS_DENIED;
    }

    std::string owner_error;
    if (!validate_persistent_shared_owner_pin_intent(
            operation, plan, intent, expected_worker, &owner_error,
            allow_revoking_for_existing_owner)) {
        set_error(error, "machine shared OwnerPin intent is not claimable");
        return FASTFS_STATUS_ACCESS_DENIED;
    }

    std::wstring mount_point;
    if (!utf8_to_wide_path(operation.target_definition.mount_point,
                           &mount_point)) {
        set_error(error, "machine shared mount-root path is invalid");
        return FASTFS_STATUS_INVALID_DATA;
    }
    uint32_t volume_serial = 0;
    uint64_t file_id = 0;
    if (!capture_view_root_as_caller(
            caller_impersonation_token, mount_point, &volume_serial, &file_id)) {
        set_error(error, "authenticated Worker cannot open the shared mount root");
        return FASTFS_STATUS_ACCESS_DENIED;
    }
    if (volume_serial != grant.view_root_volume_serial ||
        file_id != grant.view_root_file_id) {
        set_error(error, "shared mount-root identity does not match the grant");
        return FASTFS_STATUS_ACCESS_DENIED;
    }

    if (matched_grant != nullptr) *matched_grant = std::move(grant);
    set_error(error, "");
    return FASTFS_STATUS_OK;
}

} // namespace fastfs::service
