#include "machine_shared_grant_preparation.h"

#include "runtime/resources/shared_content_store/machine_raw_import.h"

#include <windows.h>

#include <cstdint>
#include <utility>

namespace fastfs::service {
namespace {

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? "unknown" : message;
}

uint64_t current_unix_ms()
{
    FILETIME file_time{};
    GetSystemTimeAsFileTime(&file_time);
    ULARGE_INTEGER value{};
    value.LowPart = file_time.dwLowDateTime;
    value.HighPart = file_time.dwHighDateTime;
    constexpr uint64_t k_windows_epoch_ms = UINT64_C(11644473600000);
    const uint64_t milliseconds = value.QuadPart / UINT64_C(10000);
    return milliseconds > k_windows_epoch_ms
        ? milliseconds - k_windows_epoch_ms
        : 0;
}

bool valid_runtime_id(const fastfs_runtime_id &value)
{
    return fastfs_runtime_id_is_valid(&value) &&
           !fastfs_runtime_id_is_zero(&value);
}

bool capture_view_root_identity(HANDLE handle,
                               uint32_t *volume_serial,
                               uint64_t *file_id)
{
    if (volume_serial == nullptr || file_id == nullptr ||
        handle == nullptr || handle == INVALID_HANDLE_VALUE ||
        GetFileType(handle) != FILE_TYPE_DISK) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileInformationByHandle(handle, &info) == FALSE ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        info.dwVolumeSerialNumber == 0 ||
        (info.nFileIndexHigh == 0 && info.nFileIndexLow == 0)) {
        return false;
    }
    *volume_serial = info.dwVolumeSerialNumber;
    *file_id = (static_cast<uint64_t>(info.nFileIndexHigh) << 32) |
               info.nFileIndexLow;
    return *file_id != 0;
}

} // namespace

fastfs_status_t index_imported_raw_object(
    fastfs::shared_content_store::ReservationIndexAdapter &authority,
    fastfs::shared_content_store::Store &store,
    const fastfs_runtime_id &manager_id,
    const fastfs::shared_content_store::BuildKey &build_key,
    const fastfs::shared_content_store::ObjectDescriptor &descriptor,
    std::string *error)
{
    using fastfs::shared_content_store::ReservationRequestKey;
    if (!valid_runtime_id(manager_id) || !build_key.valid(error) ||
        !descriptor.valid(error) ||
        !fastfs_runtime_id_equal(&build_key.cache_domain_id,
                                 &store.cache_domain_id()) ||
        !fastfs_runtime_id_equal(&descriptor.cache_domain_id,
                                 &store.cache_domain_id()) ||
        descriptor.object_domain !=
            fastfs::shared_content_store::ObjectDomain::RawFile) {
        set_error(error, "machine raw object index input is invalid");
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }

    ReservationRequestKey request_key;
    request_key.client_id = manager_id;
    if (!create_machine_shared_grant_id(&request_key.request_id)) {
        set_error(error, "machine raw object index request identity failed");
        return FASTFS_STATUS_INTERNAL;
    }

    const fastfs::shared_content_store::ReservationResult reservation =
        authority.reserve(request_key, build_key, error);
    if (!reservation.accepted || reservation.status != FASTFS_STATUS_OK)
        return reservation.status;
    if (reservation.disposition !=
        fastfs::shared_content_store::ReservationDisposition::Build) {
        set_error(error, "machine raw object reservation is not a new build");
        return FASTFS_STATUS_ALREADY_EXISTS;
    }

    const uint64_t now = current_unix_ms();
    const fastfs::shared_content_store::LeaseResult builder =
        authority.acquire_builder_lease(
            reservation.reservation_id, request_key, build_key, now,
            UINT64_C(120000), error);
    if (!builder.accepted || builder.status != FASTFS_STATUS_OK)
        return builder.status;

    std::wstring verified_path;
    const fastfs_status_t verified = store.verify_object(
        descriptor, &verified_path, error);
    if (verified != FASTFS_STATUS_OK) {
        (void)authority.abort(builder.lease, build_key, current_unix_ms(), error);
        return verified;
    }
    if (!authority.commit(builder.lease, build_key, current_unix_ms(),
                          descriptor, error)) {
        (void)authority.abort(builder.lease, build_key, current_unix_ms(), error);
        return FASTFS_STATUS_IO;
    }
    set_error(error, "");
    return FASTFS_STATUS_OK;
}

fastfs_status_t prepare_machine_shared_grant(
    MachineSharedGrantRegistry &grant_registry,
    fastfs::shared_content_store::ReservationIndexAdapter &authority,
    fastfs::shared_content_store::Store &machine_store,
    const MachineSharedGrantPreparationRequest &request,
    MachineSharedGrantV1 *output,
    std::string *error)
{
    if (output != nullptr) *output = MachineSharedGrantV1{};
    if (output == nullptr || !valid_runtime_id(request.manager_id) ||
        !valid_runtime_id(request.mount_id) ||
        !valid_runtime_id(request.view_id) ||
        !valid_runtime_id(request.generation_id) ||
        fastfs_runtime_id_equal(&request.view_id, &request.generation_id) ||
        request.caller_impersonation_token == nullptr ||
        request.caller_impersonation_token == INVALID_HANDLE_VALUE ||
        request.verified_view_root == nullptr ||
        request.verified_view_root == INVALID_HANDLE_VALUE) {
        set_error(error, "machine shared grant preparation input is invalid");
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }

    uint32_t root_volume_serial = 0;
    uint64_t root_file_id = 0;
    if (!capture_view_root_identity(request.verified_view_root,
                                    &root_volume_serial, &root_file_id)) {
        set_error(error, "verified shared view root is not a regular non-reparse directory");
        return FASTFS_STATUS_ACCESS_DENIED;
    }

    fastfs::shared_content_store::ObjectDescriptor descriptor;
    fastfs::shared_content_store::BuildKey build_key;
    const fastfs_status_t imported =
        fastfs::shared_content_store::import_raw_file_as_caller(
            machine_store, request.caller_impersonation_token,
            request.source_path, &descriptor, error, &build_key);
    if (imported != FASTFS_STATUS_OK) return imported;

    uint32_t stable_volume_serial = 0;
    uint64_t stable_file_id = 0;
    if (!capture_view_root_identity(request.verified_view_root,
                                    &stable_volume_serial, &stable_file_id) ||
        stable_volume_serial != root_volume_serial ||
        stable_file_id != root_file_id) {
        set_error(error, "shared view root identity changed during preparation");
        return FASTFS_STATUS_INVALID_DATA;
    }

    const fastfs_status_t indexed = index_imported_raw_object(
        authority, machine_store, request.manager_id, build_key, descriptor,
        error);
    if (indexed != FASTFS_STATUS_OK) return indexed;

    MachineSharedGrantV1 grant;
    if (!create_machine_shared_grant_id(&grant.grant_id)) {
        set_error(error, "machine shared grant identity generation failed");
        return FASTFS_STATUS_INTERNAL;
    }
    grant.state = MachineSharedGrantState::Prepared;
    grant.mount_id = request.mount_id;
    grant.view_id = request.view_id;
    grant.generation_id = request.generation_id;
    grant.cache_domain_id = machine_store.cache_domain_id();
    grant.view_root_volume_serial = stable_volume_serial;
    grant.view_root_file_id = stable_file_id;
    if (!fastfs::shared_content_store::encode_object_descriptor(
            descriptor, &grant.canonical_object_descriptor, error)) {
        set_error(error, "machine shared grant descriptor encoding failed");
        return FASTFS_STATUS_INTERNAL;
    }

    uint64_t published_revision = 0;
    const fastfs_status_t published = grant_registry.save_next_revision(
        grant, 0, &published_revision, error);
    if (published != FASTFS_STATUS_OK) return published;
    grant.revision = published_revision;
    *output = std::move(grant);
    set_error(error, "");
    return FASTFS_STATUS_OK;
}

} // namespace fastfs::service
