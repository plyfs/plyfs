/**
 * @file test_fastfs_shared_content_store_ledger.cpp
 *
 * FA10A Service-owned ledger：验证有界记录、摘要校验、原子替换、重启恢复和
 * ServiceHost 启动时的 fail-closed 拒绝路径。本测试不读取对象字节，也不启动
 * 成功运行的 named pipe Service。
 */
#include "runtime/resources/shared_content_store/reservation_index_adapter.h"
#include "runtime/service/service_host.h"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <string>
#include <vector>

using fastfs::shared_content_store::BuildKey;
using fastfs::shared_content_store::BuildLookupState;
using fastfs::shared_content_store::BuilderLease;
using fastfs::shared_content_store::ObjectDescriptor;
using fastfs::shared_content_store::ObjectDomain;
using fastfs::shared_content_store::PinState;
using fastfs::shared_content_store::ReservationIndexAdapter;
using fastfs::shared_content_store::ReservationRequestKey;
using fastfs::service::ServiceHost;

namespace {

int total = 0;
int failed = 0;

#define CHECK(name, expression)                                                   \
    do {                                                                          \
        ++total;                                                                  \
        if (expression)                                                           \
            std::printf("  PASS: %s\n", name);                                  \
        else {                                                                    \
            ++failed;                                                             \
            std::printf("  FAIL: %s\n", name);                                  \
        }                                                                         \
    } while (0)

void fill_id(fastfs_runtime_id *id, uint8_t seed)
{
    fastfs_runtime_id_init(id);
    for (size_t index = 0; index != sizeof(id->bytes); ++index)
        id->bytes[index] = static_cast<uint8_t>(seed + index);
}

ReservationRequestKey make_request(uint8_t client_seed, uint8_t request_seed)
{
    ReservationRequestKey request;
    fill_id(&request.client_id, client_seed);
    fill_id(&request.request_id, request_seed);
    return request;
}

BuildKey make_key(uint8_t selector_seed)
{
    BuildKey key;
    fill_id(&key.cache_domain_id, 0x40);
    key.object_domain = ObjectDomain::DecodedFile;
    key.producer = "fa10a.ledger.test/v1";
    key.reader_compat_version = 11;
    key.source_identity = {0x10, selector_seed, 0x20};
    key.logical_selector = "entry/" + std::to_string(selector_seed) + ".bin";
    for (size_t index = 0; index != key.options_digest.size(); ++index)
        key.options_digest[index] = static_cast<uint8_t>(0x70 + index);
    key.logical_size = 11;
    return key;
}

ObjectDescriptor make_descriptor(const BuildKey &key)
{
    const std::string payload = "hello world";
    ObjectDescriptor descriptor;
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

bool ensure_directory(const std::wstring &path)
{
    if (CreateDirectoryW(path.c_str(), nullptr) != FALSE) return true;
    if (GetLastError() != ERROR_ALREADY_EXISTS) return false;
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

std::wstring unique_directory(const wchar_t *prefix)
{
    wchar_t current[32768] = {};
    const DWORD length = GetCurrentDirectoryW(
        static_cast<DWORD>(sizeof(current) / sizeof(current[0])), current);
    if (length == 0 || length >= sizeof(current) / sizeof(current[0])) return {};
    const std::wstring base(current, length);
    const std::wstring token = std::to_wstring(GetCurrentProcessId()) +
        L"-" + std::to_wstring(GetTickCount64());
    for (uint32_t attempt = 0; attempt != 32; ++attempt) {
        const std::wstring path = base + L"\\" + prefix + L"-" + token +
            L"-" + std::to_wstring(attempt);
        if (CreateDirectoryW(path.c_str(), nullptr) != FALSE) return path;
        if (GetLastError() != ERROR_ALREADY_EXISTS) return {};
    }
    return {};
}

bool read_exact(const std::wstring &path, std::vector<uint8_t> *output)
{
    if (!output) return false;
    output->clear();
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    bool success = GetFileSizeEx(file, &size) != FALSE && size.QuadPart >= 0 &&
        size.QuadPart <= (1LL << 20);
    if (success) output->resize(static_cast<size_t>(size.QuadPart));
    if (success && !output->empty()) {
        DWORD read = 0;
        success = ReadFile(file, output->data(), static_cast<DWORD>(output->size()),
                           &read, nullptr) != FALSE && read == output->size();
    }
    CloseHandle(file);
    if (!success) output->clear();
    return success;
}

bool write_exact(const std::wstring &path, const std::vector<uint8_t> &bytes)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    bool success = bytes.size() <= 0xffffffffu &&
        (bytes.empty() || (WriteFile(file, bytes.data(),
                                     static_cast<DWORD>(bytes.size()),
                                     &written, nullptr) != FALSE &&
                            written == bytes.size()));
    if (success) success = FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    return success;
}

bool sha256(const uint8_t *data, size_t size,
            std::array<uint8_t, 32> *digest)
{
    if (!digest || size > 0xffffffffu) return false;
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool success = BCryptOpenAlgorithmProvider(
        &algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0;
    DWORD object_size = 0;
    DWORD result_size = 0;
    std::vector<uint8_t> object;
    if (success)
        success = BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
                                    reinterpret_cast<PUCHAR>(&object_size),
                                    sizeof(object_size), &result_size, 0) == 0;
    if (success) object.resize(object_size);
    if (success)
        success = BCryptCreateHash(algorithm, &hash, object.data(), object.size(),
                                   nullptr, 0, 0) == 0;
    if (success)
        success = BCryptHashData(hash, const_cast<PUCHAR>(data),
                                 static_cast<ULONG>(size), 0) == 0;
    if (success)
        success = BCryptFinishHash(hash, digest->data(), digest->size(), 0) == 0;
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    return success;
}

bool refresh_digest(std::vector<uint8_t> *bytes)
{
    if (!bytes || bytes->size() < 32) return false;
    std::array<uint8_t, 32> digest{};
    const size_t data_size = bytes->size() - digest.size();
    if (!sha256(bytes->data(), data_size, &digest)) return false;
    std::copy(digest.begin(), digest.end(), bytes->begin() + data_size);
    return true;
}

void set_u32_le(std::vector<uint8_t> *bytes, size_t offset, uint32_t value)
{
    if (!bytes || offset > bytes->size() || bytes->size() - offset < 4) return;
    for (size_t index = 0; index != 4; ++index)
        (*bytes)[offset + index] = static_cast<uint8_t>(value >> (index * 8));
}

uint32_t read_u32_le(const std::vector<uint8_t> &bytes, size_t offset)
{
    if (offset > bytes.size() || bytes.size() - offset < 4) return 0;
    uint32_t value = 0;
    for (size_t index = 0; index != 4; ++index)
        value |= static_cast<uint32_t>(bytes[offset + index]) << (index * 8);
    return value;
}

bool contains_record_type(const std::vector<uint8_t> &bytes, uint32_t wanted)
{
    constexpr size_t header_size = 32;
    constexpr size_t digest_size = 32;
    if (bytes.size() < header_size + digest_size) return false;
    const size_t data_size = bytes.size() - digest_size;
    const uint32_t record_count = read_u32_le(bytes, 8);
    size_t offset = header_size;
    for (uint32_t index = 0; index != record_count; ++index) {
        if (offset > data_size || data_size - offset < 8) return false;
        const uint32_t type = read_u32_le(bytes, offset);
        const uint32_t size = read_u32_le(bytes, offset + 4);
        if (size > data_size - offset - 8) return false;
        if (type == wanted) return true;
        offset += 8 + size;
    }
    return false;
}

void test_roundtrip_and_corruption(const std::wstring &directory)
{
    const std::wstring path = directory + L"\\store-ledger.fsl";
    const std::wstring truncated_path = directory + L"\\store-ledger-truncated.fsl";
    const std::wstring digest_path = directory + L"\\store-ledger-digest.fsl";
    const std::wstring schema_path = directory + L"\\store-ledger-schema.fsl";
    const std::wstring trailing_path = directory + L"\\store-ledger-trailing.fsl";

    ReservationIndexAdapter writer(501);
    std::string error;
    CHECK("absent ledger loads as an empty Service-owned state",
          writer.load_persistent_ledger(path, 501, &error));

    const BuildKey committed_key = make_key(1);
    const BuildKey building_key = make_key(2);
    const BuildKey maintenance_key = make_key(3);
    const ReservationRequestKey committed_owner = make_request(1, 2);
    const ReservationRequestKey building_owner = make_request(3, 4);
    const ReservationRequestKey maintenance_owner = make_request(13, 14);
    const ObjectDescriptor committed_descriptor = make_descriptor(committed_key);
    const ObjectDescriptor building_descriptor = make_descriptor(building_key);
    ObjectDescriptor maintenance_descriptor = make_descriptor(maintenance_key);
    const std::string maintenance_payload = "maint-data1";
    CHECK("maintenance report fixture uses a distinct object digest",
          fastfs::shared_content_store::compute_object_digest(
              maintenance_key.object_domain, maintenance_payload.data(),
              maintenance_payload.size(), &maintenance_descriptor.object_digest,
              &error));
    maintenance_descriptor.stored_size = maintenance_payload.size();
    const auto committed_reservation = writer.reserve(
        committed_owner, committed_key, &error);
    const auto committed_lease = writer.acquire_builder_lease(
        committed_reservation.reservation_id, committed_owner, committed_key,
        1000, 1000, &error);
    CHECK("committed fixture is persisted through reservation and commit",
          committed_reservation.accepted && committed_lease.accepted &&
              writer.commit(committed_lease.lease, committed_key, 1001,
                            committed_descriptor, &error));

    fastfs_runtime_id holder;
    fastfs_runtime_id generation;
    fill_id(&holder, 0x30);
    fill_id(&generation, 0x40);
    const ReservationRequestKey pin_request = make_request(5, 6);
    const auto pinned = writer.pin(pin_request, committed_descriptor, holder,
                                   generation, &error);
    CHECK("active pin fixture is accepted", pinned.accepted &&
          pinned.lease.state == fastfs::shared_content_store::PinState::Active &&
          pinned.lease.fencing_revision != 0);

    const auto building_reservation = writer.reserve(
        building_owner, building_key, &error);
    const auto building_lease = writer.acquire_builder_lease(
        building_reservation.reservation_id, building_owner, building_key,
        1000, 1000, &error);
    CHECK("active builder fixture is accepted", building_reservation.accepted &&
          building_lease.accepted);
    const auto maintenance_reservation = writer.reserve(
        maintenance_owner, maintenance_key, &error);
    const auto maintenance_lease = writer.acquire_builder_lease(
        maintenance_reservation.reservation_id, maintenance_owner,
        maintenance_key, 1000, 1000, &error);
    CHECK("maintenance report fixture commits an unpinned object",
          maintenance_reservation.accepted && maintenance_lease.accepted &&
              writer.commit(maintenance_lease.lease, maintenance_key, 1001,
                            maintenance_descriptor, &error));
    fastfs::shared_content_store::MaintenancePlanRequest maintenance_plan;
    maintenance_plan.request_key = make_request(11, 12);
    maintenance_plan.cache_domain_id = committed_key.cache_domain_id;
    maintenance_plan.service_epoch = 501;
    maintenance_plan.now_unix_ms = 3000;
    maintenance_plan.max_object_candidates = 8;
    maintenance_plan.max_retained_roots = 8;
    maintenance_plan.object_candidates = {maintenance_descriptor};
    const auto maintenance_plan_result = writer.create_maintenance_plan(
        maintenance_plan, &error);
    CHECK("maintenance plan fixture produces one persisted-report candidate",
          maintenance_plan_result.accepted &&
              maintenance_plan_result.plan.object_candidates.size() == 1);
    fastfs::shared_content_store::MaintenanceReportRequest maintenance_request;
    maintenance_request.request_key = make_request(11, 13);
    maintenance_request.plan_request_key = maintenance_plan.request_key;
    maintenance_request.cache_domain_id = maintenance_plan.cache_domain_id;
    maintenance_request.service_epoch = 501;
    maintenance_request.plan_fencing_revision =
        maintenance_plan_result.plan.fencing_revision;
    maintenance_request.entries = {
        fastfs::shared_content_store::MaintenanceReportEntry{
            maintenance_descriptor,
            fastfs::shared_content_store::MaintenanceDisposition::Removed}};
    const auto maintenance_report = writer.report_maintenance(
        maintenance_request, &error);
    if (!maintenance_report.accepted)
        std::printf("    maintenance report error: status=%d %s\n",
                    static_cast<int>(maintenance_report.status), error.c_str());
    CHECK("accepted maintenance report is committed to the Service ledger",
          maintenance_report.accepted && maintenance_report.object_candidates == 1 &&
              maintenance_report.objects_removed == 1 &&
              maintenance_report.object_deferred == 0);
    CHECK("ledger flush writes the bounded state atomically",
          writer.flush_persistent_ledger(&error));

    std::vector<uint8_t> original;
    CHECK("ledger bytes can be read back for corruption probes",
          read_exact(path, &original) && original.size() > 64 &&
              contains_record_type(original, 6));
    if (original.size() <= 64) return;

    ReservationIndexAdapter recovered(999);
    CHECK("ledger roundtrip loads under the new Service epoch",
          recovered.load_persistent_ledger(path, 502, &error));
    const auto committed_lookup = recovered.lookup(committed_key, &error);
    CHECK("committed descriptor survives ledger recovery",
          committed_lookup.state == BuildLookupState::Committed &&
              committed_lookup.has_descriptor &&
              committed_lookup.descriptor == committed_descriptor);
    CHECK("active builder survives as a recoverable Building record",
          recovered.lookup(building_key, &error).state ==
              BuildLookupState::Building);
    const auto blocked_pin = recovered.pin(pin_request, committed_descriptor,
                                           holder, generation, &error);
    CHECK("recovered active pin is not silently replayed as Active",
          !blocked_pin.accepted && blocked_pin.status == FASTFS_STATUS_BUSY);
    const auto recovered_pin = recovered.reregister_pin(pinned.lease, &error);
    CHECK("old pin explicitly re-registers after ledger recovery",
          recovered_pin.accepted && recovered_pin.lease.state == PinState::Active &&
              recovered_pin.lease.service_epoch == 502 &&
              recovered_pin.lease.fencing_revision != pinned.lease.fencing_revision);
    const auto recovered_builder = recovered.reregister_builder_lease(
        building_lease.lease, building_owner, building_key, 2000, 1000, &error);
    CHECK("old builder explicitly re-registers after ledger recovery",
          recovered_builder.accepted &&
              recovered_builder.lease.service_epoch == 502 &&
              recovered_builder.lease.fencing_revision != building_lease.lease.fencing_revision);
    CHECK("re-registered builder can complete the recovered build",
          recovered.commit(recovered_builder.lease, building_key, 2001,
                           building_descriptor, &error));
    const ReservationRequestKey unpin_request = make_request(7, 8);
    CHECK("re-registered pin can be released and recorded",
          recovered.unpin(recovered_pin.lease, unpin_request, &error));
    auto stale_maintenance_report = maintenance_request;
    stale_maintenance_report.service_epoch = 501;
    const auto stale_maintenance_result = recovered.report_maintenance(
        stale_maintenance_report, &error);
    CHECK("persisted maintenance report cannot replay across a Service restart",
          !stale_maintenance_result.accepted &&
              stale_maintenance_result.status == FASTFS_STATUS_ACCESS_DENIED);
    auto reused_maintenance_report = maintenance_request;
    reused_maintenance_report.service_epoch = 502;
    const auto reused_maintenance_result = recovered.report_maintenance(
        reused_maintenance_report, &error);
    CHECK("persisted maintenance request identity remains fenced after restart",
          !reused_maintenance_result.accepted &&
              reused_maintenance_result.status == FASTFS_STATUS_PROTOCOL);

    std::vector<uint8_t> truncated(original.begin(), original.end() - 1);
    std::vector<uint8_t> bad_digest = original;
    bad_digest.back() ^= 0x5a;
    std::vector<uint8_t> bad_schema = original;
    set_u32_le(&bad_schema, 4, 1);
    CHECK("schema corruption fixture keeps a valid digest",
          refresh_digest(&bad_schema));
    std::vector<uint8_t> trailing = original;
    trailing.insert(trailing.end() - 32, 0xa5);
    CHECK("trailing-record fixture keeps a valid digest",
          refresh_digest(&trailing));
    CHECK("truncated ledger is rejected", write_exact(truncated_path, truncated));
    CHECK("digest-corrupted ledger is rejected", write_exact(digest_path, bad_digest));
    CHECK("legacy-schema ledger is rejected", write_exact(schema_path, bad_schema));
    CHECK("trailing-bytes ledger is rejected", write_exact(trailing_path, trailing));

    ReservationIndexAdapter invalid_probe(503);
    CHECK("truncated ledger rejection is fail-closed",
          !invalid_probe.load_persistent_ledger(truncated_path, 503, &error));
    CHECK("digest mismatch is rejected before state adoption",
          !invalid_probe.load_persistent_ledger(digest_path, 503, &error));
    CHECK("legacy schema is rejected after digest verification",
          !invalid_probe.load_persistent_ledger(schema_path, 503, &error));
    CHECK("trailing bytes are rejected after record parsing",
          !invalid_probe.load_persistent_ledger(trailing_path, 503, &error));

    const auto before_invalid = recovered.lookup(committed_key, &error);
    CHECK("invalid reload does not overwrite an already loaded state",
          !recovered.load_persistent_ledger(schema_path, 504, &error) &&
              recovered.lookup(committed_key, &error).state ==
                  before_invalid.state &&
              recovered.lookup(committed_key, &error).descriptor ==
                  committed_descriptor);
}

void test_service_host_rejects_invalid_store(const std::wstring &directory)
{
    const std::wstring fastfs_directory = directory + L"\\FastFS";
    const std::wstring service_directory = fastfs_directory + L"\\service";
    const std::wstring ledger_path = service_directory + L"\\store-ledger.fsl";
    CHECK("ServiceHost test root is created without reparse traversal",
          ensure_directory(fastfs_directory) && ensure_directory(service_directory));

    std::vector<uint8_t> invalid(64, 0x7f);
    CHECK("invalid startup ledger fixture is written to the exact Service path",
          write_exact(ledger_path, invalid));

    wchar_t previous[32768] = {};
    const DWORD previous_length = GetEnvironmentVariableW(
        L"ProgramData", previous,
        static_cast<DWORD>(sizeof(previous) / sizeof(previous[0])));
    const bool had_previous = previous_length != 0 &&
        previous_length < sizeof(previous) / sizeof(previous[0]);
    const std::wstring previous_value(previous, previous_length);
    const bool set = SetEnvironmentVariableW(L"ProgramData", directory.c_str()) != FALSE;
    CHECK("ServiceHost accepts the isolated ProgramData test root", set);
    if (!set) return;

    {
        const std::wstring pipe_name = L"\\\\.\\pipe\\fastfs-ledger-test-" +
            std::to_wstring(GetCurrentProcessId());
        ServiceHost host(pipe_name);
        CHECK("ServiceHost rejects an invalid store ledger before pipe start",
              !host.start());
        host.stop();
    }
    if (had_previous)
        SetEnvironmentVariableW(L"ProgramData", previous_value.c_str());
    else
        SetEnvironmentVariableW(L"ProgramData", nullptr);
}

} // namespace

int main()
{
    std::printf("FA10A Service-owned ledger tests\n");
    const std::wstring ledger_directory = unique_directory(L"fa10a-ledger");
    const std::wstring host_directory = unique_directory(L"fa10a-host-ledger");
    CHECK("isolated ledger test directories are created", !ledger_directory.empty() &&
          !host_directory.empty());
    if (!ledger_directory.empty()) test_roundtrip_and_corruption(ledger_directory);
    if (!host_directory.empty()) test_service_host_rejects_invalid_store(host_directory);
    std::printf("Summary: %d total, %d failed\n", total, failed);
    return failed == 0 ? 0 : 1;
}
