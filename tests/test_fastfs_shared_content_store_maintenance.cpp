/**
 * @file test_fastfs_shared_content_store_maintenance.cpp
 *
 * FA10A.4：Store maintenance GC 的 staging/orphan、root protection 和删除重试单测。
 * 本测试只调用当前用户的本地 Store client，不启动 Service/pipe，也不递归清理用户目录。
 */
#include "runtime/resources/shared_content_store/shared_content_store.h"

#include <windows.h>

#include <cstdio>
#include <memory>
#include <string>

using fastfs::shared_content_store::BuildKey;
using fastfs::shared_content_store::MaintenanceReport;
using fastfs::shared_content_store::MaintenanceRequest;
using fastfs::shared_content_store::ObjectDescriptor;
using fastfs::shared_content_store::ObjectDomain;
using fastfs::shared_content_store::Publisher;
using fastfs::shared_content_store::Store;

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

constexpr uint64_t kWindowsToUnixEpoch100ns = UINT64_C(116444736000000000);

void fill_id(fastfs_runtime_id *id, uint8_t seed) {
    fastfs_runtime_id_init(id);
    for (size_t i = 0; i != sizeof(id->bytes); ++i)
        id->bytes[i] = static_cast<uint8_t>(seed + i);
}

std::wstring join_path(const std::wstring &left, const wchar_t *right) {
    return left + L"\\" + right;
}

std::wstring unique_root(const wchar_t *name) {
    wchar_t temporary[MAX_PATH]{};
    const DWORD length = GetTempPathW(MAX_PATH, temporary);
    if (length == 0 || length >= MAX_PATH) return {};
    std::wstring base(temporary, length);
    while (!base.empty() && (base.back() == L'\\' || base.back() == L'/'))
        base.pop_back();
    return base + L"\\fa10a_" + name + L"_" +
           std::to_wstring(GetCurrentProcessId()) + L"_" +
           std::to_wstring(GetTickCount64());
}

uint64_t filetime_value(const FILETIME &value) {
    return (static_cast<uint64_t>(value.dwHighDateTime) << 32) |
           value.dwLowDateTime;
}

uint64_t unix_now_ms() {
    FILETIME current{};
    GetSystemTimeAsFileTime(&current);
    const uint64_t ticks = filetime_value(current);
    return ticks > kWindowsToUnixEpoch100ns
               ? (ticks - kWindowsToUnixEpoch100ns) / 10000
               : 1;
}

bool write_file(const std::wstring &path, const std::string &content) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool ok = (content.empty() ||
                     (WriteFile(file, content.data(),
                                static_cast<DWORD>(content.size()), &written,
                                nullptr) &&
                      written == content.size())) &&
                    FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    return ok;
}

BuildKey make_key(const fastfs_runtime_id &cache_domain, uint8_t seed) {
    BuildKey key;
    key.cache_domain_id = cache_domain;
    key.object_domain = ObjectDomain::DecodedFile;
    key.producer = "fa10a.maintenance.test/v1";
    key.reader_compat_version = 11;
    key.source_identity = {seed, 0x22, 0x33};
    key.logical_selector = "entry/maintenance-" + std::to_string(seed) + ".bin";
    for (size_t i = 0; i != key.options_digest.size(); ++i)
        key.options_digest[i] = static_cast<uint8_t>(0x20 + seed + i);
    key.logical_size = 11;
    return key;
}

bool publish(Store *store,
             const BuildKey &key,
             const std::string &payload,
             ObjectDescriptor *descriptor,
             std::wstring *path,
             std::string *error) {
    std::unique_ptr<Publisher> publisher;
    if (store->begin_publish(key, &publisher, error) != FASTFS_STATUS_OK ||
        publisher->write(payload.data(), payload.size(), error) != FASTFS_STATUS_OK ||
        publisher->finish(descriptor, error) != FASTFS_STATUS_OK) {
        std::printf("    publish fixture error: %s\n", error ? error->c_str() : "");
        return false;
    }
    const fastfs_status_t verify_status =
        store->verify_object(*descriptor, path, error);
    if (verify_status != FASTFS_STATUS_OK)
        std::printf("    publish fixture verify error: status=%d %s\n",
                    static_cast<int>(verify_status),
                    error ? error->c_str() : "");
    return verify_status == FASTFS_STATUS_OK;
}

std::string owner_marker(const std::string &token,
                         uint64_t created_unix_ms,
                         DWORD pid,
                         uint64_t process_creation_filetime) {
    return std::string("FA10A-owner-v1\n") +
           "pid=" + std::to_string(pid) +
           "\ncreated-unix-ms=" + std::to_string(created_unix_ms) +
           "\npid-create-filetime=" +
               std::to_string(process_creation_filetime) +
           "\ntick=1\ntoken=" + token + "\n";
}

bool create_stale_staging(const Store &store,
                          const wchar_t *token,
                          bool valid_marker) {
    const std::wstring staging_root =
        join_path(join_path(store.domain_root(), L"staging"), L"v1");
    const std::wstring directory = join_path(staging_root, token);
    if (!CreateDirectoryW(directory.c_str(), nullptr)) return false;
    const std::string token_ascii(token, token + wcslen(token));
    const std::string marker = valid_marker
                                   ? owner_marker(token_ascii, 1,
                                                  GetCurrentProcessId(), 1)
                                   : "malformed-owner-marker\n";
    return write_file(join_path(directory, L".owner.v1"), marker) &&
           write_file(join_path(directory, L"payload.tmp"), "partial");
}

MaintenanceRequest base_request(uint64_t now) {
    MaintenanceRequest request;
    request.now_unix_ms = now;
    request.staging_timeout_ms = 100;
    request.max_staging_entries = 64;
    request.max_object_candidates = 64;
    return request;
}

void test_staging_orphan_and_active_owner() {
    fastfs_runtime_id cache_domain;
    fill_id(&cache_domain, 0x10);
    std::string error;
    const std::wstring root = unique_root(L"maintenance_staging");
    std::printf("    staging root: %ls\n", root.c_str());
    std::unique_ptr<Store> store = Store::open(root,
                                               cache_domain, nullptr, &error);
    CHECK("maintenance staging fixture Store opens", store != nullptr);
    if (!store) return;

    const wchar_t stale_token[] = L"0123456789abcdef0123456789abcdef";
    const wchar_t malformed_token[] = L"abcdef0123456789abcdef0123456789";
    CHECK("creates a stale owner-marked staging directory",
          create_stale_staging(*store, stale_token, true));
    CHECK("creates a malformed staging directory for fail-closed scan",
          create_stale_staging(*store, malformed_token, false));

    BuildKey active_key = make_key(cache_domain, 1);
    std::unique_ptr<Publisher> active_publisher;
    CHECK("creates an active publisher staging directory",
          store->begin_publish(active_key, &active_publisher, &error) ==
              FASTFS_STATUS_OK);

    MaintenanceRequest request = base_request(unix_now_ms());
    MaintenanceReport report;
    CHECK("maintenance scan removes only the stale dead-owner staging",
          store->maintenance_gc(request, &report, &error) == FASTFS_STATUS_OK &&
              report.staging_removed == 1 && report.staging_deferred >= 2);
    const std::wstring stale_directory =
        join_path(join_path(join_path(store->domain_root(), L"staging"), L"v1"),
                  stale_token);
    CHECK("stale staging directory is gone after bounded cleanup",
          GetFileAttributesW(stale_directory.c_str()) == INVALID_FILE_ATTRIBUTES);
    const std::wstring malformed_directory =
        join_path(join_path(join_path(store->domain_root(), L"staging"), L"v1"),
                  malformed_token);
    CHECK("malformed owner marker remains for later maintenance",
          GetFileAttributesW(malformed_directory.c_str()) != INVALID_FILE_ATTRIBUTES);
    active_publisher.reset();
}

void test_object_roots_and_delete_retry() {
    fastfs_runtime_id cache_domain;
    fill_id(&cache_domain, 0x40);
    std::string error;
    const std::wstring root = unique_root(L"maintenance_objects");
    std::printf("    object root: %ls\n", root.c_str());
    std::unique_ptr<Store> store = Store::open(root,
                                               cache_domain, nullptr, &error);
    CHECK("maintenance object fixture Store opens", store != nullptr);
    if (!store) return;

    const BuildKey retained_key = make_key(cache_domain, 2);
    const BuildKey candidate_key = make_key(cache_domain, 3);
    const BuildKey locked_key = make_key(cache_domain, 4);
    ObjectDescriptor retained_descriptor;
    ObjectDescriptor candidate_descriptor;
    ObjectDescriptor locked_descriptor;
    std::wstring retained_path;
    std::wstring candidate_path;
    std::wstring locked_path;
    CHECK("publishes retained object fixture",
          publish(store.get(), retained_key, "retained-data",
                  &retained_descriptor, &retained_path, &error));
    CHECK("publishes exact deletion candidate fixture",
          publish(store.get(), candidate_key, "candidate-data",
                  &candidate_descriptor, &candidate_path, &error));
    CHECK("publishes locked deletion candidate fixture",
          publish(store.get(), locked_key, "locked-data", &locked_descriptor,
                  &locked_path, &error));

    MaintenanceRequest retained_request = base_request(unix_now_ms());
    retained_request.object_candidates = {retained_descriptor};
    retained_request.retained_objects = {retained_descriptor};
    MaintenanceReport retained_report;
    CHECK("retained root prevents exact object deletion",
          store->maintenance_gc(retained_request, &retained_report, &error) ==
              FASTFS_STATUS_OK && retained_report.objects_removed == 0 &&
              retained_report.object_deferred == 1 &&
              retained_report.object_results.size() == 1 &&
              retained_report.object_results[0].descriptor ==
                  retained_descriptor &&
              retained_report.object_results[0].disposition ==
                  fastfs::shared_content_store::MaintenanceObjectDisposition::Deferred &&
              store->verify_object(retained_descriptor, nullptr, &error) ==
                  FASTFS_STATUS_OK);

    MaintenanceRequest candidate_request = base_request(unix_now_ms());
    candidate_request.object_candidates = {candidate_descriptor};
    MaintenanceReport candidate_report;
    const fastfs_status_t candidate_status =
        store->maintenance_gc(candidate_request, &candidate_report, &error);
    if (candidate_status != FASTFS_STATUS_OK || candidate_report.objects_removed != 1)
        std::printf("    candidate maintenance: status=%d removed=%llu deferred=%llu index=%llu error=%s\n",
                    static_cast<int>(candidate_status),
                    static_cast<unsigned long long>(candidate_report.objects_removed),
                    static_cast<unsigned long long>(candidate_report.object_deferred),
                    static_cast<unsigned long long>(candidate_report.index_orphans_removed),
                    error.c_str());
    CHECK("unretained exact candidate removes final and index",
          candidate_status == FASTFS_STATUS_OK && candidate_report.objects_removed == 1 &&
              candidate_report.index_orphans_removed == 1 &&
              candidate_report.object_results.size() == 1 &&
              candidate_report.object_results[0].descriptor ==
                  candidate_descriptor &&
              candidate_report.object_results[0].disposition ==
                  fastfs::shared_content_store::MaintenanceObjectDisposition::Removed &&
              store->verify_object(candidate_descriptor, nullptr, &error) !=
                  FASTFS_STATUS_OK);

    HANDLE lock = CreateFileW(locked_path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                              OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                              nullptr);
    MaintenanceRequest locked_request = base_request(unix_now_ms());
    locked_request.object_candidates = {locked_descriptor};
    MaintenanceReport locked_report;
    const bool lock_opened = lock != INVALID_HANDLE_VALUE;
    CHECK("locked exact candidate is deferred without data loss",
          lock_opened &&
              store->maintenance_gc(locked_request, &locked_report, &error) ==
                  FASTFS_STATUS_OK &&
              locked_report.objects_removed == 0 &&
              locked_report.object_deferred == 1 &&
              locked_report.object_results.size() == 1 &&
              locked_report.object_results[0].descriptor == locked_descriptor &&
              locked_report.object_results[0].disposition ==
                  fastfs::shared_content_store::MaintenanceObjectDisposition::Deferred &&
              store->verify_object(locked_descriptor, nullptr, &error) ==
                  FASTFS_STATUS_OK);
    if (lock_opened) CloseHandle(lock);

    MaintenanceReport retry_report;
    const fastfs_status_t retry_status =
        store->maintenance_gc(locked_request, &retry_report, &error);
    if (retry_status != FASTFS_STATUS_OK || retry_report.objects_removed != 1)
        std::printf("    retry maintenance: status=%d removed=%llu deferred=%llu index=%llu error=%s\n",
                    static_cast<int>(retry_status),
                    static_cast<unsigned long long>(retry_report.objects_removed),
                    static_cast<unsigned long long>(retry_report.object_deferred),
                    static_cast<unsigned long long>(retry_report.index_orphans_removed),
                    error.c_str());
    CHECK("deferred locked candidate succeeds on a later retry",
          retry_status == FASTFS_STATUS_OK && retry_report.objects_removed == 1 &&
              retry_report.object_results.size() == 1 &&
              retry_report.object_results[0].descriptor == locked_descriptor &&
              retry_report.object_results[0].disposition ==
                  fastfs::shared_content_store::MaintenanceObjectDisposition::Removed &&
              store->verify_object(locked_descriptor, nullptr, &error) !=
                  FASTFS_STATUS_OK);

    const BuildKey partial_key = make_key(cache_domain, 5);
    ObjectDescriptor partial_descriptor;
    std::wstring partial_path;
    CHECK("publishes partial-delete recovery fixture",
          publish(store.get(), partial_key, "partial-data",
                  &partial_descriptor, &partial_path, &error));
    const DWORD partial_attributes = GetFileAttributesW(partial_path.c_str());
    const bool partial_made_writable =
        partial_attributes != INVALID_FILE_ATTRIBUTES &&
        SetFileAttributesW(partial_path.c_str(), FILE_ATTRIBUTE_NORMAL) != FALSE;
    CHECK("partial-delete fixture makes the immutable final writable for test mutation",
          partial_made_writable);
    CHECK("partial-delete fixture removes only the final through an explicit test mutation",
          partial_made_writable && DeleteFileW(partial_path.c_str()) != FALSE);
    MaintenanceRequest partial_request = base_request(unix_now_ms());
    partial_request.object_candidates = {partial_descriptor};
    MaintenanceReport partial_report;
    const fastfs_status_t partial_status = store->maintenance_gc(
        partial_request, &partial_report, &error);
    CHECK("maintenance resumes a final-before-index interruption by collecting the orphan index",
          partial_status == FASTFS_STATUS_OK &&
              partial_report.object_candidates == 1 &&
              partial_report.objects_removed == 1 &&
              partial_report.object_deferred == 0 &&
              partial_report.index_orphans_removed == 1 &&
              partial_report.object_results.size() == 1 &&
              partial_report.object_results[0].descriptor == partial_descriptor &&
              partial_report.object_results[0].disposition ==
                  fastfs::shared_content_store::MaintenanceObjectDisposition::Removed &&
              store->verify_object(partial_descriptor, nullptr, &error) !=
                  FASTFS_STATUS_OK);
}

void test_maintenance_bounds_and_domain_rejection() {
    fastfs_runtime_id cache_domain;
    fastfs_runtime_id other_domain;
    fill_id(&cache_domain, 0x70);
    fill_id(&other_domain, 0x80);
    std::string error;
    std::unique_ptr<Store> store = Store::open(unique_root(L"maintenance_bounds"),
                                               cache_domain, nullptr, &error);
    CHECK("maintenance bounds fixture Store opens", store != nullptr);
    if (!store) return;
    MaintenanceRequest invalid = base_request(unix_now_ms());
    invalid.max_staging_entries = 0;
    MaintenanceReport report;
    CHECK("zero staging work bound is rejected",
          store->maintenance_gc(invalid, &report, &error) ==
              FASTFS_STATUS_INVALID_ARGUMENT);

    BuildKey key = make_key(other_domain, 5);
    ObjectDescriptor foreign;
    foreign.cache_domain_id = other_domain;
    foreign.object_domain = key.object_domain;
    const std::string payload = "foreign-data";
    CHECK("foreign descriptor digest fixture computes",
          fastfs::shared_content_store::compute_object_digest(
              key.object_domain, payload.data(), payload.size(),
              &foreign.object_digest, &error));
    foreign.logical_size = key.logical_size;
    foreign.stored_size = payload.size();
    foreign.producer = key.producer;
    foreign.reader_compat_version = key.reader_compat_version;
    invalid = base_request(unix_now_ms());
    invalid.object_candidates = {foreign};
    CHECK("foreign object candidate is rejected before filesystem access",
          store->maintenance_gc(invalid, &report, &error) ==
              FASTFS_STATUS_INVALID_ARGUMENT);
}

} // namespace

int main() {
    std::printf("FA10A.4 SharedContentStore maintenance tests\n");
    test_staging_orphan_and_active_owner();
    test_object_roots_and_delete_retry();
    test_maintenance_bounds_and_domain_rejection();
    std::printf("Summary: %d total, %d failed\n", total, failed);
    return failed == 0 ? 0 : 1;
}
