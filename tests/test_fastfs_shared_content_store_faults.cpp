/**
 * @file test_fastfs_shared_content_store_faults.cpp
 *
 * FA10A.5：SharedContentStore 本地故障与安全矩阵。
 * 本测试验证 2/16 个独立进程的发布竞态、损坏对象/index 和 reparse fail-closed；
 * 不启动真实 Service/pipe，不把本地文件竞态外推为跨进程 reservation/fencing 证明。
 */
#include "runtime/resources/shared_content_store/shared_content_store.h"

#include <windows.h>

#include <cstdio>
#include <memory>
#include <string>
#include <vector>

using fastfs::shared_content_store::BuildKey;
using fastfs::shared_content_store::MaintenanceReport;
using fastfs::shared_content_store::MaintenanceRequest;
using fastfs::shared_content_store::ObjectDescriptor;
using fastfs::shared_content_store::ObjectDomain;
using fastfs::shared_content_store::Publisher;
using fastfs::shared_content_store::Store;

#ifndef SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE
#define SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE 0x2
#endif

namespace {

int total = 0;
int failed = 0;
int skipped = 0;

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

#define SKIP(name)                                                                \
    do {                                                                          \
        ++skipped;                                                                \
        std::printf("  SKIP: %s\n", name);                                      \
    } while (0)

void fill_id(fastfs_runtime_id *id, uint8_t seed) {
    fastfs_runtime_id_init(id);
    for (size_t i = 0; i != sizeof(id->bytes); ++i)
        id->bytes[i] = static_cast<uint8_t>(seed + i);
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

std::wstring join_path(const std::wstring &left, const std::wstring &right) {
    return left + L"\\" + right;
}

std::wstring widen_ascii(const std::string &value) {
    return std::wstring(value.begin(), value.end());
}

BuildKey make_key(const fastfs_runtime_id &cache_domain, uint8_t seed,
                  size_t logical_size) {
    BuildKey key;
    key.cache_domain_id = cache_domain;
    key.object_domain = ObjectDomain::DecodedFile;
    key.producer = "fa10a.5.faults.test/v1";
    key.reader_compat_version = 12;
    key.source_identity = {seed, 0x42, 0xa5};
    key.logical_selector = "entry/fault-" + std::to_string(seed) + ".bin";
    for (size_t i = 0; i != key.options_digest.size(); ++i)
        key.options_digest[i] = static_cast<uint8_t>(0x50 + seed + i);
    key.logical_size = logical_size;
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
        publisher->write(payload.data(), payload.size(), error) !=
            FASTFS_STATUS_OK ||
        publisher->finish(descriptor, error) != FASTFS_STATUS_OK) {
        std::printf("    publish fixture error: %s\n",
                    error ? error->c_str() : "");
        return false;
    }
    return store->verify_object(*descriptor, path, error) == FASTFS_STATUS_OK;
}

std::wstring object_or_index_path(const Store &store,
                                  const ObjectDescriptor &descriptor,
                                  bool index) {
    const std::string digest = descriptor.object_digest.hex();
    const std::wstring root = join_path(
        join_path(store.domain_root(), index ? L"index" : L"objects"), L"v1");
    const std::wstring domain = widen_ascii(
        fastfs::shared_content_store::object_domain_name(descriptor.object_domain));
    return join_path(join_path(join_path(root, domain),
                               widen_ascii(digest.substr(0, 2))),
                     widen_ascii(digest) + (index ? L".idx" : L".obj"));
}

bool corrupt_one_byte(const std::wstring &path) {
    const DWORD original_attributes = GetFileAttributesW(path.c_str());
    if (original_attributes == INVALID_FILE_ATTRIBUTES ||
        (original_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !SetFileAttributesW(path.c_str(),
                            original_attributes & ~FILE_ATTRIBUTE_READONLY))
        return false;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER offset{};
    const uint8_t value = 0x5a;
    DWORD written = 0;
    const bool ok = SetFilePointerEx(file, offset, nullptr, FILE_BEGIN) != FALSE &&
                    WriteFile(file, &value, 1, &written, nullptr) &&
                    written == 1 && FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    return ok && SetFileAttributesW(path.c_str(), original_attributes) != FALSE;
}

MaintenanceRequest base_request() {
    MaintenanceRequest request;
    request.now_unix_ms = 1;
    request.staging_timeout_ms = 1;
    request.max_staging_entries = 64;
    request.max_object_candidates = 64;
    return request;
}

std::wstring module_path() {
    DWORD capacity = 512;
    for (;;) {
        std::vector<wchar_t> buffer(capacity);
        const DWORD length = GetModuleFileNameW(nullptr, buffer.data(), capacity);
        if (length == 0) return {};
        if (length < capacity - 1) return std::wstring(buffer.data(), length);
        if (capacity > 32768) return {};
        capacity *= 2;
    }
}

bool child_publish(const std::wstring &root) {
    fastfs_runtime_id cache_domain;
    fill_id(&cache_domain, 0x90);
    const std::string payload = "fa10a.5.process-race-content";
    const BuildKey key = make_key(cache_domain, 1, payload.size());
    std::string error;
    std::unique_ptr<Store> store = Store::open(root, cache_domain, nullptr, &error);
    if (!store) {
        std::fprintf(stderr, "child Store::open failed: %s\n", error.c_str());
        return false;
    }
    std::unique_ptr<Publisher> publisher;
    if (store->begin_publish(key, &publisher, &error) != FASTFS_STATUS_OK ||
        publisher->write(payload.data(), payload.size(), &error) !=
            FASTFS_STATUS_OK) {
        std::fprintf(stderr, "child publish write failed: %s\n", error.c_str());
        return false;
    }
    ObjectDescriptor descriptor;
    if (publisher->finish(&descriptor, &error) != FASTFS_STATUS_OK ||
        store->verify_object(descriptor, nullptr, &error) != FASTFS_STATUS_OK) {
        std::fprintf(stderr, "child publish finish failed: %s\n", error.c_str());
        return false;
    }
    return true;
}

bool launch_child(const std::wstring &executable,
                  const std::wstring &root,
                  PROCESS_INFORMATION *output) {
    if (!output) return false;
    *output = PROCESS_INFORMATION{};
    std::wstring command = L"\"" + executable + L"\" --child-publish \"" +
                           root + L"\"";
    std::vector<wchar_t> command_line(command.begin(), command.end());
    command_line.push_back(L'\0');
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    return CreateProcessW(executable.c_str(), command_line.data(), nullptr,
                          nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr,
                          &startup, output) != FALSE;
}

bool run_publish_wave(const std::wstring &root, size_t process_count) {
    const std::wstring executable = module_path();
    if (executable.empty()) return false;
    std::vector<PROCESS_INFORMATION> processes;
    processes.reserve(process_count);
    bool all_started = true;
    for (size_t i = 0; i != process_count; ++i) {
        PROCESS_INFORMATION process{};
        if (!launch_child(executable, root, &process)) {
            all_started = false;
            break;
        }
        processes.push_back(process);
    }
    bool all_passed = all_started;
    std::vector<HANDLE> handles;
    handles.reserve(processes.size());
    for (const PROCESS_INFORMATION &process : processes)
        handles.push_back(process.hProcess);
    if (!handles.empty()) {
        const DWORD wait_status = WaitForMultipleObjects(
            static_cast<DWORD>(handles.size()), handles.data(), TRUE, 30000);
        if (wait_status != WAIT_OBJECT_0) {
            all_passed = false;
            for (PROCESS_INFORMATION &process : processes) {
                DWORD exit_code = STILL_ACTIVE;
                if (GetExitCodeProcess(process.hProcess, &exit_code) &&
                    exit_code == STILL_ACTIVE)
                    TerminateProcess(process.hProcess, 1);
            }
            WaitForMultipleObjects(static_cast<DWORD>(handles.size()),
                                   handles.data(), TRUE, 5000);
        }
    }
    for (PROCESS_INFORMATION &process : processes) {
        DWORD exit_code = 1;
        if (!GetExitCodeProcess(process.hProcess, &exit_code) || exit_code != 0)
            all_passed = false;
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
    return all_passed;
}

void test_two_and_sixteen_process_publish() {
    fastfs_runtime_id cache_domain;
    fill_id(&cache_domain, 0x90);
    const std::wstring root = unique_root(L"fault_process_publish");
    std::string error;
    std::unique_ptr<Store> store = Store::open(root, cache_domain, nullptr, &error);
    CHECK("process race fixture Store opens", store != nullptr);
    if (!store) return;
    CHECK("two independent processes publish the same final safely",
          run_publish_wave(root, 2));
    CHECK("sixteen independent processes publish the same final safely",
          run_publish_wave(root, 16));

    const std::string payload = "fa10a.5.process-race-content";
    const BuildKey key = make_key(cache_domain, 1, payload.size());
    ObjectDescriptor expected;
    expected.cache_domain_id = cache_domain;
    expected.object_domain = key.object_domain;
    expected.logical_size = key.logical_size;
    expected.stored_size = payload.size();
    expected.producer = key.producer;
    expected.reader_compat_version = key.reader_compat_version;
    CHECK("process race leaves one verifiable immutable object",
          fastfs::shared_content_store::compute_object_digest(
              key.object_domain, payload.data(), payload.size(),
              &expected.object_digest, &error) &&
              store->verify_object(expected, nullptr, &error) == FASTFS_STATUS_OK);
}

void test_corruption_is_deferred() {
    fastfs_runtime_id cache_domain;
    fill_id(&cache_domain, 0xa0);
    std::string error;
    std::unique_ptr<Store> store = Store::open(unique_root(L"fault_corruption"),
                                               cache_domain, nullptr, &error);
    CHECK("corruption fixture Store opens", store != nullptr);
    if (!store) return;

    const std::string final_payload = "fa10a.5.corrupt-final";
    ObjectDescriptor final_descriptor;
    std::wstring final_path;
    CHECK("publishes final corruption fixture",
          publish(store.get(), make_key(cache_domain, 2, final_payload.size()),
                  final_payload, &final_descriptor, &final_path, &error));
    CHECK("corrupt final is writable only through an explicit test mutation",
          corrupt_one_byte(final_path));
    MaintenanceRequest request = base_request();
    request.object_candidates = {final_descriptor};
    MaintenanceReport report;
    CHECK("corrupt final is deferred and retained",
          store->maintenance_gc(request, &report, &error) == FASTFS_STATUS_OK &&
              report.objects_removed == 0 && report.object_deferred == 1 &&
              report.object_results.size() == 1 &&
              report.object_results[0].descriptor == final_descriptor &&
              report.object_results[0].disposition ==
                  fastfs::shared_content_store::MaintenanceObjectDisposition::Deferred &&
              store->verify_object(final_descriptor, nullptr, &error) !=
                  FASTFS_STATUS_OK);

    const std::string index_payload = "fa10a.5.corrupt-index";
    ObjectDescriptor index_descriptor;
    std::wstring index_object_path;
    CHECK("publishes index corruption fixture",
          publish(store.get(), make_key(cache_domain, 3, index_payload.size()),
                  index_payload, &index_descriptor, &index_object_path, &error));
    const std::wstring index_path =
        object_or_index_path(*store, index_descriptor, true);
    CHECK("corrupt descriptor index is writable only through an explicit test mutation",
          corrupt_one_byte(index_path));
    request = base_request();
    request.object_candidates = {index_descriptor};
    report = MaintenanceReport{};
    CHECK("corrupt index is deferred without deleting the final",
          store->maintenance_gc(request, &report, &error) == FASTFS_STATUS_OK &&
              report.objects_removed == 0 && report.object_deferred == 1 &&
              report.object_results.size() == 1 &&
              report.object_results[0].descriptor == index_descriptor &&
              report.object_results[0].disposition ==
                  fastfs::shared_content_store::MaintenanceObjectDisposition::Deferred &&
              GetFileAttributesW(index_object_path.c_str()) !=
                  INVALID_FILE_ATTRIBUTES &&
              store->verify_object(index_descriptor, nullptr, &error) !=
                  FASTFS_STATUS_OK);
}

void test_reparse_and_invalid_contexts() {
    fastfs_runtime_id cache_domain;
    fill_id(&cache_domain, 0xb0);
    std::string error;
    std::unique_ptr<Store> store = Store::open(unique_root(L"fault_reparse"),
                                               cache_domain, nullptr, &error);
    CHECK("reparse fixture Store opens", store != nullptr);
    if (!store) return;

    const std::wstring staging_root =
        join_path(join_path(store->domain_root(), L"staging"), L"v1");
    const std::wstring target = unique_root(L"fault_reparse_target");
    const std::wstring link =
        join_path(staging_root, L"abcdefabcdefabcdefabcdefabcdefab");
    const bool target_created = CreateDirectoryW(target.c_str(), nullptr) != FALSE;
    const DWORD symbolic_flags = SYMBOLIC_LINK_FLAG_DIRECTORY |
                                 SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
    const bool link_created = target_created &&
                              CreateSymbolicLinkW(link.c_str(), target.c_str(),
                                                  symbolic_flags) != FALSE;
    if (!link_created) {
        const DWORD code = GetLastError();
        if (target_created && code != ERROR_PRIVILEGE_NOT_HELD &&
            code != ERROR_ACCESS_DENIED && code != ERROR_NOT_SUPPORTED)
            CHECK("reparse sentinel creation is available", false);
        else {
            std::printf("    reparse sentinel unavailable (error=%lu)\n",
                        static_cast<unsigned long>(code));
            SKIP("reparse sentinel requires unavailable symbolic-link privilege");
        }
    } else {
        MaintenanceRequest request = base_request();
        MaintenanceReport report;
        CHECK("reparse staging entry is deferred without traversal",
              store->maintenance_gc(request, &report, &error) == FASTFS_STATUS_OK &&
                  report.staging_deferred >= 1 &&
                  (GetFileAttributesW(link.c_str()) &
                   FILE_ATTRIBUTE_REPARSE_POINT) != 0 &&
                  GetFileAttributesW(target.c_str()) != INVALID_FILE_ATTRIBUTES);
    }

    CHECK("relative Store root is rejected before filesystem access",
          Store::open(L"fa10a-relative-root", cache_domain, nullptr, &error) ==
              nullptr);
    MaintenanceReport report;
    CHECK("null maintenance report is rejected",
          store->maintenance_gc(base_request(), nullptr, &error) ==
              FASTFS_STATUS_INVALID_ARGUMENT);
}

} // namespace

int wmain(int argc, wchar_t **argv) {
    if (argc == 3 && std::wstring(argv[1]) == L"--child-publish")
        return child_publish(argv[2]) ? 0 : 1;

    std::printf("FA10A.5 SharedContentStore fault matrix tests\n");
    test_two_and_sixteen_process_publish();
    test_corruption_is_deferred();
    test_reparse_and_invalid_contexts();
    std::printf("Summary: %d total, %d failed, %d skipped\n",
                total, failed, skipped);
    return failed == 0 ? 0 : 1;
}
