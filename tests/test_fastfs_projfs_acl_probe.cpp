/** SHARE-18：临时 ProjFS root 的双用户 OS ACL 探针，不走 Service pipe。 */
#include <windows.h>
#include <sddl.h>
#include <bcrypt.h>

#include <cstdio>
#include <cstring>
#include <cwchar>
#include <memory>
#include <string>
#include <vector>
#include "vfsbridge/vfsbridge.h"
#include "contracts/fastfs_runtime_contract.h"
#include "runtime/resources/shared_content_store/shared_content_store.h"
#include "runtime/resources/shared_content_store/machine_store_root.h"
#include "runtime/resources/shared_content_store/service_pinned_object_view.h"
#include "runtime/plugin/plugin_loader.h"

namespace sc = fastfs::shared_content_store;
using CreateSectionBackend = Backend *(*)(void *, uint64_t);
using DestroySectionBackend = void (*)(Backend *);

namespace {
bool random_id(fastfs_runtime_id *id) {
    fastfs_runtime_id_init(id);
    return BCryptGenRandom(nullptr, id->bytes, sizeof(id->bytes),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 &&
           !fastfs_runtime_id_is_zero(id);
}
bool read_fixture(const wchar_t *source, std::vector<uint8_t> *bytes) {
    HANDLE file = CreateFileW(source, GENERIC_READ, FILE_SHARE_READ, nullptr,
                              OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    LARGE_INTEGER size{};
    const bool regular = GetFileInformationByHandle(file, &info) &&
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) == 0 &&
        info.nNumberOfLinks == 1 && GetFileSizeEx(file, &size) &&
        size.QuadPart > 0 && size.QuadPart <= 8 * 1024 * 1024;
    bytes->resize(regular ? static_cast<size_t>(size.QuadPart) : 0);
    DWORD received = 0;
    const bool ok = regular && ReadFile(file, bytes->data(),
                                        static_cast<DWORD>(bytes->size()),
                                        &received, nullptr) && received == bytes->size();
    CloseHandle(file);
    return ok;
}
bool current_user_sid(std::vector<uint8_t> *sid) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    sid->resize(size && size <= 4096 ? size : 0);
    const bool ok = !sid->empty() &&
        GetTokenInformation(token, TokenUser, sid->data(), size, &size) &&
        IsValidSid(reinterpret_cast<TOKEN_USER *>(sid->data())->User.Sid);
    if (ok) {
        PSID user = reinterpret_cast<TOKEN_USER *>(sid->data())->User.Sid;
        std::vector<uint8_t> compact(GetLengthSid(user));
        if (!CopySid(static_cast<DWORD>(compact.size()), compact.data(), user)) {
            CloseHandle(token);
            return false;
        }
        sid->swap(compact);
    }
    CloseHandle(token);
    return ok;
}
struct PinnedMount {
    std::shared_ptr<Backend> backend;
    std::shared_ptr<sc::ServiceStoreClient> client;
    std::shared_ptr<sc::OwnerPinJournal> journal;
    std::unique_ptr<sc::ServicePinnedObjectView> pin;
    sc::OwnerPinIntent intent;
    std::string section_name;
};
bool absolute(const wchar_t *path) {
    return path && wcslen(path) > 3 && path[1] == L':' &&
           (path[2] == L'\\' || path[2] == L'/') &&
           !wcschr(path, L'"');
}
int hold(const wchar_t *ready, const wchar_t *stop) {
    if (!absolute(ready) || !absolute(stop) || GetFileAttributesW(ready) !=
        INVALID_FILE_ATTRIBUTES) return 2;
    HANDLE mark = CreateFileW(ready, GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (mark == INVALID_HANDLE_VALUE) return 3;
    const char message[] = "ready";
    DWORD written = 0;
    const bool ok = WriteFile(mark, message, sizeof(message), &written, nullptr) &&
                    written == sizeof(message) && FlushFileBuffers(mark);
    CloseHandle(mark);
    if (!ok) return 4;
    const uint64_t deadline = GetTickCount64() + 60000;
    while (GetTickCount64() < deadline) {
        if (GetFileAttributesW(stop) != INVALID_FILE_ATTRIBUTES) return 0;
        Sleep(80);
    }
    return 5;
}
int probe(const wchar_t *root) {
    if (!absolute(root)) return 2;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return 3;
    DWORD required = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &required);
    if (required && required <= 4096) {
        std::string buffer(required, '\0');
        if (GetTokenInformation(token, TokenUser, buffer.data(), required,
                                &required)) {
            wchar_t *sid = nullptr;
            if (ConvertSidToStringSidW(
                    reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid, &sid)) {
                std::wprintf(L"SID %ls\n", sid);
                LocalFree(sid);
            }
        }
    }
    CloseHandle(token);
    HANDLE dir = CreateFileW(root, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (dir == INVALID_HANDLE_VALUE) {
        std::printf("ROOT_DENIED win32=%lu\n", GetLastError());
        return 10;
    }
    CloseHandle(dir);
    WIN32_FIND_DATAW entry{};
    const std::wstring pattern = std::wstring(root) + L"\\*";
    HANDLE search = FindFirstFileW(pattern.c_str(), &entry);
    if (search == INVALID_HANDLE_VALUE) {
        std::printf("ENUM_DENIED win32=%lu\n", GetLastError());
        return 11;
    }
    size_t count = 0;
    bool read_file = false;
    do {
        if (wcscmp(entry.cFileName, L".") == 0 ||
            wcscmp(entry.cFileName, L"..") == 0) continue;
        ++count;
        std::wprintf(L"ENTRY %ls\n", entry.cFileName);
        if (!read_file && (entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            const std::wstring filename = std::wstring(root) + L"\\" + entry.cFileName;
            HANDLE file = CreateFileW(filename.c_str(), GENERIC_READ,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE |
                                          FILE_SHARE_DELETE,
                                      nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                                      nullptr);
            if (file != INVALID_HANDLE_VALUE) {
                char byte = 0;
                DWORD received = 0;
                read_file = ReadFile(file, &byte, 1, &received, nullptr) && received == 1;
                CloseHandle(file);
                if (read_file) std::printf("FILE_READ 1\n");
            }
        }
    } while (FindNextFileW(search, &entry));
    const DWORD end = GetLastError();
    FindClose(search);
    std::printf("ENTRIES %zu END %lu\n", count, end);
    return count > 0 && read_file && end == ERROR_NO_MORE_FILES ? 0 : 12;
}

// 仅对本次 run-dir 挂载中的既有 b.txt 做受控替换/读取，不接触源镜像。
int shared_file(const wchar_t *root, const wchar_t *marker, bool replace) {
    if (!absolute(root) || !marker || wcslen(marker) < 4 ||
        wcslen(marker) > 64) return 2;
    std::string payload;
    for (const wchar_t *ch = marker; *ch; ++ch) {
        if (!(*ch >= L'A' && *ch <= L'Z') &&
            !(*ch >= L'0' && *ch <= L'9') && *ch != L'-') return 2;
        payload.push_back(static_cast<char>(*ch));
    }
    const std::wstring path = std::wstring(root) + L"\\b.txt";
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) return 3;
    HANDLE file = CreateFileW(path.c_str(), replace ? GENERIC_WRITE : GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE |
                                  FILE_SHARE_DELETE, nullptr,
                              replace ? CREATE_ALWAYS : OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        std::printf("%s_DENIED win32=%lu\n", replace ? "WRITE" : "VERIFY",
                    GetLastError());
        return 4;
    }
    bool ok = false;
    DWORD count = 0;
    if (replace) {
        ok = WriteFile(file, payload.data(), static_cast<DWORD>(payload.size()),
                       &count, nullptr) && count == payload.size() &&
             FlushFileBuffers(file);
    } else {
        char bytes[65]{};
        ok = ReadFile(file, bytes, sizeof(bytes), &count, nullptr) &&
             count == payload.size() &&
             std::memcmp(bytes, payload.data(), payload.size()) == 0;
    }
    CloseHandle(file);
    if (ok) std::printf("%s_OK bytes=%zu\n", replace ? "WRITE" : "VERIFY",
                        payload.size());
    return ok ? 0 : 5;
}

// 仅隔离测试：在可信 run-dir 中发布 fixture；不接生产 Store/Service。
std::shared_ptr<Backend> open_test_section(const wchar_t *source,
                                           const wchar_t *store_root,
                                           CreateSectionBackend create_backend,
                                           DestroySectionBackend destroy_backend) {
    if (!create_backend || !destroy_backend) return {};
    if (!absolute(store_root) || !CreateDirectoryW(store_root, nullptr)) return {};
    HANDLE file = CreateFileW(source, GENERIC_READ, FILE_SHARE_READ, nullptr,
                              OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return {};
    BY_HANDLE_FILE_INFORMATION info{};
    LARGE_INTEGER size{};
    const bool regular = GetFileInformationByHandle(file, &info) &&
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) == 0 &&
        GetFileSizeEx(file, &size) && size.QuadPart > 0 &&
        size.QuadPart <= 8 * 1024 * 1024;
    std::vector<uint8_t> bytes(regular ? static_cast<size_t>(size.QuadPart) : 0);
    DWORD received = 0;
    const bool read = regular && ReadFile(file, bytes.data(),
                                         static_cast<DWORD>(bytes.size()),
                                         &received, nullptr) && received == bytes.size();
    CloseHandle(file);
    if (!read) return {};
    fastfs_runtime_id domain{};
    fastfs_runtime_id_init(&domain);
    if (BCryptGenRandom(nullptr, domain.bytes, sizeof(domain.bytes),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) return {};
    std::string error;
    auto store = sc::Store::open(store_root, domain, nullptr, &error);
    if (!store) return {};
    sc::BuildKey key{};
    key.cache_domain_id = domain;
    key.object_domain = sc::ObjectDomain::RawFile;
    key.producer = "fa10.share20/mount-test";
    key.reader_compat_version = 1;
    key.source_identity = {0x20};
    key.logical_selector = "verified-fixture";
    key.options_digest.fill(0x20);
    key.logical_size = bytes.size();
    std::unique_ptr<sc::Publisher> publisher;
    sc::ObjectDescriptor descriptor;
    if (store->begin_publish(key, &publisher, &error) != FASTFS_STATUS_OK ||
        publisher->write(bytes.data(), bytes.size(), &error) != FASTFS_STATUS_OK ||
        publisher->finish(&descriptor, &error) != FASTFS_STATUS_OK) return {};
    std::unique_ptr<sc::VerifiedObjectView> result;
    if (store->map_verified_object(descriptor, &result, &error) != FASTFS_STATUS_OK ||
        !result) return {};
    std::shared_ptr<sc::VerifiedObjectView> view(std::move(result));
    HANDLE section = static_cast<HANDLE>(view->duplicate_readonly_file_mapping());
    if (!section) return {};
    Backend *opened = create_backend(section, view->size());
    CloseHandle(section);
    if (!opened) return {};
    // Backend 必须先于映射 guard 销毁；正式路径还须以 Service pin 代替本地 guard。
    return std::shared_ptr<Backend>(opened, [view, destroy_backend](Backend *backend) {
        destroy_backend(backend);
    });
}
// 手动隔离入口：Service proof 落盘后才交付 section/Backend。
bool open_pinned_section(const wchar_t *source, const wchar_t *machine_parent,
                         const wchar_t *pipe_name, CreateSectionBackend create_backend,
                         DestroySectionBackend destroy_backend, PinnedMount *output,
                         std::string *error) {
    if (!output || !create_backend || !destroy_backend ||
        !absolute(machine_parent) || !pipe_name ||
        std::wstring(pipe_name).find(FASTFS_SERVICE_TEST_PIPE_PREFIX) != 0) return false;
    std::vector<uint8_t> sid, bytes;
    auto root = std::make_shared<sc::MachineStoreRoot>();
    if (!current_user_sid(&sid) || !sc::open_machine_store_root(
            machine_parent, sid.data(), root.get(), error) ||
        !read_fixture(source, &bytes)) return false;
    auto store = sc::Store::open(root->path, root->domain_id, nullptr, error);
    if (!store) return false;
    sc::BuildKey key{};
    key.cache_domain_id = root->domain_id;
    key.object_domain = sc::ObjectDomain::RawFile;
    key.producer = "fa10.share23/isolated-section";
    key.reader_compat_version = 1;
    key.source_identity = {0x23};
    key.logical_selector = "fixture-nested-dwarfs";
    key.options_digest.fill(0x23);
    key.logical_size = bytes.size();
    std::unique_ptr<sc::Publisher> publisher;
    sc::ObjectDescriptor descriptor;
    if (store->begin_publish(key, &publisher, error) != FASTFS_STATUS_OK ||
        publisher->write(bytes.data(), bytes.size(), error) != FASTFS_STATUS_OK ||
        publisher->finish(&descriptor, error) != FASTFS_STATUS_OK) return false;
    sc::ServiceStoreClientOptions options;
    options.service_pipe_name = pipe_name;
    options.cache_domain_id = root->domain_id;
    if (!random_id(&options.client_id)) return false;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::shared_ptr<sc::ServiceStoreClient> client =
        sc::ServiceStoreClient::open(options, &status, error);
    if (!client || status != FASTFS_STATUS_OK) return false;
    fastfs_runtime_id builder_request{};
    sc::ServiceStoreReserveResult reservation;
    sc::ServiceStoreBuilderLeaseResult builder;
    sc::ServiceStoreOperationResult committed;
    if (!random_id(&builder_request) ||
        !client->reserve(key, builder_request, &reservation, error) ||
        reservation.status != FASTFS_STATUS_OK ||
        reservation.disposition != sc::ReservationDisposition::Build ||
        !client->acquire_builder(reservation.reservation_id, key,
                                 builder_request, 1000, 100000, &builder, error) ||
        builder.status != FASTFS_STATUS_OK ||
        !client->commit(builder.lease, key, 1001, descriptor, &committed, error) ||
        committed.status != FASTFS_STATUS_OK) return false;
    sc::OwnerPinIntent intent;
    intent.client_id = client->identity().client_id;
    intent.descriptor = descriptor;
    if (!random_id(&intent.view_id) || !random_id(&intent.pin_request_id) ||
        !random_id(&intent.unpin_request_id) || !random_id(&intent.holder_id) ||
        !random_id(&intent.generation_id)) return false;
    auto journal = std::make_shared<sc::OwnerPinJournal>(root, intent.view_id);
    std::unique_ptr<sc::ServicePinnedObjectView> pin;
    if (!sc::ServicePinnedObjectView::open_journaled(
            *store, client, intent, *journal, &pin, error) || !pin) return false;
    sc::OwnerPinRecord proof;
    if (!journal->load(&proof, error) || proof.phase != sc::OwnerPinPhase::Proof)
        return false; // 不确定的远端 pin 保留日志，绝不假称已释放。
    fastfs_runtime_id wrong_generation{};
    if (!random_id(&wrong_generation)) return false;
    sc::ServiceStoreSectionResult denied_section;
    if (!client->open_section(intent.view_id, wrong_generation,
                              &denied_section, error) ||
        denied_section.status != FASTFS_STATUS_ACCESS_DENIED ||
        denied_section.section != INVALID_HANDLE_VALUE) {
        if (error != nullptr && error->empty())
            *error = "Service accepted a mismatched owner generation";
        return false;
    }
    sc::ServiceStoreSectionResult opened_section;
    if (!client->open_section(intent.view_id, intent.generation_id,
                              &opened_section, error) ||
        opened_section.status != FASTFS_STATUS_OK ||
        opened_section.descriptor != intent.descriptor ||
        opened_section.section == INVALID_HANDLE_VALUE) {
        if (error != nullptr && error->empty())
            *error = "Service did not return the exact journaled section";
        return false;
    }
    sc::ServiceStoreSectionResult replayed_section;
    if (!client->open_section(intent.view_id, intent.generation_id,
                              &replayed_section, error) ||
        replayed_section.status != FASTFS_STATUS_OK ||
        replayed_section.section_name != opened_section.section_name) {
        if (error != nullptr && error->empty())
            *error = "repeated section open did not return the same handoff";
        return false;
    }
    output->section_name = opened_section.section_name;
    Backend *opened = create_backend(
        opened_section.section, opened_section.descriptor.stored_size);
    CloseHandle(opened_section.section);
    opened_section.section = INVALID_HANDLE_VALUE;
    if (!opened) return false;
    output->backend = std::shared_ptr<Backend>(opened, [destroy_backend](Backend *backend) {
        destroy_backend(backend);
    });
    output->client = std::move(client);
    output->journal = std::move(journal);
    output->pin = std::move(pin);
    output->intent = std::move(intent);
    std::printf("PIN_ACTIVE durable=1 backend=section\n");
    return true;
}
void sample_source_delete_open(const wchar_t *source, const char *phase) {
    HANDLE check = CreateFileW(source, DELETE | FILE_READ_ATTRIBUTES,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    const DWORD win32 = check == INVALID_HANDLE_VALUE ? GetLastError() : 0;
    if (check != INVALID_HANDLE_VALUE) CloseHandle(check);
    std::printf("SOURCE_DELETE_OPEN phase=%s granted=%d win32=%lu\n",
                phase, win32 == 0, win32);
}
int host(const wchar_t *source, const wchar_t *mount, const wchar_t *ready,
         const wchar_t *stop, const wchar_t *plugin_dir, const wchar_t *reader_path,
         const wchar_t *store_root = nullptr, const wchar_t *service_pipe = nullptr) {
    if (!absolute(source) || !absolute(mount) || !absolute(plugin_dir) ||
        !absolute(reader_path) || (service_pipe && !store_root)) return 2;
    HMODULE reader = LoadLibraryExW(reader_path, nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!reader || !GetProcAddress(reader, "dwarfs_open")) {
        std::printf("reader DLL missing win32=%lu\n", GetLastError()); return 20;
    }
    fastfs::runtime::PluginLoader plugins(std::wstring(plugin_dir) + L"\\plugins");
    if (plugins.loaded_export(L"dwarfs-backend.dll",
                              "vfsbridge_create_dwarfs_section_backend") ||
        plugins.loaded_export(L"projfs-frontend.dll", "vfsbridge_plugin_init")) {
        std::fprintf(stderr, "unloaded plugin unexpectedly exported a symbol\n");
        return 21;
    }
    fastfs::runtime::PluginLoadResult loaded{};
    std::string plugin_error;
    if (!plugins.load_fixed(L"dwarfs-backend.dll", false, &loaded, &plugin_error) ||
        !plugins.load_fixed(L"projfs-frontend.dll", false, &loaded, &plugin_error)) {
        std::fprintf(stderr, "verified plugins unavailable: %s\n", plugin_error.c_str());
        return 21;
    }
    const auto create_section = reinterpret_cast<CreateSectionBackend>(
        plugins.loaded_export(L"dwarfs-backend.dll",
                              "vfsbridge_create_dwarfs_section_backend"));
    const auto destroy_section = reinterpret_cast<DestroySectionBackend>(
        plugins.loaded_export(L"dwarfs-backend.dll",
                              "vfsbridge_destroy_dwarfs_section_backend"));
    if (plugins.loaded_export(L"projfs-frontend.dll",
                              "vfsbridge_create_dwarfs_section_backend") ||
        plugins.loaded_export(L"dwarfs-backend.dll",
                              "vfsbridge_symbol_that_must_not_exist")) {
        std::fprintf(stderr, "plugin export boundary violated\n");
        return 21;
    }
    if (store_root && (!create_section || !destroy_section)) {
        std::fprintf(stderr, "verified plugin lacks section backend ABI\n");
        return 21;
    }
    PinnedMount pinned;
    FrontendConfig cfg;
    // 故意传一个不存在的路径：预打开模式若误走路径 probe/open 必须失败。
    cfg.lower_path = store_root ? std::wstring(source) + L".missing" : source;
    cfg.mount_point = mount;
    if (store_root) {
        cfg.mount_flags = FASTFS_MOUNT_FLAG_READ_ONLY;
        if (service_pipe) {
            std::string pinned_error;
            if (!open_pinned_section(source, store_root, service_pipe,
                                     create_section, destroy_section,
                                     &pinned, &pinned_error)) {
                std::fprintf(stderr, "isolated Service pin/section unavailable: %s\n",
                             pinned_error.c_str());
                return 23;
            }
            cfg.preopened_readonly_lower = pinned.backend;
        } else {
            cfg.preopened_readonly_lower = open_test_section(
                source, store_root, create_section, destroy_section);
        }
        if (!cfg.preopened_readonly_lower) {
            std::fprintf(stderr, "isolated verified section unavailable\n");
            return 23;
        }
        sample_source_delete_open(source, "after-store-section");
    } else {
        cfg.upper_path = std::wstring(mount) + L"-upper";
    }
    std::string error;
    if (store_root) {
        for (int variant = 0; variant < 4; ++variant) {
            FrontendConfig rejected = cfg;
            if (variant == 0) rejected.mount_flags = 0;
            if (variant == 1) rejected.upper_path = std::wstring(mount) + L"-upper";
            if (variant == 2) rejected.lower_paths = {source, source};
            if (variant == 3) rejected.mount_flags |= FASTFS_MOUNT_FLAG_COPY_ON_WRITE;
            auto candidate = create_vfsbridge(FrontendType::ProjFs, rejected, &error);
            if (!candidate || candidate->mount() == 0) {
                std::fprintf(stderr, "section readonly/single-lower gate failed variant=%d\n",
                             variant);
                return 24;
            }
        }
    }
    auto instance = create_vfsbridge(FrontendType::ProjFs, cfg, &error);
    if (!instance || instance->mount() != 0) {
        std::fprintf(stderr, "isolated mount refused: %s / %s\n", error.c_str(),
                     instance ? instance->last_error().c_str() : "no frontend");
        return 22;
    }
    if (store_root) sample_source_delete_open(source, "after-projfs-mount");
    cfg.preopened_readonly_lower.reset();
    bool retained = !service_pipe;
    if (service_pipe) {
        fastfs_runtime_id request{};
        sc::ServiceStoreMaintenancePlanResult plan;
        retained = random_id(&request) && pinned.client->maintenance_plan(
            request, 2000, 16, 16, {pinned.intent.descriptor}, {}, &plan, &error) &&
            plan.status == FASTFS_STATUS_OK && plan.plan.object_candidates.empty() &&
            plan.plan.retained_objects.size() == 1 &&
            plan.plan.retained_objects[0] == pinned.intent.descriptor;
        if (retained) std::printf("PIN_RETAINED backend_active=1 candidate=0\n");
    }
    const int result = hold(ready, stop);
    instance->unmount();
    instance.reset();
    if (service_pipe) {
        // ProjFS 停回调/卸载、Backend 析构均先于精确 Service unpin。
        if (pinned.backend.use_count() != 1) {
            std::fprintf(stderr, "backend still referenced after unmount; retain pin\n");
            return 25;
        }
        pinned.backend.reset();
        fastfs_status_t section_close_status = FASTFS_STATUS_INTERNAL;
        if (!pinned.client->close_section(
                pinned.intent.view_id, pinned.intent.generation_id,
                &section_close_status, &error) ||
            section_close_status != FASTFS_STATUS_OK) {
            std::fprintf(stderr, "Service section close deferred before unpin: %s\n",
                         error.c_str());
            return 25;
        }
        std::wstring closed_name;
        for (char ch : pinned.section_name)
            closed_name.push_back(static_cast<wchar_t>(ch));
        HANDLE reopened_section = OpenFileMappingW(FILE_MAP_READ, FALSE,
                                                   closed_name.c_str());
        const DWORD reopen_error = reopened_section ? ERROR_SUCCESS : GetLastError();
        if (reopened_section) CloseHandle(reopened_section);
        if (reopen_error != ERROR_FILE_NOT_FOUND) {
            std::fprintf(stderr, "Service retained a closed section name (win32=%lu)\n",
                         static_cast<unsigned long>(reopen_error));
            return 25;
        }
        if (!pinned.pin->close_journaled(pinned.intent, *pinned.journal, &error)) {
            std::fprintf(stderr, "Service unpin deferred; proof retained: %s\n",
                         error.c_str());
            return 25;
        }
        sc::OwnerPinRecord final_record;
        if (!pinned.journal->load(&final_record, &error) ||
            final_record.phase != sc::OwnerPinPhase::Released) return 25;
        fastfs_runtime_id request{};
        sc::ServiceStoreMaintenancePlanResult plan;
        const bool candidate = random_id(&request) &&
            pinned.client->maintenance_plan(
                request, 2001, 16, 16, {pinned.intent.descriptor}, {}, &plan, &error) &&
            plan.status == FASTFS_STATUS_OK && plan.plan.retained_objects.empty() &&
            plan.plan.object_candidates.size() == 1 &&
            plan.plan.object_candidates[0] == pinned.intent.descriptor;
        if (!retained || !candidate) {
            std::fprintf(stderr, "pin retention/candidate transition not proven: %s\n",
                         error.c_str());
            return 25;
        }
        std::printf("PIN_RELEASE after_unmount=1 backend_destroyed=1 journal=released service_candidate=1\n");
    }
    // Frontend/Backend 已销毁，随后 Loader 才释放注册函数所在的插件。
    std::printf("isolated ProjFS mount unloaded (host result=%d)\n", result);
    return result;
}
} // namespace

int wmain(int argc, wchar_t **argv) {
    if (argc == 4 && wcscmp(argv[1], L"--hold") == 0)
        return hold(argv[2], argv[3]);
    if (argc == 3 && wcscmp(argv[1], L"--probe") == 0)
        return probe(argv[2]);
    if (argc == 4 && wcscmp(argv[1], L"--replace-shared-file") == 0)
        return shared_file(argv[2], argv[3], true);
    if (argc == 4 && wcscmp(argv[1], L"--verify-shared-file") == 0)
        return shared_file(argv[2], argv[3], false);
    if (argc == 8 && wcscmp(argv[1], L"--host") == 0)
        return host(argv[2], argv[3], argv[4], argv[5], argv[6], argv[7]);
    if (argc == 9 && wcscmp(argv[1], L"--host-section") == 0)
        return host(argv[2], argv[3], argv[4], argv[5], argv[6], argv[7], argv[8]);
    if (argc == 10 && wcscmp(argv[1], L"--host-section-pinned") == 0)
        return host(argv[2], argv[3], argv[4], argv[5], argv[6], argv[7],
                    argv[8], argv[9]);
    return 2;
}
