#include "manager_carrier_leaf_lease.h"
#include "manager_mount_point_lease.h"
#include "../contracts/mount_directory_identity.h"
#include <winternl.h>
#include <cstring>
#include <mutex>

namespace fastfs::manager {
namespace {
using security::CarrierBootstrapDomain;
using security::CarrierNamespaceRole;
struct File {
    HANDLE value = INVALID_HANDLE_VALUE;
    ~File() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
fastfs_status_t fail(fastfs_status_t status, std::string *error, const char *message) {
    if (error) *error = message;
    return status;
}
bool no_impersonation() {
    HANDLE token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) { CloseHandle(token); return false; }
    return GetLastError() == ERROR_NO_TOKEN;
}
bool valid_request(const fastfs_mount_id &mount, const fastfs_request_key &key) {
    return fastfs_carrier_id_valid(&mount) && !fastfs_runtime_id_is_zero(&mount) && fastfs_request_key_is_valid(&key) &&
        !fastfs_runtime_id_equal(&mount, &key.client_id) && !fastfs_runtime_id_equal(&mount, &key.request_id);
}
std::wstring hex(const fastfs_runtime_id &id) {
    static constexpr wchar_t digits[] = L"0123456789abcdef";
    std::wstring result;
    for (auto byte : id.bytes) { result.push_back(digits[byte >> 4]); result.push_back(digits[byte & 15]); }
    return result;
}
MountDirectoryIdentity identity(const fastfs_mount_directory_identity_v1 &source) {
    MountDirectoryIdentity out; out.volume_serial = source.volume_serial;
    std::memcpy(out.file_id.data(), source.file_id, out.file_id.size()); return out;
}
// 在已复核并持有的 M 下原子 CREATE_NEW + no-share-delete；不先创建再按路径接管。
fastfs_status_t create_leaf(const CarrierBinding &binding, void *descriptor, File *leaf, std::string *error) {
    const auto ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto create = reinterpret_cast<decltype(&NtCreateFile)>(GetProcAddress(ntdll, "NtCreateFile"));
    using MapStatus = ULONG (NTAPI *)(NTSTATUS);
    const auto map = reinterpret_cast<MapStatus>(GetProcAddress(ntdll, "RtlNtStatusToDosError"));
    if (!create || !map) return fail(FASTFS_STATUS_UNSUPPORTED, error, "原子目录创建 API 不可用；不回退");
    File parent;
    const auto root = binding.leaf_path.substr(0, binding.leaf_path.find_last_of(L'\\'));
    parent.value = CreateFileW(root.c_str(), FILE_LIST_DIRECTORY | FILE_ADD_SUBDIRECTORY | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    fastfs_mount_directory_identity_v1 observed{};
    if (parent.value == INVALID_HANDLE_VALUE || !contracts::capture_mount_directory_identity_from_handle(parent.value, &observed, error) ||
        !(identity(observed) == binding.mounts_identity)) return FASTFS_STATUS_ACCESS_DENIED;
    auto name = hex(binding.mount_id);
    UNICODE_STRING relative{static_cast<USHORT>(name.size() * sizeof(wchar_t)), static_cast<USHORT>(name.size() * sizeof(wchar_t)), name.data()};
    OBJECT_ATTRIBUTES attributes{}; attributes.Length = sizeof(attributes); attributes.RootDirectory = parent.value;
    attributes.ObjectName = &relative; attributes.Attributes = OBJ_CASE_INSENSITIVE; attributes.SecurityDescriptor = descriptor;
    IO_STATUS_BLOCK io{}; HANDLE handle = INVALID_HANDLE_VALUE;
    const auto status = create(&handle, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
        &attributes, &io, nullptr, FILE_ATTRIBUTE_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_CREATE, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT, nullptr, 0);
    if (status < 0) {
        const auto code = map(status);
        if (error) *error = "v2 leaf 创建拒绝；保留现有对象；win32=" + std::to_string(code);
        if (code == ERROR_ALREADY_EXISTS || code == ERROR_FILE_EXISTS) return FASTFS_STATUS_ALREADY_EXISTS;
        if (code == ERROR_ACCESS_DENIED) return FASTFS_STATUS_ACCESS_DENIED;
        return code == ERROR_SHARING_VIOLATION ? FASTFS_STATUS_BUSY : FASTFS_STATUS_IO;
    }
    leaf->value = handle;
    if (io.Information != FILE_CREATED) return fail(FASTFS_STATUS_IO, error, "v2 leaf 不是新建对象；保留现场");
    return FASTFS_STATUS_OK;
}
}

struct ManagerCarrierLeafLeases::State {
    struct Entry {
        CarrierLeafLeaseSnapshot value;
        security::CarrierNamespaceAnchor leaf;
        bool validate(std::string *error) const {
            return leaf.validate_object(CarrierNamespaceRole::Leaf, value.binding.user_sid, value.binding.provider_sid, error);
        }
    };
    UserSessionIdentity user;
    std::unique_ptr<ManagerCarrierBroker> broker;
    CarrierBootstrapDomain domain = CarrierBootstrapDomain::Production;
    size_t capacity;
    mutable std::mutex mutex;
    std::vector<std::unique_ptr<Entry>> entries;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    bool stop_after_create = false;
#endif
    State(UserSessionIdentity value, std::unique_ptr<ManagerCarrierBroker> session, size_t limit)
        : user(std::move(value)), broker(std::move(session)), capacity(limit) {}
    bool caller() const {
        UserSessionIdentity current;
        return no_impersonation() && user.is_valid() && capacity && capacity <= FASTFS_MANAGER_MAX_MOUNTS &&
            capture_current_user_session(&current) && current.user_sid == user.user_sid &&
            current.user_sid_text == user.user_sid_text && current.session_id == user.session_id;
    }
    Entry *find(const fastfs_mount_id &mount, const fastfs_request_key &key) const {
        for (const auto &entry : entries)
            if (fastfs_runtime_id_equal(&entry->value.binding.mount_id, &mount) &&
                fastfs_request_key_equal(&entry->value.request_key, &key)) return entry.get();
        return nullptr;
    }
    bool candidate(const fastfs_mount_id &mount, CarrierBinding *out, std::string *error) {
        if (!broker || !broker->revalidate(error)) return false;
        const auto *prepared = broker->prepared();
        if (!prepared || prepared->records.size() != 4) return false;
        const auto &records = prepared->records;
        for (size_t i = 0; i < records.size(); ++i) {
            const auto &r = records[i];
            std::vector<uint8_t> canonical;
            if (r.domain != domain || static_cast<uint32_t>(r.layer) != i + 1 ||
                !security::encode_carrier_bootstrap_record(r, &canonical) ||
                (i && !security::carrier_bootstrap_parent_matches(r, records[i - 1]))) return false;
        }
        if (records[2].user_sid != user.user_sid_text || records[3].user_sid != user.user_sid_text) return false;
        CarrierBinding b;
        b.installation_config_id = records[0].installation_config_id; b.bootstrap_id = records[1].bootstrap_id;
        b.installation_parent = records[0].object_path; b.anchor = records[1].object_path;
        b.user_sid = records[3].user_sid; b.provider_sid = records[3].provider_sid;
        b.mount_id = mount; b.leaf_path = records[3].object_path + L"\\" + hex(mount);
        b.parent_identity = identity(records[0].object_identity); b.anchor_identity = identity(records[1].object_identity);
        b.user_identity = identity(records[2].object_identity); b.mounts_identity = identity(records[3].object_identity);
        if (records[2].object_path != b.anchor + L"\\" + b.user_sid ||
            records[3].object_path != records[2].object_path + L"\\mounts") return false;
        *out = std::move(b); return true;
    }
};

ManagerCarrierLeafLeases::ManagerCarrierLeafLeases(UserSessionIdentity user,
    std::unique_ptr<ManagerCarrierBroker> broker, size_t capacity)
    : state_(std::make_unique<State>(std::move(user), std::move(broker), capacity)) {}
ManagerCarrierLeafLeases::~ManagerCarrierLeafLeases() = default;

fastfs_status_t ManagerCarrierLeafLeases::reserve(const fastfs_mount_id &mount, const fastfs_request_key &key,
    const std::vector<std::wstring> &excluded, CarrierLeafLeaseSnapshot *out, bool *replayed, std::string *error)
try {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (out) *out = {}; if (replayed) *replayed = false; if (error) error->clear();
    if (!out || !replayed || !valid_request(mount, key) || excluded.empty() || excluded.size() > 16)
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "v2 leaf 请求或排除域无效");
    if (!state_->caller()) return fail(FASTFS_STATUS_ACCESS_DENIED, error, "v2 leaf 用户/session 不匹配");
    CarrierBinding binding;
    if (!state_->candidate(mount, &binding, error))
        return fail(FASTFS_STATUS_ACCESS_DENIED, error, "v2 leaf broker/domain/本地候选复核失败");
    const auto root = binding.leaf_path.substr(0, binding.leaf_path.find_last_of(L'\\'));
    if (!manager_mount_root_excludes(root, excluded, error)) return FASTFS_STATUS_INVALID_ARGUMENT;
    if (auto *entry = state_->find(mount, key)) {
        binding.leaf_identity = entry->value.binding.leaf_identity;
        if (!(binding == entry->value.binding))
            return fail(FASTFS_STATUS_ALREADY_EXISTS, error, "v2 同 key 的完整绑定不同；保留占用");
        if (!entry->validate(error)) return FASTFS_STATUS_BUSY;
        *out = entry->value; *replayed = true; return FASTFS_STATUS_OK;
    }
    for (const auto &entry : state_->entries)
        if (fastfs_runtime_id_equal(&entry->value.binding.mount_id, &mount) || fastfs_request_key_equal(&entry->value.request_key, &key))
            return fail(FASTFS_STATUS_ALREADY_EXISTS, error, "v2 mount 或 key 已占用");
    if (state_->entries.size() >= state_->capacity) return fail(FASTFS_STATUS_BUSY, error, "v2 容量已满；未创建 leaf");
    auto entry = std::make_unique<State::Entry>();
    entry->value.domain = state_->domain; entry->value.request_key = key; entry->value.binding = binding;
    state_->entries.reserve(state_->entries.size() + 1);
    std::vector<unsigned char> descriptor;
    if (!security::build_carrier_namespace_security(CarrierNamespaceRole::Leaf, binding.user_sid, binding.provider_sid, &descriptor, error))
        return FASTFS_STATUS_ACCESS_DENIED;
    File file;
    const auto status = create_leaf(binding, descriptor.data(), &file, error);
    if (status != FASTFS_STATUS_OK) return status;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    if (state_->stop_after_create) {
        state_->stop_after_create = false;
        return fail(FASTFS_STATUS_IO, error, "fixture 在创建 leaf 后中断；保留未入表对象");
    }
#endif
    fastfs_mount_directory_identity_v1 observed{};
    if (!contracts::capture_mount_directory_identity_from_handle(file.value, &observed, error))
        return fail(FASTFS_STATUS_BUSY, error, "新 leaf identity 无法确认；保留目录");
    binding.leaf_identity = identity(observed); entry->value.binding.leaf_identity = binding.leaf_identity;
    if (!validate_carrier_binding(binding))
        return fail(FASTFS_STATUS_ACCESS_DENIED, error, "新 leaf 完整绑定形状无效；保留目录");
    if (!entry->leaf.open(binding.leaf_path, observed, error) || !entry->validate(error)) return FASTFS_STATUS_ACCESS_DENIED;
    CarrierBinding current;
    if (!state_->candidate(mount, &current, error)) return FASTFS_STATUS_ACCESS_DENIED;
    current.leaf_identity = binding.leaf_identity;
    if (!(current == binding) || !entry->validate(error)) return FASTFS_STATUS_ACCESS_DENIED;
    *out = entry->value; state_->entries.push_back(std::move(entry)); return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) {
    if (out) *out = {}; if (replayed) *replayed = false;
    return FASTFS_STATUS_OUT_OF_MEMORY;
}

fastfs_status_t ManagerCarrierLeafLeases::revalidate(const fastfs_mount_id &mount, const fastfs_request_key &key, std::string *error)
try {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (error) error->clear();
    if (!state_->caller()) return FASTFS_STATUS_ACCESS_DENIED;
    auto *entry = state_->find(mount, key);
    if (!entry) return FASTFS_STATUS_NOT_FOUND;
    CarrierBinding current;
    if (!state_->candidate(mount, &current, error)) return FASTFS_STATUS_BUSY;
    current.leaf_identity = entry->value.binding.leaf_identity;
    return current == entry->value.binding && entry->validate(error) ? FASTFS_STATUS_OK : FASTFS_STATUS_BUSY;
} catch (const std::bad_alloc &) { return FASTFS_STATUS_OUT_OF_MEMORY; }

bool ManagerCarrierLeafLeases::release(const fastfs_mount_id &mount,
                                       const fastfs_request_key &key,
                                       bool remove_directory,
                                       std::string *error)
try {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (error) error->clear();
    for (auto it = state_->entries.begin(); it != state_->entries.end(); ++it) {
        const auto &entry = *it;
        if (!fastfs_runtime_id_equal(&entry->value.binding.mount_id, &mount) ||
            !fastfs_request_key_equal(&entry->value.request_key, &key)) {
            continue;
        }
        const std::wstring leaf_path = entry->value.binding.leaf_path;
        state_->entries.erase(it);
        if (remove_directory && !leaf_path.empty()) {
            (void)RemoveDirectoryW(leaf_path.c_str());
        }
        return true;
    }
    return false;
} catch (...) {
    return false;
}

fastfs_status_t ManagerCarrierLeafLeases::snapshot(const fastfs_mount_id &mount, const fastfs_request_key &key, CarrierLeafLeaseSnapshot *out) const
try {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (!out) return FASTFS_STATUS_INVALID_ARGUMENT;
    *out = {};
    if (!state_->caller()) return FASTFS_STATUS_ACCESS_DENIED;
    auto *entry = state_->find(mount, key);
    if (!entry) return FASTFS_STATUS_NOT_FOUND;
    *out = entry->value; return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) { if (out) *out = {}; return FASTFS_STATUS_OUT_OF_MEMORY; }
size_t ManagerCarrierLeafLeases::size() const {
    std::lock_guard<std::mutex> lock(state_->mutex); return state_->entries.size();
}
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
std::unique_ptr<ManagerCarrierLeafLeases> ManagerCarrierLeafLeases::fixture(UserSessionIdentity user,
    std::unique_ptr<ManagerCarrierBroker> broker, size_t capacity) {
    auto out = std::make_unique<ManagerCarrierLeafLeases>(std::move(user), std::move(broker), capacity);
    out->state_->domain = CarrierBootstrapDomain::Fixture; return out;
}
void ManagerCarrierLeafLeases::fixture_stop_after_create_once() {
    std::lock_guard<std::mutex> lock(state_->mutex); state_->stop_after_create = true;
}
#endif
} // namespace fastfs::manager
