#include "service_source_read_capture.h"
#include "service_peer_capture_internal.h"
#include "registered_source_read.h"
#include "../security/volume_mount_reparse.h"

#include <bcrypt.h>
#include <cstring>
#include <utility>

namespace fastfs::service {
namespace {
constexpr DWORD metadata_access = READ_CONTROL | FILE_READ_ATTRIBUTES;
constexpr DWORD shares = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
struct Handle final {
    HANDLE value = nullptr;
    ~Handle() { if (value != nullptr && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    HANDLE release() noexcept { return std::exchange(value, nullptr); }
};
bool fail(ServicePeerCaptureFailure *out, const char *stage, DWORD error)
{
    if (out) *out = {error == ERROR_SUCCESS ? ERROR_INVALID_DATA : error, stage};
    return false;
}
bool no_thread_token()
{
    Handle token;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token.value)) {
        SetLastError(ERROR_BAD_IMPERSONATION_LEVEL);
        return false;
    }
    return GetLastError() == ERROR_NO_TOKEN;
}
bool noninherit(HANDLE value)
{
    DWORD flags = 0;
    if (!GetHandleInformation(value, &flags)) return false;
    if ((flags & HANDLE_FLAG_INHERIT) != 0) { SetLastError(ERROR_INVALID_DATA); return false; }
    return true;
}
bool same(const FILE_ID_INFO &a, const FILE_ID_INFO &b)
{
    return a.VolumeSerialNumber == b.VolumeSerialNumber &&
           std::memcmp(a.FileId.Identifier, b.FileId.Identifier, 16) == 0;
}
bool object(HANDLE value, bool directory, FILE_ID_INFO &identity)
{
    if (GetFileType(value) != FILE_TYPE_DISK) { SetLastError(ERROR_INVALID_DATA); return false; }
    FILE_ATTRIBUTE_TAG_INFO info{};
    if (!GetFileInformationByHandleEx(value, FileAttributeTagInfo, &info, sizeof(info))) return false;
    if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || info.ReparseTag != 0 ||
        ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) != directory) {
        SetLastError(ERROR_NOT_SUPPORTED);
        return false;
    }
    return GetFileInformationByHandleEx(value, FileIdInfo, &identity, sizeof(identity)) != FALSE;
}
HANDLE open(const std::wstring &path, DWORD access)
{
    return CreateFileW(path.c_str(), access, shares, nullptr, OPEN_EXISTING,
                       FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
}
bool matches(HANDLE pin, const FILE_ID_INFO &expected, bool directory)
{
    FILE_ID_INFO observed{};
    if (!object(pin, directory, observed) || !noninherit(pin)) return false;
    if (!same(observed, expected)) { SetLastError(ERROR_INVALID_DATA); return false; }
    return true;
}
bool path_matches(const std::wstring &path, const FILE_ID_INFO &expected, bool directory)
{
    // 只比较名字当前指向的对象，绝不以此 Service 身份句柄替代原授权 pin。
    Handle observed{open(path, metadata_access)};
    return observed.value != INVALID_HANDLE_VALUE && matches(observed.value, expected, directory);
}
bool mount_object(HANDLE value, FILE_ID_INFO &identity)
{
    if (GetFileType(value) != FILE_TYPE_DISK) { SetLastError(ERROR_INVALID_DATA); return false; }
    FILE_ATTRIBUTE_TAG_INFO info{};
    if (!GetFileInformationByHandleEx(value, FileAttributeTagInfo, &info, sizeof(info))) return false;
    const bool is_dir = (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    const bool is_reparse = (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    const bool accepted_projfs = is_reparse &&
        fastfs::security::is_managed_mount_root_reparse_handle(value);
    if (!is_dir || (is_reparse && !accepted_projfs) || (!is_reparse && info.ReparseTag != 0)) {
        SetLastError(ERROR_NOT_SUPPORTED);
        return false;
    }
    return GetFileInformationByHandleEx(value, FileIdInfo, &identity, sizeof(identity)) != FALSE;
}
bool mount_matches(HANDLE pin, const FILE_ID_INFO &expected)
{
    FILE_ID_INFO observed{};
    if (!mount_object(pin, observed) || !noninherit(pin)) return false;
    if (!same(observed, expected)) { SetLastError(ERROR_INVALID_DATA); return false; }
    return true;
}
bool mount_path_matches(const std::wstring &path, const FILE_ID_INFO &expected)
{
    Handle observed{open(path, metadata_access)};
    return observed.value != INVALID_HANDLE_VALUE && mount_matches(observed.value, expected);
}
bool mount_path_shape(const std::wstring &path)
{
    if (path.size() < 4 || path.size() >= 32767 || path[1] != L':' || path[2] != L'\\' ||
        !((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) ||
        path.back() == L'\\' || path.find_first_of(L"/\"<>|?*") != std::wstring::npos ||
        path.find(L':', 2) != std::wstring::npos || path.find(L'\0') != std::wstring::npos) return false;
    size_t start = 3;
    while (start < path.size()) {
        const size_t end = path.find(L'\\', start);
        const auto part = path.substr(start, end == std::wstring::npos ? end : end - start);
        if (part.empty() || part == L"." || part == L".." || part.back() == L'.' || part.back() == L' ') return false;
        if (end == std::wstring::npos) break;
        start = end + 1;
    }
    return true;
}
bool parent_shape(const std::wstring &path)
{
    if (path.size() < 4 || path.size() > 190 || path[1] != L':' || path[2] != L'\\' ||
        !((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) ||
        path.back() == L'\\' || path.find_first_of(L"/\"<>|?*") != std::wstring::npos ||
        path.find(L':', 2) != std::wstring::npos || path.find(L'\0') != std::wstring::npos) return false;
    size_t start = 3;
    while (start < path.size()) {
        const size_t end = path.find(L'\\', start);
        const auto part = path.substr(start, end == std::wstring::npos ? end : end - start);
        if (part.empty() || part == L"." || part == L".." || part.back() == L'.' || part.back() == L' ') return false;
        if (end == std::wstring::npos) break;
        start = end + 1;
    }
    return true;
}
bool leaf_shape(const std::wstring &leaf)
{
    if (leaf.empty() || leaf.size() > 80 || leaf.front() == L'.' || leaf.back() == L'.') return false;
    for (wchar_t c : leaf) if (!((c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
        (c >= L'0' && c <= L'9') || c == L'.' || c == L'-' || c == L'_')) return false;
    std::wstring stem = leaf.substr(0, leaf.find(L'.'));
    for (auto &c : stem) if (c >= L'a' && c <= L'z') c -= L'a' - L'A';
    if (stem == L"CON" || stem == L"PRN" || stem == L"AUX" || stem == L"NUL") return false;
    return !(stem.size() == 4 && (stem.substr(0, 3) == L"COM" || stem.substr(0, 3) == L"LPT") &&
             stem[3] >= L'1' && stem[3] <= L'9');
}
bool production_source_path_shape(const std::wstring &source_path, std::wstring *root_path_out,
                                  std::wstring *leaf_out)
{
    if (!mount_path_shape(source_path)) return false;
    const size_t last_slash = source_path.rfind(L'\\');
    if (last_slash == std::wstring::npos || last_slash < 2 || last_slash + 1 >= source_path.size()) {
        return false;
    }
    const std::wstring leaf = source_path.substr(last_slash + 1);
    std::wstring stem = leaf.substr(0, leaf.find(L'.'));
    for (auto &c : stem) if (c >= L'a' && c <= L'z') c -= L'a' - L'A';
    if (stem == L"CON" || stem == L"PRN" || stem == L"AUX" || stem == L"NUL") return false;
    if (stem.size() == 4 && (stem.substr(0, 3) == L"COM" || stem.substr(0, 3) == L"LPT") &&
        stem[3] >= L'1' && stem[3] <= L'9') {
        return false;
    }
    if (root_path_out) {
        *root_path_out = last_slash == 2 ? source_path.substr(0, 3) : source_path.substr(0, last_slash);
    }
    if (leaf_out) *leaf_out = leaf;
    return true;
}
} // namespace

detail::SourceReadWindow::~SourceReadWindow()
{
    if (mount_pin != nullptr) CloseHandle(mount_pin);
    if (source_pin != nullptr) CloseHandle(source_pin);
    if (root_pin != nullptr) CloseHandle(root_pin);
}

bool detail::source_registration_current(const SourceReadWindow &window, const PeerIdentity &peer)
{
    if (!window.registration) return true; // FA07.30 原入口没有注册语义。
    const auto &r = *window.registration;
    return r.registry && r.lease.is_valid() && r.lease.role == RegistrationRole::Manager &&
        security_id_is_zero(r.lease.previous_registration_token) &&
        !security_id_is_zero(r.manager_id) && security_id_equal(r.manager_id, r.lease.stable_id) &&
        r.epoch != 0 && r.epoch == r.lease.service_epoch &&
        r.registry->is_manager_registration_current(r.lease, peer, r.epoch);
}

bool detail::authorize_source_read(SourceReadWindow &window, const PeerIdentity &peer,
                                 ServicePeerCaptureFailure *failure)
{
    // 此具体 helper 只在 capture 的原 ImpersonateNamedPipeClient 窗口调用。
    if (window.original_root != nullptr && !matches(window.original_root, window.root_identity, true))
        return fail(failure, "source-root-original", GetLastError());
    Handle root{open(window.root_path, metadata_access)};
    if (root.value == INVALID_HANDLE_VALUE) return fail(failure, "source-root-open", GetLastError());
    if (window.original_root != nullptr) {
        if (!matches(root.value, window.root_identity, true))
            return fail(failure, "source-root-identity", GetLastError());
    } else {
        if (!object(root.value, true, window.root_identity) || !noninherit(root.value))
            return fail(failure, "source-root-object", GetLastError());
    }
    if (!source_registration_current(window, peer))
        return fail(failure, "source-registration-before-open", ERROR_ACCESS_DENIED);
    Handle source{open(window.source_path, FILE_GENERIC_READ)};
    if (source.value == INVALID_HANDLE_VALUE) return fail(failure, "source-open", GetLastError());
    if (!object(source.value, false, window.source_identity))
        return fail(failure, "source-object", GetLastError());
    if (!DuplicateHandle(GetCurrentProcess(), source.value, GetCurrentProcess(), &window.source_pin,
                         metadata_access, FALSE, 0))
        return fail(failure, "source-pin-copy", GetLastError());
    if (!matches(window.source_pin, window.source_identity, false) ||
        !noninherit(root.value) || !path_matches(window.root_path, window.root_identity, true) ||
        !path_matches(window.source_path, window.source_identity, false))
        return fail(failure, "source-window-recheck", GetLastError());
    // CreateFile 的同步打开可附带 SYNCHRONIZE；root 也必须显式降权，不能直接留存。
    if (!DuplicateHandle(GetCurrentProcess(), root.value, GetCurrentProcess(), &window.root_pin,
                         metadata_access, FALSE, 0) || !noninherit(window.root_pin))
        return fail(failure, "source-root-pin-copy", GetLastError());
    if (window.check_readonly_mount) {
        if (!source_registration_current(window, peer))
            return fail(failure, "mount-registration-before-open", ERROR_ACCESS_DENIED);
        Handle mount{open(window.mount_path, FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC)};
        if (mount.value == INVALID_HANDLE_VALUE)
            return fail(failure, "mount-open", GetLastError());
        FILE_ID_INFO mount_observed{};
        if (!mount_object(mount.value, mount_observed))
            return fail(failure, "mount-object", GetLastError());
        if (!same(mount_observed, window.expected_mount_identity))
            return fail(failure, "mount-identity", ERROR_INVALID_DATA);
        if (!DuplicateHandle(GetCurrentProcess(), mount.value, GetCurrentProcess(), &window.mount_pin,
                             metadata_access, FALSE, 0))
            return fail(failure, "mount-pin-copy", GetLastError());
        if (!noninherit(window.mount_pin) ||
            !mount_matches(window.mount_pin, window.expected_mount_identity) ||
            !mount_path_matches(window.mount_path, window.expected_mount_identity))
            return fail(failure, "mount-window-recheck", GetLastError());
    }
    return true; // FILE_GENERIC_READ 与 WRITE_DAC 原强句柄在此关闭，只保留精确 metadata 权限。
}

struct SourceReadFixtureRoot::Impl final {
    std::wstring path;
    Handle pin;
    FILE_ID_INFO identity{};
};
SourceReadFixtureRoot::SourceReadFixtureRoot(std::unique_ptr<Impl> value) noexcept : impl_(std::move(value)) {}
SourceReadFixtureRoot::~SourceReadFixtureRoot() = default;
const std::wstring &SourceReadFixtureRoot::path() const noexcept { return impl_->path; }

std::unique_ptr<SourceReadFixtureRoot> create_source_read_fixture_root(
    const std::wstring &parent, SourceReadCaptureOptions options, ServicePeerCaptureFailure *failure) noexcept
{
    if (failure) *failure = {};
    if (!options.enabled) { fail(failure, "disabled", ERROR_NOT_SUPPORTED); return {}; }
    try {
        if (!parent_shape(parent)) { fail(failure, "fixture-parent-shape", ERROR_NOT_SUPPORTED); return {}; }
        if (!no_thread_token()) { fail(failure, "prior-thread-token", GetLastError()); return {}; }
        Handle parent_pin{open(parent, metadata_access)};
        FILE_ID_INFO parent_id{};
        if (parent_pin.value == INVALID_HANDLE_VALUE || !object(parent_pin.value, true, parent_id)) {
            fail(failure, "fixture-parent", GetLastError()); return {};
        }
        auto impl = std::make_unique<SourceReadFixtureRoot::Impl>();
        uint8_t bytes[16]{};
        if (BCryptGenRandom(nullptr, bytes, sizeof(bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
            fail(failure, "fixture-random", ERROR_GEN_FAILURE); return {};
        }
        impl->path = parent + L"\\fa0730-";
        constexpr wchar_t hex[] = L"0123456789abcdef";
        for (uint8_t byte : bytes) { impl->path += hex[byte >> 4]; impl->path += hex[byte & 15]; }
        if (!CreateDirectoryW(impl->path.c_str(), nullptr)) {
            fail(failure, "fixture-create", GetLastError()); return {};
        }
        Handle root{open(impl->path, metadata_access)};
        if (root.value == INVALID_HANDLE_VALUE || !object(root.value, true, impl->identity) ||
            !DuplicateHandle(GetCurrentProcess(), root.value, GetCurrentProcess(), &impl->pin.value,
                             metadata_access, FALSE, 0) ||
            !noninherit(impl->pin.value) || !path_matches(parent, parent_id, true) ||
            !path_matches(impl->path, impl->identity, true)) {
            fail(failure, "fixture-pin", GetLastError()); return {};
        }
        auto result = std::unique_ptr<SourceReadFixtureRoot>(new SourceReadFixtureRoot(std::move(impl)));
        if (failure) *failure = {ERROR_SUCCESS, "fixture-created"};
        return result;
    } catch (...) { fail(failure, "fixture-exception", ERROR_NOT_ENOUGH_MEMORY); return {}; }
}

struct CapturedSourceRead::Impl final {
    detail::SourceReadWindow window;
    std::unique_ptr<CapturedManagerPeer> peer;
    SourceObjectIdentity identity;
    bool valid = true;
    void invalidate() noexcept {
        valid = false;
        peer.reset();
        if (window.source_pin) CloseHandle(std::exchange(window.source_pin, nullptr));
        if (window.root_pin) CloseHandle(std::exchange(window.root_pin, nullptr));
    }
};
CapturedSourceRead::CapturedSourceRead(std::unique_ptr<Impl> value) noexcept : impl_(std::move(value)) {}
CapturedSourceRead::~CapturedSourceRead() = default;
const PeerIdentity &CapturedSourceRead::peer_identity() const noexcept {
    static const PeerIdentity empty;
    return impl_->peer ? impl_->peer->identity() : empty;
}
const SourceObjectIdentity &CapturedSourceRead::source_identity() const noexcept { return impl_->identity; }
HANDLE CapturedSourceRead::query_token() const noexcept { return impl_->peer ? impl_->peer->query_token() : nullptr; }
HANDLE CapturedSourceRead::process_handle() const noexcept { return impl_->peer ? impl_->peer->process_handle() : nullptr; }
HANDLE CapturedSourceRead::root_metadata_pin() const noexcept { return impl_->window.root_pin; }
HANDLE CapturedSourceRead::source_metadata_pin() const noexcept { return impl_->window.source_pin; }
bool CapturedSourceRead::is_current() noexcept
{
    if (!impl_->valid) return false;
    const auto &w = impl_->window;
    try {
        if (no_thread_token() && impl_->peer &&
            detail::source_registration_current(w, impl_->peer->identity()) && impl_->peer->matches_live_identity() &&
            matches(w.root_pin, w.root_identity, true) && matches(w.source_pin, w.source_identity, false) &&
            path_matches(w.root_path, w.root_identity, true) &&
            path_matches(w.source_path, w.source_identity, false) &&
            path_matches(w.root_path, w.root_identity, true) && impl_->peer->matches_live_identity() &&
            detail::source_registration_current(w, impl_->peer->identity())) return true;
    } catch (...) {
        // mutex/查询异常同样永久拒绝，不从下一次查询恢复。
    }
    impl_->invalidate();
    return false;
}

namespace detail {
class SourceReadCaptureAccess final {
public:
    static bool prepare(const SourceReadFixtureRoot &root, const std::wstring &leaf,
        std::unique_ptr<const SourceRegistration> registration, std::vector<uint8_t> expected_user_sid,
        SourceReadWindow &w, ServicePeerCaptureFailure *failure)
    {
        if (!leaf_shape(leaf)) { fail(failure, "source-leaf-shape", ERROR_NOT_SUPPORTED); return false; }
        w.root_path = root.impl_->path;
        w.source_path = w.root_path + L"\\" + leaf;
        w.original_root = root.impl_->pin.value;
        w.root_identity = root.impl_->identity;
        w.registration = std::move(registration);
        w.expected_user_sid = std::move(expected_user_sid);
        return true;
    }
    static bool prepare_production(const std::wstring &source_path,
        std::unique_ptr<const SourceRegistration> registration, std::vector<uint8_t> expected_user_sid,
        SourceReadWindow &w, ServicePeerCaptureFailure *failure)
    {
        std::wstring root_path;
        std::wstring leaf;
        if (!production_source_path_shape(source_path, &root_path, &leaf)) {
            fail(failure, "source-path-shape", ERROR_NOT_SUPPORTED);
            return false;
        }
        w.root_path = std::move(root_path);
        w.source_path = source_path;
        w.original_root = nullptr;
        w.root_identity = {};
        w.registration = std::move(registration);
        w.expected_user_sid = std::move(expected_user_sid);
        return true;
    }
    static std::unique_ptr<CapturedSourceRead> run(HANDLE pipe, const SourceReadFixtureRoot &root,
        const std::wstring &leaf, std::unique_ptr<const SourceRegistration> registration,
        ServicePeerCaptureFailure *failure)
    {
        auto impl = std::make_unique<CapturedSourceRead::Impl>();
        auto &w = impl->window;
        if (!prepare(root, leaf, std::move(registration), {}, w, failure)) return {};
        impl->peer = PeerCaptureAccess::run(pipe, {true}, &w, failure);
        if (!impl->peer) return {};
        w.original_root = nullptr; // 返回聚合不借用 Fixture root，生命周期独立。
        impl->identity.volume_serial = w.source_identity.VolumeSerialNumber;
        std::memcpy(impl->identity.file_id.data(), w.source_identity.FileId.Identifier, 16);
        auto result = std::unique_ptr<CapturedSourceRead>(new CapturedSourceRead(std::move(impl)));
        if (!result->is_current()) { fail(failure, "source-final-recheck", ERROR_ACCESS_DENIED); return {}; }
        if (failure) *failure = {ERROR_SUCCESS, "source-captured"};
        return result;
    }
};

bool validate_source_leaf_shape(const std::wstring &leaf)
{
    return leaf_shape(leaf);
}

bool prepare_source_read_window(const SourceReadFixtureRoot &root, const std::wstring &leaf,
    std::unique_ptr<const SourceRegistration> registration, std::vector<uint8_t> expected_user_sid,
    SourceReadWindow &window, ServicePeerCaptureFailure *failure)
{
    return SourceReadCaptureAccess::prepare(
        root, leaf, std::move(registration), std::move(expected_user_sid), window, failure);
}

bool prepare_production_source_read_window(const std::wstring &source_path,
    std::unique_ptr<const SourceRegistration> registration, std::vector<uint8_t> expected_user_sid,
    SourceReadWindow &window, ServicePeerCaptureFailure *failure)
{
    return SourceReadCaptureAccess::prepare_production(
        source_path, std::move(registration), std::move(expected_user_sid), window, failure);
}

bool configure_readonly_mount_window(const std::wstring &mount_path,
    const FILE_ID_INFO &expected_mount_identity, SourceReadWindow &window,
    ServicePeerCaptureFailure *failure)
{
    if (!mount_path_shape(mount_path)) {
        return fail(failure, "mount-path-shape", ERROR_NOT_SUPPORTED);
    }
    window.check_readonly_mount = true;
    window.mount_path = mount_path;
    window.expected_mount_identity = expected_mount_identity;
    return true;
}

bool revalidate_source_read_pins(const SourceReadWindow &window) noexcept
{
    try {
        if (!no_thread_token() ||
            window.root_pin == nullptr || window.source_pin == nullptr ||
            !matches(window.root_pin, window.root_identity, true) ||
            !matches(window.source_pin, window.source_identity, false) ||
            !path_matches(window.root_path, window.root_identity, true) ||
            !path_matches(window.source_path, window.source_identity, false) ||
            !path_matches(window.root_path, window.root_identity, true)) {
            return false;
        }
        if (window.check_readonly_mount) {
            if (window.mount_pin == nullptr ||
                !mount_matches(window.mount_pin, window.expected_mount_identity) ||
                !mount_path_matches(window.mount_path, window.expected_mount_identity)) {
                return false;
            }
        }
        return true;
    } catch (...) {
        return false;
    }
}
} // namespace detail

std::unique_ptr<CapturedSourceRead> capture_source_read(HANDLE pipe, const SourceReadFixtureRoot &root,
    const std::wstring &leaf, SourceReadCaptureOptions options, ServicePeerCaptureFailure *failure) noexcept
{
    if (failure) *failure = {};
    if (!options.enabled) { fail(failure, "disabled", ERROR_NOT_SUPPORTED); return {}; }
    try {
        return detail::SourceReadCaptureAccess::run(pipe, root, leaf, {}, failure);
    } catch (...) { fail(failure, "source-exception", ERROR_NOT_ENOUGH_MEMORY); return {}; }
}

RegisteredSourceRead::RegisteredSourceRead(std::unique_ptr<CapturedSourceRead> source,
    const SecurityId &manager_id, uint64_t epoch) noexcept
    : source_(std::move(source)), manager_id_(manager_id), epoch_(epoch) {}
RegisteredSourceRead::~RegisteredSourceRead() = default;
bool RegisteredSourceRead::is_current(ServicePeerCaptureFailure *failure) noexcept
{
    if (!source_->is_current()) return fail(failure, "registered-source-invalidated", ERROR_ACCESS_DENIED);
    if (failure) *failure = {ERROR_SUCCESS, "registered-source-current"};
    return true;
}

std::unique_ptr<RegisteredSourceRead> capture_registered_source_read(HANDLE pipe,
    const SourceReadFixtureRoot &root, const std::wstring &leaf,
    std::shared_ptr<const ServiceSecurityRegistry> registry, const RegistrationLease &lease,
    const SecurityId &expected_manager_id, uint64_t expected_epoch,
    RegisteredSourceReadOptions options, ServicePeerCaptureFailure *failure) noexcept
{
    if (failure) *failure = {};
    if (!options.enabled) { fail(failure, "disabled", ERROR_NOT_SUPPORTED); return {}; }
    if (!registry) { fail(failure, "registered-source-input", ERROR_INVALID_PARAMETER); return {}; }
    const SecurityId fixed_manager_id = expected_manager_id;
    if (!lease.is_valid() || lease.role != RegistrationRole::Manager ||
        !security_id_is_zero(lease.previous_registration_token)) {
        fail(failure, "manager-lease", ERROR_ACCESS_DENIED); return {};
    }
    if (security_id_is_zero(fixed_manager_id) || !security_id_equal(fixed_manager_id, lease.stable_id)) {
        fail(failure, "manager-id", ERROR_ACCESS_DENIED); return {};
    }
    if (expected_epoch == 0 || expected_epoch != lease.service_epoch) {
        fail(failure, "expected-epoch", ERROR_ACCESS_DENIED); return {};
    }
    try {
        auto registration = std::make_unique<const detail::SourceRegistration>(
            std::move(registry), lease, fixed_manager_id, expected_epoch);
        auto source = detail::SourceReadCaptureAccess::run(pipe, root, leaf, std::move(registration), failure);
        if (!source) return {};
        auto result = std::unique_ptr<RegisteredSourceRead>(
            new RegisteredSourceRead(std::move(source), fixed_manager_id, expected_epoch));
        if (!result->is_current(failure)) return {};
        if (failure) *failure = {ERROR_SUCCESS, "registered-source-captured"};
        return result;
    } catch (...) {
        fail(failure, "registered-source-exception", ERROR_NOT_ENOUGH_MEMORY);
        return {};
    }
}
} // namespace fastfs::service
