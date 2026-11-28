#include "carrier_bootstrap_native.h"
#include "../contracts/mount_directory_identity.h"
#include "../service/service_pipe_security.h"
#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>
#include <shlobj.h>
#include <cstring>
#include <map>

namespace fastfs::security {
namespace {
bool fail(std::string *error, const char *message) {
    if (error) *error = message;
    return false;
}
struct File final {
    HANDLE value = INVALID_HANDLE_VALUE;
    ~File() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
struct Descriptor final {
    PSECURITY_DESCRIPTOR value = nullptr;
    ~Descriptor() { if (value) LocalFree(value); }
};
bool no_impersonation() {
    HANDLE token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) { CloseHandle(token); return false; }
    return GetLastError() == ERROR_NO_TOKEN;
}
std::wstring sid_text(PSID sid) {
    LPWSTR text = nullptr;
    if (!sid || !IsValidSid(sid) || !ConvertSidToStringSidW(sid, &text)) return {};
    const std::wstring out(text); LocalFree(text); return out;
}
std::wstring token_user(HANDLE token) {
    DWORD size = 0; GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size < sizeof(TOKEN_USER) || size > 65536) return {};
    std::vector<uint8_t> bytes(size);
    if (!GetTokenInformation(token, TokenUser, bytes.data(), size, &size)) return {};
    return sid_text(reinterpret_cast<TOKEN_USER *>(bytes.data())->User.Sid);
}
bool installer_identity() {
    BYTE sid[SECURITY_MAX_SID_SIZE]{}; DWORD size = sizeof(sid); BOOL member = FALSE;
    return no_impersonation() && CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid, &size) &&
        CheckTokenMembership(nullptr, sid, &member) && member;
}
bool fixed_provider(std::wstring *out, bool running_service) {
    std::vector<uint8_t> sid;
    if (!(running_service ? service::capture_fastfs_service_owner_sid(&sid) : service::derive_fastfs_service_sid(&sid))) return false;
    *out = sid_text(sid.data()); return !out->empty();
}
bool program_data(std::wstring *out) {
    PWSTR path = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DEFAULT, nullptr, &path))) return false;
    const std::wstring raw(path); CoTaskMemFree(path);
    return normalize_carrier_namespace_path(raw, out);
}
bool new_id(fastfs_runtime_id *id) {
    fastfs_runtime_id_init(id);
    return BCryptGenRandom(nullptr, id->bytes, sizeof(id->bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 && !fastfs_runtime_id_is_zero(id);
}
bool capture(const std::wstring &path, fastfs_mount_directory_identity_v1 *out) {
    return contracts::capture_mount_directory_identity(path, out, nullptr);
}
CarrierNamespaceRole role(CarrierBootstrapLayer layer) {
    return layer == CarrierBootstrapLayer::InstallationParent ? CarrierNamespaceRole::InstallationParent :
        layer == CarrierBootstrapLayer::MachineAnchor ? CarrierNamespaceRole::MachineAnchor : CarrierNamespaceRole::UserControl;
}
std::wstring security_text(PSECURITY_DESCRIPTOR sd) {
    LPWSTR text = nullptr;
    if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &text, nullptr)) return {};
    const std::wstring out(text); LocalFree(text); return out;
}
}

struct CarrierBootstrapNative::State final {
    enum class Access { Reader, Installer, Service } access = Access::Reader;
    std::wstring root, provider;
    CarrierBootstrapRecord installation;
    fastfs_mount_directory_identity_v1 root_identity{};
    std::map<std::wstring, std::unique_ptr<CarrierNamespaceAnchor>> pins;
    std::map<std::wstring, std::unique_ptr<File>> files;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    bool fixture = false;
    std::wstring fixture_user;
    CarrierBootstrapFixtureStop stop = CarrierBootstrapFixtureStop::None;
#endif
    CarrierBootstrapDomain domain() const {
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
        if (fixture) return CarrierBootstrapDomain::Fixture;
#endif
        return CarrierBootstrapDomain::Production;
    }
    bool descriptor(CarrierBootstrapLayer layer, const std::wstring &user, bool file, Descriptor &out) const {
        std::wstring text;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
        if (fixture) text = L"O:" + fixture_user + L"D:P(A;" + (file ? std::wstring() : L"OICI") + L";FA;;;" + fixture_user + L")";
        else
#endif
        if (file) text = L"O:" + (layer == CarrierBootstrapLayer::InstallationParent ? std::wstring(L"BA") : provider) +
            L"D:P(A;;FA;;;" + provider + L")(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;AU)";
        else {
            std::vector<unsigned char> bytes;
            if (!build_carrier_namespace_security(role(layer), user, provider, &bytes, nullptr)) return false;
            text = security_text(bytes.data());
        }
        return !text.empty() && ConvertStringSecurityDescriptorToSecurityDescriptorW(text.c_str(), SDDL_REVISION_1, &out.value, nullptr);
    }
    bool security(HANDLE handle, CarrierBootstrapLayer layer, const std::wstring &user, bool file) const {
        Descriptor actual, expected;
        if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            nullptr, nullptr, nullptr, nullptr, &actual.value) != ERROR_SUCCESS || !descriptor(layer, user, file, expected)) return false;
        if (!file && domain() == CarrierBootstrapDomain::Production)
            return validate_carrier_namespace_security(role(layer), user, provider, actual.value, nullptr);
        // 文件无继承 ACE，fixture 同样只接受精确私有策略。
        const auto text = security_text(actual.value);
        return !text.empty() && text == security_text(expected.value);
    }
    bool directory_security(const std::wstring &path, CarrierBootstrapLayer layer, const std::wstring &user) const {
        File file; file.value = CreateFileW(path.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        return file.value != INVALID_HANDLE_VALUE && security(file.value, layer, user, false);
    }
    bool pin(const std::wstring &path, const fastfs_mount_directory_identity_v1 &identity,
             CarrierBootstrapLayer layer, const std::wstring &user, std::unique_ptr<CarrierNamespaceAnchor> *out) const {
        auto object = std::make_unique<CarrierNamespaceAnchor>();
        if (!object->open(path, identity, nullptr) || !directory_security(path, layer, user)) return false;
        *out = std::move(object); return true;
    }
    bool create_directory(const CarrierBootstrapRecord &r) const {
        Descriptor sd; if (!descriptor(r.layer, r.user_sid, false, sd)) return false;
        SECURITY_ATTRIBUTES sa{sizeof(sa), sd.value, FALSE};
        return CreateDirectoryW(r.object_path.c_str(), &sa); // 已存在绝不作为成功。
    }
    std::wstring record_path(const CarrierBootstrapRecord &r) const {
        const auto base = root + L"\\FastFS-MountCarriers\\";
        switch (r.layer) {
        case CarrierBootstrapLayer::InstallationParent: return base + L"installation.v1";
        case CarrierBootstrapLayer::MachineAnchor: return base + L"anchor-v2.v1";
        case CarrierBootstrapLayer::UserRoot: return base + L"user-" + r.user_sid + L".v1";
        case CarrierBootstrapLayer::MountControl: return base + L"mounts-" + r.user_sid + L".v1";
        }
        return {};
    }
    // 文件在 Store 生命期内不共享写入或删除；任何已有 writer 也会使 open 拒绝。
    bool read(const CarrierBootstrapRecord &r, std::optional<std::vector<uint8_t>> *out) {
        *out = std::vector<uint8_t>{};
        const auto path = record_path(r);
        const DWORD partial = GetFileAttributesW((path + L".partial").c_str());
        if (partial != INVALID_FILE_ATTRIBUTES || GetLastError() != ERROR_FILE_NOT_FOUND) return false;
        auto file = std::make_unique<File>();
        file->value = CreateFileW(path.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (file->value == INVALID_HANDLE_VALUE) {
            if (GetLastError() != ERROR_FILE_NOT_FOUND) return false;
            *out = std::nullopt; return true;
        }
        FILE_ATTRIBUTE_TAG_INFO type{}; FILE_STANDARD_INFO standard{};
        if (GetFileType(file->value) != FILE_TYPE_DISK ||
            !GetFileInformationByHandleEx(file->value, FileAttributeTagInfo, &type, sizeof(type)) ||
            (type.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
            !GetFileInformationByHandleEx(file->value, FileStandardInfo, &standard, sizeof(standard)) ||
            standard.NumberOfLinks != 1 || standard.EndOfFile.QuadPart <= 0 || standard.EndOfFile.QuadPart > kCarrierBootstrapRecordMaxBytes ||
            !security(file->value, r.layer, r.user_sid, true)) return false;
        std::vector<uint8_t> bytes(static_cast<size_t>(standard.EndOfFile.QuadPart)); DWORD count = 0, extra = 0; uint8_t tail = 0;
        if (!ReadFile(file->value, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) || count != bytes.size() ||
            !ReadFile(file->value, &tail, 1, &extra, nullptr) || extra) return false;
        files[path] = std::move(file); *out = std::move(bytes); return true;
    }
    bool publish(const CarrierBootstrapRecord &r) {
        std::vector<uint8_t> bytes;
        if (!encode_carrier_bootstrap_record(r, &bytes)) return false;
        Descriptor sd; if (!descriptor(r.layer, r.user_sid, true, sd)) return false;
        SECURITY_ATTRIBUTES sa{sizeof(sa), sd.value, FALSE}; const auto path = record_path(r); File file;
        file.value = CreateFileW((path + L".partial").c_str(), GENERIC_WRITE | DELETE | READ_CONTROL, 0, &sa,
            CREATE_NEW, FILE_FLAG_WRITE_THROUGH | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (file.value == INVALID_HANDLE_VALUE || !security(file.value, r.layer, r.user_sid, true)) return false;
        DWORD count = 0;
        if (!WriteFile(file.value, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) || count != bytes.size() || !FlushFileBuffers(file.value)) return false;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
        if (fixture && stop == CarrierBootstrapFixtureStop::BeforeRecordRename) return false;
#endif
        std::vector<uint8_t> storage(offsetof(FILE_RENAME_INFO, FileName) + (path.size() + 1) * sizeof(wchar_t), 0);
        auto *rename = reinterpret_cast<FILE_RENAME_INFO *>(storage.data());
        rename->ReplaceIfExists = FALSE; rename->FileNameLength = static_cast<DWORD>(path.size() * sizeof(wchar_t));
        std::memcpy(rename->FileName, path.c_str(), (path.size() + 1) * sizeof(wchar_t));
        return SetFileInformationByHandle(file.value, FileRenameInfo, rename, static_cast<DWORD>(storage.size()));
    }
    bool observe(CarrierBootstrapRecord &r, CarrierBootstrapObjectState *state, std::unique_ptr<CarrierNamespaceAnchor> *object) const {
        *state = CarrierBootstrapObjectState::Unavailable;
        const DWORD attr = GetFileAttributesW(r.object_path.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES) {
            if (GetLastError() != ERROR_FILE_NOT_FOUND) return false;
            *state = CarrierBootstrapObjectState::Missing; return true;
        }
        fastfs_mount_directory_identity_v1 actual{};
        if (!capture(r.object_path, &actual) ||
            (r.object_identity.struct_size && !fastfs_mount_directory_identity_v1_equal(&actual, &r.object_identity)) ||
            !pin(r.object_path, actual, r.layer, r.user_sid, object)) return false;
        r.object_identity = actual; *state = CarrierBootstrapObjectState::Verified; return true;
    }
    bool complete_record(const CarrierBootstrapRecord &r) {
        std::vector<uint8_t> expected; std::optional<std::vector<uint8_t>> bytes;
        return encode_carrier_bootstrap_record(r, &expected) && read(r, &bytes) && bytes && *bytes == expected;
    }
    bool after_directory() const {
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
        return fixture && stop == CarrierBootstrapFixtureStop::AfterDirectory;
#else
        return false;
#endif
    }
    bool initialize(const std::wstring &parent, bool create, std::string *error) {
        if (!normalize_carrier_namespace_path(parent, &root) || root != parent || !fixed_provider(&provider, false) || !capture(root, &root_identity))
            return fail(error, "bootstrap root/provider unavailable");
        auto parent_pin = std::make_unique<CarrierNamespaceAnchor>();
        if (!parent_pin->open(root, root_identity, error)) return false;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
        if (fixture && !directory_security(root, CarrierBootstrapLayer::InstallationParent, L"")) return fail(error, "fixture parent policy invalid");
#endif
        pins[root] = std::move(parent_pin);
        CarrierBootstrapRecord r; r.domain = domain(); r.layer = CarrierBootstrapLayer::InstallationParent;
        r.provider_sid = provider; r.installation_parent = root + L"\\FastFS-MountCarriers"; r.object_path = r.installation_parent;
        r.parent_identity = root_identity; fastfs_runtime_id_init(&r.bootstrap_id);
        std::unique_ptr<CarrierNamespaceAnchor> object; CarrierBootstrapObjectState state;
        if (!observe(r, &state, &object)) return fail(error, "installation object policy/identity invalid");
        if (state == CarrierBootstrapObjectState::Missing) {
            if (!create || !new_id(&r.installation_config_id) || !create_directory(r) || !observe(r, &state, &object) ||
                after_directory() || !publish(r)) return fail(error, "installation incomplete; preserve object/partial");
        } else {
            std::optional<std::vector<uint8_t>> bytes; CarrierBootstrapRecord saved;
            if (!read(r, &bytes) || !bytes || !decode_carrier_bootstrap_record(domain(), *bytes, &saved))
                return fail(error, "existing installation has no trusted complete record");
            r.installation_config_id = saved.installation_config_id;
            if (decide_carrier_bootstrap(r, state, bytes) != CarrierBootstrapDecision::ReopenRecorded)
                return fail(error, "installation record binding mismatch");
        }
        if (!complete_record(r)) return fail(error, "installation record readback invalid");
        pins[r.object_path] = std::move(object); installation = std::move(r); return true;
    }
    bool layer(CarrierBootstrapRecord r, const CarrierBootstrapRecord &parent, bool create, CarrierBootstrapRecord *out) {
        std::optional<std::vector<uint8_t>> bytes; CarrierBootstrapRecord saved;
        if (!read(r, &bytes)) return false;
        if (bytes) {
            if (!decode_carrier_bootstrap_record(domain(), *bytes, &saved)) return false;
            if (r.layer == CarrierBootstrapLayer::MachineAnchor) r.bootstrap_id = saved.bootstrap_id;
        } else if (r.layer == CarrierBootstrapLayer::MachineAnchor && !new_id(&r.bootstrap_id)) return false;
        std::unique_ptr<CarrierNamespaceAnchor> object; CarrierBootstrapObjectState state;
        if (!observe(r, &state, &object)) return false;
        const auto decision = decide_carrier_bootstrap(r, state, bytes);
        if (decision == CarrierBootstrapDecision::RejectPreserve ||
            (decision == CarrierBootstrapDecision::CreateMissing && !create)) return false;
        if (decision == CarrierBootstrapDecision::CreateMissing &&
            (!create_directory(r) || !observe(r, &state, &object) || after_directory() || !publish(r))) return false;
        if (!carrier_bootstrap_parent_matches(r, parent) || !complete_record(r)) return false;
        pins[r.object_path] = std::move(object); *out = std::move(r); return true;
    }
    bool user_chain(HANDLE token, bool create, std::vector<CarrierBootstrapRecord> *out, std::string *error) {
        if (!out) return fail(error, "bootstrap output absent");
        out->clear();
        const auto user = token_user(token); std::vector<unsigned char> descriptor_bytes;
        if (user.empty() || !build_carrier_namespace_security(CarrierNamespaceRole::UserControl, user, provider, &descriptor_bytes, error)) return false;
        auto p = installation; std::unique_ptr<CarrierNamespaceAnchor> object; CarrierBootstrapObjectState state;
        if (!observe(p, &state, &object) || state != CarrierBootstrapObjectState::Verified || !complete_record(p))
            return fail(error, "installation authority no longer valid");
        pins[p.object_path] = std::move(object); std::vector<CarrierBootstrapRecord> chain{p};
        for (auto next : {CarrierBootstrapLayer::MachineAnchor, CarrierBootstrapLayer::UserRoot, CarrierBootstrapLayer::MountControl}) {
            auto r = chain.back(); r.layer = next; r.parent_identity = r.object_identity; r.object_identity = {};
            if (next == CarrierBootstrapLayer::MachineAnchor) r.object_path += L"\\v2";
            if (next == CarrierBootstrapLayer::UserRoot) { r.user_sid = user; r.object_path += L"\\" + user; }
            if (next == CarrierBootstrapLayer::MountControl) r.object_path += L"\\mounts";
            CarrierBootstrapRecord result;
            if (!layer(r, chain.back(), create, &result)) return fail(error, "bootstrap layer incomplete/mismatching; preserve state");
            chain.push_back(std::move(result));
        }
        *out = std::move(chain); return true;
    }
};

CarrierBootstrapNative::CarrierBootstrapNative() = default;
CarrierBootstrapNative::~CarrierBootstrapNative() = default;
bool CarrierBootstrapNative::install(std::string *error) {
    state_.reset(); if (error) error->clear();
    if (!installer_identity()) return fail(error, "installer requires non-impersonating enabled Administrators; no writes");
    std::wstring root; if (!program_data(&root)) return fail(error, "ProgramData unavailable");
    auto state = std::make_unique<State>(); state->access = State::Access::Installer;
    if (!state->initialize(root, true, error)) return false;
    state_ = std::move(state); return true;
}
bool CarrierBootstrapNative::open_reader(std::string *error) {
    state_.reset(); if (error) error->clear();
    if (!no_impersonation()) return fail(error, "reader cannot impersonate");
    std::wstring root; if (!program_data(&root)) return fail(error, "ProgramData unavailable");
    auto state = std::make_unique<State>();
    if (!state->initialize(root, false, error)) return false;
    state_ = std::move(state); return true;
}
bool CarrierBootstrapNative::open_service(std::string *error) {
    state_.reset(); if (error) error->clear();
    std::wstring provider;
    if (!fixed_provider(&provider, true)) return fail(error, "provider requires actual LocalService/fixed Service SID; no writes");
    std::wstring root; if (!program_data(&root)) return fail(error, "ProgramData unavailable");
    auto state = std::make_unique<State>(); state->access = State::Access::Service;
    if (!state->initialize(root, false, error) || state->provider != provider) return false;
    state_ = std::move(state); return true;
}
bool CarrierBootstrapNative::installation_record(CarrierBootstrapRecord *out) const {
    if (!out) return false; *out = {};
    if (!state_) return false; *out = state_->installation; return true;
}
bool CarrierBootstrapNative::read_user(HANDLE token, std::vector<CarrierBootstrapRecord> *out, std::string *error) {
    if (out) out->clear(); if (error) error->clear();
    if (!state_ || state_->domain() != CarrierBootstrapDomain::Production || !no_impersonation()) return fail(error, "production reader not open");
    return state_->user_chain(token, false, out, error);
}
bool CarrierBootstrapNative::prepare_user(HANDLE token, std::vector<CarrierBootstrapRecord> *out, std::string *error) {
    if (out) out->clear(); if (error) error->clear();
    std::wstring provider;
    if (!state_ || state_->domain() != CarrierBootstrapDomain::Production || state_->access != State::Access::Service ||
        !fixed_provider(&provider, true) || provider != state_->provider) return fail(error, "production Service authority absent; no writes");
    return state_->user_chain(token, true, out, error);
}

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
bool CarrierBootstrapNative::install_fixture(const std::wstring &root, CarrierBootstrapFixtureStop stop, std::string *error) {
    state_.reset(); if (error) error->clear();
    if (!no_impersonation()) return fail(error, "fixture cannot impersonate");
    File token; if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value)) return false;
    auto state = std::make_unique<State>(); state->fixture = true; state->fixture_user = token_user(token.value); state->stop = stop;
    if (state->fixture_user.empty() || !state->initialize(root, true, error)) return false;
    state_ = std::move(state); return true;
}
bool CarrierBootstrapNative::open_fixture(const std::wstring &root, std::string *error) {
    state_.reset(); if (error) error->clear();
    if (!no_impersonation()) return fail(error, "fixture cannot impersonate");
    File token; if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value)) return false;
    auto state = std::make_unique<State>(); state->fixture = true; state->fixture_user = token_user(token.value);
    if (state->fixture_user.empty() || !state->initialize(root, false, error)) return false;
    state_ = std::move(state); return true;
}
bool CarrierBootstrapNative::prepare_fixture(HANDLE token, std::vector<CarrierBootstrapRecord> *out, CarrierBootstrapFixtureStop stop, std::string *error) {
    if (out) out->clear(); if (error) error->clear();
    if (!state_ || state_->domain() != CarrierBootstrapDomain::Fixture || !no_impersonation()) return fail(error, "fixture authority absent");
    state_->stop = stop; return state_->user_chain(token, true, out, error);
}
bool CarrierBootstrapNative::read_fixture(HANDLE token, std::vector<CarrierBootstrapRecord> *out, std::string *error) {
    if (out) out->clear(); if (error) error->clear();
    if (!state_ || state_->domain() != CarrierBootstrapDomain::Fixture || !no_impersonation()) return fail(error, "fixture authority absent");
    return state_->user_chain(token, false, out, error);
}
#endif
} // namespace fastfs::security
