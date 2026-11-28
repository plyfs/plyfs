#include "worker_carrier_bootstrap_readonly.h"

#include "../contracts/mount_directory_identity.h"
#include "../service/carrier_user_facts_exchange.h"
#include "../service/service_pipe_security.h"

#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>

#include <cstring>
#include <map>
#include <optional>

namespace fastfs::security {
namespace {

bool fail(std::string *error, const char *message)
{
    if (error != nullptr) *error = message;
    return false;
}

struct FileHandle final {
    HANDLE value = INVALID_HANDLE_VALUE;
    ~FileHandle()
    {
        if (value != INVALID_HANDLE_VALUE) CloseHandle(value);
    }
    FileHandle() = default;
    FileHandle(const FileHandle &) = delete;
    FileHandle &operator=(const FileHandle &) = delete;
};

struct SecurityDescriptor final {
    PSECURITY_DESCRIPTOR value = nullptr;
    ~SecurityDescriptor()
    {
        if (value != nullptr) LocalFree(value);
    }
    SecurityDescriptor() = default;
    SecurityDescriptor(const SecurityDescriptor &) = delete;
    SecurityDescriptor &operator=(const SecurityDescriptor &) = delete;
};

bool no_impersonation()
{
    HANDLE token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
        CloseHandle(token);
        return false;
    }
    return GetLastError() == ERROR_NO_TOKEN;
}

std::wstring sid_text_from_psid(PSID sid)
{
    LPWSTR text = nullptr;
    if (sid == nullptr || !IsValidSid(sid) || !ConvertSidToStringSidW(sid, &text)) return {};
    const std::wstring out(text);
    LocalFree(text);
    return out;
}

std::wstring binary_sid_to_text(const std::vector<uint8_t> &raw)
{
    if (raw.size() < 8 || raw.size() > SECURITY_MAX_SID_SIZE) return {};
    PSID psid = const_cast<uint8_t *>(raw.data());
    if (!IsValidSid(psid) || GetLengthSid(psid) != raw.size()) return {};
    return sid_text_from_psid(psid);
}

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
std::wstring current_process_user_sid()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return {};
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size < sizeof(TOKEN_USER) || size > 65536) {
        CloseHandle(token);
        return {};
    }
    std::vector<uint8_t> bytes(size);
    const BOOL ok = GetTokenInformation(token, TokenUser, bytes.data(), size, &size);
    CloseHandle(token);
    if (!ok) return {};
    return sid_text_from_psid(reinterpret_cast<const TOKEN_USER *>(bytes.data())->User.Sid);
}
#endif

bool fixed_provider(std::wstring *out, bool running_service)
{
    std::vector<uint8_t> sid;
    const bool ok = running_service
                        ? service::capture_fastfs_service_owner_sid(&sid)
                        : service::derive_fastfs_service_sid(&sid);
    if (!ok || sid.empty()) return false;
    *out = sid_text_from_psid(sid.data());
    return !out->empty();
}

bool program_data_root(std::wstring *out)
{
    PWSTR path = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DEFAULT, nullptr, &path))) {
        return false;
    }
    const std::wstring raw(path);
    CoTaskMemFree(path);
    return normalize_carrier_namespace_path(raw, out);
}

bool capture_identity(const std::wstring &path, fastfs_mount_directory_identity_v1 *out)
{
    return contracts::capture_mount_directory_identity(path, out, nullptr);
}

CarrierNamespaceRole layer_role(CarrierBootstrapLayer layer)
{
    switch (layer) {
    case CarrierBootstrapLayer::InstallationParent:
        return CarrierNamespaceRole::InstallationParent;
    case CarrierBootstrapLayer::MachineAnchor:
        return CarrierNamespaceRole::MachineAnchor;
    case CarrierBootstrapLayer::UserRoot:
    case CarrierBootstrapLayer::MountControl:
        return CarrierNamespaceRole::UserControl;
    }
    return CarrierNamespaceRole::UserControl;
}

std::wstring security_descriptor_sddl(PSECURITY_DESCRIPTOR sd)
{
    LPWSTR text = nullptr;
    if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd, SDDL_REVISION_1, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &text, nullptr)) {
        return {};
    }
    const std::wstring out(text);
    LocalFree(text);
    return out;
}

using PinMap = std::map<std::wstring, std::unique_ptr<CarrierNamespaceAnchor>>;
using FileMap = std::map<std::wstring, std::unique_ptr<FileHandle>>;

} // namespace

struct WorkerCarrierBootstrapReadonly::State final {
    CarrierBootstrapDomain domain = CarrierBootstrapDomain::Production;
    std::wstring root;
    std::wstring provider;
    CarrierBootstrapRecord installation;
    fastfs_mount_directory_identity_v1 root_identity{};
    PinMap pins;
    FileMap files;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    std::wstring fixture_user;
#endif

    bool build_expected_descriptor(
        CarrierBootstrapLayer layer,
        const std::wstring &user,
        bool is_file,
        SecurityDescriptor &out) const
    {
        std::wstring text;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
        if (domain == CarrierBootstrapDomain::Fixture) {
            text = L"O:" + fixture_user + L"D:P(A;" + (is_file ? std::wstring() : L"OICI") +
                   L";FA;;;" + fixture_user + L")";
        } else
#endif
        if (is_file) {
            text = L"O:" + (layer == CarrierBootstrapLayer::InstallationParent ? std::wstring(L"BA") : provider) +
                   L"D:P(A;;FA;;;" + provider + L")(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;AU)";
        } else {
            std::vector<unsigned char> bytes;
            if (!build_carrier_namespace_security(layer_role(layer), user, provider, &bytes, nullptr)) {
                return false;
            }
            text = security_descriptor_sddl(bytes.data());
        }
        return !text.empty() &&
               ConvertStringSecurityDescriptorToSecurityDescriptorW(
                   text.c_str(), SDDL_REVISION_1, &out.value, nullptr) != FALSE;
    }

    bool verify_handle_security(
        HANDLE handle,
        CarrierBootstrapLayer layer,
        const std::wstring &user,
        bool is_file) const
    {
        SecurityDescriptor actual;
        if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                            nullptr, nullptr, nullptr, nullptr, &actual.value) != ERROR_SUCCESS) {
            return false;
        }
        if (!is_file && domain == CarrierBootstrapDomain::Production) {
            return validate_carrier_namespace_security(layer_role(layer), user, provider, actual.value, nullptr);
        }
        SecurityDescriptor expected;
        if (!build_expected_descriptor(layer, user, is_file, expected)) {
            return false;
        }
        const auto actual_text = security_descriptor_sddl(actual.value);
        const auto expected_text = security_descriptor_sddl(expected.value);
        return !actual_text.empty() && actual_text == expected_text;
    }

    bool verify_directory_security(
        const std::wstring &path,
        CarrierBootstrapLayer layer,
        const std::wstring &user) const
    {
        FileHandle dir;
        dir.value = CreateFileW(
            path.c_str(),
            READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        return dir.value != INVALID_HANDLE_VALUE && verify_handle_security(dir.value, layer, user, false);
    }

    bool pin_directory(
        const std::wstring &path,
        const fastfs_mount_directory_identity_v1 &identity,
        CarrierBootstrapLayer layer,
        const std::wstring &user,
        std::unique_ptr<CarrierNamespaceAnchor> *out) const
    {
        auto anchor = std::make_unique<CarrierNamespaceAnchor>();
        if (!anchor->open(path, identity, nullptr) || !verify_directory_security(path, layer, user)) {
            return false;
        }
        *out = std::move(anchor);
        return true;
    }

    std::wstring record_path(const CarrierBootstrapRecord &r) const
    {
        const auto base = root + L"\\FastFS-MountCarriers\\";
        switch (r.layer) {
        case CarrierBootstrapLayer::InstallationParent:
            return base + L"installation.v1";
        case CarrierBootstrapLayer::MachineAnchor:
            return base + L"anchor-v2.v1";
        case CarrierBootstrapLayer::UserRoot:
            return base + L"user-" + r.user_sid + L".v1";
        case CarrierBootstrapLayer::MountControl:
            return base + L"mounts-" + r.user_sid + L".v1";
        }
        return {};
    }

    // 严格只读读取已有机器记录：存在 .partial 则拒绝；持 FILE_SHARE_READ 句柄放入 staged_files。
    bool read_record_readonly(
        const CarrierBootstrapRecord &r,
        std::optional<std::vector<uint8_t>> *out,
        FileMap &staged_files) const
    {
        *out = std::vector<uint8_t>{};
        const auto path = record_path(r);
        if (path.empty()) return false;
        const DWORD partial = GetFileAttributesW((path + L".partial").c_str());
        if (partial != INVALID_FILE_ATTRIBUTES || GetLastError() != ERROR_FILE_NOT_FOUND) {
            return false;
        }
        auto file = std::make_unique<FileHandle>();
        file->value = CreateFileW(
            path.c_str(),
            GENERIC_READ | READ_CONTROL,
            FILE_SHARE_READ,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        if (file->value == INVALID_HANDLE_VALUE) {
            if (GetLastError() != ERROR_FILE_NOT_FOUND) return false;
            *out = std::nullopt;
            return true;
        }
        FILE_ATTRIBUTE_TAG_INFO type{};
        FILE_STANDARD_INFO standard{};
        if (GetFileType(file->value) != FILE_TYPE_DISK ||
            !GetFileInformationByHandleEx(file->value, FileAttributeTagInfo, &type, sizeof(type)) ||
            (type.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
            !GetFileInformationByHandleEx(file->value, FileStandardInfo, &standard, sizeof(standard)) ||
            standard.NumberOfLinks != 1 ||
            standard.EndOfFile.QuadPart <= 0 ||
            standard.EndOfFile.QuadPart > kCarrierBootstrapRecordMaxBytes ||
            !verify_handle_security(file->value, r.layer, r.user_sid, true)) {
            return false;
        }
        std::vector<uint8_t> bytes(static_cast<size_t>(standard.EndOfFile.QuadPart));
        DWORD count = 0;
        DWORD extra = 0;
        uint8_t tail = 0;
        if (!ReadFile(file->value, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) ||
            count != bytes.size() ||
            !ReadFile(file->value, &tail, 1, &extra, nullptr) ||
            extra != 0) {
            return false;
        }
        staged_files[path] = std::move(file);
        *out = std::move(bytes);
        return true;
    }

    bool observe_existing(
        CarrierBootstrapRecord &r,
        CarrierBootstrapObjectState *state_out,
        std::unique_ptr<CarrierNamespaceAnchor> *object_out) const
    {
        *state_out = CarrierBootstrapObjectState::Unavailable;
        const DWORD attr = GetFileAttributesW(r.object_path.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES) {
            if (GetLastError() != ERROR_FILE_NOT_FOUND) return false;
            *state_out = CarrierBootstrapObjectState::Missing;
            return true;
        }
        fastfs_mount_directory_identity_v1 actual{};
        if (!capture_identity(r.object_path, &actual) ||
            (r.object_identity.struct_size != 0 &&
             !fastfs_mount_directory_identity_v1_equal(&actual, &r.object_identity)) ||
            !pin_directory(r.object_path, actual, r.layer, r.user_sid, object_out)) {
            return false;
        }
        r.object_identity = actual;
        *state_out = CarrierBootstrapObjectState::Verified;
        return true;
    }

    bool verify_canonical_record_readback(const CarrierBootstrapRecord &r, FileMap &staged_files) const
    {
        std::vector<uint8_t> expected;
        std::optional<std::vector<uint8_t>> actual;
        return encode_carrier_bootstrap_record(r, &expected) &&
               read_record_readonly(r, &actual, staged_files) &&
               actual.has_value() &&
               *actual == expected;
    }

    bool init_readonly(const std::wstring &parent, std::string *error)
    {
        std::wstring normalized;
        if (!normalize_carrier_namespace_path(parent, &normalized) ||
            normalized != parent ||
            !fixed_provider(&provider, domain == CarrierBootstrapDomain::Production) ||
            !capture_identity(parent, &root_identity)) {
            return fail(error, "bootstrap root or provider unavailable");
        }
        root = parent;
        auto parent_pin = std::make_unique<CarrierNamespaceAnchor>();
        if (!parent_pin->open(root, root_identity, error)) return false;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
        if (domain == CarrierBootstrapDomain::Fixture &&
            !verify_directory_security(root, CarrierBootstrapLayer::InstallationParent, L"")) {
            return fail(error, "fixture parent policy invalid");
        }
#endif
        pins[root] = std::move(parent_pin);

        CarrierBootstrapRecord r;
        r.domain = domain;
        r.layer = CarrierBootstrapLayer::InstallationParent;
        r.provider_sid = provider;
        r.installation_parent = root + L"\\FastFS-MountCarriers";
        r.object_path = r.installation_parent;
        r.parent_identity = root_identity;
        fastfs_runtime_id_init(&r.bootstrap_id);

        std::unique_ptr<CarrierNamespaceAnchor> object;
        CarrierBootstrapObjectState obj_state = CarrierBootstrapObjectState::Unavailable;
        if (!observe_existing(r, &obj_state, &object) ||
            obj_state != CarrierBootstrapObjectState::Verified) {
            return fail(error, "existing installation directory unavailable");
        }

        std::optional<std::vector<uint8_t>> bytes;
        CarrierBootstrapRecord saved;
        if (!read_record_readonly(r, &bytes, files) ||
            !bytes.has_value() ||
            !decode_carrier_bootstrap_record(domain, *bytes, &saved)) {
            return fail(error, "existing installation has no trusted complete record");
        }
        r.installation_config_id = saved.installation_config_id;
        if (decide_carrier_bootstrap(r, obj_state, bytes) != CarrierBootstrapDecision::ReopenRecorded ||
            !verify_canonical_record_readback(r, files)) {
            return fail(error, "installation record binding mismatch");
        }
        pins[r.object_path] = std::move(object);
        installation = std::move(r);
        return true;
    }

    bool read_existing_layer(
        CarrierBootstrapRecord r,
        const CarrierBootstrapRecord &parent,
        PinMap &staged_pins,
        FileMap &staged_files,
        CarrierBootstrapRecord *out) const
    {
        std::optional<std::vector<uint8_t>> bytes;
        if (!read_record_readonly(r, &bytes, staged_files) || !bytes.has_value()) {
            return false;
        }
        CarrierBootstrapRecord saved;
        if (!decode_carrier_bootstrap_record(domain, *bytes, &saved)) {
            return false;
        }
        if (r.layer == CarrierBootstrapLayer::MachineAnchor) {
            r.bootstrap_id = saved.bootstrap_id;
        }
        std::unique_ptr<CarrierNamespaceAnchor> object;
        CarrierBootstrapObjectState obj_state = CarrierBootstrapObjectState::Unavailable;
        if (!observe_existing(r, &obj_state, &object) ||
            decide_carrier_bootstrap(r, obj_state, bytes) != CarrierBootstrapDecision::ReopenRecorded ||
            !carrier_bootstrap_parent_matches(r, parent) ||
            !verify_canonical_record_readback(r, staged_files)) {
            return false;
        }
        staged_pins[r.object_path] = std::move(object);
        *out = std::move(r);
        return true;
    }

    bool read_verified_user_chain(
        service::VerifiedCarrierUserFacts &verified_facts,
        std::vector<CarrierBootstrapRecord> *out,
        std::string *error)
    {
        if (out == nullptr) return fail(error, "bootstrap output absent");
        out->clear();

        service::CarrierUserFactsFailure facts_fail;
        if (!verified_facts.is_current(&facts_fail)) {
            return fail(error, "verified carrier user facts invalid");
        }

        const std::wstring binary_user = binary_sid_to_text(verified_facts.user_admission_facts().user_sid);
        const auto &binding = verified_facts.carrier_binding();
        if (binary_user.empty() ||
            binary_user != binding.user_sid ||
            binding.provider_sid != provider) {
            return fail(error, "verified user facts do not match binding or provider");
        }

        if (domain == CarrierBootstrapDomain::Production) {
            std::wstring current_provider;
            if (!fixed_provider(&current_provider, true) || current_provider != provider) {
                return fail(error, "production Service provider authority mismatch");
            }
        }

        std::vector<unsigned char> descriptor_bytes;
        if (!build_carrier_namespace_security(
                CarrierNamespaceRole::UserControl, binary_user, provider, &descriptor_bytes, error)) {
            return false;
        }

        // 所有重读先进入 staged 容器；任意层失败都不丢弃既有已持有 pin。
        PinMap staged_pins;
        FileMap staged_files;

        auto p = installation;
        std::unique_ptr<CarrierNamespaceAnchor> p_obj;
        CarrierBootstrapObjectState p_state = CarrierBootstrapObjectState::Unavailable;
        if (!observe_existing(p, &p_state, &p_obj) ||
            p_state != CarrierBootstrapObjectState::Verified ||
            !verify_canonical_record_readback(p, staged_files)) {
            return fail(error, "installation authority no longer valid");
        }
        staged_pins[p.object_path] = std::move(p_obj);

        std::vector<CarrierBootstrapRecord> chain;
        chain.reserve(4);
        chain.push_back(std::move(p));

        for (auto next : {CarrierBootstrapLayer::MachineAnchor,
                          CarrierBootstrapLayer::UserRoot,
                          CarrierBootstrapLayer::MountControl}) {
            auto r = chain.back();
            r.layer = next;
            r.parent_identity = r.object_identity;
            r.object_identity = {};
            if (next == CarrierBootstrapLayer::MachineAnchor) {
                r.object_path += L"\\v2";
            } else if (next == CarrierBootstrapLayer::UserRoot) {
                r.user_sid = binary_user;
                r.object_path += L"\\" + binary_user;
            } else {
                r.object_path += L"\\mounts";
            }
            CarrierBootstrapRecord result;
            if (!read_existing_layer(std::move(r), chain.back(), staged_pins, staged_files, &result)) {
                return fail(error, "bootstrap layer missing or mismatching; existing pins preserved");
            }
            chain.push_back(std::move(result));
        }

        if (!verified_facts.is_current(&facts_fail)) {
            return fail(error, "verified carrier user facts invalidated during read");
        }

        for (auto &kv : staged_pins) {
            pins[kv.first] = std::move(kv.second);
        }
        for (auto &kv : staged_files) {
            files[kv.first] = std::move(kv.second);
        }
        *out = std::move(chain);
        return true;
    }
};

WorkerCarrierBootstrapReadonly::WorkerCarrierBootstrapReadonly() = default;
WorkerCarrierBootstrapReadonly::~WorkerCarrierBootstrapReadonly() = default;

bool WorkerCarrierBootstrapReadonly::open_service(std::string *error)
{
    state_.reset();
    if (error != nullptr) error->clear();
    if (!no_impersonation()) {
        return fail(error, "worker bootstrap reader cannot impersonate");
    }
    std::wstring provider;
    if (!fixed_provider(&provider, true)) {
        return fail(error, "provider requires actual LocalService/fixed Service SID");
    }
    std::wstring root;
    if (!program_data_root(&root)) {
        return fail(error, "ProgramData unavailable");
    }
    auto state = std::make_unique<State>();
    state->domain = CarrierBootstrapDomain::Production;
    if (!state->init_readonly(root, error) || state->provider != provider) {
        return false;
    }
    state_ = std::move(state);
    return true;
}

bool WorkerCarrierBootstrapReadonly::read_verified_user(
    service::VerifiedCarrierUserFacts &verified_facts,
    std::vector<CarrierBootstrapRecord> *out,
    std::string *error)
{
    if (out != nullptr) out->clear();
    if (error != nullptr) error->clear();
    if (!state_ || state_->domain != CarrierBootstrapDomain::Production || !no_impersonation()) {
        return fail(error, "production worker bootstrap reader not open");
    }
    return state_->read_verified_user_chain(verified_facts, out, error);
}

bool WorkerCarrierBootstrapReadonly::installation_record(CarrierBootstrapRecord *out) const
{
    if (out == nullptr) return false;
    *out = {};
    if (!state_) return false;
    *out = state_->installation;
    return true;
}

void WorkerCarrierBootstrapReadonly::reset() noexcept
{
    state_.reset();
}

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
bool WorkerCarrierBootstrapReadonly::open_fixture(const std::wstring &root, std::string *error)
{
    state_.reset();
    if (error != nullptr) error->clear();
    if (!no_impersonation()) {
        return fail(error, "fixture worker bootstrap reader cannot impersonate");
    }
    const std::wstring user = current_process_user_sid();
    if (user.empty()) {
        return fail(error, "fixture user SID unavailable");
    }
    auto state = std::make_unique<State>();
    state->domain = CarrierBootstrapDomain::Fixture;
    state->fixture_user = user;
    if (!state->init_readonly(root, error)) {
        return false;
    }
    state_ = std::move(state);
    return true;
}

bool WorkerCarrierBootstrapReadonly::read_verified_user_fixture(
    service::VerifiedCarrierUserFacts &verified_facts,
    std::vector<CarrierBootstrapRecord> *out,
    std::string *error)
{
    if (out != nullptr) out->clear();
    if (error != nullptr) error->clear();
    if (!state_ || state_->domain != CarrierBootstrapDomain::Fixture || !no_impersonation()) {
        return fail(error, "fixture worker bootstrap reader not open");
    }
    return state_->read_verified_user_chain(verified_facts, out, error);
}
#endif

} // namespace fastfs::security
