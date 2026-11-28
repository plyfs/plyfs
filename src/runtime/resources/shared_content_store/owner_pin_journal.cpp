#include "runtime/resources/shared_content_store/owner_pin_journal.h"
#include "runtime/resources/shared_content_store/machine_store_root.h"

#include <windows.h>

#include <cstring>
#include <vector>

namespace fastfs::shared_content_store {
namespace {
constexpr uint32_t kMagic = 0x324a5046; // FPJ2: Worker peer identity + reconcile intent
constexpr size_t kMaxFile = 256 * 1024;
constexpr size_t kMaxRecord = 16 * 1024;
constexpr size_t kHeader = 12 + 32;

void error_text(std::string *error, const char *text) {
    if (error) *error = text;
}
bool valid_id(const fastfs_runtime_id &id) {
    return fastfs_runtime_id_is_valid(&id) && !fastfs_runtime_id_is_zero(&id);
}
bool plain_local_root(const std::wstring &root) {
    if (root.size() < 4 || root.size() > 30000 ||
        !((root[0] >= L'A' && root[0] <= L'Z') ||
          (root[0] >= L'a' && root[0] <= L'z')) || root[1] != L':' ||
        (root[2] != L'\\' && root[2] != L'/') ||
        root.find(L'\0') != std::wstring::npos ||
        root.find(L"..") != std::wstring::npos) return false;
    const DWORD attributes = GetFileAttributesW(root.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}
bool same_id(const fastfs_runtime_id &a, const fastfs_runtime_id &b) {
    return fastfs_runtime_id_equal(&a, &b) != 0;
}
void u32(std::vector<uint8_t> *v, uint32_t n) {
    for (unsigned i = 0; i < 4; ++i) v->push_back(static_cast<uint8_t>(n >> (i * 8)));
}
void u64(std::vector<uint8_t> *v, uint64_t n) {
    for (unsigned i = 0; i < 8; ++i) v->push_back(static_cast<uint8_t>(n >> (i * 8)));
}
void id(std::vector<uint8_t> *v, const fastfs_runtime_id &n) {
    v->insert(v->end(), n.bytes, n.bytes + sizeof(n.bytes));
}
bool get32(const std::vector<uint8_t> &v, size_t *pos, uint32_t *out) {
    if (*pos > v.size() || v.size() - *pos < 4) return false;
    *out = 0;
    for (unsigned i = 0; i < 4; ++i) *out |= uint32_t(v[(*pos)++]) << (i * 8);
    return true;
}
bool get64(const std::vector<uint8_t> &v, size_t *pos, uint64_t *out) {
    if (*pos > v.size() || v.size() - *pos < 8) return false;
    *out = 0;
    for (unsigned i = 0; i < 8; ++i) *out |= uint64_t(v[(*pos)++]) << (i * 8);
    return true;
}
bool getid(const std::vector<uint8_t> &v, size_t *pos, fastfs_runtime_id *out) {
    if (*pos > v.size() || v.size() - *pos < sizeof(out->bytes)) return false;
    fastfs_runtime_id_init(out);
    std::memcpy(out->bytes, v.data() + *pos, sizeof(out->bytes));
    *pos += sizeof(out->bytes);
    return valid_id(*out);
}
bool put_bytes(std::vector<uint8_t> *out, const std::vector<uint8_t> &bytes,
               size_t maximum) {
    if (bytes.size() > maximum) return false;
    u32(out, static_cast<uint32_t>(bytes.size()));
    out->insert(out->end(), bytes.begin(), bytes.end());
    return true;
}
bool get_bytes(const std::vector<uint8_t> &in, size_t *pos,
               std::vector<uint8_t> *bytes, size_t maximum) {
    uint32_t size = 0;
    if (!get32(in, pos, &size) || size > maximum || *pos > in.size() ||
        size > in.size() - *pos) return false;
    bytes->assign(in.begin() + *pos, in.begin() + *pos + size);
    *pos += size;
    return true;
}
bool encode_peer_identity(const OwnerPinPeerIdentity &peer,
                          std::vector<uint8_t> *output) {
    if (peer.empty()) {
        u32(output, 0); u32(output, 0);
        u32(output, 0); u32(output, 0); u32(output, 0); u32(output, 0);
        u32(output, 0);
        u64(output, 0); u32(output, 0);
        return true;
    }
    if (!peer.valid() || !put_bytes(output, peer.user_sid, 68) ||
        !put_bytes(output, peer.logon_sid, 68)) return false;
    u32(output, static_cast<uint32_t>(peer.logon_session_high));
    u32(output, peer.logon_session_low);
    u32(output, peer.session_id);
    u32(output, peer.integrity_rid);
    u32(output, peer.process_id);
    u64(output, peer.process_creation_time);
    u32(output, static_cast<uint32_t>(peer.image_path.size()));
    for (wchar_t ch : peer.image_path) {
        const uint16_t code_unit = static_cast<uint16_t>(ch);
        output->push_back(static_cast<uint8_t>(code_unit));
        output->push_back(static_cast<uint8_t>(code_unit >> 8));
    }
    return true;
}
bool decode_peer_identity(const std::vector<uint8_t> &input, size_t *pos,
                          OwnerPinPeerIdentity *peer) {
    uint32_t high = 0, image_chars = 0;
    if (!get_bytes(input, pos, &peer->user_sid, 68) ||
        !get_bytes(input, pos, &peer->logon_sid, 68) ||
        !get32(input, pos, &high) ||
        !get32(input, pos, &peer->logon_session_low) ||
        !get32(input, pos, &peer->session_id) ||
        !get32(input, pos, &peer->integrity_rid) ||
        !get32(input, pos, &peer->process_id) ||
        !get64(input, pos, &peer->process_creation_time) ||
        !get32(input, pos, &image_chars) || image_chars > 2048 ||
        *pos > input.size() || image_chars > (input.size() - *pos) / 2) return false;
    peer->logon_session_high = static_cast<int32_t>(high);
    try { peer->image_path.reserve(image_chars); }
    catch (...) { return false; }
    for (uint32_t i = 0; i < image_chars; ++i) {
        const uint16_t code_unit = static_cast<uint16_t>(input[*pos]) |
            (static_cast<uint16_t>(input[*pos + 1]) << 8);
        peer->image_path.push_back(static_cast<wchar_t>(code_unit));
        *pos += 2;
    }
    return peer->empty() || peer->valid();
}
bool same_intent(const OwnerPinIntent &a, const OwnerPinIntent &b) {
    return same_id(a.client_id, b.client_id) && same_id(a.view_id, b.view_id) &&
           same_id(a.pin_request_id, b.pin_request_id) &&
           same_id(a.unpin_request_id, b.unpin_request_id) &&
           same_id(a.holder_id, b.holder_id) &&
           same_id(a.generation_id, b.generation_id) && a.descriptor == b.descriptor &&
           a.worker_identity.matches(b.worker_identity);
}
bool same_pin_lease(const PinLease &a, const PinLease &b) {
    return a.state == b.state && a.service_epoch == b.service_epoch &&
           a.fencing_revision == b.fencing_revision &&
           same_id(a.pin_id, b.pin_id) && a.request_key == b.request_key &&
           a.descriptor == b.descriptor && same_id(a.holder_id, b.holder_id) &&
           same_id(a.generation_id, b.generation_id);
}
bool exact_dead_worker_process_handle(
    HANDLE process, const OwnerPinPeerIdentity &expected) noexcept {
    if (process == nullptr || process == INVALID_HANDLE_VALUE ||
        !expected.valid() || WaitForSingleObject(process, 0) != WAIT_OBJECT_0)
        return false;
    const DWORD process_id = GetProcessId(process);
    FILETIME creation{}, exit{}, kernel{}, user{};
    if (process_id == 0 || !GetProcessTimes(process, &creation, &exit,
                                             &kernel, &user))
        return false;
    const uint64_t creation_time =
        (static_cast<uint64_t>(creation.dwHighDateTime) << 32) |
        static_cast<uint64_t>(creation.dwLowDateTime);
    return process_id == expected.process_id &&
           creation_time == expected.process_creation_time;
}
bool matches(const OwnerPinIntent &intent, const PinLease &lease, PinState state) {
    return lease.valid() && lease.state == state &&
           same_id(lease.request_key.client_id, intent.client_id) &&
           same_id(lease.request_key.request_id, intent.pin_request_id) &&
           same_id(lease.holder_id, intent.holder_id) &&
           same_id(lease.generation_id, intent.generation_id) &&
           lease.descriptor == intent.descriptor;
}
bool encode(uint32_t phase, const OwnerPinIntent &intent, const PinLease *lease,
            std::vector<uint8_t> *output) {
    std::vector<uint8_t> descriptor;
    if ((phase != 1 && phase != 2 && phase != 3 && phase != 4) || !intent.valid() ||
        !encode_object_descriptor(intent.descriptor, &descriptor) ||
        descriptor.size() > 8192 ||
        ((phase == 1) != (lease == nullptr)) ||
        (lease && !matches(intent, *lease,
                            phase == 3 ? PinState::Released : PinState::Active)))
        return false;
    id(output, intent.client_id);
    id(output, intent.view_id);
    id(output, intent.pin_request_id);
    id(output, intent.unpin_request_id);
    id(output, intent.holder_id);
    id(output, intent.generation_id);
    u32(output, static_cast<uint32_t>(descriptor.size()));
    output->insert(output->end(), descriptor.begin(), descriptor.end());
    if (!encode_peer_identity(intent.worker_identity, output)) return false;
    if (lease) {
        id(output, lease->pin_id);
        u64(output, lease->service_epoch);
        u64(output, lease->fencing_revision);
    }
    return true;
}
bool decode(uint32_t phase, const std::vector<uint8_t> &bytes,
            OwnerPinIntent *intent, PinLease *lease) {
    if (phase != 1 && phase != 2 && phase != 3 && phase != 4) return false;
    size_t pos = 0;
    uint32_t descriptor_size = 0;
    if (!getid(bytes, &pos, &intent->client_id) ||
        !getid(bytes, &pos, &intent->view_id) ||
        !getid(bytes, &pos, &intent->pin_request_id) ||
        !getid(bytes, &pos, &intent->unpin_request_id) ||
        !getid(bytes, &pos, &intent->holder_id) ||
        !getid(bytes, &pos, &intent->generation_id) ||
        !get32(bytes, &pos, &descriptor_size) || descriptor_size > 8192 ||
        pos > bytes.size() || descriptor_size > bytes.size() - pos ||
        !decode_object_descriptor(bytes.data() + pos, descriptor_size,
                                  &intent->descriptor)) return false;
    pos += descriptor_size;
    if (!decode_peer_identity(bytes, &pos, &intent->worker_identity)) return false;
    if (!intent->valid()) return false;
    if (phase != 1) {
        lease->request_key = {intent->client_id, intent->pin_request_id};
        lease->descriptor = intent->descriptor;
        lease->holder_id = intent->holder_id;
        lease->generation_id = intent->generation_id;
        lease->state = phase == 3 ? PinState::Released : PinState::Active;
        if (!getid(bytes, &pos, &lease->pin_id) ||
            !get64(bytes, &pos, &lease->service_epoch) ||
            !get64(bytes, &pos, &lease->fencing_revision) ||
            !matches(*intent, *lease, lease->state)) return false;
    }
    return pos == bytes.size();
}
} // namespace

bool OwnerPinPeerIdentity::empty() const noexcept {
    return user_sid.empty() && logon_sid.empty() && logon_session_high == 0 &&
           logon_session_low == 0 && session_id == 0 && integrity_rid == 0 &&
           process_id == 0 && process_creation_time == 0 && image_path.empty();
}

bool OwnerPinPeerIdentity::valid() const noexcept {
    if (user_sid.size() < 8 || user_sid.size() > 68 ||
        logon_sid.size() < 8 || logon_sid.size() > 68 ||
        process_id == 0 || process_creation_time == 0 || integrity_rid == 0 ||
        image_path.empty() || image_path.size() > 2048 ||
        image_path.find(L'\0') != std::wstring::npos) return false;
    auto valid_sid = [](const std::vector<uint8_t> &sid) {
        return IsValidSid(const_cast<uint8_t *>(sid.data())) != FALSE &&
               GetLengthSid(const_cast<uint8_t *>(sid.data())) == sid.size();
    };
    if (!valid_sid(user_sid) || !valid_sid(logon_sid)) return false;
    PSID logon = const_cast<uint8_t *>(logon_sid.data());
    const SID_IDENTIFIER_AUTHORITY nt_authority = SECURITY_NT_AUTHORITY;
    const SID_IDENTIFIER_AUTHORITY *authority = GetSidIdentifierAuthority(logon);
    const UCHAR *count = GetSidSubAuthorityCount(logon);
    const DWORD *first = GetSidSubAuthority(logon, 0);
    return authority != nullptr && count != nullptr && *count == 3 &&
           std::memcmp(authority, &nt_authority, sizeof(nt_authority)) == 0 &&
           first != nullptr && *first == SECURITY_LOGON_IDS_RID;
}

bool OwnerPinPeerIdentity::matches(
    const OwnerPinPeerIdentity &other) const noexcept {
    if (empty() || other.empty()) return empty() && other.empty();
    return valid() && other.valid() && user_sid == other.user_sid &&
           logon_sid == other.logon_sid &&
           logon_session_high == other.logon_session_high &&
           logon_session_low == other.logon_session_low &&
           session_id == other.session_id && integrity_rid == other.integrity_rid &&
           process_id == other.process_id &&
           process_creation_time == other.process_creation_time &&
           CompareStringOrdinal(image_path.c_str(), -1,
                                other.image_path.c_str(), -1, TRUE) == CSTR_EQUAL;
}

bool OwnerPinIntent::valid() const {
    return valid_id(client_id) && valid_id(view_id) && valid_id(pin_request_id) &&
           valid_id(unpin_request_id) && valid_id(holder_id) &&
           valid_id(generation_id) && descriptor.valid() &&
           (worker_identity.empty() || worker_identity.valid());
}

OwnerPinJournal::OwnerPinJournal(std::wstring journal_dir, fastfs_runtime_id view_id)
    : root_(std::move(journal_dir)), view_id_(view_id) {}

OwnerPinJournal::OwnerPinJournal(
    std::shared_ptr<const MachineStoreRoot> trusted_root, fastfs_runtime_id view_id)
    : root_(trusted_root ? trusted_root->path : std::wstring()),
      view_id_(view_id), trusted_root_(std::move(trusted_root)) {}

bool OwnerPinJournal::root_ready() const {
    if (!plain_local_root(root_)) return false;
    if (!trusted_root_) return true; // 原有测试入口：不具备生产机器根证明。
    if (!trusted_root_->validated() || root_ != trusted_root_->path ||
        trusted_root_->directory == INVALID_HANDLE_VALUE ||
        trusted_root_->parent == INVALID_HANDLE_VALUE ||
        !valid_id(trusted_root_->domain_id)) return false;
    HANDLE reopened = CreateFileW(root_.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (reopened == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION expected{}, current{};
    const bool ok = GetFileInformationByHandle(trusted_root_->directory, &expected) &&
        GetFileInformationByHandle(reopened, &current) &&
        (expected.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ==
            FILE_ATTRIBUTE_DIRECTORY &&
        (current.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ==
            FILE_ATTRIBUTE_DIRECTORY &&
        expected.dwVolumeSerialNumber == current.dwVolumeSerialNumber &&
        expected.nFileIndexHigh == current.nFileIndexHigh &&
        expected.nFileIndexLow == current.nFileIndexLow;
    CloseHandle(reopened);
    return ok;
}

std::wstring OwnerPinJournal::path() const {
    static const wchar_t hex[] = L"0123456789abcdef";
    std::wstring result = root_ + L"\\";
    for (uint8_t byte : view_id_.bytes) {
        result.push_back(hex[byte >> 4]);
        result.push_back(hex[byte & 15]);
    }
    return result + L".pin-journal-v2";
}

bool OwnerPinJournal::load(OwnerPinRecord *record, std::string *error) const {
    if (!record) {
        error_text(error, "owner journal record output missing");
        return false;
    }
    *record = {};
    if (!valid_id(view_id_) || !root_ready()) {
        record->phase = OwnerPinPhase::Uncertain;
        error_text(error, "owner journal root is not a plain local directory");
        return false;
    }
    const std::wstring exact = path();
    HANDLE file = CreateFileW(exact.c_str(), GENERIC_READ, FILE_SHARE_READ,
                              nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_FILE_NOT_FOUND) return true;
        record->phase = OwnerPinPhase::Uncertain;
        error_text(error, "cannot reopen exact owner journal");
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    LARGE_INTEGER file_size{};
    bool ok = GetFileInformationByHandle(file, &info) &&
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0 &&
        info.nNumberOfLinks == 1 &&
        GetFileSizeEx(file, &file_size) && file_size.QuadPart > 0 &&
        file_size.QuadPart <= static_cast<LONGLONG>(kMaxFile);
    std::vector<uint8_t> data;
    if (ok) {
        data.resize(static_cast<size_t>(file_size.QuadPart));
        DWORD count = 0;
        ok = ReadFile(file, data.data(), static_cast<DWORD>(data.size()),
                      &count, nullptr) && count == data.size();
    }
    CloseHandle(file);
    OwnerPinIntent first;
    PinLease previous;
    size_t pos = 0;
    uint32_t previous_phase = 0;
    while (ok && pos < data.size()) {
        if (data.size() - pos < kHeader) { ok = false; break; }
        size_t cursor = pos;
        uint32_t magic = 0, phase = 0, length = 0;
        if (!get32(data, &cursor, &magic) || !get32(data, &cursor, &phase) ||
            !get32(data, &cursor, &length) || magic != kMagic ||
            !((previous_phase == 0 && phase == 1) ||
              (previous_phase == 1 && phase == 2) ||
              (previous_phase == 2 && (phase == 2 || phase == 3 || phase == 4)) ||
              (previous_phase == 4 && phase == 2)) ||
            !length || length > kMaxRecord ||
            data.size() - pos - kHeader < length) { ok = false; break; }
        std::vector<uint8_t> payload(data.begin() + pos + kHeader,
                                     data.begin() + pos + kHeader + length);
        ObjectDigest checksum;
        ok = compute_object_digest(ObjectDomain::Index,
                                   payload.data(), payload.size(), &checksum) &&
             std::memcmp(data.data() + cursor, checksum.bytes.data(), 32) == 0;
        OwnerPinIntent decoded;
        PinLease lease;
        if (ok) ok = decode(phase, payload, &decoded, &lease) &&
                     same_id(decoded.view_id, view_id_) &&
                     (phase == 1 || same_intent(decoded, first)) &&
                     (phase == 1 || same_id(lease.pin_id, previous.pin_id) ||
                      previous_phase == 1) &&
                     (phase != 2 || previous_phase == 1 ||
                      ((previous_phase == 2 || previous_phase == 4) &&
                       lease.service_epoch != previous.service_epoch &&
                       lease.fencing_revision > previous.fencing_revision)) &&
                     (phase != 4 ||
                      (previous_phase == 2 &&
                       lease.service_epoch == previous.service_epoch &&
                       lease.fencing_revision == previous.fencing_revision)) &&
                     (phase != 3 || (previous_phase == 2 &&
                      (lease.service_epoch == previous.service_epoch &&
                       lease.fencing_revision == previous.fencing_revision)));
        if (ok) {
            if (phase == 1) first = decoded;
            if (phase != 1) previous = lease;
            record->intent = decoded;
            record->proof = lease;
            record->phase = phase == 1 ? OwnerPinPhase::Intent :
                            phase == 2 ? OwnerPinPhase::Proof :
                            phase == 3 ? OwnerPinPhase::Released :
                                         OwnerPinPhase::ReconcilePending;
        }
        pos += kHeader + length;
        previous_phase = phase;
    }
    if (!ok || pos != data.size() || record->phase == OwnerPinPhase::Missing) {
        record->phase = OwnerPinPhase::Uncertain;
        error_text(error, "owner journal is partial, changed or noncanonical; retain pin");
        return false;
    }
    if (error) error->clear();
    return true;
}

bool OwnerPinJournal::append(uint32_t phase, const OwnerPinIntent &intent,
                             const PinLease *lease, bool create, std::string *error) const {
    if (!root_ready() || !valid_id(view_id_) ||
        !same_id(intent.view_id, view_id_)) return false;
    std::vector<uint8_t> payload, record;
    if (!encode(phase, intent, lease, &payload)) return false;
    if (payload.size() > kMaxRecord) return false;
    ObjectDigest checksum;
    if (!compute_object_digest(ObjectDomain::Index,
                               payload.data(), payload.size(), &checksum)) return false;
    u32(&record, kMagic);
    u32(&record, phase);
    u32(&record, static_cast<uint32_t>(payload.size()));
    record.insert(record.end(), checksum.bytes.begin(), checksum.bytes.end());
    record.insert(record.end(), payload.begin(), payload.end());
    const std::wstring exact = path();
    HANDLE file = CreateFileW(exact.c_str(), GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ, nullptr,
                              create ? CREATE_NEW : OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH |
                                  FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        error_text(error, "cannot open exact owner journal for append");
        return false;
    }
    LARGE_INTEGER size{};
    BY_HANDLE_FILE_INFORMATION info{};
    bool ok = GetFileInformationByHandle(file, &info) &&
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0 &&
        info.nNumberOfLinks == 1 &&
        GetFileSizeEx(file, &size) && size.QuadPart >= 0 &&
        size.QuadPart + record.size() <= kMaxFile &&
        (create ? size.QuadPart == 0 : size.QuadPart > 0);
    LARGE_INTEGER end{};
    end.QuadPart = 0;
    DWORD written = 0;
    if (ok) ok = SetFilePointerEx(file, end, nullptr, FILE_END) &&
                 WriteFile(file, record.data(), static_cast<DWORD>(record.size()),
                           &written, nullptr) && written == record.size() &&
                 FlushFileBuffers(file);
    CloseHandle(file);
    if (!ok) error_text(error, "cannot durably append owner journal; retain pin");
    else if (error) error->clear();
    return ok;
}

bool OwnerPinJournal::persist_intent(const OwnerPinIntent &intent,
                                      std::string *error) const {
    if (!intent.valid() || !same_id(intent.view_id, view_id_)) return false;
    OwnerPinRecord current;
    if (!load(&current, error)) return false;
    if (current.phase != OwnerPinPhase::Missing)
        return same_intent(current.intent, intent);
    if (append(1, intent, nullptr, true, error)) return true;
    return load(&current, error) && current.phase != OwnerPinPhase::Missing &&
           same_intent(current.intent, intent);
}

bool OwnerPinJournal::persist_proof(const OwnerPinIntent &intent,
                                     const PinLease &proof, std::string *error) const {
    OwnerPinRecord current;
    if (!load(&current, error) || !same_intent(current.intent, intent) ||
        !matches(intent, proof, PinState::Active)) return false;
    if (current.phase == OwnerPinPhase::Proof)
        return same_id(current.proof.pin_id, proof.pin_id) &&
               current.proof.service_epoch == proof.service_epoch &&
               current.proof.fencing_revision == proof.fencing_revision;
    return current.phase == OwnerPinPhase::Intent &&
           append(2, intent, &proof, false, error);
}

bool OwnerPinJournal::persist_released(const OwnerPinIntent &intent,
                                        const PinLease &released, std::string *error) const {
    OwnerPinRecord current;
    if (!load(&current, error) || !same_intent(current.intent, intent) ||
        !matches(intent, released, PinState::Released)) return false;
    if (current.phase == OwnerPinPhase::Released)
        return same_id(current.proof.pin_id, released.pin_id) &&
               current.proof.service_epoch == released.service_epoch &&
               current.proof.fencing_revision == released.fencing_revision;
    return current.phase == OwnerPinPhase::Proof &&
           same_id(current.proof.pin_id, released.pin_id) &&
           current.proof.service_epoch == released.service_epoch &&
           current.proof.fencing_revision == released.fencing_revision &&
           append(3, intent, &released, false, error);
}

bool OwnerPinJournal::persist_reconcile_pending(
    const OwnerPinIntent &intent, const PinLease &old_proof,
    std::string *error) const {
    OwnerPinRecord current;
    if (!load(&current, error) || !same_intent(current.intent, intent) ||
        !matches(intent, old_proof, PinState::Active)) return false;
    if (current.phase == OwnerPinPhase::ReconcilePending)
        return same_id(current.proof.pin_id, old_proof.pin_id) &&
               current.proof.service_epoch == old_proof.service_epoch &&
               current.proof.fencing_revision == old_proof.fencing_revision;
    return current.phase == OwnerPinPhase::Proof &&
           same_id(current.proof.pin_id, old_proof.pin_id) &&
           current.proof.service_epoch == old_proof.service_epoch &&
           current.proof.fencing_revision == old_proof.fencing_revision &&
           append(4, intent, &old_proof, false, error);
}

bool OwnerPinJournal::persist_reconciled_proof(
    const OwnerPinIntent &intent, const PinLease &old_proof,
    const PinLease &new_proof, std::string *error) const {
    OwnerPinRecord current;
    if (!load(&current, error) ||
        (current.phase != OwnerPinPhase::Proof &&
         current.phase != OwnerPinPhase::ReconcilePending) ||
        !same_intent(current.intent, intent) ||
        !matches(intent, old_proof, PinState::Active) ||
        !matches(intent, new_proof, PinState::Active) ||
        !same_id(old_proof.pin_id, new_proof.pin_id)) return false;
    if (current.phase == OwnerPinPhase::Proof &&
        current.proof.service_epoch == new_proof.service_epoch &&
        current.proof.fencing_revision == new_proof.fencing_revision)
        return true; // 同一 proof 精确重试；不制造新 revision。
    return same_id(current.proof.pin_id, old_proof.pin_id) &&
           current.proof.service_epoch == old_proof.service_epoch &&
           current.proof.fencing_revision == old_proof.fencing_revision &&
           new_proof.service_epoch != old_proof.service_epoch &&
           new_proof.fencing_revision > old_proof.fencing_revision &&
           append(2, intent, &new_proof, false, error);
}

bool query_owner_pin_release_proof(
    std::shared_ptr<const MachineStoreRoot> trusted_root,
    const ReservationIndexAdapter &store_authority,
    const fastfs_runtime_id &view_id,
    const fastfs_runtime_id &client_id,
    const fastfs_runtime_id &generation_id,
    const OwnerPinPeerIdentity &expected_worker_identity,
    OwnerPinReleaseProofState *proof_state,
    OwnerPinRecord *record,
    std::string *error) {
    if (proof_state != nullptr)
        *proof_state = OwnerPinReleaseProofState::Unproven;
    if (record != nullptr) *record = OwnerPinRecord{};
    if (proof_state == nullptr || !trusted_root || !trusted_root->validated() ||
        !valid_id(view_id) || !valid_id(client_id) ||
        !valid_id(generation_id) || !expected_worker_identity.valid()) {
        error_text(error, "owner release proof query has invalid trusted inputs");
        return false;
    }

    OwnerPinJournal journal(std::move(trusted_root), view_id);
    OwnerPinRecord loaded;
    if (!journal.load(&loaded, error)) return false;
    if ((loaded.phase != OwnerPinPhase::Proof &&
         loaded.phase != OwnerPinPhase::Released) ||
        !loaded.intent.valid() ||
        !same_id(loaded.intent.view_id, view_id) ||
        !same_id(loaded.intent.client_id, client_id) ||
        !same_id(loaded.intent.generation_id, generation_id) ||
        !loaded.intent.worker_identity.matches(expected_worker_identity) ||
        !loaded.proof.valid()) {
        error_text(error, "owner journal is absent, uncertain, or mismatched");
        return false;
    }

    PinLease active_proof = loaded.proof;
    active_proof.state = PinState::Active;
    ReservationRequestKey unpin_request;
    unpin_request.client_id = loaded.intent.client_id;
    unpin_request.request_id = loaded.intent.unpin_request_id;
    if (!store_authority.is_durably_released_pin(active_proof,
                                                unpin_request)) {
        error_text(error, "Store ledger does not contain the exact released pin request");
        return false;
    }

    *proof_state = loaded.phase == OwnerPinPhase::Released
        ? OwnerPinReleaseProofState::Released
        : OwnerPinReleaseProofState::StoreReleasedJournalPending;
    if (record != nullptr) *record = std::move(loaded);
    if (error != nullptr) error->clear();
    return true;
}

bool complete_owner_pin_release_journal_from_store_proof(
    std::shared_ptr<const MachineStoreRoot> trusted_root,
    const ReservationIndexAdapter &store_authority,
    const fastfs_runtime_id &view_id,
    const fastfs_runtime_id &client_id,
    const fastfs_runtime_id &generation_id,
    const OwnerPinPeerIdentity &expected_worker_identity,
    OwnerPinReleaseProofState *proof_state,
    OwnerPinRecord *record,
    std::string *error) {
    if (proof_state != nullptr)
        *proof_state = OwnerPinReleaseProofState::Unproven;
    if (record != nullptr) *record = OwnerPinRecord{};
    if (proof_state == nullptr) {
        error_text(error, "owner journal completion state output missing");
        return false;
    }

    OwnerPinReleaseProofState observed = OwnerPinReleaseProofState::Unproven;
    OwnerPinRecord loaded;
    if (!query_owner_pin_release_proof(
            trusted_root, store_authority, view_id, client_id, generation_id,
            expected_worker_identity, &observed, &loaded, error)) {
        return false;
    }
    if (observed == OwnerPinReleaseProofState::Released) {
        *proof_state = observed;
        if (record != nullptr) *record = std::move(loaded);
        if (error != nullptr) error->clear();
        return true;
    }
    if (observed != OwnerPinReleaseProofState::StoreReleasedJournalPending) {
        error_text(error, "Store ledger does not authorize owner journal completion");
        return false;
    }

    PinLease released = loaded.proof;
    released.state = PinState::Released;
    OwnerPinJournal journal(trusted_root, view_id);
    const bool append_succeeded = journal.persist_released(
        loaded.intent, released, error);

    /* append 的失败回执可能覆盖“记录已落盘但调用方未观察到成功”的窗口；
     * 只以重新读取的两份精确 durable state 决定结果，不盲目重复或推断。 */
    OwnerPinReleaseProofState verified = OwnerPinReleaseProofState::Unproven;
    OwnerPinRecord verified_record;
    const bool verified_query = query_owner_pin_release_proof(
        trusted_root, store_authority, view_id, client_id, generation_id,
        expected_worker_identity, &verified, &verified_record, error);
    if (verified_query) {
        *proof_state = verified;
        if (record != nullptr) *record = std::move(verified_record);
        if (verified == OwnerPinReleaseProofState::Released) {
            if (error != nullptr) error->clear();
            return true;
        }
        if (verified == OwnerPinReleaseProofState::StoreReleasedJournalPending &&
            !append_succeeded) {
            if (error != nullptr && error->empty())
                error_text(error, "owner journal Released append did not complete");
            return false;
        }
    }
    if (error != nullptr && error->empty())
        error_text(error, "owner journal completion could not be verified");
    return false;
}

bool release_owner_pin_after_verified_worker_exit(
    std::shared_ptr<const MachineStoreRoot> trusted_root,
    ReservationIndexAdapter &store_authority,
    HANDLE original_worker_process,
    const OwnerPinIntent &expected_intent,
    OwnerPinReleaseProofState *proof_state,
    OwnerPinRecord *record,
    std::string *error) {
    if (proof_state != nullptr)
        *proof_state = OwnerPinReleaseProofState::Unproven;
    if (record != nullptr) *record = OwnerPinRecord{};
    if (proof_state == nullptr || !trusted_root || !trusted_root->validated() ||
        !expected_intent.valid() || !expected_intent.worker_identity.valid() ||
        store_authority.service_epoch() == 0) {
        error_text(error, "verified-exit owner release inputs are invalid");
        return false;
    }

    OwnerPinJournal journal(trusted_root, expected_intent.view_id);
    OwnerPinRecord current;
    if (!journal.load(&current, error) ||
        !same_intent(current.intent, expected_intent) ||
        (current.phase != OwnerPinPhase::Proof &&
         current.phase != OwnerPinPhase::ReconcilePending &&
         current.phase != OwnerPinPhase::Released) ||
        !matches(expected_intent, current.proof,
                 current.phase == OwnerPinPhase::Released
                     ? PinState::Released : PinState::Active)) {
        error_text(error,
            "durable owner journal does not match the exact removal intent");
        return false;
    }

    if (current.phase == OwnerPinPhase::Proof ||
        current.phase == OwnerPinPhase::Released) {
        OwnerPinReleaseProofState observed =
            OwnerPinReleaseProofState::Unproven;
        OwnerPinRecord observed_record;
        std::string proof_error;
        if (query_owner_pin_release_proof(
                trusted_root, store_authority, expected_intent.view_id,
                expected_intent.client_id, expected_intent.generation_id,
                expected_intent.worker_identity, &observed, &observed_record,
                &proof_error)) {
            if (observed == OwnerPinReleaseProofState::Released) {
                *proof_state = observed;
                if (record != nullptr) *record = std::move(observed_record);
                if (error != nullptr) error->clear();
                return true;
            }
            if (observed ==
                OwnerPinReleaseProofState::StoreReleasedJournalPending) {
                return complete_owner_pin_release_journal_from_store_proof(
                    trusted_root, store_authority, expected_intent.view_id,
                    expected_intent.client_id, expected_intent.generation_id,
                    expected_intent.worker_identity, proof_state, record, error);
            }
        }
    }

    /* A durable Store-released proof above can safely finish its journal-only
     * tail. Any operation that can reconcile or UNPIN must still be bound to
     * the exact original process object retained by ServiceOwnedWorker. */
    if (!exact_dead_worker_process_handle(
            original_worker_process, expected_intent.worker_identity)) {
        error_text(error,
            "original Worker process HANDLE is live, mismatched, or unverifiable");
        return false;
    }

    const uint64_t current_service_epoch = store_authority.service_epoch();
    if (current.phase == OwnerPinPhase::Proof &&
        current.proof.service_epoch != current_service_epoch) {
        const PinLease old_proof = current.proof;
        if (!journal.persist_reconcile_pending(
                expected_intent, old_proof, error)) {
            OwnerPinRecord reread;
            if (!journal.load(&reread, error) ||
                reread.phase != OwnerPinPhase::ReconcilePending ||
                !same_intent(reread.intent, expected_intent) ||
                !same_pin_lease(reread.proof, old_proof)) {
                error_text(error,
                    "old-epoch owner pin could not enter durable reconcile-pending");
                return false;
            }
            current = std::move(reread);
        } else {
            current.phase = OwnerPinPhase::ReconcilePending;
        }
    }

    if (current.phase == OwnerPinPhase::ReconcilePending) {
        const PinLease old_proof = current.proof;
        if (old_proof.service_epoch == current_service_epoch) {
            error_text(error,
                "reconcile-pending owner proof already claims the current epoch");
            return false;
        }
        const PinResult reconciled =
            store_authority.reconcile_journaled_pin(old_proof, error);
        if (!reconciled.accepted || reconciled.status != FASTFS_STATUS_OK ||
            !reconciled.lease.valid() ||
            reconciled.lease.state != PinState::Active ||
            reconciled.lease.service_epoch != current_service_epoch ||
            reconciled.lease.fencing_revision <= old_proof.fencing_revision ||
            !same_id(reconciled.lease.pin_id, old_proof.pin_id) ||
            reconciled.lease.request_key != old_proof.request_key ||
            reconciled.lease.descriptor != old_proof.descriptor ||
            !same_id(reconciled.lease.holder_id, old_proof.holder_id) ||
            !same_id(reconciled.lease.generation_id,
                     old_proof.generation_id)) {
            error_text(error,
                "Store did not reconcile the exact durable owner pin into this epoch");
            return false;
        }
        if (!journal.persist_reconciled_proof(
                expected_intent, old_proof, reconciled.lease, error)) {
            OwnerPinRecord reread;
            if (!journal.load(&reread, error) ||
                reread.phase != OwnerPinPhase::Proof ||
                !same_intent(reread.intent, expected_intent) ||
                !same_pin_lease(reread.proof, reconciled.lease)) {
                error_text(error,
                    "reconciled Store pin proof was not durably recorded");
                return false;
            }
            current = std::move(reread);
        } else {
            current.phase = OwnerPinPhase::Proof;
            current.proof = reconciled.lease;
        }
    }

    if (current.phase != OwnerPinPhase::Proof ||
        current.proof.service_epoch != current_service_epoch ||
        current.proof.state != PinState::Active ||
        !store_authority.is_active_pin(current.proof)) {
        error_text(error,
            "current-epoch exact active Store pin proof is unavailable");
        return false;
    }

    ReservationRequestKey unpin_request;
    unpin_request.client_id = expected_intent.client_id;
    unpin_request.request_id = expected_intent.unpin_request_id;
    if (!store_authority.unpin(current.proof, unpin_request, error))
        return false;

    PinLease released = current.proof;
    released.state = PinState::Released;
    if (!journal.persist_released(expected_intent, released, error)) {
        /* UNPIN may be durable even when its reply or journal append was lost. */
        OwnerPinReleaseProofState recovered =
            OwnerPinReleaseProofState::Unproven;
        OwnerPinRecord recovered_record;
        if (complete_owner_pin_release_journal_from_store_proof(
                trusted_root, store_authority, expected_intent.view_id,
                expected_intent.client_id, expected_intent.generation_id,
                expected_intent.worker_identity, &recovered,
                &recovered_record, error) &&
            recovered == OwnerPinReleaseProofState::Released) {
            *proof_state = recovered;
            if (record != nullptr) *record = std::move(recovered_record);
            if (error != nullptr) error->clear();
            return true;
        }
        return false;
    }

    return complete_owner_pin_release_journal_from_store_proof(
        trusted_root, store_authority, expected_intent.view_id,
        expected_intent.client_id, expected_intent.generation_id,
        expected_intent.worker_identity, proof_state, record, error);
}

} // namespace fastfs::shared_content_store
