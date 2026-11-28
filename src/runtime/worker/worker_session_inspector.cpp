#include "worker_session_inspector.h"

#include "runtime/view_generation/snapshot_codec.h"

#include <windows.h>
#include <sddl.h>

#include <algorithm>
#include <cctype>
#include <cwchar>
#include <cstring>
#include <limits>
#include <map>
#include <vector>

namespace fastfs::worker {
namespace {

void set_result(fastfs_status_t status,
                const char *message,
                fastfs_status_t *out_status,
                std::string *error)
{
    if (out_status != nullptr) *out_status = status;
    if (error != nullptr) *error = message == nullptr ? std::string() : message;
}

bool directory_is_safe(const std::wstring &path)
{
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }
    HANDLE directory = CreateFileW(
        path.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (directory == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    const bool valid = GetFileInformationByHandle(directory, &info) != FALSE &&
                       (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                       (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    CloseHandle(directory);
    return valid;
}

bool read_file_bounded(const std::wstring &path, std::string *out)
{
    if (out == nullptr) return false;
    out->clear();
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return false;
    }
    HANDLE file = CreateFileW(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    constexpr LONGLONG k_max_json_bytes = 128 * 1024;
    if (GetFileSizeEx(file, &size) == FALSE || size.QuadPart < 2 ||
        size.QuadPart > k_max_json_bytes) {
        CloseHandle(file);
        return false;
    }
    try {
        out->assign(static_cast<size_t>(size.QuadPart), '\0');
    } catch (...) {
        CloseHandle(file);
        return false;
    }
    size_t offset = 0;
    while (offset < out->size()) {
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(out->size() - offset, MAXDWORD));
        DWORD received = 0;
        if (ReadFile(file, out->data() + offset, requested, &received, nullptr) == FALSE ||
            received == 0) {
            CloseHandle(file);
            out->clear();
            return false;
        }
        offset += received;
    }
    CloseHandle(file);
    return true;
}

void skip_space(const std::string &text, size_t *position)
{
    while (position != nullptr && *position < text.size() &&
           std::isspace(static_cast<unsigned char>(text[*position])) != 0) {
        ++*position;
    }
}

int hex_digit(char value)
{
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}

bool append_utf8(uint32_t code_point, std::string *out)
{
    if (out == nullptr || code_point > 0x10ffff ||
        (code_point >= 0xd800 && code_point <= 0xdfff)) return false;
    if (code_point <= 0x7f) {
        out->push_back(static_cast<char>(code_point));
    } else if (code_point <= 0x7ff) {
        out->push_back(static_cast<char>(0xc0 | (code_point >> 6)));
        out->push_back(static_cast<char>(0x80 | (code_point & 0x3f)));
    } else if (code_point <= 0xffff) {
        out->push_back(static_cast<char>(0xe0 | (code_point >> 12)));
        out->push_back(static_cast<char>(0x80 | ((code_point >> 6) & 0x3f)));
        out->push_back(static_cast<char>(0x80 | (code_point & 0x3f)));
    } else {
        out->push_back(static_cast<char>(0xf0 | (code_point >> 18)));
        out->push_back(static_cast<char>(0x80 | ((code_point >> 12) & 0x3f)));
        out->push_back(static_cast<char>(0x80 | ((code_point >> 6) & 0x3f)));
        out->push_back(static_cast<char>(0x80 | (code_point & 0x3f)));
    }
    return true;
}

bool parse_json_string(const std::string &text,
                       size_t *position,
                       std::string *out)
{
    if (position == nullptr || out == nullptr || *position >= text.size() ||
        text[*position] != '"') return false;
    ++*position;
    out->clear();
    while (*position < text.size()) {
        const unsigned char value = static_cast<unsigned char>(text[*position]);
        ++*position;
        if (value == '"') return true;
        if (value < 0x20) return false;
        if (value != '\\') {
            out->push_back(static_cast<char>(value));
            continue;
        }
        if (*position >= text.size()) return false;
        const char escaped = text[(*position)++];
        switch (escaped) {
        case '"': out->push_back('"'); break;
        case '\\': out->push_back('\\'); break;
        case '/': out->push_back('/'); break;
        case 'b': out->push_back('\b'); break;
        case 'f': out->push_back('\f'); break;
        case 'n': out->push_back('\n'); break;
        case 'r': out->push_back('\r'); break;
        case 't': out->push_back('\t'); break;
        case 'u': {
            if (*position + 4 > text.size()) return false;
            uint32_t code_point = 0;
            for (size_t index = 0; index != 4; ++index) {
                const int digit = hex_digit(text[*position + index]);
                if (digit < 0) return false;
                code_point = (code_point << 4) | static_cast<uint32_t>(digit);
            }
            *position += 4;
            if (!append_utf8(code_point, out)) return false;
            break;
        }
        default: return false;
        }
    }
    return false;
}

struct JsonValue final {
    bool is_string = false;
    std::string string_value;
    uint64_t number_value = 0;
};

bool parse_json_number(const std::string &text,
                       size_t *position,
                       uint64_t *out)
{
    if (position == nullptr || out == nullptr || *position >= text.size() ||
        text[*position] < '0' || text[*position] > '9') return false;
    uint64_t value = 0;
    while (*position < text.size() &&
           text[*position] >= '0' && text[*position] <= '9') {
        const uint64_t digit = static_cast<uint64_t>(text[*position] - '0');
        if (value > (std::numeric_limits<uint64_t>::max() - digit) / 10) {
            return false;
        }
        value = value * 10 + digit;
        ++*position;
    }
    *out = value;
    return true;
}

bool parse_json_object(const std::string &text,
                       std::map<std::string, JsonValue> *out)
{
    if (out == nullptr) return false;
    out->clear();
    size_t position = 0;
    skip_space(text, &position);
    if (position >= text.size() || text[position++] != '{') return false;
    skip_space(text, &position);
    if (position < text.size() && text[position] == '}') {
        ++position;
        skip_space(text, &position);
        return position == text.size();
    }
    for (size_t count = 0; count != 64; ++count) {
        std::string key;
        if (!parse_json_string(text, &position, &key)) return false;
        skip_space(text, &position);
        if (position >= text.size() || text[position++] != ':') return false;
        skip_space(text, &position);
        JsonValue value;
        if (position < text.size() && text[position] == '"') {
            value.is_string = true;
            if (!parse_json_string(text, &position, &value.string_value)) {
                return false;
            }
        } else if (!parse_json_number(text, &position, &value.number_value)) {
            return false;
        }
        if (!out->emplace(std::move(key), std::move(value)).second) {
            return false;
        }
        skip_space(text, &position);
        if (position >= text.size()) return false;
        if (text[position] == '}') {
            ++position;
            skip_space(text, &position);
            return position == text.size();
        }
        if (text[position++] != ',') return false;
        skip_space(text, &position);
    }
    return false;
}

const JsonValue *json_value(const std::map<std::string, JsonValue> &object,
                            const char *key,
                            bool string_value)
{
    if (key == nullptr) return nullptr;
    const auto iterator = object.find(key);
    if (iterator == object.end() || iterator->second.is_string != string_value) {
        return nullptr;
    }
    return &iterator->second;
}

bool required_string(const std::map<std::string, JsonValue> &object,
                     const char *key,
                     std::string *out)
{
    const JsonValue *value = json_value(object, key, true);
    if (value == nullptr || out == nullptr || value->string_value.empty()) {
        return false;
    }
    *out = value->string_value;
    return true;
}

bool string_field(const std::map<std::string, JsonValue> &object,
                  const char *key,
                  std::string *out)
{
    const JsonValue *value = json_value(object, key, true);
    if (value == nullptr || out == nullptr) return false;
    *out = value->string_value;
    return true;
}

bool required_number(const std::map<std::string, JsonValue> &object,
                     const char *key,
                     uint64_t *out)
{
    const JsonValue *value = json_value(object, key, false);
    if (value == nullptr || out == nullptr) return false;
    *out = value->number_value;
    return true;
}

bool parse_id(const std::string &text, fastfs_runtime_id *out)
{
    if (out == nullptr || text.size() != sizeof(out->bytes) * 2) return false;
    fastfs_runtime_id_init(out);
    for (size_t index = 0; index != sizeof(out->bytes); ++index) {
        const int high = hex_digit(text[index * 2]);
        const int low = hex_digit(text[index * 2 + 1]);
        if (high < 0 || low < 0) return false;
        out->bytes[index] = static_cast<uint8_t>((high << 4) | low);
    }
    return fastfs_runtime_id_is_valid(out) &&
           !fastfs_runtime_id_is_zero(out);
}

bool parse_sha256_digest(const std::string &text, fastfs_object_digest *out)
{
    if (out == nullptr || text.size() != 64) return false;
    std::memset(out, 0, sizeof(*out));
    out->struct_size = (uint32_t)sizeof(*out);
    out->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    out->algorithm = FASTFS_DIGEST_SHA256;
    out->length = 32;
    for (size_t index = 0; index != 32; ++index) {
        const int high = hex_digit(text[index * 2]);
        const int low = hex_digit(text[index * 2 + 1]);
        if (high < 0 || low < 0) return false;
        out->bytes[index] = static_cast<uint8_t>((high << 4) | low);
    }
    return fastfs_worker_sha256_digest_is_valid(out);
}

std::string runtime_id_hex(const fastfs_runtime_id &value)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(sizeof(value.bytes) * 2);
    for (const uint8_t byte : value.bytes) {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 0x0f]);
    }
    return result;
}

bool descriptor_reference_from_snapshot(
    const fastfs::view_generation::SnapshotDescriptor &descriptor,
    fastfs_worker_descriptor_ref *out)
{
    if (out == nullptr) return false;
    fastfs_worker_descriptor_ref_init(out);
    out->descriptor_schema_version = descriptor.schema_version;
    out->provenance_schema_version = descriptor.provenance.schema_version;
    out->source_generation = descriptor.provenance.source_generation;
    out->view_id = descriptor.view_id;
    out->generation_id = descriptor.generation_id;
    out->snapshot_id = descriptor.snapshot_id;
    const auto copy_digest = [](const std::array<uint8_t, 32> &source,
                                fastfs_object_digest *target) {
        target->algorithm = FASTFS_DIGEST_SHA256;
        target->length = 32;
        std::memcpy(target->bytes, source.data(), source.size());
    };
    copy_digest(descriptor.provenance.source_digest, &out->source_digest);
    copy_digest(descriptor.provenance.backend_digest, &out->backend_digest);
    copy_digest(descriptor.provenance.layer_digest, &out->layer_digest);
    copy_digest(descriptor.provenance.policy_digest, &out->policy_digest);
    copy_digest(descriptor.manifest_digest, &out->manifest_digest);
    copy_digest(descriptor.artifact_digest, &out->artifact_digest);
    out->entry_count = descriptor.entry_count;
    out->payload_size = descriptor.payload_size;
    return fastfs_worker_descriptor_ref_is_valid(out);
}

bool utf8_to_wide(const std::string &value, std::wstring *out)
{
    if (out == nullptr || value.empty() ||
        value.size() > static_cast<size_t>(INT_MAX)) return false;
    const int input_size = static_cast<int>(value.size());
    const int required = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), input_size, nullptr, 0);
    if (required <= 0) return false;
    std::wstring converted(static_cast<size_t>(required), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                            value.data(), input_size, converted.data(),
                            required) != required) return false;
    *out = std::move(converted);
    return true;
}

bool wide_to_utf8(const std::wstring &value, std::string *out)
{
    if (out == nullptr || value.empty() ||
        value.size() > static_cast<size_t>(INT_MAX)) return false;
    const int input_size = static_cast<int>(value.size());
    const int required = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), input_size,
        nullptr, 0, nullptr, nullptr);
    if (required <= 0) return false;
    std::string converted(static_cast<size_t>(required), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                            value.data(), input_size, converted.data(),
                            required, nullptr, nullptr) != required) return false;
    *out = std::move(converted);
    return true;
}

uint32_t parse_state(const std::string &value)
{
    if (value == "starting") return FASTFS_WORKER_STATE_STARTING;
    if (value == "plan_accepted") return FASTFS_WORKER_STATE_PLAN_ACCEPTED;
    if (value == "registering") return FASTFS_WORKER_STATE_REGISTERING;
    if (value == "registered") return FASTFS_WORKER_STATE_REGISTERED;
    if (value == "ready") return FASTFS_WORKER_STATE_READY;
    if (value == "draining") return FASTFS_WORKER_STATE_DRAINING;
    if (value == "stopped") return FASTFS_WORKER_STATE_STOPPED;
    if (value == "failed") return FASTFS_WORKER_STATE_FAILED;
    return 0;
}

bool number_to_dword(uint64_t value, DWORD *out)
{
    if (out == nullptr || value > MAXDWORD) return false;
    *out = static_cast<DWORD>(value);
    return true;
}

bool parse_snapshot(const std::string &json,
                    const fastfs_mount_id &expected_mount_id,
                    WorkerSessionSnapshot *out)
{
    std::map<std::string, JsonValue> object;
    if (out == nullptr || !fastfs_runtime_id_is_valid(&expected_mount_id) ||
        fastfs_runtime_id_is_zero(&expected_mount_id) ||
        !parse_json_object(json, &object)) return false;
    WorkerSessionSnapshot snapshot;
    uint64_t number = 0;
    std::string text;
    if (!required_number(object, "schema_version", &number) ||
        number != 1) return false;
    snapshot.schema_version = static_cast<uint32_t>(number);
    if (!required_number(object, "layout_version", &number) || number != 1) {
        return false;
    }
    snapshot.layout_version = static_cast<uint32_t>(number);
    if (!required_string(object, "mount_id", &text) ||
        !parse_id(text, &snapshot.mount_id) ||
        !fastfs_runtime_id_equal(&snapshot.mount_id, &expected_mount_id) ||
        !required_string(object, "worker_id", &text) ||
        !parse_id(text, &snapshot.worker_id) ||
        fastfs_runtime_id_equal(&snapshot.mount_id, &snapshot.worker_id)) {
        return false;
    }
    if (!required_number(object, "process_id", &number) ||
        !number_to_dword(number, &snapshot.process_id) ||
        snapshot.process_id == 0 ||
        !required_number(object, "process_creation_time",
                        &snapshot.process_creation_time) ||
        snapshot.process_creation_time == 0 ||
        !required_string(object, "user_sid", &snapshot.user_sid) ||
        snapshot.user_sid.rfind("S-", 0) != 0 ||
        !required_number(object, "session_id", &number) ||
        !number_to_dword(number, &snapshot.session_id) ||
        !required_string(object, "executable_path", &text) ||
        !utf8_to_wide(text, &snapshot.executable_path) ||
        !required_number(object, "executable_volume_serial", &number) ||
        !number_to_dword(number, &snapshot.executable_volume_serial) ||
        !required_string(object, "executable_file_id", &text) ||
        text.size() != 16) {
        return false;
    }
    uint64_t file_id = 0;
    for (const char digit : text) {
        const int value = hex_digit(digit);
        if (value < 0 || file_id > (std::numeric_limits<uint64_t>::max() -
                                    static_cast<uint64_t>(value)) / 16) {
            return false;
        }
        file_id = file_id * 16 + static_cast<uint64_t>(value);
    }
    snapshot.executable_file_id = file_id;
    if (snapshot.executable_file_id == 0 ||
        !required_string(object, "control_pipe", &text) ||
        !utf8_to_wide(text, &snapshot.control_pipe) ||
        snapshot.control_pipe.empty() ||
        !required_number(object, "protocol_version", &number) ||
        number != FASTFS_RUNTIME_SCHEMA_VERSION ||
        !required_string(object, "state", &text) ||
        (snapshot.state = parse_state(text)) == 0 ||
        !required_number(object, "phase", &number) ||
        number > UINT32_MAX ||
        !fastfs_worker_phase_is_valid(static_cast<uint32_t>(number))) {
        return false;
    }
    snapshot.protocol_version = FASTFS_RUNTIME_SCHEMA_VERSION;
    snapshot.phase = static_cast<uint32_t>(number);
    if (!required_number(object, "status", &number) ||
        number > FASTFS_STATUS_PROTOCOL) {
        return false;
    }
    snapshot.status = static_cast<fastfs_status_t>(number);
    if (!required_number(object, "registration_valid", &number) || number > 1) {
        return false;
    }
    snapshot.registration_valid = number != 0;
    if (!required_number(object, "service_epoch", &snapshot.service_epoch) ||
        (snapshot.registration_valid && snapshot.service_epoch == 0) ||
        (!snapshot.registration_valid && snapshot.service_epoch != 0) ||
        !required_number(object, "view_id_valid", &number) || number > 1) {
        return false;
    }
    snapshot.view_id_valid = number != 0;
    if (snapshot.view_id_valid) {
        if (!required_string(object, "view_id", &text) ||
            !parse_id(text, &snapshot.view_id)) {
            return false;
        }
    } else {
        fastfs_runtime_id_init(&snapshot.view_id);
    }
    if (!required_number(object, "generation_id_valid", &number) || number > 1) {
        return false;
    }
    snapshot.generation_id_valid = number != 0;
    if (snapshot.generation_id_valid) {
        if (!required_string(object, "generation_id", &text) ||
            !parse_id(text, &snapshot.generation_id)) {
            return false;
        }
    } else {
        fastfs_runtime_id_init(&snapshot.generation_id);
    }
    if (!required_number(object, "descriptor_valid", &number) || number > 1) {
        return false;
    }
    const bool descriptor_valid = number != 0;
    if (descriptor_valid) {
        fastfs_worker_descriptor_ref_init(&snapshot.descriptor);
        if (!required_number(object, "descriptor_schema_version", &number) ||
            number > UINT32_MAX ||
            (snapshot.descriptor.descriptor_schema_version =
                 static_cast<uint32_t>(number)) !=
                FASTFS_WORKER_DESCRIPTOR_SCHEMA_VERSION ||
            !required_number(object, "provenance_schema_version", &number) ||
            number > UINT32_MAX ||
            (snapshot.descriptor.provenance_schema_version =
                 static_cast<uint32_t>(number)) !=
                FASTFS_WORKER_PROVENANCE_SCHEMA_VERSION ||
            !required_number(object, "source_generation",
                             &snapshot.descriptor.source_generation) ||
            !required_string(object, "descriptor_view_id", &text) ||
            !parse_id(text, &snapshot.descriptor.view_id) ||
            !required_string(object, "descriptor_generation_id", &text) ||
            !parse_id(text, &snapshot.descriptor.generation_id) ||
            !required_string(object, "snapshot_id", &text) ||
            !parse_id(text, &snapshot.descriptor.snapshot_id) ||
            !required_string(object, "source_digest", &text) ||
            !parse_sha256_digest(text, &snapshot.descriptor.source_digest) ||
            !required_string(object, "backend_digest", &text) ||
            !parse_sha256_digest(text, &snapshot.descriptor.backend_digest) ||
            !required_string(object, "layer_digest", &text) ||
            !parse_sha256_digest(text, &snapshot.descriptor.layer_digest) ||
            !required_string(object, "policy_digest", &text) ||
            !parse_sha256_digest(text, &snapshot.descriptor.policy_digest) ||
            !required_string(object, "manifest_digest", &text) ||
            !parse_sha256_digest(text, &snapshot.descriptor.manifest_digest) ||
            !required_string(object, "artifact_digest", &text) ||
            !parse_sha256_digest(text, &snapshot.descriptor.artifact_digest) ||
            !required_number(object, "entry_count",
                             &snapshot.descriptor.entry_count) ||
            !required_number(object, "payload_size",
                             &snapshot.descriptor.payload_size)) {
            return false;
        }
    } else {
        if (!required_number(object, "descriptor_schema_version", &number) ||
            number != 0 ||
            !required_number(object, "provenance_schema_version", &number) ||
            number != 0 ||
            !required_number(object, "source_generation", &number) ||
            number != 0 ||
            !string_field(object, "descriptor_view_id", &text) || !text.empty() ||
            !string_field(object, "descriptor_generation_id", &text) ||
            !text.empty() ||
            !string_field(object, "snapshot_id", &text) || !text.empty() ||
            !string_field(object, "source_digest", &text) || !text.empty() ||
            !string_field(object, "backend_digest", &text) || !text.empty() ||
            !string_field(object, "layer_digest", &text) || !text.empty() ||
            !string_field(object, "policy_digest", &text) || !text.empty() ||
            !string_field(object, "manifest_digest", &text) || !text.empty() ||
            !string_field(object, "artifact_digest", &text) || !text.empty() ||
            !required_number(object, "entry_count", &number) || number != 0 ||
            !required_number(object, "payload_size", &number) || number != 0) {
            return false;
        }
    }
    *out = std::move(snapshot);
    return out->is_valid();
}

struct ProcessIdentity final {
    std::string user_sid;
    DWORD session_id = static_cast<DWORD>(-1);
    std::wstring executable_path;
    DWORD executable_volume_serial = 0;
    uint64_t executable_file_id = 0;
};

bool query_process_identity(HANDLE process, ProcessIdentity *out)
{
    if (process == nullptr || process == INVALID_HANDLE_VALUE || out == nullptr) {
        return false;
    }
    *out = ProcessIdentity{};
    HANDLE token = nullptr;
    if (OpenProcessToken(process, TOKEN_QUERY, &token) == FALSE) return false;
    DWORD required = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &required);
    if (required == 0) {
        CloseHandle(token);
        return false;
    }
    std::vector<uint8_t> buffer(required, 0);
    if (GetTokenInformation(token, TokenUser, buffer.data(), required,
                            &required) == FALSE) {
        CloseHandle(token);
        return false;
    }
    const auto *user = reinterpret_cast<const TOKEN_USER *>(buffer.data());
    LPWSTR sid_text = nullptr;
    const bool sid_ok = IsValidSid(user->User.Sid) != FALSE &&
        ConvertSidToStringSidW(user->User.Sid, &sid_text) != FALSE &&
        sid_text != nullptr;
    std::string sid;
    const bool sid_utf8_ok = sid_ok && wide_to_utf8(std::wstring(sid_text), &sid);
    if (sid_text != nullptr) LocalFree(sid_text);
    DWORD returned = 0;
    const bool session_ok = GetTokenInformation(
        token, TokenSessionId, &out->session_id,
        sizeof(out->session_id), &returned) != FALSE &&
        returned == sizeof(out->session_id);
    CloseHandle(token);
    if (!sid_utf8_ok || !session_ok) return false;
    out->user_sid = std::move(sid);

    wchar_t executable[32768] = {};
    DWORD length = static_cast<DWORD>(sizeof(executable) / sizeof(executable[0]));
    if (QueryFullProcessImageNameW(process, 0, executable, &length) == FALSE ||
        length == 0 || length >= sizeof(executable) / sizeof(executable[0])) {
        return false;
    }
    out->executable_path.assign(executable, length);
    HANDLE file = CreateFileW(
        out->executable_path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    const bool file_ok = GetFileInformationByHandle(file, &info) != FALSE &&
                         (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    CloseHandle(file);
    if (!file_ok) return false;
    out->executable_volume_serial = info.dwVolumeSerialNumber;
    out->executable_file_id =
        (static_cast<uint64_t>(info.nFileIndexHigh) << 32) |
        static_cast<uint64_t>(info.nFileIndexLow);
    return out->executable_file_id != 0;
}

bool process_creation_time(HANDLE process, uint64_t *out)
{
    if (process == nullptr || process == INVALID_HANDLE_VALUE || out == nullptr) {
        return false;
    }
    FILETIME creation{};
    FILETIME exit_time{};
    FILETIME kernel_time{};
    FILETIME user_time{};
    if (GetProcessTimes(process, &creation, &exit_time, &kernel_time,
                        &user_time) == FALSE) return false;
    ULARGE_INTEGER value{};
    value.LowPart = creation.dwLowDateTime;
    value.HighPart = creation.dwHighDateTime;
    *out = value.QuadPart;
    return *out != 0;
}

bool same_path(const std::wstring &left, const std::wstring &right)
{
    std::wstring a = left;
    std::wstring b = right;
    for (wchar_t &value : a) if (value == L'/') value = L'\\';
    for (wchar_t &value : b) if (value == L'/') value = L'\\';
    if (a.rfind(L"\\\\?\\", 0) == 0) a.erase(0, 4);
    if (b.rfind(L"\\\\?\\", 0) == 0) b.erase(0, 4);
    return _wcsicmp(a.c_str(), b.c_str()) == 0;
}

bool identity_matches(const WorkerSessionSnapshot &snapshot,
                      const ProcessIdentity &identity,
                      uint64_t creation_time)
{
    return snapshot.process_creation_time == creation_time &&
           snapshot.user_sid == identity.user_sid &&
           snapshot.session_id == identity.session_id &&
           same_path(snapshot.executable_path, identity.executable_path) &&
           snapshot.executable_volume_serial == identity.executable_volume_serial &&
           snapshot.executable_file_id == identity.executable_file_id;
}

} // namespace

bool WorkerSessionSnapshot::is_valid() const noexcept
{
    return schema_version == 1 && layout_version == 1 &&
           fastfs_runtime_id_is_valid(&mount_id) &&
           !fastfs_runtime_id_is_zero(&mount_id) &&
           fastfs_runtime_id_is_valid(&worker_id) &&
           !fastfs_runtime_id_is_zero(&worker_id) &&
           !fastfs_runtime_id_equal(&mount_id, &worker_id) &&
           process_id != 0 && process_creation_time != 0 &&
           user_sid.rfind("S-", 0) == 0 && session_id != static_cast<DWORD>(-1) &&
           !executable_path.empty() && executable_file_id != 0 &&
           !control_pipe.empty() && protocol_version == FASTFS_RUNTIME_SCHEMA_VERSION &&
           fastfs_worker_state_is_valid(state) &&
           fastfs_worker_phase_is_valid(phase) && status <= FASTFS_STATUS_PROTOCOL &&
           (!registration_valid ? service_epoch == 0 : service_epoch != 0) &&
           view_id_valid == generation_id_valid &&
           (!view_id_valid ||
             (fastfs_runtime_id_is_valid(&view_id) &&
              !fastfs_runtime_id_is_zero(&view_id) &&
              fastfs_runtime_id_is_valid(&generation_id) &&
              !fastfs_runtime_id_is_zero(&generation_id) &&
              fastfs_worker_descriptor_ref_is_valid(&descriptor) &&
              fastfs_runtime_id_equal(&descriptor.view_id, &view_id) &&
              fastfs_runtime_id_equal(&descriptor.generation_id,
                                      &generation_id))) &&
           (view_id_valid ||
             (fastfs_runtime_id_is_zero(&view_id) &&
              fastfs_runtime_id_is_zero(&generation_id) &&
              fastfs_worker_descriptor_ref_is_zero(&descriptor)));
}

bool read_worker_session_state(const WorkerSessionPaths &paths,
                               const fastfs_mount_id &expected_mount_id,
                               WorkerSessionSnapshot *out,
                               fastfs_status_t *status,
                               std::string *error)
{
    if (out == nullptr || !paths.is_valid() ||
        !fastfs_runtime_id_is_valid(&expected_mount_id) ||
        fastfs_runtime_id_is_zero(&expected_mount_id)) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "worker session read arguments are invalid", status, error);
        return false;
    }
    if (!directory_is_safe(paths.runtime_root) ||
        !directory_is_safe(paths.sessions_root) ||
        !directory_is_safe(paths.session_root)) {
        set_result(FASTFS_STATUS_ACCESS_DENIED,
                   "worker session directory identity rejected", status, error);
        return false;
    }
    std::string json;
    if (!read_file_bounded(paths.worker_state_path, &json)) {
        set_result(FASTFS_STATUS_IO,
                   "worker.json cannot be read safely", status, error);
        return false;
    }
    if (!parse_snapshot(json, expected_mount_id, out)) {
        set_result(FASTFS_STATUS_PROTOCOL,
                   "worker.json schema or identity facts are invalid", status, error);
        return false;
    }
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

bool verify_worker_descriptor_reference(const WorkerSessionPaths &paths,
                                        const WorkerSessionSnapshot &snapshot,
                                        fastfs_status_t *status,
                                        std::string *error)
{
    if (!paths.is_valid() || !snapshot.is_valid() ||
        !snapshot.view_id_valid || !snapshot.generation_id_valid) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "worker descriptor reference arguments are invalid",
                   status, error);
        return false;
    }
    const std::wstring view_root = paths.session_root + L"\\view";
    const std::wstring views_root = view_root + L"\\views";
    const std::string view_hex = runtime_id_hex(snapshot.view_id);
    const std::string generation_hex = runtime_id_hex(snapshot.generation_id);
    const std::wstring view_directory = views_root + L"\\" +
        std::wstring(view_hex.begin(), view_hex.end());
    const std::wstring generations = view_directory + L"\\generations";
    if (!directory_is_safe(view_root) || !directory_is_safe(views_root) ||
        !directory_is_safe(view_directory) || !directory_is_safe(generations)) {
        set_result(FASTFS_STATUS_ACCESS_DENIED,
                   "worker descriptor store directory is unsafe", status, error);
        return false;
    }
    const std::wstring artifact_path = generations + L"\\" +
        std::wstring(generation_hex.begin(), generation_hex.end()) + L".vgs";
    fastfs::view_generation::Artifact artifact;
    if (!fastfs::view_generation::open_verified_artifact(
            artifact_path, &artifact, error)) {
        set_result(FASTFS_STATUS_ACCESS_DENIED,
                   "worker descriptor artifact cannot be verified", status, error);
        return false;
    }
    fastfs_worker_descriptor_ref artifact_reference{};
    const bool matches =
        descriptor_reference_from_snapshot(artifact.descriptor,
                                           &artifact_reference) &&
        fastfs_worker_descriptor_ref_equal(&artifact_reference,
                                           &snapshot.descriptor);
    if (!matches) {
        set_result(FASTFS_STATUS_ACCESS_DENIED,
                   "worker descriptor reference mismatches artifact", status,
                   error);
        return false;
    }
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

bool inspect_worker_session(const WorkerSessionPaths &paths,
                            const fastfs_mount_id &expected_mount_id,
                            const std::string &expected_user_sid,
                            DWORD expected_session_id,
                            WorkerSessionInspection *out,
                            fastfs_status_t *status,
                            std::string *error)
{
    if (out == nullptr) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "worker session inspection output is null", status, error);
        return false;
    }
    *out = WorkerSessionInspection{};
    WorkerSessionSnapshot snapshot;
    if (!read_worker_session_state(paths, expected_mount_id, &snapshot,
                                   status, error)) {
        out->disposition = WorkerSessionDisposition::Untrusted;
        return false;
    }
    out->snapshot = snapshot;
    if ((!expected_user_sid.empty() && snapshot.user_sid != expected_user_sid) ||
        (expected_session_id != static_cast<DWORD>(-1) &&
         snapshot.session_id != expected_session_id)) {
        out->disposition = WorkerSessionDisposition::Orphaned;
        set_result(FASTFS_STATUS_OK,
                   "worker session belongs to another user/session",
                   status, error);
        return true;
    }

    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                                 FALSE, snapshot.process_id);
    if (process == nullptr) {
        const DWORD detail = GetLastError();
        if (detail == ERROR_INVALID_PARAMETER || detail == ERROR_NOT_FOUND) {
            /* 合法 STOPPED 快照本来就表示 Worker 已完成退出；进程句柄
             * 消失不应把一次优雅卸载降格为 Dead/FAILED。READY/FAILED 等
             * 非停止快照仍按原有保守 Dead 事实处理。 */
            out->disposition =
                snapshot.state == FASTFS_WORKER_STATE_STOPPED &&
                snapshot.status == FASTFS_STATUS_OK
                    ? WorkerSessionDisposition::Terminal
                    : WorkerSessionDisposition::Dead;
            set_result(FASTFS_STATUS_OK,
                       out->disposition == WorkerSessionDisposition::Terminal
                           ? "worker stopped cleanly"
                           : "worker process is gone",
                       status,
                       error);
            return true;
        }
        out->disposition = WorkerSessionDisposition::Untrusted;
        set_result(FASTFS_STATUS_ACCESS_DENIED,
                   "worker process cannot be inspected", status, error);
        return false;
    }
    DWORD exit_code = STILL_ACTIVE;
    const bool exit_ok = GetExitCodeProcess(process, &exit_code) != FALSE;
    if (!exit_ok) {
        CloseHandle(process);
        out->disposition = WorkerSessionDisposition::Untrusted;
        set_result(FASTFS_STATUS_ACCESS_DENIED,
                   "worker process exit state cannot be inspected", status, error);
        return false;
    }
    if (exit_code != STILL_ACTIVE) {
        CloseHandle(process);
        out->disposition =
            snapshot.state == FASTFS_WORKER_STATE_STOPPED &&
            snapshot.status == FASTFS_STATUS_OK
                ? WorkerSessionDisposition::Terminal
                : WorkerSessionDisposition::Dead;
        set_result(FASTFS_STATUS_OK,
                   out->disposition == WorkerSessionDisposition::Terminal
                       ? "worker stopped cleanly"
                       : "worker process has exited",
                   status,
                   error);
        return true;
    }
    ProcessIdentity identity;
    uint64_t creation_time = 0;
    const bool identity_ok = process_creation_time(process, &creation_time) &&
                             query_process_identity(process, &identity);
    CloseHandle(process);
    if (!identity_ok || !identity_matches(snapshot, identity, creation_time)) {
        out->disposition = WorkerSessionDisposition::Orphaned;
        set_result(FASTFS_STATUS_OK,
                   "worker process identity does not match worker.json",
                   status, error);
        return true;
    }
    out->process_identity_match = true;
    out->disposition = snapshot.state == FASTFS_WORKER_STATE_STOPPED ||
                       snapshot.state == FASTFS_WORKER_STATE_FAILED
        ? WorkerSessionDisposition::Terminal
        : WorkerSessionDisposition::Running;
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

const char *worker_session_disposition_name(
    WorkerSessionDisposition disposition) noexcept
{
    switch (disposition) {
    case WorkerSessionDisposition::Untrusted: return "untrusted";
    case WorkerSessionDisposition::Running: return "running";
    case WorkerSessionDisposition::Dead: return "dead";
    case WorkerSessionDisposition::Terminal: return "terminal";
    case WorkerSessionDisposition::Orphaned: return "orphaned";
    default: return "unknown";
    }
}

} // namespace fastfs::worker
