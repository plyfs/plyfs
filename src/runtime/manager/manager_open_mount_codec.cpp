#include "manager_open_mount_codec.h"

#include <algorithm>
#include <cstring>

namespace fastfs::manager {
namespace {

// 独立 UTF-8/text 校验不链接 Worker、Backend、Frontend 或 Win32 文件 I/O。
bool strict_utf8(const std::string &text)
{
    for (size_t i = 0; i < text.size();) {
        const auto lead = static_cast<uint8_t>(text[i++]);
        uint32_t cp = lead;
        size_t count = 0;
        uint32_t minimum = 0;
        if (lead >= 0xc2 && lead <= 0xdf) { count = 1; cp &= 0x1f; minimum = 0x80; }
        else if (lead >= 0xe0 && lead <= 0xef) { count = 2; cp &= 0x0f; minimum = 0x800; }
        else if (lead >= 0xf0 && lead <= 0xf4) { count = 3; cp &= 7; minimum = 0x10000; }
        else if (lead >= 0x80) return false;
        if (count > text.size() - i) return false;
        for (size_t n = 0; n < count; ++n) {
            const auto next = static_cast<uint8_t>(text[i++]);
            if ((next & 0xc0) != 0x80) return false;
            cp = (cp << 6) | (next & 0x3f);
        }
        if (cp < minimum || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff) ||
            cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)) return false;
    }
    return true;
}

bool drive_letter(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}
bool safe_component(const std::string &part)
{
    if (part.empty() || part == "." || part == ".." || part.back() == '.' ||
        part.back() == ' ') return false;
    auto base = part.substr(0, part.find('.'));
    // Win32 设备别名（包括扩展名前的空格）不是普通 source/path。
    while (!base.empty() && base.back() == ' ') base.pop_back();
    for (char &c : base) if (c >= 'a' && c <= 'z') c -= 'a' - 'A';
    if (base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" ||
        base == "CONIN$" || base == "CONOUT$") return false;
    if (base.size() == 4 && (base.compare(0, 3, "COM") == 0 ||
                            base.compare(0, 3, "LPT") == 0) &&
        base[3] >= '1' && base[3] <= '9') return false;
    // Windows 也将 superscript 1/2/3 识别为设备编号。
    if (base.size() == 5 && (base.compare(0, 3, "COM") == 0 ||
                            base.compare(0, 3, "LPT") == 0) &&
        static_cast<uint8_t>(base[3]) == 0xc2 &&
        (static_cast<uint8_t>(base[4]) == 0xb9 ||
         static_cast<uint8_t>(base[4]) == 0xb2 ||
         static_cast<uint8_t>(base[4]) == 0xb3)) return false;
    return true;
}

bool safe_path(const std::string &text, bool local_only)
{
    if (text.empty() || text.size() > FASTFS_MANAGER_OPEN_MOUNT_MAX_PATH_BYTES ||
        !strict_utf8(text)) return false;
    std::string path = text;
    std::replace(path.begin(), path.end(), '/', '\\');
    const bool drive = path.size() >= 3 && drive_letter(path[0]) &&
                       path[1] == ':' && path[2] == '\\';
    const bool unc = path.size() >= 5 && path[0] == '\\' && path[1] == '\\';
    if (!drive && (local_only || !unc)) return false;
    for (size_t i = 0; i < path.size(); ++i) {
        const char c = path[i];
        if (c == '?' || c == '*' || c == '"' || c == '<' || c == '>' || c == '|' ||
            (c == ':' && !(drive && i == 1))) return false;
    }
    // 默认 mount leaf 不允许卷根；source 卷根的实际策略交给 resolver。
    if (drive && path.size() == 3) return !local_only;
    size_t offset = drive ? 3 : 2;
    size_t components = 0;
    while (offset < path.size()) {
        const size_t end = path.find('\\', offset);
        const auto part = path.substr(offset, end == std::string::npos ? end : end - offset);
        if (!safe_component(part)) return false;
        ++components;
        if (end == std::string::npos) break;
        offset = end + 1;
    }
    return drive || components >= 2; // UNC 必须有 server/share；拒绝 device namespace。
}

template<typename T> void append_wire(const T &header, const std::string &text,
                                       std::vector<uint8_t> *out)
{
    out->resize(sizeof(header) + text.size());
    std::memcpy(out->data(), &header, sizeof(header));
    if (!text.empty()) std::memcpy(out->data() + sizeof(header), text.data(), text.size());
}

bool exact_frame(const fastfs_ipc_frame_header &header, size_t size, uint32_t flags)
{
    return header.struct_size == sizeof(header) && header.header_size == sizeof(header) &&
           header.payload_size == size && header.message_type == FASTFS_MANAGER_MESSAGE_OPEN_MOUNT &&
           header.flags == flags && fastfs_manager_open_id_is_exact(&header.request_id) &&
           !fastfs_runtime_id_is_zero(&header.request_id) &&
           fastfs_ipc_frame_is_valid(&header, sizeof(header) + size,
               sizeof(fastfs_manager_open_mount_reply) + FASTFS_MANAGER_OPEN_MOUNT_MAX_PATH_BYTES);
}
} // namespace

bool encode_open_mount_request(const fastfs_request_key &key, const std::string &source,
                               std::vector<uint8_t> *out)
{
    if (out == nullptr) return false;
    out->clear();
    fastfs_manager_open_mount_request header;
    fastfs_manager_open_mount_request_init(&header);
    header.request_key = key;
    fastfs_wire_span_init(&header.source, sizeof(header), source.size());
    if (!fastfs_manager_open_mount_request_is_valid(&header, sizeof(header) + source.size()) ||
        !safe_path(source, false)) return false;
    append_wire(header, source, out);
    return true;
}

bool decode_open_mount_request(const std::vector<uint8_t> &payload, OpenMountRequest *out)
{
    if (out == nullptr) return false;
    *out = {};
    if (payload.size() < sizeof(fastfs_manager_open_mount_request)) return false;
    fastfs_manager_open_mount_request header;
    std::memcpy(&header, payload.data(), sizeof(header));
    if (!fastfs_manager_open_mount_request_is_valid(&header, payload.size())) return false;
    const std::string source(reinterpret_cast<const char *>(payload.data() + sizeof(header)),
                             static_cast<size_t>(header.source.size));
    if (!safe_path(source, false)) return false;
    out->key = header.request_key;
    out->source = source;
    return true;
}

bool encode_open_mount_reply(const OpenMountReply &reply, std::vector<uint8_t> *out)
{
    if (out == nullptr) return false;
    out->clear();
    if (!fastfs_manager_open_mount_reply_is_valid(&reply.facts,
            sizeof(reply.facts) + reply.mount_point.size()) ||
        (reply.facts.status == FASTFS_STATUS_OK && !safe_path(reply.mount_point, true))) return false;
    append_wire(reply.facts, reply.mount_point, out);
    return true;
}

bool decode_open_mount_reply(const std::vector<uint8_t> &payload, OpenMountReply *out)
{
    if (out == nullptr) return false;
    *out = {};
    if (payload.size() < sizeof(fastfs_manager_open_mount_reply)) return false;
    fastfs_manager_open_mount_reply header;
    std::memcpy(&header, payload.data(), sizeof(header));
    if (!fastfs_manager_open_mount_reply_is_valid(&header, payload.size())) return false;
    std::string path(reinterpret_cast<const char *>(payload.data() + sizeof(header)),
                     payload.size() - sizeof(header));
    if (header.status == FASTFS_STATUS_OK && !safe_path(path, true)) return false;
    out->facts = header;
    out->mount_point = std::move(path);
    return true;
}

bool prepare_open_mount_exchange(const fastfs_request_key &key, const std::string &source,
                                 const fastfs_request_id &frame_id, OpenMountExchange *out)
{
    if (out == nullptr) return false;
    *out = {};
    if (!fastfs_manager_open_id_is_exact(&frame_id) || fastfs_runtime_id_is_zero(&frame_id) ||
        !encode_open_mount_request(key, source, &out->payload)) return false;
    fastfs_ipc_frame_header_init(&out->header);
    out->header.message_type = FASTFS_MANAGER_MESSAGE_OPEN_MOUNT;
    out->header.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    out->header.payload_size = out->payload.size();
    out->header.request_id = frame_id;
    return true;
}

bool open_mount_source_path_is_valid(const std::string &path) { return safe_path(path, false); }
bool open_mount_point_path_is_valid(const std::string &path) { return safe_path(path, true); }

bool parse_open_mount_response(const OpenMountExchange &request,
                               const fastfs_ipc_frame_header &header,
                               const std::vector<uint8_t> &payload, OpenMountReply *out)
{
    if (out == nullptr) return false;
    *out = {};
    OpenMountRequest decoded_request;
    OpenMountReply reply;
    if (!exact_frame(request.header, request.payload.size(), FASTFS_IPC_FRAME_FLAG_REQUEST) ||
        !decode_open_mount_request(request.payload, &decoded_request) ||
        !fastfs_runtime_id_equal(&request.header.request_id, &header.request_id) ||
        !decode_open_mount_reply(payload, &reply) ||
        !exact_frame(header, payload.size(), FASTFS_IPC_FRAME_FLAG_RESPONSE |
            (reply.facts.status == FASTFS_STATUS_OK ? 0 : FASTFS_IPC_FRAME_FLAG_ERROR)) ||
        (reply.facts.status == FASTFS_STATUS_OK &&
         !fastfs_request_key_equal(&decoded_request.key, &reply.facts.request_key))) return false;
    *out = std::move(reply);
    return true; // true 表示 wire 可信；调用方仍必须检查 status，UNSUPPORTED 不是接受。
}
} // namespace fastfs::manager
