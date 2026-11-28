#include "compatible_mount_operation_table.h"
#include "persistent_mount_operation_codec.h"
#include <algorithm>
#include <cstring>

namespace fastfs::service {
namespace {
constexpr BoundMountOperationCodecOptions kBoundEnabled{true};
constexpr size_t kDigestBytes = 32;

bool take_u32(const std::vector<uint8_t> &bytes, size_t limit,
              size_t &offset, uint32_t &out)
{
    if (offset > limit || limit - offset < 4) return false;
    out = 0;
    for (unsigned i = 0; i < 4; ++i)
        out |= uint32_t(bytes[offset++]) << (8 * i);
    return true;
}

// 旧 decoder 会把 subject 交给 Windows SID helper；此入口先核对局部缓冲区。
// 这里只定位 v1..v9 的 SID，不替代原 decoder 的 framing/digest/字段校验。
bool legacy_subject_sid_shape(const std::vector<uint8_t> &bytes, uint32_t version)
{
    const size_t limit = bytes.size() - kDigestBytes;
    // magic/version/total/revision/epoch、三个 24-byte ID、intent、expected/attempt/phase。
    size_t offset = 152;
    if (version >= 3) offset += 4; // launch_protocol
    if (version >= 4) offset += 4; // owner_disposition
    if (version == 9) offset += 32; // shared_grant_id/revision
    offset += 20; // worker_pid/create-time/committed_revision
    if (version == 8) offset += 12; // launcher_pid/create-time
    if (version == 6 || version == 9) {
        uint32_t count = 0;
        if (!take_u32(bytes, limit, offset, count) ||
            count > operation_codec::kMaximumRetryHistory) return false;
        offset += size_t(count) * 56;
    }
    uint32_t size = 0, ignored = 0;
    if (!take_u32(bytes, limit, offset, size) ||
        !take_u32(bytes, limit, offset, ignored) ||
        !take_u32(bytes, limit, offset, ignored) ||
        size < 8 || size > 68 || size > limit - offset) return false;
    const uint8_t *sid = bytes.data() + offset;
    return sid[0] == SID_REVISION && sid[1] <= SID_MAX_SUB_AUTHORITIES &&
        size == 8 + size_t(sid[1]) * 4;
}

const fastfs_request_key &key(const CompatibleMountOperation &entry)
{
    return std::visit([](const auto &value) -> const fastfs_request_key & {
        return value.operation.request_key;
    }, entry);
}

int compare_keys(const CompatibleMountOperation &left, const CompatibleMountOperation &right)
{
    const auto &a = key(left), &b = key(right);
    // ABI-compatible struct_size 可不同；key 相等和旧 reader 排序只比较 ID 的 16-byte 值。
    const int client = std::memcmp(a.client_id.bytes, b.client_id.bytes, sizeof(a.client_id.bytes));
    return client ? client : std::memcmp(a.request_id.bytes, b.request_id.bytes, sizeof(a.request_id.bytes));
}
} // namespace

bool read_compatible_mount_operation_table(
    const std::vector<std::vector<uint8_t>> &records,
    CompatibleMountOperationTable *out, CompatibleMountOperationTableOptions options)
{
    if (!options.enabled || out == nullptr ||
        records.size() > kCompatibleMountOperationTableMaxRecords) return false;
    try {
        CompatibleMountOperationTable candidate;
        candidate.reserve(records.size());
        for (const auto &bytes : records) {
            if (bytes.size() < 16 + kDigestBytes || bytes.size() > kBoundMountOperationMaxBytes)
                return false;
            uint32_t version = 0;
            size_t offset = 8;
            if (!take_u32(bytes, bytes.size(), offset, version)) return false;
            if (version >= 1 && version <= 9) {
                LegacyMountOperation value;
                value.schema_version = version;
                if (!legacy_subject_sid_shape(bytes, version) ||
                    !operation_codec::decode_operation_record(bytes, &value.operation)) return false;
                candidate.emplace_back(std::move(value));
            } else if (version == kBoundMountOperationSchema) {
                BoundMountOperation value;
                if (!decode_bound_mount_operation(bytes, &value, kBoundEnabled)) return false;
                candidate.emplace_back(std::move(value));
            } else return false; // 未知版本不能当空表，也不能落入旧 decoder。
        }
        std::sort(candidate.begin(), candidate.end(), [](const auto &a, const auto &b) {
            return compare_keys(a, b) < 0;
        });
        for (size_t i = 1; i < candidate.size(); ++i)
            if (compare_keys(candidate[i - 1], candidate[i]) == 0) return false;
        out->swap(candidate);
        return true;
    } catch (...) {
        return false;
    }
}

} // namespace fastfs::service
