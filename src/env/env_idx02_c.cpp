#include "plyfs/plyidx02_c.h"
#include "env_common.h"
#include "env_idx02.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <string>
#include <vector>

struct plyidx02_handle {
    std::string raw;
    uint64_t generation = 0;
    uint32_t entry_count = 0;
    uint32_t str_off = 0;
    uint32_t str_bytes = 0;
};

namespace {
using namespace plyfs_env;

inline uint16_t rd_u16_le(const uint8_t *p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}
inline uint32_t rd_u32_le(const uint8_t *p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}
inline uint64_t rd_u64_le(const uint8_t *p) noexcept {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (i * 8);
    return v;
}

std::string normalize_rel(const char *rel_path) {
    if (!rel_path) return {};
    std::string s(rel_path);
    std::replace(s.begin(), s.end(), '\\', '/');
    while (!s.empty() && s.front() == '/') s.erase(s.begin());
    while (!s.empty() && s.back() == '/') s.pop_back();
    if (s == ".") s.clear();
    return s;
}

void fill_stat_from_row(const plyidx02_handle *h, const uint8_t *row, plyidx02_stat_t *st) {
    std::memset(st, 0, sizeof(*st));
    st->kind = row[14];
    st->mode_flags = row[15];
    st->size = rd_u64_le(row + 16);
    const uint32_t to = rd_u32_le(row + 24);
    const uint16_t tl = rd_u16_le(row + 28);
    if (tl > 0 && static_cast<size_t>(to) + tl <= h->str_bytes) {
        const size_t n = std::min<size_t>(tl, sizeof(st->digest_or_target) - 1);
        std::memcpy(st->digest_or_target, h->raw.data() + h->str_off + to, n);
        st->digest_or_target[n] = '\0';
    }
}
}  // namespace

extern "C" {

int plyidx02_open(const char *index_or_dir, plyidx02_handle_t **out_handle) {
    if (!index_or_dir || !*index_or_dir || !out_handle) return -EINVAL;
    *out_handle = nullptr;
    try {
        fs::path idx_path = path_from_utf8(index_or_dir);
        std::error_code ec;
        if (fs::is_directory(idx_path, ec)) {
            fs::path ptr = idx_path / "index.current";
            if (!fs::is_regular_file(ptr, ec)) return -ENOENT;
            idx_path = idx_path / path_from_utf8(trim(read_file_bytes(ptr)));
        }
        if (!fs::is_regular_file(idx_path, ec)) return -ENOENT;

        std::string raw = read_file_bytes(idx_path);
        if (raw.size() < kPlyIdx02HeaderSize) return -EIO;
        const auto *b = reinterpret_cast<const uint8_t *>(raw.data());
        if (std::memcmp(b, "PLYIDX02", 8) != 0) return -EIO;
        if (rd_u32_le(b + 8) != kPlyIdx02Version) return -EIO;

        const uint64_t gen = rd_u64_le(b + 16);
        const uint32_t entry_count = rd_u32_le(b + 24);
        const uint32_t str_off = rd_u32_le(b + 28);
        const uint32_t str_bytes = rd_u32_le(b + 32);
        const uint32_t stored_crc = rd_u32_le(b + 36);

        const size_t expected_size = static_cast<size_t>(str_off) + static_cast<size_t>(str_bytes);
        if (str_off != kPlyIdx02HeaderSize + static_cast<size_t>(entry_count) * kPlyIdx02EntrySize ||
            raw.size() != expected_size) {
            return -EIO;
        }
        uint32_t calc = crc32_update(0u, b, 36);
        calc = crc32_update(calc, b + kPlyIdx02HeaderSize, raw.size() - kPlyIdx02HeaderSize);
        if (calc != stored_crc) return -EIO;

        auto *h = new plyidx02_handle();
        h->raw = std::move(raw);
        h->generation = gen;
        h->entry_count = entry_count;
        h->str_off = str_off;
        h->str_bytes = str_bytes;
        *out_handle = h;
        return 0;
    } catch (...) {
        return -EIO;
    }
}

void plyidx02_close(plyidx02_handle_t *handle) {
    delete handle;
}

uint32_t plyidx02_entry_count(const plyidx02_handle_t *handle) {
    return handle ? handle->entry_count : 0;
}

uint64_t plyidx02_generation(const plyidx02_handle_t *handle) {
    return handle ? handle->generation : 0;
}

int plyidx02_stat(const plyidx02_handle_t *handle,
                  const char *rel_path,
                  plyidx02_stat_t *out_stat) {
    if (!handle || !out_stat) return -EINVAL;
    const std::string norm = normalize_rel(rel_path);
    if (norm.empty()) {
        std::memset(out_stat, 0, sizeof(*out_stat));
        out_stat->kind = 'D';
        return 0;
    }
    const auto *b = reinterpret_cast<const uint8_t *>(handle->raw.data());
    const uint64_t target_hash = blake2b64_le(norm.data(), norm.size());

    size_t lo = 0, hi = handle->entry_count;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        const uint8_t *row = b + kPlyIdx02HeaderSize + mid * kPlyIdx02EntrySize;
        const uint64_t h = rd_u64_le(row);
        if (h < target_hash) {
            lo = mid + 1;
        } else if (h > target_hash) {
            hi = mid;
        } else {
            const uint32_t po = rd_u32_le(row + 8);
            const uint16_t pl = rd_u16_le(row + 12);
            std::string ep(handle->raw.data() + handle->str_off + po, pl);
            if (ep < norm) lo = mid + 1;
            else if (ep > norm) hi = mid;
            else {
                fill_stat_from_row(handle, row, out_stat);
                return 0;
            }
        }
    }
    return -ENOENT;
}

int plyidx02_readdir(const plyidx02_handle_t *handle,
                     const char *dir_rel_path,
                     plyidx02_readdir_cb cb,
                     void *user_ctx) {
    if (!handle || !cb) return -EINVAL;
    const std::string dir = normalize_rel(dir_rel_path);
    const std::string prefix = dir.empty() ? std::string() : (dir + "/");
    const auto *b = reinterpret_cast<const uint8_t *>(handle->raw.data());

    int count = 0;
    for (uint32_t i = 0; i < handle->entry_count; ++i) {
        const uint8_t *row = b + kPlyIdx02HeaderSize + static_cast<size_t>(i) * kPlyIdx02EntrySize;
        const uint32_t po = rd_u32_le(row + 8);
        const uint16_t pl = rd_u16_le(row + 12);
        std::string ep(handle->raw.data() + handle->str_off + po, pl);
        if (!prefix.empty()) {
            if (ep.size() <= prefix.size() || ep.compare(0, prefix.size(), prefix) != 0) continue;
            std::string rest = ep.substr(prefix.size());
            if (rest.find('/') != std::string::npos) continue;
            plyidx02_stat_t st{};
            fill_stat_from_row(handle, row, &st);
            ++count;
            if (cb(rest.c_str(), &st, user_ctx) != 0) break;
        } else {
            if (ep.find('/') != std::string::npos) continue;
            plyidx02_stat_t st{};
            fill_stat_from_row(handle, row, &st);
            ++count;
            if (cb(ep.c_str(), &st, user_ctx) != 0) break;
        }
    }
    return count;
}

int plyidx02_lookup_blob(const plyidx02_handle_t *handle,
                         const char *rel_path,
                         char *out_hex,
                         size_t out_cap) {
    if (!handle || !rel_path || !out_hex || out_cap == 0) return -EINVAL;
    plyidx02_stat_t st{};
    const int rc = plyidx02_stat(handle, rel_path, &st);
    if (rc != 0) return rc;
    if (st.kind != 'F' || st.digest_or_target[0] == '\0') return -ENOENT;
    const size_t len = std::strlen(st.digest_or_target);
    if (len + 1 > out_cap) return -ERANGE;
    std::memcpy(out_hex, st.digest_or_target, len + 1);
    return 0;
}

}  // extern "C"
