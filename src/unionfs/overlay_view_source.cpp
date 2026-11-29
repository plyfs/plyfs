#include "overlay_view_source.h"

#include <windows.h>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <cwctype>
#include <set>

namespace {

static std::wstring join_path(const std::wstring &parent,
                              const std::wstring &name) {
    return parent.empty() ? name : parent + L"\\" + name;
}

static bool ordinal_less(const std::wstring &a, const std::wstring &b) {
    int result = CompareStringOrdinal(a.c_str(), (int)a.size(),
                                      b.c_str(), (int)b.size(), TRUE);
    return result == CSTR_LESS_THAN;
}

static void fnv_mix(uint64_t *hash, const void *data, size_t size) {
    const auto *bytes = static_cast<const uint8_t *>(data);
    for (size_t i = 0; i < size; ++i) {
        *hash ^= bytes[i];
        *hash *= 1099511628211ull;
    }
}

struct Sha256Ctx {
    uint32_t state[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    uint64_t total_bits = 0;
    uint8_t buf[64]{};
    size_t buf_len = 0;

    static inline uint32_t rotr(uint32_t x, unsigned n) noexcept {
        return (x >> n) | (x << (32u - n));
    }

    void compress(const uint8_t block[64]) noexcept {
        static constexpr uint32_t k[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
            0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
            0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
            0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
            0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
            0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
            0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
            0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
            0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
        };
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(block[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = h + S1 + ch + k[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }

    void update(const void *data, size_t len) noexcept {
        const auto *p = static_cast<const uint8_t *>(data);
        total_bits += static_cast<uint64_t>(len) * 8ull;
        while (len > 0) {
            size_t take = std::min<size_t>(len, 64u - buf_len);
            std::memcpy(buf + buf_len, p, take);
            buf_len += take;
            p += take;
            len -= take;
            if (buf_len == 64u) {
                compress(buf);
                buf_len = 0;
            }
        }
    }

    void finish(uint8_t out[32]) noexcept {
        buf[buf_len++] = 0x80u;
        if (buf_len > 56u) {
            std::memset(buf + buf_len, 0, 64u - buf_len);
            compress(buf);
            buf_len = 0;
        }
        std::memset(buf + buf_len, 0, 56u - buf_len);
        for (int i = 0; i < 8; ++i) {
            buf[56 + i] = static_cast<uint8_t>((total_bits >> ((7 - i) * 8)) & 0xFFu);
        }
        compress(buf);
        for (int i = 0; i < 8; ++i) {
            out[i * 4]     = static_cast<uint8_t>((state[i] >> 24) & 0xFFu);
            out[i * 4 + 1] = static_cast<uint8_t>((state[i] >> 16) & 0xFFu);
            out[i * 4 + 2] = static_cast<uint8_t>((state[i] >> 8) & 0xFFu);
            out[i * 4 + 3] = static_cast<uint8_t>(state[i] & 0xFFu);
        }
    }
};

} // namespace

OverlayViewSource::OverlayViewSource(OverlayFs *overlay)
    : overlay_(overlay) {}

void OverlayViewSource::detach() {
    changes_.close();
    std::lock_guard<std::mutex> lock(mutex_);
    overlay_ = nullptr;
    content_.clear();
}

void OverlayViewSource::notify_change(const ViewChange &change) {
    // 变更事件只负责让订阅者进入 slow path；快照重建仍由宿主控制，
    // 因而不会在驱动回调线程里执行递归 readdir 或内容读取。
    changes_.publish(change);
}

uint64_t OverlayViewSource::make_source_revision(const std::wstring &path,
                                                 const FileStat &stat) {
    uint64_t hash = 1469598103934665603ull;
    for (wchar_t ch : path) {
        wchar_t folded = (wchar_t)towlower(ch);
        fnv_mix(&hash, &folded, sizeof(folded));
    }
    fnv_mix(&hash, &stat.file_size, sizeof(stat.file_size));
    fnv_mix(&hash, &stat.last_write_time, sizeof(stat.last_write_time));
    fnv_mix(&hash, &stat.attributes, sizeof(stat.attributes));
    fnv_mix(&hash, &stat.index_number, sizeof(stat.index_number));
    return hash;
}

ContentId OverlayViewSource::make_content_id(const std::wstring &path,
                                             const FileStat &stat) {
    ContentId id;
    Sha256Ctx sha;
    const uint64_t path_len = static_cast<uint64_t>(path.size());
    sha.update(&path_len, sizeof(path_len));
    for (wchar_t ch : path) {
        uint16_t folded = static_cast<uint16_t>(towlower(ch));
        sha.update(&folded, sizeof(folded));
    }
    sha.update(&stat.file_size, sizeof(stat.file_size));
    sha.update(&stat.last_write_time, sizeof(stat.last_write_time));
    sha.update(&stat.attributes, sizeof(stat.attributes));
    sha.update(&stat.index_number, sizeof(stat.index_number));
    sha.finish(id.bytes.data());
    return id;
}

bool OverlayViewSource::same_source(const FileStat &a, const FileStat &b) {
    return a.file_size == b.file_size &&
           a.last_write_time == b.last_write_time &&
           a.attributes == b.attributes &&
           a.index_number == b.index_number &&
           a.is_directory == b.is_directory;
}

int OverlayViewSource::build_snapshot(ViewSnapshotSink &sink,
                                      uint64_t *generation) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!generation)
        return EINVAL;
    if (!overlay_)
        return EAGAIN;

    uint64_t current = next_generation_.fetch_add(1);
    content_.clear();
    ViewEntry root;
    root.relative_path = L"";
    root.kind = ViewEntryKind::Directory;
    root.stat.is_directory = true;
    root.stat.attributes = FILE_ATTRIBUTE_DIRECTORY;
    root.completeness = DirectoryCompleteness::Complete;
    root.opaque = is_opaque_dir(overlay_->upper_backend(), L"");
    root.source_revision = current;
    int rc = sink.add(root);
    if (rc != 0)
        return rc;

    rc = walk_directory(L"", sink, current);
    if (rc != 0) {
        return rc;
    }
    *generation = current;
    return 0;
}

int OverlayViewSource::walk_directory(const std::wstring &path,
                                      ViewSnapshotSink &sink,
                                      uint64_t generation) {
    std::vector<DirEntry> visible;
    int rc = overlay_->readdir(path, &visible);
    if (rc != 0)
        return rc;
    std::sort(visible.begin(), visible.end(),
              [](const DirEntry &a, const DirEntry &b) {
                  return ordinal_less(a.name, b.name);
              });

    for (const auto &dir_entry : visible) {
        if (dir_entry.name == L"." || dir_entry.name == L"..")
            continue;
        std::wstring child_path = join_path(path, dir_entry.name);
        LookupResult lookup = overlay_->lookup(child_path);
        if (lookup.layer == Layer::NotFound ||
            lookup.layer == Layer::Whiteouted)
            return EAGAIN;

        ViewEntry entry;
        entry.relative_path = child_path;
        entry.stat = lookup.stat;
        entry.source_revision = make_source_revision(child_path, lookup.stat);

        bool reparse = (lookup.stat.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        Backend *lower_backend = lookup.layer == Layer::Lower
            ? overlay_->visible_lower_backend(child_path) : nullptr;
        if (lookup.stat.is_directory && !reparse) {
            entry.kind = ViewEntryKind::Directory;
            entry.completeness = DirectoryCompleteness::Complete;
            entry.opaque = is_opaque_dir(overlay_->upper_backend(), child_path);
        } else if (lower_backend && !reparse && lower_backend->is_readonly()) {
            entry.kind = ViewEntryKind::ImmutableFile;
            entry.content_id = make_content_id(child_path, lookup.stat);
            content_[entry.content_id] = {child_path, lookup.stat};
        } else {
            entry.kind = ViewEntryKind::Passthrough;
        }

        rc = sink.add(entry);
        if (rc != 0)
            return rc;
        if (entry.kind == ViewEntryKind::Directory) {
            rc = walk_directory(child_path, sink, generation);
            if (rc != 0)
                return rc;
        }
    }

    // OverlayFs::readdir 会隐藏 whiteout；manifest 额外保留显式 tombstone。
    std::vector<DirEntry> upper_entries;
    if (overlay_->upper_backend()->readdir(path, &upper_entries) == 0) {
        std::sort(upper_entries.begin(), upper_entries.end(),
                  [](const DirEntry &a, const DirEntry &b) {
                      return ordinal_less(a.name, b.name);
                  });
        for (const auto &entry : upper_entries) {
            if (!is_whiteout_name(entry.name))
                continue;
            ViewEntry tombstone;
            tombstone.relative_path = join_path(
                path, from_whiteout_name(entry.name));
            tombstone.kind = ViewEntryKind::Tombstone;
            tombstone.source_revision = generation;
            rc = sink.add(tombstone);
            if (rc != 0)
                return rc;
        }
    }
    return 0;
}

int OverlayViewSource::read_content(const ContentId &id, void *buffer,
                                    size_t size, uint64_t offset,
                                    size_t *bytes_read) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!bytes_read || (size != 0 && !buffer))
        return EINVAL;
    *bytes_read = 0;
    if (!overlay_)
        return EAGAIN;
    auto it = content_.find(id);
    if (it == content_.end())
        return ENOENT;

    LookupResult current = overlay_->lookup(it->second.path);
    if (current.layer != Layer::Lower ||
        !same_source(current.stat, it->second.stat))
        return EAGAIN;
    return overlay_->read_visible(it->second.path, buffer, size,
                                  offset, bytes_read);
}
