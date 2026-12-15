/**
 * @file slab_backend.cpp
 *
 * SlabBackend v2 — Single-file log-structured writable Upper backend (MIT).
 *
 * On-disk format: PLYSLAB2 (append-only, CRC32-verified WAL + Tail Index Footer):
 *   - 16-byte file header: "PLYSLAB2" + reserved
 *   - 56-byte RecordHeader + optional UTF-8 leaf name + optional payload (raw or LZ4)
 *   - Inode-keyed records (WRITE/TRUNCATE/UNLINK/RMDIR/BLOB_PROMOTE use 8-byte node_id)
 *   - O(1) directory rename (single record updating node's parent_id + leaf name)
 *   - L0 bounded hot-read LRU cache (default 64 MiB, files <= 64 KiB) + write coalescing
 *   - L1 adaptive LZ4 compression (>= 4 KiB chunks, stored compressed if <= 85% raw size)
 *   - L1 Tail Index Footer (`kOpFooter` + 32-byte `FooterTrailer`) for millisecond cold reopen
 *   - L1 online compaction (`slab_backend_compact` + automatic idle trigger)
 *   - L2 large-file blob separation (`upper.blobs/<node_id>.bin` for files > 8 MiB)
 */

#include "unionfs/slab_backend.h"
#ifndef PLYFS_SLAB_STANDALONE
#include "vfsbridge/vfsbridge.h"
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <cwctype>
#include <deque>
#include <filesystem>
#include <limits>
#include <list>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#ifdef PLYFS_HAVE_LZ4
#include <lz4.h>
#endif

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <chrono>
#include <cstdio>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace plyfs {
namespace {

constexpr uint8_t  kFileMagic[8] = {'P', 'L', 'Y', 'S', 'L', 'A', 'B', '2'};
constexpr uint32_t kFileHeaderSize = 16;
constexpr uint32_t kRecordMagic = 0x32424C53u;   // "SLB2"
constexpr uint32_t kTrailerMagic = 0x54464C53u;  // "SLFT"
constexpr uint32_t kFooterVersion = 1u;
constexpr uint32_t kAllocUnit = 4096u;
constexpr uint32_t kAttrDirectory = 0x10u;
constexpr uint32_t kAttrArchive = 0x20u;

constexpr uint8_t  kFlagCompressedLz4 = 1u << 0;
[[maybe_unused]] constexpr size_t   kLz4MinBytes = 4096u;
constexpr size_t   kLz4ChunkBytes = 65536u;
constexpr size_t   kCoalesceMaxBytes = 65536u;
constexpr size_t   kHotCacheMaxFileBytes = 65536u;
constexpr size_t   kDefaultHotCacheBudgetBytes = 64u * 1024u * 1024u;
constexpr uint64_t kDefaultLargeBlobThresholdBytes = 8ULL * 1024ULL * 1024ULL;
constexpr uint64_t kAutoCompactMinSlabBytes = 32ULL * 1024ULL * 1024ULL;

constexpr uint8_t  kSetAttrFlagAttrs = 1u << 0;
constexpr uint8_t  kSetAttrFlagMtime = 1u << 1;
constexpr uint8_t  kSetAttrFlagAtime = 1u << 2;

enum RecordOp : uint8_t {
    kOpCreateFile = 1,
    kOpMkdir = 2,
    kOpWrite = 3,
    kOpTruncate = 4,
    kOpUnlink = 5,
    kOpRmdir = 6,
    kOpRename = 7,
    kOpCheckpoint = 8,
    kOpBlobPromote = 9,
    kOpFooter = 10,
    kOpSetAttr = 11,
};

#pragma pack(push, 1)
struct RecordHeader {
    uint32_t magic;
    uint8_t  op;
    uint8_t  flags;
    uint16_t name_len;
    uint64_t node_id;
    uint64_t parent_id;
    uint64_t offset;
    uint64_t timestamp;
    uint32_t raw_len;
    uint32_t stored_len;
    uint32_t attrs;
    uint32_t crc32;
};

struct FooterTrailer {
    uint64_t footer_record_offset;
    uint32_t footer_body_len;
    uint32_t footer_version;
    uint64_t live_file_count;
    uint32_t trailer_magic;
    uint32_t trailer_crc32;
};

struct FooterExtentWire {
    uint64_t file_offset;
    uint64_t slab_offset;
    uint32_t raw_length;
    uint32_t stored_length;
    uint32_t block_raw_length;
    uint32_t inner_offset;
    uint8_t  compressed;
    uint8_t  reserved[3];
};

struct FooterNodeWire {
    uint64_t id;
    uint64_t parent_id;
    uint64_t file_size;
    uint64_t creation_time;
    uint64_t last_access_time;
    uint64_t last_write_time;
    uint32_t attributes;
    uint16_t name_len;
    uint8_t  node_flags; // bit0=is_dir, bit1=is_external_blob, bit2=is_sparse_cow
    uint8_t  reserved;
    uint32_t extent_count;
};
#pragma pack(pop)

static_assert(sizeof(RecordHeader) == 56, "RecordHeader must be 56 bytes");
static_assert(sizeof(FooterTrailer) == 32, "FooterTrailer must be 32 bytes");

constexpr uint8_t kNodeFlagDir = 1u << 0;
constexpr uint8_t kNodeFlagExternalBlob = 1u << 1;
constexpr uint8_t kNodeFlagSparseCow = 1u << 2;

uint32_t crc32_update(uint32_t crc, const uint8_t *data, size_t len) {
    static const std::array<uint32_t, 256> table = []() {
        std::array<uint32_t, 256> t{};
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) {
                c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            }
            t[i] = c;
        }
        return t;
    }();
    uint32_t c = crc ^ 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        c = table[(c ^ data[i]) & 0xFFu] ^ (c >> 8);
    }
    return c ^ 0xFFFFFFFFu;
}

uint32_t compute_record_crc(const RecordHeader &hdr,
                            const void *name, size_t name_len,
                            const void *data, size_t data_len) {
    RecordHeader copy = hdr;
    copy.crc32 = 0;
    uint32_t crc = crc32_update(0, reinterpret_cast<const uint8_t *>(&copy), sizeof(copy));
    if (name_len > 0) crc = crc32_update(crc, static_cast<const uint8_t *>(name), name_len);
    if (data_len > 0) crc = crc32_update(crc, static_cast<const uint8_t *>(data), data_len);
    return crc;
}

uint32_t compute_trailer_crc(const FooterTrailer &tr) {
    return crc32_update(0, reinterpret_cast<const uint8_t *>(&tr),
                        sizeof(FooterTrailer) - sizeof(uint32_t));
}

uint64_t now_filetime() {
#ifdef _WIN32
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
#else
    using namespace std::chrono;
    const auto ns = duration_cast<nanoseconds>(system_clock::now().time_since_epoch()).count();
    return static_cast<uint64_t>(ns / 100) + 116444736000000000ULL;
#endif
}

uint64_t align_alloc_size(uint64_t size) {
    if (size == 0) return 0;
    return ((size + kAllocUnit - 1) / kAllocUnit) * kAllocUnit;
}

std::string wide_to_utf8(const std::wstring &w) {
    if (w.empty()) return {};
#ifdef _WIN32
    const int n = WideCharToMultiByte(
        CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, w.data(), static_cast<int>(w.size()), &out[0], n, nullptr, nullptr);
    return out;
#else
    std::string out;
    out.reserve(w.size());
    for (wchar_t wc : w) {
        uint32_t cp = static_cast<uint32_t>(wc);
        if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }
    return out;
#endif
}

std::wstring utf8_to_wide(const char *data, size_t len) {
    if (!data || len == 0) return {};
#ifdef _WIN32
    const int n = MultiByteToWideChar(CP_UTF8, 0, data, static_cast<int>(len), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, data, static_cast<int>(len), &out[0], n);
    return out;
#else
    std::wstring out;
    out.reserve(len);
    size_t i = 0;
    while (i < len) {
        uint8_t b = static_cast<uint8_t>(data[i]);
        if (b < 0x80) {
            out.push_back(static_cast<wchar_t>(b));
            ++i;
        } else if ((b & 0xE0) == 0xC0 && i + 1 < len) {
            uint32_t cp = ((b & 0x1Fu) << 6) | (static_cast<uint8_t>(data[i + 1]) & 0x3Fu);
            out.push_back(static_cast<wchar_t>(cp));
            i += 2;
        } else if ((b & 0xF0) == 0xE0 && i + 2 < len) {
            uint32_t cp = ((b & 0x0Fu) << 12) |
                          ((static_cast<uint8_t>(data[i + 1]) & 0x3Fu) << 6) |
                          (static_cast<uint8_t>(data[i + 2]) & 0x3Fu);
            out.push_back(static_cast<wchar_t>(cp));
            i += 3;
        } else if ((b & 0xF8) == 0xF0 && i + 3 < len) {
            uint32_t cp = ((b & 0x07u) << 18) |
                          ((static_cast<uint8_t>(data[i + 1]) & 0x3Fu) << 12) |
                          ((static_cast<uint8_t>(data[i + 2]) & 0x3Fu) << 6) |
                          (static_cast<uint8_t>(data[i + 3]) & 0x3Fu);
            out.push_back(static_cast<wchar_t>(cp));
            i += 4;
        } else {
            ++i;
        }
    }
    return out;
#endif
}

std::filesystem::path make_fs_path(const std::wstring &w) {
#ifdef _WIN32
    return std::filesystem::path(w);
#else
    return std::filesystem::path(wide_to_utf8(w));
#endif
}

std::wstring fs_path_to_wide(const std::filesystem::path &p) {
#ifdef _WIN32
    return p.wstring();
#else
    const std::string s = p.string();
    return utf8_to_wide(s.data(), s.size());
#endif
}

std::wstring fold_leaf(const std::wstring &leaf) {
#ifdef _WIN32
    std::wstring k = leaf;
    for (wchar_t &c : k) {
        if (c >= L'A' && c <= L'Z') {
            c = static_cast<wchar_t>(c - L'A' + L'a');
        } else if (c > 127) {
            c = static_cast<wchar_t>(std::towlower(c));
        }
    }
    return k;
#else
    return leaf;
#endif
}

void split_segments(const std::wstring &raw, std::vector<std::wstring> &segs) {
    segs.clear();
    size_t i = 0;
    const size_t n = raw.size();
    while (i < n) {
        while (i < n && (raw[i] == L'\\' || raw[i] == L'/')) ++i;
        if (i >= n) break;
        size_t j = i;
        while (j < n && raw[j] != L'\\' && raw[j] != L'/') ++j;
        segs.emplace_back(raw.data() + i, j - i);
        i = j;
    }
}

struct SlabExtent {
    uint64_t file_offset = 0;
    uint64_t slab_offset = 0;
    uint32_t raw_length = 0;
    uint32_t stored_length = 0;
    uint32_t block_raw_length = 0;
    uint32_t inner_offset = 0;
    bool     compressed = false;
};

void insert_extent(std::vector<SlabExtent> &extents, const SlabExtent &ne) {
    if (ne.raw_length == 0) return;
    const uint64_t new_start = ne.file_offset;
    const uint64_t new_end = ne.file_offset + ne.raw_length;

    if (extents.empty()) {
        extents.push_back(ne);
        return;
    }
    SlabExtent &last = extents.back();
    const uint64_t last_end = last.file_offset + last.raw_length;
    if (new_start >= last_end) {
        if (!last.compressed && !ne.compressed &&
            new_start == last_end &&
            last.slab_offset + last.stored_length == ne.slab_offset &&
            last.raw_length <= UINT32_MAX - ne.raw_length) {
            last.raw_length += ne.raw_length;
            last.stored_length += ne.stored_length;
            last.block_raw_length += ne.block_raw_length;
        } else {
            extents.push_back(ne);
        }
        return;
    }

    std::vector<SlabExtent> updated;
    updated.reserve(extents.size() + 2);
    bool inserted = false;
    for (const SlabExtent &e : extents) {
        const uint64_t e_end = e.file_offset + e.raw_length;
        if (e_end <= new_start) {
            updated.push_back(e);
            continue;
        }
        if (e.file_offset >= new_end) {
            if (!inserted) {
                updated.push_back(ne);
                inserted = true;
            }
            updated.push_back(e);
            continue;
        }
        if (e.file_offset < new_start) {
            SlabExtent left = e;
            left.raw_length = static_cast<uint32_t>(new_start - e.file_offset);
            if (!left.compressed) {
                left.stored_length = left.raw_length;
                left.block_raw_length = left.raw_length;
            }
            updated.push_back(left);
        }
        if (!inserted) {
            updated.push_back(ne);
            inserted = true;
        }
        if (e_end > new_end) {
            const uint32_t delta = static_cast<uint32_t>(new_end - e.file_offset);
            SlabExtent right = e;
            right.file_offset = new_end;
            right.raw_length = static_cast<uint32_t>(e_end - new_end);
            if (!right.compressed) {
                right.slab_offset += delta;
                right.stored_length = right.raw_length;
                right.block_raw_length = right.raw_length;
                right.inner_offset = 0;
            } else {
                right.inner_offset += delta;
            }
            updated.push_back(right);
        }
    }
    if (!inserted) {
        updated.push_back(ne);
    }
    extents.swap(updated);
}

void truncate_extents(std::vector<SlabExtent> &extents, uint64_t new_size) {
    while (!extents.empty()) {
        SlabExtent &back = extents.back();
        if (back.file_offset >= new_size) {
            extents.pop_back();
        } else if (back.file_offset + back.raw_length > new_size) {
            back.raw_length = static_cast<uint32_t>(new_size - back.file_offset);
            if (!back.compressed) {
                back.stored_length = back.raw_length;
                back.block_raw_length = back.raw_length;
            }
            break;
        } else {
            break;
        }
    }
}

class HotReadCache {
public:
    explicit HotReadCache(size_t budget_bytes = kDefaultHotCacheBudgetBytes)
        : budget_bytes_(budget_bytes) {}

    void set_budget(size_t budget_bytes) {
        budget_bytes_ = budget_bytes;
        evict_to_budget();
    }

    void clear() {
        map_.clear();
        lru_.clear();
        used_bytes_ = 0;
    }

    bool copy_range(uint64_t node_id, uint64_t offset, void *dst, size_t len, size_t *got) {
        auto it = map_.find(node_id);
        if (it == map_.end()) {
            misses_++;
            return false;
        }
        lru_.splice(lru_.begin(), lru_, it->second);
        const auto &vec = it->second->data;
        if (offset >= vec.size()) {
            if (got) *got = 0;
            hits_++;
            return true;
        }
        const size_t avail = std::min<size_t>(len, vec.size() - static_cast<size_t>(offset));
        std::memcpy(dst, vec.data() + offset, avail);
        if (got) *got = avail;
        hits_++;
        return true;
    }

    void put_full(uint64_t node_id, std::vector<uint8_t> data) {
        if (budget_bytes_ == 0 || data.size() > kHotCacheMaxFileBytes) {
            erase(node_id);
            return;
        }
        auto it = map_.find(node_id);
        if (it != map_.end()) {
            used_bytes_ -= it->second->data.size();
            it->second->data = std::move(data);
            used_bytes_ += it->second->data.size();
            lru_.splice(lru_.begin(), lru_, it->second);
        } else {
            used_bytes_ += data.size();
            lru_.push_front(Entry{node_id, std::move(data)});
            map_[node_id] = lru_.begin();
        }
        evict_to_budget();
    }

    void patch_or_evict(uint64_t node_id, uint64_t offset, const void *src, size_t len,
                        uint64_t new_file_size) {
        if (budget_bytes_ == 0 || new_file_size > kHotCacheMaxFileBytes) {
            erase(node_id);
            return;
        }
        auto it = map_.find(node_id);
        if (it == map_.end()) {
            if (offset == 0 && len == new_file_size) {
                std::vector<uint8_t> buf(len);
                if (len > 0) std::memcpy(buf.data(), src, len);
                put_full(node_id, std::move(buf));
            }
            return;
        }
        auto &vec = it->second->data;
        used_bytes_ -= vec.size();
        if (vec.size() < new_file_size) {
            vec.resize(static_cast<size_t>(new_file_size), 0);
        }
        if (len > 0) {
            std::memcpy(vec.data() + offset, src, len);
        }
        used_bytes_ += vec.size();
        lru_.splice(lru_.begin(), lru_, it->second);
        evict_to_budget();
    }

    void truncate(uint64_t node_id, uint64_t new_size) {
        if (new_size > kHotCacheMaxFileBytes) {
            erase(node_id);
            return;
        }
        auto it = map_.find(node_id);
        if (it == map_.end()) return;
        auto &vec = it->second->data;
        used_bytes_ -= vec.size();
        vec.resize(static_cast<size_t>(new_size), 0);
        used_bytes_ += vec.size();
        lru_.splice(lru_.begin(), lru_, it->second);
        evict_to_budget();
    }

    void erase(uint64_t node_id) {
        auto it = map_.find(node_id);
        if (it == map_.end()) return;
        used_bytes_ -= it->second->data.size();
        lru_.erase(it->second);
        map_.erase(it);
    }

    size_t used_bytes() const { return used_bytes_; }
    uint64_t hits() const { return hits_; }
    uint64_t misses() const { return misses_; }

private:
    struct Entry {
        uint64_t node_id = 0;
        std::vector<uint8_t> data;
    };

    void evict_to_budget() {
        while (used_bytes_ > budget_bytes_ && !lru_.empty()) {
            const Entry &back = lru_.back();
            used_bytes_ -= back.data.size();
            map_.erase(back.node_id);
            lru_.pop_back();
        }
    }

    size_t budget_bytes_ = kDefaultHotCacheBudgetBytes;
    size_t used_bytes_ = 0;
    uint64_t hits_ = 0;
    uint64_t misses_ = 0;
    std::list<Entry> lru_;
    std::unordered_map<uint64_t, std::list<Entry>::iterator> map_;
};

// Cross-platform raw file I/O helpers for external blobs & compaction temp files
bool raw_write_at_handle(
#ifdef _WIN32
    HANDLE h,
#else
    int fd,
#endif
    uint64_t offset, const void *buf, size_t len) {
    if (len == 0) return true;
    const auto *src = static_cast<const uint8_t *>(buf);
    size_t done = 0;
#ifdef _WIN32
    if (h == INVALID_HANDLE_VALUE) return false;
    while (done < len) {
        const uint64_t cur = offset + done;
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - done, 64u * 1024u * 1024u));
        OVERLAPPED ov{};
        ov.Offset = static_cast<DWORD>(cur & 0xFFFFFFFFULL);
        ov.OffsetHigh = static_cast<DWORD>(cur >> 32);
        DWORD written = 0;
        if (!WriteFile(h, src + done, chunk, &written, &ov) || written == 0) return false;
        done += written;
    }
    return true;
#else
    if (fd < 0) return false;
    while (done < len) {
        ssize_t n = ::pwrite(fd, src + done, len - done, static_cast<off_t>(offset + done));
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return false;
        }
        done += static_cast<size_t>(n);
    }
    return true;
#endif
}

bool raw_read_at_handle(
#ifdef _WIN32
    HANDLE h,
#else
    int fd,
#endif
    uint64_t offset, void *buf, size_t len) {
    if (len == 0) return true;
    auto *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
#ifdef _WIN32
    if (h == INVALID_HANDLE_VALUE) return false;
    while (done < len) {
        const uint64_t cur = offset + done;
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - done, 64u * 1024u * 1024u));
        OVERLAPPED ov{};
        ov.Offset = static_cast<DWORD>(cur & 0xFFFFFFFFULL);
        ov.OffsetHigh = static_cast<DWORD>(cur >> 32);
        DWORD got = 0;
        if (!ReadFile(h, dst + done, chunk, &got, &ov) || got == 0) return false;
        done += got;
    }
    return true;
#else
    if (fd < 0) return false;
    while (done < len) {
        ssize_t n = ::pread(fd, dst + done, len - done, static_cast<off_t>(offset + done));
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return false;
        }
        done += static_cast<size_t>(n);
    }
    return true;
#endif
}

struct SlabNode {
    uint64_t id = 0;
    uint64_t parent_id = 0;
    bool is_dir = false;
    bool is_sparse_cow = false;
    bool is_external_blob = false;
    bool unlinked = false;
    uint32_t open_handles = 0;
    std::wstring name;
    std::wstring folded_name;
    FileStat stat{};
    std::vector<SlabExtent> extents;
    std::unordered_map<std::wstring, SlabNode *> children;
    std::unordered_set<uint64_t> cow_blocks;

    bool has_pending = false;
    uint64_t pending_offset = 0;
    uint64_t pending_ts = 0;
    std::vector<uint8_t> pending_buf;
};

struct SlabHandle {
    uint64_t node_id = 0;
    bool writeable = false;
};

class SlabBackend final : public Backend {
public:
    SlabBackend(const std::wstring &base, bool read_only)
        : base_path_(base), read_only_(read_only) {
        namespace fs = std::filesystem;
        fs::path p = make_fs_path(base);
        const std::wstring ext = fs_path_to_wide(p.extension());
        const bool is_slab_file =
            (ext.size() == 5 &&
             ext[0] == L'.' &&
             (ext[1] == L's' || ext[1] == L'S') &&
             (ext[2] == L'l' || ext[2] == L'L') &&
             (ext[3] == L'a' || ext[3] == L'A') &&
             (ext[4] == L'b' || ext[4] == L'B'));
        if (is_slab_file) {
            slab_file_path_ = fs_path_to_wide(p);
            blobs_dir_path_ = fs_path_to_wide(p.parent_path() / make_fs_path(fs_path_to_wide(p.stem()) + L".blobs"));
            if (!read_only_) {
                std::error_code ec;
                if (p.has_parent_path()) fs::create_directories(p.parent_path(), ec);
            }
        } else {
            if (!read_only_) {
                std::error_code ec;
                fs::create_directories(p, ec);
            }
            slab_file_path_ = fs_path_to_wide(p / "upper.slab");
            blobs_dir_path_ = fs_path_to_wide(p / "upper.blobs");
        }
        if (const char *env_mb = std::getenv("PLYFS_SLAB_HOT_CACHE_MB")) {
            const long mb = std::strtol(env_mb, nullptr, 10);
            if (mb >= 0 && mb <= 2048) {
                hot_cache_.set_budget(static_cast<size_t>(mb) * 1024u * 1024u);
            }
        }
        if (const char *env_kb = std::getenv("PLYFS_SLAB_LARGE_BLOB_KB")) {
            const long kb = std::strtol(env_kb, nullptr, 10);
            if (kb == 0) {
                large_blob_threshold_ = std::numeric_limits<uint64_t>::max();
            } else if (kb > 0) {
                large_blob_threshold_ = static_cast<uint64_t>(kb) * 1024ULL;
            }
        }
        init_root_locked();
        open_and_replay_slab();
    }

    ~SlabBackend() override {
        if (!read_only_) {
            std::unique_lock<std::shared_mutex> lk(mu_);
            flush_all_pending_locked();
            // Write Tail Index Footer on clean shutdown when mutations occurred since open/last footer
            if (dirty_since_footer_) {
                write_footer_locked();
            }
        }
        close_slab_handles();
    }

    void configure_cache(const BackendCacheHints &hints) override {
        std::unique_lock<std::shared_mutex> lk(mu_);
        if (hints.prefer_zero_data_cache) {
            hot_cache_.set_budget(0);
        } else if (hints.has_data_cache_mb) {
            hot_cache_.set_budget(hints.data_cache_mb * 1024u * 1024u);
        }
    }

    void trim_idle_caches(uint64_t idle_sec) override {
        if (idle_sec == 0) {
            std::unique_lock<std::shared_mutex> lk(mu_);
            hot_cache_.clear();
            return;
        }
        // Opportunistic auto-compaction on idle when dead space > 50% and slab > 32 MiB
        if (!read_only_) {
            bool should_compact = false;
            {
                std::shared_lock<std::shared_mutex> lk(mu_);
                const uint64_t slab_sz = slab_end_offset_atomic_.load(std::memory_order_relaxed);
                if (slab_sz >= kAutoCompactMinSlabBytes) {
                    uint64_t live_inline = 0;
                    for (const auto &kv : by_id_) {
                        if (!kv.second->is_dir && !kv.second->unlinked && !kv.second->is_external_blob) {
                            live_inline += kv.second->stat.file_size;
                        }
                    }
                    if (live_inline * 2ULL < slab_sz) {
                        should_compact = true;
                    }
                }
            }
            if (should_compact) {
                compact_slab();
            }
        }
    }

    int stat(const std::wstring &path, FileStat *out) override {
        if (!out) return EINVAL;
        std::shared_lock<std::shared_mutex> lk(mu_);
        SlabNode *node = resolve_locked(path);
        if (!node) return ENOENT;
        *out = node->stat;
        return 0;
    }

    bool path_exists(const std::wstring &path) override {
        std::shared_lock<std::shared_mutex> lk(mu_);
        return resolve_locked(path) != nullptr;
    }

    int open(const std::wstring &path, FileHandle *out, bool writeable = false) override {
        if (!out) return EINVAL;
        if (writeable && read_only_) return EROFS;
        std::unique_lock<std::shared_mutex> lk(mu_);
        SlabNode *node = resolve_locked(path);
        if (!node) return ENOENT;
        node->open_handles++;
        *out = new SlabHandle{node->id, writeable};
        return 0;
    }

    int create(const std::wstring &path, uint32_t file_attributes, FileHandle *out) override {
        if (!out) return EINVAL;
        if (read_only_) return EROFS;
        std::vector<std::wstring> segs;
        split_segments(path, segs);
        if (segs.empty()) return EEXIST;

        const std::wstring &leaf = segs.back();
        const std::wstring folded = fold_leaf(leaf);
        const uint64_t ts = now_filetime();
        uint32_t attrs = file_attributes & ~kAttrDirectory;
        if (attrs == 0) attrs = kAttrArchive;

        uint64_t created_id = 0;
        {
            std::unique_lock<std::shared_mutex> lk(mu_);
            SlabNode *parent = resolve_parent_locked(segs);
            if (!parent) return ENOENT;
            if (!parent->is_dir) return ENOTDIR;
            if (parent->children.find(folded) != parent->children.end()) return EEXIST;

            const uint64_t new_id = next_id_++;
            const std::string leaf_utf8 = wide_to_utf8(leaf);
            if (!append_record_locked(kOpCreateFile, 0, new_id, parent->id, 0, ts, attrs,
                                      leaf_utf8, nullptr, 0, 0, nullptr)) {
                return EIO;
            }

            auto node = std::make_unique<SlabNode>();
            node->id = new_id;
            node->parent_id = parent->id;
            node->is_dir = false;
            node->open_handles = 1;
            node->name = leaf;
            node->folded_name = folded;
            node->stat.file_size = 0;
            node->stat.alloc_size = 0;
            node->stat.creation_time = ts;
            node->stat.last_access_time = ts;
            node->stat.last_write_time = ts;
            node->stat.attributes = attrs;
            node->stat.index_number = new_id;
            node->stat.is_directory = false;

            SlabNode *raw = node.get();
            parent->children[folded] = raw;
            parent->stat.last_write_time = ts;
            by_id_[new_id] = std::move(node);
            hot_cache_.put_full(new_id, {});
            created_id = new_id;
            file_count_++;
            dirty_since_footer_ = true;
        }

        *out = new SlabHandle{created_id, true};
        return 0;
    }

    int read(FileHandle fh, void *buf, size_t size, uint64_t offset,
             size_t *bytes_read) override {
        if (bytes_read) *bytes_read = 0;
        if (!fh) return EBADF;
        if (size == 0) return 0;
        if (!buf) return EINVAL;

        auto *h = static_cast<SlabHandle *>(fh);
        bool external_blob = false;
        uint64_t full_file_size = 0;

        {
            std::unique_lock<std::shared_mutex> lk(mu_);
            auto it = by_id_.find(h->node_id);
            if (it == by_id_.end()) return EBADF;
            SlabNode *node = it->second.get();
            if (node->is_dir) return EISDIR;
            full_file_size = node->stat.file_size;
            if (offset >= full_file_size) return 0;
            external_blob = node->is_external_blob;
            if (!external_blob) {
                const size_t want = static_cast<size_t>(
                    std::min<uint64_t>(size, full_file_size - offset));
                size_t got = 0;
                if (hot_cache_.copy_range(node->id, offset, buf, want, &got)) {
                    if (bytes_read) *bytes_read = got;
                    return 0;
                }
                if (node->has_pending) {
                    if (!flush_node_pending_locked(node)) return EIO;
                }
            }
        }

        if (external_blob) {
            const uint64_t to_read = std::min<uint64_t>(size, full_file_size - offset);
            if (!read_external_blob(h->node_id, offset, buf, static_cast<size_t>(to_read))) {
                return EIO;
            }
            if (bytes_read) *bytes_read = static_cast<size_t>(to_read);
            return 0;
        }

        std::vector<SlabExtent> slice;
        uint64_t to_read = 0;
        {
            std::shared_lock<std::shared_mutex> lk(mu_);
            auto it = by_id_.find(h->node_id);
            if (it == by_id_.end()) return EBADF;
            const SlabNode *node = it->second.get();
            if (node->is_dir) return EISDIR;
            full_file_size = node->stat.file_size;
            if (offset >= full_file_size) return 0;
            to_read = std::min<uint64_t>(size, full_file_size - offset);
            const uint64_t req_end = offset + to_read;
            auto eit = std::lower_bound(
                node->extents.begin(), node->extents.end(), offset,
                [](const SlabExtent &e, uint64_t off) {
                    return (e.file_offset + e.raw_length) <= off;
                });
            for (; eit != node->extents.end() && eit->file_offset < req_end; ++eit) {
                slice.push_back(*eit);
            }
        }

        const bool fully_covered_raw =
            (slice.size() == 1 && !slice[0].compressed &&
             slice[0].file_offset <= offset &&
             slice[0].file_offset + slice[0].raw_length >= offset + to_read);
        if (!fully_covered_raw) {
            std::memset(buf, 0, static_cast<size_t>(to_read));
        }

        auto *dst = static_cast<uint8_t *>(buf);
        const uint64_t req_end = offset + to_read;
#ifdef PLYFS_HAVE_LZ4
        std::vector<uint8_t> comp_buf;
        std::vector<uint8_t> raw_buf;
#endif

        for (const SlabExtent &e : slice) {
            const uint64_t s = std::max(offset, e.file_offset);
            const uint64_t en = std::min(req_end, e.file_offset + e.raw_length);
            if (en <= s) continue;
            const size_t copy_len = static_cast<size_t>(en - s);
            const size_t dst_off = static_cast<size_t>(s - offset);
            const size_t rel_in_ext = static_cast<size_t>(s - e.file_offset);

            if (!e.compressed) {
                if (!read_slab_exact(e.slab_offset + rel_in_ext, dst + dst_off, copy_len)) {
                    return EIO;
                }
            } else {
#ifdef PLYFS_HAVE_LZ4
                comp_buf.resize(e.stored_length);
                if (!read_slab_exact(e.slab_offset, comp_buf.data(), e.stored_length)) {
                    return EIO;
                }
                raw_buf.resize(e.block_raw_length);
                const int dec = LZ4_decompress_safe(
                    reinterpret_cast<const char *>(comp_buf.data()),
                    reinterpret_cast<char *>(raw_buf.data()),
                    static_cast<int>(e.stored_length),
                    static_cast<int>(e.block_raw_length));
                if (dec < 0 || static_cast<uint32_t>(dec) != e.block_raw_length) {
                    return EIO;
                }
                const size_t src_off = static_cast<size_t>(e.inner_offset) + rel_in_ext;
                if (src_off + copy_len > raw_buf.size()) return EIO;
                std::memcpy(dst + dst_off, raw_buf.data() + src_off, copy_len);
#else
                return ENOTSUP;
#endif
            }
        }

        if (offset == 0 && to_read == full_file_size && full_file_size <= kHotCacheMaxFileBytes) {
            std::vector<uint8_t> cached(dst, dst + to_read);
            std::unique_lock<std::shared_mutex> lk(mu_);
            if (by_id_.find(h->node_id) != by_id_.end()) {
                hot_cache_.put_full(h->node_id, std::move(cached));
            }
        }

        if (bytes_read) *bytes_read = static_cast<size_t>(to_read);
        return 0;
    }

    int write(FileHandle fh, const void *buf, size_t size, uint64_t offset,
              size_t *bytes_written) override {
        if (bytes_written) *bytes_written = 0;
        if (read_only_) return EROFS;
        if (!fh) return EBADF;
        if (size == 0) return 0;
        if (!buf) return EINVAL;

        auto *h = static_cast<SlabHandle *>(fh);
        const uint64_t ts = now_filetime();
        const auto *src = static_cast<const uint8_t *>(buf);

        {
            std::unique_lock<std::shared_mutex> lk(mu_);
            auto it = by_id_.find(h->node_id);
            if (it == by_id_.end()) return EBADF;
            SlabNode *node = it->second.get();
            if (node->is_dir) return EISDIR;

            const uint64_t end_off = offset + size;
            const uint64_t new_size = std::max(node->stat.file_size, end_off);

            // L2 Large-File Blob Separation: promote once file exceeds threshold (default 8 MiB)
            if (!node->is_external_blob && new_size > large_blob_threshold_) {
                if (!promote_to_external_blob_locked(node, ts)) {
                    return EIO;
                }
            }

            if (node->is_external_blob) {
                if (!write_external_blob(node->id, offset, src, size, new_size)) {
                    return EIO;
                }
                if (new_size != node->stat.file_size) {
                    node->stat.file_size = new_size;
                    node->stat.alloc_size = align_alloc_size(new_size);
                    // Record updated logical size in WAL for crash-safe stat recovery
                    append_record_locked(kOpBlobPromote, 0, node->id, 0, new_size, ts, 0,
                                         {}, nullptr, 0, 0, nullptr);
                }
                node->stat.last_write_time = ts;
                dirty_since_footer_ = true;
            } else {
                const bool can_coalesce_existing =
                    node->has_pending &&
                    offset == node->pending_offset + node->pending_buf.size() &&
                    node->pending_buf.size() + size <= kCoalesceMaxBytes;
                const bool can_start_coalesce =
                    !node->has_pending && size <= kCoalesceMaxBytes;

                if (can_coalesce_existing) {
                    node->pending_buf.insert(node->pending_buf.end(), src, src + size);
                    node->pending_ts = ts;
                } else if (can_start_coalesce) {
                    node->has_pending = true;
                    node->pending_offset = offset;
                    node->pending_ts = ts;
                    node->pending_buf.assign(src, src + size);
                } else {
                    if (node->has_pending && !flush_node_pending_locked(node)) {
                        return EIO;
                    }
                    if (!write_chunked_wal_locked(node, offset, src, size, ts)) {
                        return EIO;
                    }
                }

                if (end_off > node->stat.file_size) {
                    node->stat.file_size = end_off;
                    node->stat.alloc_size = align_alloc_size(end_off);
                }
                node->stat.last_write_time = ts;
                hot_cache_.patch_or_evict(node->id, offset, src, size, node->stat.file_size);
                dirty_since_footer_ = true;
            }
        }

        if (bytes_written) *bytes_written = size;
        return 0;
    }

    int close(FileHandle fh) override {
        if (!fh) return 0;
        auto *h = static_cast<SlabHandle *>(fh);
        const uint64_t id = h->node_id;
        const bool was_writeable = h->writeable;
        delete h;

        std::unique_lock<std::shared_mutex> lk(mu_);
        auto it = by_id_.find(id);
        if (it != by_id_.end()) {
            SlabNode *node = it->second.get();
            if (was_writeable && !read_only_ && node->has_pending && !node->unlinked) {
                flush_node_pending_locked(node);
            }
            if (node->open_handles > 0) {
                node->open_handles--;
            }
            if (node->unlinked && node->open_handles == 0) {
                const bool was_blob = node->is_external_blob;
                hot_cache_.erase(id);
                by_id_.erase(it);
                if (was_blob) remove_external_blob_file(id);
            }
        }
        return 0;
    }

    int readdir(const std::wstring &path, std::vector<DirEntry> *out) override {
        if (!out) return EINVAL;
        std::shared_lock<std::shared_mutex> lk(mu_);
        SlabNode *dir = resolve_locked(path);
        if (!dir) return ENOENT;
        if (!dir->is_dir) return ENOTDIR;
        out->reserve(out->size() + dir->children.size());
        for (const auto &kv : dir->children) {
            const SlabNode *child = kv.second;
            DirEntry de{};
            de.name = child->name;
            de.attributes = child->stat.attributes;
            de.file_size = child->stat.file_size;
            de.creation_time = child->stat.creation_time;
            de.last_access_time = child->stat.last_access_time;
            de.last_write_time = child->stat.last_write_time;
            out->push_back(std::move(de));
        }
        return 0;
    }

    int mkdir(const std::wstring &path) override {
        if (read_only_) return EROFS;
        std::vector<std::wstring> segs;
        split_segments(path, segs);
        if (segs.empty()) return EEXIST;
        const std::wstring &leaf = segs.back();
        const std::wstring folded = fold_leaf(leaf);
        const uint64_t ts = now_filetime();

        std::unique_lock<std::shared_mutex> lk(mu_);
        SlabNode *parent = resolve_parent_locked(segs);
        if (!parent) return ENOENT;
        if (!parent->is_dir) return ENOTDIR;
        if (parent->children.find(folded) != parent->children.end()) return EEXIST;

        const uint64_t new_id = next_id_++;
        const std::string leaf_utf8 = wide_to_utf8(leaf);
        if (!append_record_locked(kOpMkdir, 0, new_id, parent->id, 0, ts, kAttrDirectory,
                                  leaf_utf8, nullptr, 0, 0, nullptr)) {
            return EIO;
        }

        auto node = std::make_unique<SlabNode>();
        node->id = new_id;
        node->parent_id = parent->id;
        node->is_dir = true;
        node->name = leaf;
        node->folded_name = folded;
        node->stat.attributes = kAttrDirectory;
        node->stat.creation_time = ts;
        node->stat.last_access_time = ts;
        node->stat.last_write_time = ts;
        node->stat.index_number = new_id;
        node->stat.is_directory = true;

        SlabNode *raw = node.get();
        parent->children[folded] = raw;
        parent->stat.last_write_time = ts;
        by_id_[new_id] = std::move(node);
        dir_count_++;
        dirty_since_footer_ = true;
        return 0;
    }

    int unlink(const std::wstring &path) override {
        if (read_only_) return EROFS;
        const uint64_t ts = now_filetime();
        std::unique_lock<std::shared_mutex> lk(mu_);
        SlabNode *node = resolve_locked(path);
        if (!node) return ENOENT;
        if (node->is_dir) return EISDIR;

        if (node->has_pending && node->open_handles == 0) {
            node->pending_buf.clear();
            node->has_pending = false;
        }

        if (!append_record_locked(kOpUnlink, 0, node->id, node->parent_id, 0, ts, 0,
                                  {}, nullptr, 0, 0, nullptr)) {
            return EIO;
        }

        auto pit = by_id_.find(node->parent_id);
        if (pit != by_id_.end()) {
            pit->second->children.erase(node->folded_name);
            pit->second->stat.last_write_time = ts;
        }
        node->parent_id = 0;
        if (file_count_ > 0) file_count_--;
        dirty_since_footer_ = true;
        if (node->open_handles == 0) {
            const uint64_t nid = node->id;
            const bool was_blob = node->is_external_blob;
            hot_cache_.erase(nid);
            by_id_.erase(nid);
            if (was_blob) remove_external_blob_file(nid);
        } else {
            node->unlinked = true;
        }
        return 0;
    }

    int rmdir(const std::wstring &path) override {
        if (read_only_) return EROFS;
        const uint64_t ts = now_filetime();
        std::unique_lock<std::shared_mutex> lk(mu_);
        SlabNode *node = resolve_locked(path);
        if (!node) return ENOENT;
        if (node->id == 1) return EBUSY;
        if (!node->is_dir) return ENOTDIR;
        if (!node->children.empty()) return ENOTEMPTY;

        if (!append_record_locked(kOpRmdir, 0, node->id, node->parent_id, 0, ts, 0,
                                  {}, nullptr, 0, 0, nullptr)) {
            return EIO;
        }

        auto pit = by_id_.find(node->parent_id);
        if (pit != by_id_.end()) {
            pit->second->children.erase(node->folded_name);
            pit->second->stat.last_write_time = ts;
        }
        node->parent_id = 0;
        if (dir_count_ > 0) dir_count_--;
        dirty_since_footer_ = true;
        if (node->open_handles == 0) {
            by_id_.erase(node->id);
        } else {
            node->unlinked = true;
        }
        return 0;
    }

    int rename(const std::wstring &from, const std::wstring &to) override {
        if (read_only_) return EROFS;
        std::vector<std::wstring> to_segs;
        split_segments(to, to_segs);
        if (to_segs.empty()) return EINVAL;

        const std::wstring &to_leaf = to_segs.back();
        const std::wstring to_folded = fold_leaf(to_leaf);
        const uint64_t ts = now_filetime();

        std::unique_lock<std::shared_mutex> lk(mu_);
        SlabNode *node = resolve_locked(from);
        if (!node || node->id == 1) return ENOENT;

        SlabNode *to_parent = resolve_parent_locked(to_segs);
        if (!to_parent) return ENOENT;
        if (!to_parent->is_dir) return ENOTDIR;

        if (node->is_dir) {
            for (SlabNode *cur = to_parent; cur != nullptr; cur = parent_of_locked(cur)) {
                if (cur->id == node->id) return EINVAL;
            }
        }

        const bool same_slot = (to_parent->id == node->parent_id && to_folded == node->folded_name);
        if (!same_slot) {
            auto tit = to_parent->children.find(to_folded);
            if (tit != to_parent->children.end()) {
                SlabNode *target = tit->second;
                if (target->is_dir != node->is_dir) {
                    return target->is_dir ? EISDIR : ENOTDIR;
                }
                if (target->is_dir && !target->children.empty()) {
                    return ENOTEMPTY;
                }
                to_parent->children.erase(tit);
                target->parent_id = 0;
                if (target->is_dir) {
                    if (dir_count_ > 0) dir_count_--;
                } else {
                    if (file_count_ > 0) file_count_--;
                }
                if (target->open_handles == 0) {
                    const uint64_t tid = target->id;
                    const bool was_blob = target->is_external_blob;
                    hot_cache_.erase(tid);
                    by_id_.erase(tid);
                    if (was_blob) remove_external_blob_file(tid);
                } else {
                    target->unlinked = true;
                }
            }
            if (SlabNode *old_parent = parent_of_locked(node)) {
                old_parent->children.erase(node->folded_name);
                old_parent->stat.last_write_time = ts;
            }
            node->parent_id = to_parent->id;
            node->name = to_leaf;
            node->folded_name = to_folded;
            to_parent->children[to_folded] = node;
            to_parent->stat.last_write_time = ts;
        } else {
            node->name = to_leaf;
        }
        node->stat.last_write_time = ts;

        const std::string leaf_utf8 = wide_to_utf8(to_leaf);
        if (!append_record_locked(kOpRename, 0, node->id, to_parent->id, 0, ts, 0,
                                  leaf_utf8, nullptr, 0, 0, nullptr)) {
            return EIO;
        }
        dirty_since_footer_ = true;
        return 0;
    }

    int truncate(const std::wstring &path, uint64_t size) override {
        if (read_only_) return EROFS;
        const uint64_t ts = now_filetime();
        std::unique_lock<std::shared_mutex> lk(mu_);
        SlabNode *node = resolve_locked(path);
        if (!node) return ENOENT;
        if (node->is_dir) return EISDIR;
        if (node->has_pending && !flush_node_pending_locked(node)) {
            return EIO;
        }
        if (node->is_external_blob) {
            if (!truncate_external_blob(node->id, size)) return EIO;
        } else if (size > large_blob_threshold_) {
            if (!promote_to_external_blob_locked(node, ts)) return EIO;
            if (!truncate_external_blob(node->id, size)) return EIO;
        }
        if (!append_record_locked(kOpTruncate, 0, node->id, 0, size, ts, 0,
                                  {}, nullptr, 0, 0, nullptr)) {
            return EIO;
        }
        if (!node->is_external_blob && size < node->stat.file_size) {
            truncate_extents(node->extents, size);
        }
        node->stat.file_size = size;
        node->stat.alloc_size = align_alloc_size(size);
        node->stat.last_write_time = ts;
        if (!node->is_external_blob) {
            hot_cache_.truncate(node->id, size);
        }
        dirty_since_footer_ = true;
        return 0;
    }

    int flush(FileHandle fh) override {
        if (read_only_ || !fh) return 0;
        auto *h = static_cast<SlabHandle *>(fh);
        std::unique_lock<std::shared_mutex> lk(mu_);
        auto it = by_id_.find(h->node_id);
        if (it != by_id_.end() && it->second->has_pending && !it->second->unlinked) {
            if (!flush_node_pending_locked(it->second.get())) return EIO;
        }
        return 0;
    }

    bool is_readonly() const override { return read_only_; }

    std::wstring base_path() const override { return base_path_; }

    int create_sparse(const std::wstring &path, uint64_t size,
                      uint32_t attributes, FileHandle *out) override {
        int rc = create(path, attributes, out);
        if (rc != 0) return rc;
        {
            std::unique_lock<std::shared_mutex> lk(mu_);
            if (SlabNode *node = resolve_locked(path)) {
                node->is_sparse_cow = true;
            }
        }
        if (size > 0) {
            rc = truncate(path, size);
            if (rc != 0) {
                close(*out);
                *out = nullptr;
                return rc;
            }
        }
        return 0;
    }

    int query_block(const std::wstring &path, uint64_t block_index, bool *written) override {
        if (!written) return EINVAL;
        std::shared_lock<std::shared_mutex> lk(mu_);
        SlabNode *node = resolve_locked(path);
        if (!node || !node->is_sparse_cow) return ENOENT;
        *written = node->cow_blocks.find(block_index) != node->cow_blocks.end();
        return 0;
    }

    int mark_block(const std::wstring &path, uint64_t block_index) override {
        if (read_only_) return EROFS;
        std::unique_lock<std::shared_mutex> lk(mu_);
        SlabNode *node = resolve_locked(path);
        if (!node) return ENOENT;
        node->cow_blocks.insert(block_index);
        return 0;
    }

    int snapshot(const std::wstring &path, const std::wstring &snapshot_name) override {
        (void)path;
        return create_checkpoint(snapshot_name, nullptr) ? 0 : EIO;
    }

    int rollback(const std::wstring &path, const std::wstring &snapshot_name) override {
        (void)path;
        return rollback_to_checkpoint(snapshot_name) ? 0 : ENOENT;
    }

    // ---- Slab helpers ----

    bool exact_path_lookup(const std::wstring &rel,
                           std::wstring *out_exact_path,
                           std::wstring *out_exact_basename) {
        std::shared_lock<std::shared_mutex> lk(mu_);
        SlabNode *node = resolve_locked(rel);
        if (!node) return false;
        if (out_exact_basename) *out_exact_basename = node->name;
        if (out_exact_path) *out_exact_path = build_exact_path_locked(node);
        return true;
    }

    bool create_checkpoint(const std::wstring &name, uint64_t *out_offset) {
        if (read_only_ || name.empty()) return false;
        const uint64_t ts = now_filetime();
        const std::string utf8_name = wide_to_utf8(name);
        uint64_t offset_now = 0;
        {
            std::unique_lock<std::shared_mutex> lk(mu_);
            if (!flush_all_pending_locked()) return false;
            {
                std::lock_guard<std::mutex> io_lk(io_write_mu_);
                offset_now = slab_end_offset_;
            }
            if (!append_record_locked(kOpCheckpoint, 0, 0, 0, offset_now, ts, 0,
                                      utf8_name, nullptr, 0, 0, nullptr)) {
                return false;
            }
            checkpoints_[fold_leaf(name)] = offset_now;
            dirty_since_footer_ = true;
        }
        if (out_offset) *out_offset = offset_now;
        return true;
    }

    bool rollback_to_checkpoint(const std::wstring &name) {
        if (read_only_ || name.empty()) return false;
        uint64_t target_offset = 0;
        {
            std::shared_lock<std::shared_mutex> lk(mu_);
            auto it = checkpoints_.find(fold_leaf(name));
            if (it == checkpoints_.end()) return false;
            target_offset = it->second;
        }
        if (target_offset < kFileHeaderSize) return false;

        std::unique_lock<std::shared_mutex> lk(mu_);
        std::lock_guard<std::mutex> wlk(io_write_mu_);
        std::lock_guard<std::mutex> rlk(io_read_mu_);

        if (!truncate_slab_file_locked(target_offset)) {
            return false;
        }
        slab_end_offset_ = target_offset;
        slab_end_offset_atomic_.store(target_offset, std::memory_order_relaxed);

        by_id_.clear();
        root_ = nullptr;
        checkpoints_.clear();
        hot_cache_.clear();
        next_id_ = 1;
        file_count_ = 0;
        dir_count_ = 0;
        record_count_.store(0, std::memory_order_relaxed);
        compressed_chunks_.store(0, std::memory_order_relaxed);
        compressed_raw_bytes_.store(0, std::memory_order_relaxed);
        compressed_stored_bytes_.store(0, std::memory_order_relaxed);
        init_root_locked();
        replay_locked(target_offset);
        prune_orphan_blobs_locked();
        dirty_since_footer_ = true;
        return true;
    }

    bool write_footer() {
        if (read_only_) return false;
        std::unique_lock<std::shared_mutex> lk(mu_);
        if (!flush_all_pending_locked()) return false;
        return write_footer_locked();
    }

    bool compact_slab() {
        if (read_only_) return false;

        std::unique_lock<std::shared_mutex> lk(mu_);
        if (!flush_all_pending_locked()) return false;

        std::lock_guard<std::mutex> wlk(io_write_mu_);
        std::lock_guard<std::mutex> rlk(io_read_mu_);

        const std::wstring tmp_path = slab_file_path_ + L".compact.tmp";
#ifdef _WIN32
        HANDLE h_new = CreateFileW(
            tmp_path.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ,
            nullptr,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);
        if (h_new == INVALID_HANDLE_VALUE) return false;
#else
        const std::string tmp_u8 = wide_to_utf8(tmp_path);
        int h_new = ::open(tmp_u8.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0644);
        if (h_new < 0) return false;
#endif

        auto abort_compact = [&]() {
#ifdef _WIN32
            CloseHandle(h_new);
            DeleteFileW(tmp_path.c_str());
#else
            ::close(h_new);
            ::unlink(tmp_u8.c_str());
#endif
            return false;
        };

        uint8_t header[kFileHeaderSize]{};
        std::memcpy(header, kFileMagic, sizeof(kFileMagic));
        if (!raw_write_at_handle(h_new, 0, header, kFileHeaderSize)) {
            return abort_compact();
        }
        uint64_t new_off = kFileHeaderSize;
        uint64_t new_records = 0;
        uint64_t new_comp_chunks = 0;
        uint64_t new_comp_raw = 0;
        uint64_t new_comp_stored = 0;

        auto append_to_new = [&](RecordOp op, uint8_t flags, uint64_t node_id, uint64_t parent_id,
                                 uint64_t offset, uint64_t ts, uint32_t attrs,
                                 const std::string &name_u8, const void *data,
                                 size_t raw_len, size_t stored_len,
                                 uint64_t *out_data_off) -> bool {
            RecordHeader hdr{};
            hdr.magic = kRecordMagic;
            hdr.op = static_cast<uint8_t>(op);
            hdr.flags = flags;
            hdr.name_len = static_cast<uint16_t>(name_u8.size());
            hdr.node_id = node_id;
            hdr.parent_id = parent_id;
            hdr.offset = offset;
            hdr.timestamp = ts;
            hdr.raw_len = static_cast<uint32_t>(raw_len);
            hdr.stored_len = static_cast<uint32_t>(stored_len);
            hdr.attrs = attrs;
            hdr.crc32 = compute_record_crc(hdr, name_u8.data(), name_u8.size(), data, stored_len);
            const size_t meta_len = sizeof(hdr) + name_u8.size();
            if (out_data_off) *out_data_off = new_off + meta_len;

            if (!raw_write_at_handle(h_new, new_off, &hdr, sizeof(hdr))) return false;
            if (!name_u8.empty() &&
                !raw_write_at_handle(h_new, new_off + sizeof(hdr), name_u8.data(), name_u8.size())) {
                return false;
            }
            if (stored_len > 0 &&
                !raw_write_at_handle(h_new, new_off + meta_len, data, stored_len)) {
                return false;
            }
            new_off += meta_len + stored_len;
            new_records++;
            return true;
        };

        // BFS from root_ so parents are always emitted before children
        std::vector<SlabNode *> order;
        order.reserve(by_id_.size());
        std::deque<SlabNode *> q;
        if (root_) q.push_back(root_);
        while (!q.empty()) {
            SlabNode *cur = q.front();
            q.pop_front();
            for (const auto &kv : cur->children) {
                SlabNode *ch = kv.second;
                if (!ch || ch->unlinked) continue;
                order.push_back(ch);
                if (ch->is_dir) q.push_back(ch);
            }
        }

        std::unordered_map<uint64_t, std::vector<SlabExtent>> new_extents_map;
        std::vector<uint8_t> copy_buf;
#ifdef PLYFS_HAVE_LZ4
        std::vector<uint8_t> raw_buf;
#endif

        for (SlabNode *node : order) {
            const std::string name_u8 = wide_to_utf8(node->name);
            if (node->is_dir) {
                if (!append_to_new(kOpMkdir, 0, node->id, node->parent_id, 0,
                                   node->stat.creation_time, node->stat.attributes,
                                   name_u8, nullptr, 0, 0, nullptr)) {
                    return abort_compact();
                }
                if (node->stat.last_write_time != node->stat.creation_time ||
                    node->stat.last_access_time != node->stat.creation_time) {
                    const uint8_t sflags = kSetAttrFlagMtime | kSetAttrFlagAtime;
                    if (!append_to_new(kOpSetAttr, sflags, node->id, 0,
                                       node->stat.last_access_time, node->stat.last_write_time,
                                       node->stat.attributes, {}, nullptr, 0, 0, nullptr)) {
                        return abort_compact();
                    }
                }
                continue;
            }

            if (!append_to_new(kOpCreateFile, 0, node->id, node->parent_id, 0,
                               node->stat.creation_time, node->stat.attributes,
                               name_u8, nullptr, 0, 0, nullptr)) {
                return abort_compact();
            }

            if (node->is_external_blob) {
                if (!append_to_new(kOpBlobPromote, 0, node->id, 0, node->stat.file_size,
                                   node->stat.last_write_time, 0, {}, nullptr, 0, 0, nullptr)) {
                    return abort_compact();
                }
                continue;
            }

            std::vector<SlabExtent> next_exts;
            next_exts.reserve(node->extents.size());
            uint64_t max_covered = 0;

            for (const SlabExtent &e : node->extents) {
                if (!e.compressed || (e.inner_offset == 0 && e.raw_length == e.block_raw_length)) {
                    copy_buf.resize(e.stored_length);
                    if (!read_raw_locked(e.slab_offset, copy_buf.data(), e.stored_length)) {
                        return abort_compact();
                    }
                    uint64_t data_off = 0;
                    const uint8_t flags = e.compressed ? kFlagCompressedLz4 : 0;
                    if (!append_to_new(kOpWrite, flags, node->id, 0, e.file_offset,
                                       node->stat.last_write_time, 0, {},
                                       copy_buf.data(), e.raw_length, e.stored_length, &data_off)) {
                        return abort_compact();
                    }
                    SlabExtent ne = e;
                    ne.slab_offset = data_off;
                    ne.inner_offset = 0;
                    ne.block_raw_length = e.raw_length;
                    next_exts.push_back(ne);
                    if (e.compressed) {
                        new_comp_chunks++;
                        new_comp_raw += e.raw_length;
                        new_comp_stored += e.stored_length;
                    }
                } else {
#ifdef PLYFS_HAVE_LZ4
                    copy_buf.resize(e.stored_length);
                    if (!read_raw_locked(e.slab_offset, copy_buf.data(), e.stored_length)) {
                        return abort_compact();
                    }
                    raw_buf.resize(e.block_raw_length);
                    const int dec = LZ4_decompress_safe(
                        reinterpret_cast<const char *>(copy_buf.data()),
                        reinterpret_cast<char *>(raw_buf.data()),
                        static_cast<int>(e.stored_length),
                        static_cast<int>(e.block_raw_length));
                    if (dec < 0 || static_cast<uint32_t>(dec) != e.block_raw_length) {
                        return abort_compact();
                    }
                    const uint8_t *slice_ptr = raw_buf.data() + e.inner_offset;
                    uint64_t data_off = 0;
                    if (!append_to_new(kOpWrite, 0, node->id, 0, e.file_offset,
                                       node->stat.last_write_time, 0, {},
                                       slice_ptr, e.raw_length, e.raw_length, &data_off)) {
                        return abort_compact();
                    }
                    SlabExtent ne{};
                    ne.file_offset = e.file_offset;
                    ne.slab_offset = data_off;
                    ne.raw_length = e.raw_length;
                    ne.stored_length = e.raw_length;
                    ne.block_raw_length = e.raw_length;
                    ne.inner_offset = 0;
                    ne.compressed = false;
                    next_exts.push_back(ne);
#else
                    return abort_compact();
#endif
                }
                if (e.file_offset + e.raw_length > max_covered) {
                    max_covered = e.file_offset + e.raw_length;
                }
            }
            if (node->stat.file_size > max_covered) {
                if (!append_to_new(kOpTruncate, 0, node->id, 0, node->stat.file_size,
                                   node->stat.last_write_time, 0, {}, nullptr, 0, 0, nullptr)) {
                    return abort_compact();
                }
            }
            if (node->stat.last_write_time != node->stat.creation_time ||
                node->stat.last_access_time != node->stat.creation_time) {
                const uint8_t sflags = kSetAttrFlagMtime | kSetAttrFlagAtime;
                if (!append_to_new(kOpSetAttr, sflags, node->id, 0,
                                   node->stat.last_access_time, node->stat.last_write_time,
                                   node->stat.attributes, {}, nullptr, 0, 0, nullptr)) {
                    return abort_compact();
                }
            }
            new_extents_map[node->id] = std::move(next_exts);
        }

        // Serialize fresh Tail Index Footer directly onto compacted file
        std::vector<uint8_t> footer_payload;
        serialize_footer_payload_locked(new_extents_map, true, new_off, &footer_payload);
        if (!append_to_new(kOpFooter, 0, next_id_, 0, 0, now_filetime(), 0, {},
                           footer_payload.data(), footer_payload.size(), footer_payload.size(),
                           nullptr)) {
            return abort_compact();
        }

#ifdef _WIN32
        FlushFileBuffers(h_new);
        CloseHandle(h_new);
        if (read_handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(read_handle_);
            read_handle_ = INVALID_HANDLE_VALUE;
        }
        if (write_handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(write_handle_);
            write_handle_ = INVALID_HANDLE_VALUE;
        }
        if (!MoveFileExW(tmp_path.c_str(), slab_file_path_.c_str(),
                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            // Reopen old slab best-effort if replace failed
            write_handle_ = CreateFileW(
                slab_file_path_.c_str(), GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            read_handle_ = CreateFileW(
                slab_file_path_.c_str(), GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            DeleteFileW(tmp_path.c_str());
            return false;
        }
        write_handle_ = CreateFileW(
            slab_file_path_.c_str(), GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        read_handle_ = CreateFileW(
            slab_file_path_.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
#else
        ::fsync(h_new);
        ::close(h_new);
        const std::string slab_u8 = wide_to_utf8(slab_file_path_);
        if (::rename(tmp_u8.c_str(), slab_u8.c_str()) != 0) {
            ::unlink(tmp_u8.c_str());
            return false;
        }
        if (fd_ >= 0) ::close(fd_);
        fd_ = ::open(slab_u8.c_str(), O_RDWR, 0644);
#endif

        // Commit updated extents and counters in memory
        for (auto &kv : new_extents_map) {
            auto it = by_id_.find(kv.first);
            if (it != by_id_.end()) {
                it->second->extents = std::move(kv.second);
            }
        }
        checkpoints_.clear();
        slab_end_offset_ = new_off;
        slab_end_offset_atomic_.store(new_off, std::memory_order_relaxed);
        record_count_.store(new_records, std::memory_order_relaxed);
        compressed_chunks_.store(new_comp_chunks, std::memory_order_relaxed);
        compressed_raw_bytes_.store(new_comp_raw, std::memory_order_relaxed);
        compressed_stored_bytes_.store(new_comp_stored, std::memory_order_relaxed);
        compactions_.fetch_add(1, std::memory_order_relaxed);
        dirty_since_footer_ = false;
        prune_orphan_blobs_locked();
        return true;
    }

    int set_node_attrs(const std::wstring &path,
                       bool update_attrs, uint32_t attrs,
                       bool update_mtime, uint64_t mtime_ft,
                       bool update_atime, uint64_t atime_ft) {
        if (read_only_) return EROFS;
        uint8_t sflags = 0;
        if (update_attrs) sflags |= kSetAttrFlagAttrs;
        if (update_mtime) sflags |= kSetAttrFlagMtime;
        if (update_atime) sflags |= kSetAttrFlagAtime;
        if (sflags == 0) return 0;

        std::unique_lock<std::shared_mutex> lk(mu_);
        SlabNode *node = resolve_locked(path);
        if (!node) return ENOENT;

        const uint32_t new_attrs = update_attrs
            ? (node->is_dir ? (attrs | kAttrDirectory) : (attrs & ~kAttrDirectory))
            : node->stat.attributes;
        const uint64_t new_mtime = update_mtime ? mtime_ft : node->stat.last_write_time;
        const uint64_t new_atime = update_atime ? atime_ft : node->stat.last_access_time;

        if (!append_record_locked(kOpSetAttr, sflags, node->id, 0, new_atime, new_mtime,
                                  new_attrs, {}, nullptr, 0, 0, nullptr)) {
            return EIO;
        }
        node->stat.attributes = new_attrs;
        node->stat.last_write_time = new_mtime;
        node->stat.last_access_time = new_atime;
        dirty_since_footer_ = true;
        return 0;
    }

    bool sync_slab() {
        if (read_only_) return true;
        {
            std::unique_lock<std::shared_mutex> lk(mu_);
            if (!flush_all_pending_locked()) return false;
        }
        std::lock_guard<std::mutex> wlk(io_write_mu_);
#ifdef _WIN32
        return write_handle_ != INVALID_HANDLE_VALUE && FlushFileBuffers(write_handle_) != 0;
#else
        return fd_ >= 0 && ::fsync(fd_) == 0;
#endif
    }

    void fill_stats(SlabStats *out) const {
        if (!out) return;
        std::shared_lock<std::shared_mutex> lk(mu_);
        uint64_t live = 0;
        uint64_t ext_cnt = 0;
        uint64_t ext_bytes = 0;
        for (const auto &kv : by_id_) {
            const SlabNode *n = kv.second.get();
            if (!n->is_dir && !n->unlinked) {
                live += n->stat.file_size;
                if (n->is_external_blob) {
                    ext_cnt++;
                    ext_bytes += n->stat.file_size;
                }
            }
        }
        out->slab_bytes = slab_end_offset_atomic_.load(std::memory_order_relaxed);
        out->live_bytes = live;
        out->file_count = file_count_;
        out->dir_count = dir_count_;
        out->record_count = record_count_.load(std::memory_order_relaxed);
        out->checkpoint_count = checkpoints_.size();
        out->hot_cache_bytes = hot_cache_.used_bytes();
        out->hot_cache_hits = hot_cache_.hits();
        out->hot_cache_misses = hot_cache_.misses();
        out->compressed_chunks = compressed_chunks_.load(std::memory_order_relaxed);
        out->compressed_raw_bytes = compressed_raw_bytes_.load(std::memory_order_relaxed);
        out->compressed_stored_bytes = compressed_stored_bytes_.load(std::memory_order_relaxed);
        out->external_blob_count = ext_cnt;
        out->external_blob_bytes = ext_bytes;
        out->compactions = compactions_.load(std::memory_order_relaxed);
        out->loaded_from_footer = loaded_from_footer_;
    }

private:
    void init_root_locked() {
        const uint64_t ts = now_filetime();
        auto root = std::make_unique<SlabNode>();
        root->id = 1;
        root->parent_id = 0;
        root->is_dir = true;
        root->stat.attributes = kAttrDirectory;
        root->stat.creation_time = ts;
        root->stat.last_access_time = ts;
        root->stat.last_write_time = ts;
        root->stat.index_number = 1;
        root->stat.is_directory = true;
        root_ = root.get();
        by_id_[1] = std::move(root);
        next_id_ = 2;
    }

    SlabNode *parent_of_locked(const SlabNode *node) const {
        if (!node || node->parent_id == 0) return nullptr;
        auto it = by_id_.find(node->parent_id);
        return it == by_id_.end() ? nullptr : it->second.get();
    }

    SlabNode *resolve_locked(const std::wstring &raw) const {
        SlabNode *cur = root_;
        if (!cur) return nullptr;
        const size_t n = raw.size();
        size_t i = 0;
        std::wstring seg;
        while (i < n) {
            while (i < n && (raw[i] == L'\\' || raw[i] == L'/')) ++i;
            if (i >= n) break;
            if (!cur->is_dir) return nullptr;
            size_t j = i;
            while (j < n && raw[j] != L'\\' && raw[j] != L'/') ++j;
            seg.assign(raw.data() + i, j - i);
#ifdef _WIN32
            for (wchar_t &c : seg) {
                if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
                else if (c > 127) c = static_cast<wchar_t>(std::towlower(c));
            }
#endif
            auto it = cur->children.find(seg);
            if (it == cur->children.end()) return nullptr;
            cur = it->second;
            i = j;
        }
        return cur;
    }

    SlabNode *resolve_parent_locked(const std::vector<std::wstring> &segs) const {
        SlabNode *cur = root_;
        if (!cur) return nullptr;
        for (size_t idx = 0; idx + 1 < segs.size(); ++idx) {
            if (!cur->is_dir) return nullptr;
            auto it = cur->children.find(fold_leaf(segs[idx]));
            if (it == cur->children.end()) return nullptr;
            cur = it->second;
        }
        return cur;
    }

    std::wstring build_exact_path_locked(const SlabNode *node) const {
        if (!node || node->id == 1) return {};
        std::vector<const std::wstring *> parts;
        for (const SlabNode *cur = node; cur != nullptr && cur->id != 1; cur = parent_of_locked(cur)) {
            parts.push_back(&cur->name);
        }
        size_t total = 0;
        for (size_t i = 0; i < parts.size(); ++i) {
            total += parts[i]->size() + (i > 0 ? 1 : 0);
        }
        std::wstring out;
        out.reserve(total);
        for (size_t i = parts.size(); i > 0; --i) {
            if (!out.empty()) out.push_back(L'\\');
            out.append(*parts[i - 1]);
        }
        return out;
    }

    // ---- L2 External Large-File Blob helpers ----

    std::wstring blob_path_for(uint64_t node_id) const {
        return blobs_dir_path_ +
#ifdef _WIN32
               L"\\"
#else
               L"/"
#endif
               + std::to_wstring(node_id) + L".bin";
    }

    void ensure_blobs_dir() const {
        std::error_code ec;
        std::filesystem::create_directories(make_fs_path(blobs_dir_path_), ec);
    }

    void remove_external_blob_file(uint64_t node_id) const {
        std::error_code ec;
        std::filesystem::remove(make_fs_path(blob_path_for(node_id)), ec);
    }

    void prune_orphan_blobs_locked() const {
        namespace fs = std::filesystem;
        std::error_code ec;
        const fs::path bdir = make_fs_path(blobs_dir_path_);
        if (!fs::is_directory(bdir, ec)) return;
        for (const auto &it : fs::directory_iterator(bdir, ec)) {
            if (!it.is_regular_file(ec)) continue;
            const std::string stem = it.path().stem().string();
            uint64_t nid = 0;
            try {
                nid = std::stoull(stem);
            } catch (...) {
                continue;
            }
            auto bit = by_id_.find(nid);
            if (bit == by_id_.end() || !bit->second->is_external_blob || bit->second->unlinked) {
                fs::remove(it.path(), ec);
            }
        }
    }

    bool promote_to_external_blob_locked(SlabNode *node, uint64_t ts) {
        ensure_blobs_dir();
        const std::wstring bpath = blob_path_for(node->id);
#ifdef _WIN32
        HANDLE hb = CreateFileW(
            bpath.c_str(), GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hb == INVALID_HANDLE_VALUE) return false;
#else
        const std::string bu8 = wide_to_utf8(bpath);
        int hb = ::open(bu8.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0644);
        if (hb < 0) return false;
#endif
        bool ok = true;
#ifdef PLYFS_HAVE_LZ4
        std::vector<uint8_t> comp_buf;
#endif
        std::vector<uint8_t> raw_buf;
        for (const SlabExtent &e : node->extents) {
            if (!e.compressed) {
                raw_buf.resize(e.raw_length);
                if (!read_slab_exact(e.slab_offset, raw_buf.data(), e.raw_length) ||
                    !raw_write_at_handle(hb, e.file_offset, raw_buf.data(), e.raw_length)) {
                    ok = false;
                    break;
                }
            } else {
#ifdef PLYFS_HAVE_LZ4
                comp_buf.resize(e.stored_length);
                raw_buf.resize(e.block_raw_length);
                if (!read_slab_exact(e.slab_offset, comp_buf.data(), e.stored_length)) {
                    ok = false;
                    break;
                }
                const int dec = LZ4_decompress_safe(
                    reinterpret_cast<const char *>(comp_buf.data()),
                    reinterpret_cast<char *>(raw_buf.data()),
                    static_cast<int>(e.stored_length),
                    static_cast<int>(e.block_raw_length));
                if (dec < 0 || static_cast<uint32_t>(dec) != e.block_raw_length ||
                    !raw_write_at_handle(hb, e.file_offset, raw_buf.data() + e.inner_offset,
                                         e.raw_length)) {
                    ok = false;
                    break;
                }
#else
                ok = false;
                break;
#endif
            }
        }
        if (ok && node->has_pending && !node->pending_buf.empty()) {
            ok = raw_write_at_handle(hb, node->pending_offset, node->pending_buf.data(),
                                     node->pending_buf.size());
        }
        if (ok && node->stat.file_size > 0) {
#ifdef _WIN32
            LARGE_INTEGER li{};
            li.QuadPart = static_cast<LONGLONG>(node->stat.file_size);
            ok = SetFilePointerEx(hb, li, nullptr, FILE_BEGIN) != 0 && SetEndOfFile(hb) != 0;
#else
            ok = (::ftruncate(hb, static_cast<off_t>(node->stat.file_size)) == 0);
#endif
        }
#ifdef _WIN32
        CloseHandle(hb);
#else
        ::close(hb);
#endif
        if (!ok) {
            remove_external_blob_file(node->id);
            return false;
        }
        if (!append_record_locked(kOpBlobPromote, 0, node->id, 0, node->stat.file_size, ts, 0,
                                  {}, nullptr, 0, 0, nullptr)) {
            remove_external_blob_file(node->id);
            return false;
        }
        node->is_external_blob = true;
        node->extents.clear();
        node->pending_buf.clear();
        node->has_pending = false;
        hot_cache_.erase(node->id);
        return true;
    }

    bool write_external_blob(uint64_t node_id, uint64_t offset, const void *buf, size_t len,
                             uint64_t /*new_size*/) const {
        const std::wstring bpath = blob_path_for(node_id);
#ifdef _WIN32
        HANDLE hb = CreateFileW(
            bpath.c_str(), GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hb == INVALID_HANDLE_VALUE) return false;
        const bool ok = raw_write_at_handle(hb, offset, buf, len);
        CloseHandle(hb);
        return ok;
#else
        const std::string bu8 = wide_to_utf8(bpath);
        int hb = ::open(bu8.c_str(), O_RDWR | O_CREAT, 0644);
        if (hb < 0) return false;
        const bool ok = raw_write_at_handle(hb, offset, buf, len);
        ::close(hb);
        return ok;
#endif
    }

    bool read_external_blob(uint64_t node_id, uint64_t offset, void *buf, size_t len) const {
        if (len == 0) return true;
        const std::wstring bpath = blob_path_for(node_id);
#ifdef _WIN32
        HANDLE hb = CreateFileW(
            bpath.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hb == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER fsz{};
        uint64_t phys = 0;
        if (GetFileSizeEx(hb, &fsz)) phys = static_cast<uint64_t>(fsz.QuadPart);
        if (offset >= phys) {
            std::memset(buf, 0, len);
            CloseHandle(hb);
            return true;
        }
        const size_t avail = static_cast<size_t>(std::min<uint64_t>(len, phys - offset));
        const bool ok = raw_read_at_handle(hb, offset, buf, avail);
        if (ok && avail < len) {
            std::memset(static_cast<uint8_t *>(buf) + avail, 0, len - avail);
        }
        CloseHandle(hb);
        return ok;
#else
        const std::string bu8 = wide_to_utf8(bpath);
        int hb = ::open(bu8.c_str(), O_RDONLY);
        if (hb < 0) return false;
        struct stat st{};
        uint64_t phys = 0;
        if (::fstat(hb, &st) == 0) phys = static_cast<uint64_t>(st.st_size);
        if (offset >= phys) {
            std::memset(buf, 0, len);
            ::close(hb);
            return true;
        }
        const size_t avail = static_cast<size_t>(std::min<uint64_t>(len, phys - offset));
        const bool ok = raw_read_at_handle(hb, offset, buf, avail);
        if (ok && avail < len) {
            std::memset(static_cast<uint8_t *>(buf) + avail, 0, len - avail);
        }
        ::close(hb);
        return ok;
#endif
    }

    bool truncate_external_blob(uint64_t node_id, uint64_t new_size) const {
        const std::wstring bpath = blob_path_for(node_id);
#ifdef _WIN32
        HANDLE hb = CreateFileW(
            bpath.c_str(), GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hb == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER li{};
        li.QuadPart = static_cast<LONGLONG>(new_size);
        const bool ok = SetFilePointerEx(hb, li, nullptr, FILE_BEGIN) != 0 && SetEndOfFile(hb) != 0;
        CloseHandle(hb);
        return ok;
#else
        const std::string bu8 = wide_to_utf8(bpath);
        int hb = ::open(bu8.c_str(), O_RDWR | O_CREAT, 0644);
        if (hb < 0) return false;
        const bool ok = (::ftruncate(hb, static_cast<off_t>(new_size)) == 0);
        ::close(hb);
        return ok;
#endif
    }

    // ---- Tail Index Footer serialization / deserialization ----

    static void push_bytes(std::vector<uint8_t> &out, const void *src, size_t len) {
        if (len == 0) return;
        const size_t old = out.size();
        out.resize(old + len);
        std::memcpy(out.data() + old, src, len);
    }

    void serialize_footer_payload_locked(
        const std::unordered_map<uint64_t, std::vector<SlabExtent>> &ext_override,
        bool drop_checkpoints,
        uint64_t footer_record_offset,
        std::vector<uint8_t> *out) const {
        out->clear();
        std::vector<const SlabNode *> order;
        order.reserve(by_id_.size());
        std::deque<const SlabNode *> q;
        if (root_) q.push_back(root_);
        while (!q.empty()) {
            const SlabNode *cur = q.front();
            q.pop_front();
            for (const auto &kv : cur->children) {
                const SlabNode *ch = kv.second;
                if (!ch || ch->unlinked) continue;
                order.push_back(ch);
                if (ch->is_dir) q.push_back(ch);
            }
        }

        const uint32_t node_count = static_cast<uint32_t>(order.size());
        const uint32_t cp_count = drop_checkpoints ? 0u : static_cast<uint32_t>(checkpoints_.size());
        push_bytes(*out, &next_id_, sizeof(next_id_));
        push_bytes(*out, &node_count, sizeof(node_count));
        push_bytes(*out, &cp_count, sizeof(cp_count));

        for (const SlabNode *n : order) {
            const std::string name_u8 = wide_to_utf8(n->name);
            const std::vector<SlabExtent> *exts = &n->extents;
            auto oit = ext_override.find(n->id);
            if (oit != ext_override.end()) exts = &oit->second;

            FooterNodeWire nw{};
            nw.id = n->id;
            nw.parent_id = n->parent_id;
            nw.file_size = n->stat.file_size;
            nw.creation_time = n->stat.creation_time;
            nw.last_access_time = n->stat.last_access_time;
            nw.last_write_time = n->stat.last_write_time;
            nw.attributes = n->stat.attributes;
            nw.name_len = static_cast<uint16_t>(name_u8.size());
            nw.node_flags = (n->is_dir ? kNodeFlagDir : 0) |
                            (n->is_external_blob ? kNodeFlagExternalBlob : 0) |
                            (n->is_sparse_cow ? kNodeFlagSparseCow : 0);
            nw.extent_count = n->is_external_blob ? 0u : static_cast<uint32_t>(exts->size());
            push_bytes(*out, &nw, sizeof(nw));
            push_bytes(*out, name_u8.data(), name_u8.size());
            if (!n->is_external_blob) {
                for (const SlabExtent &e : *exts) {
                    FooterExtentWire ew{};
                    ew.file_offset = e.file_offset;
                    ew.slab_offset = e.slab_offset;
                    ew.raw_length = e.raw_length;
                    ew.stored_length = e.stored_length;
                    ew.block_raw_length = e.block_raw_length;
                    ew.inner_offset = e.inner_offset;
                    ew.compressed = e.compressed ? 1 : 0;
                    push_bytes(*out, &ew, sizeof(ew));
                }
            }
        }

        if (!drop_checkpoints) {
            for (const auto &kv : checkpoints_) {
                const std::string cname = wide_to_utf8(kv.first);
                const uint16_t clen = static_cast<uint16_t>(cname.size());
                push_bytes(*out, &clen, sizeof(clen));
                push_bytes(*out, &kv.second, sizeof(kv.second));
                push_bytes(*out, cname.data(), cname.size());
            }
        }

        FooterTrailer tr{};
        tr.footer_record_offset = footer_record_offset;
        tr.footer_body_len = static_cast<uint32_t>(out->size());
        tr.footer_version = kFooterVersion;
        tr.live_file_count = file_count_;
        tr.trailer_magic = kTrailerMagic;
        tr.trailer_crc32 = compute_trailer_crc(tr);
        push_bytes(*out, &tr, sizeof(tr));
    }

    bool write_footer_locked() {
        uint64_t rec_off = 0;
        {
            std::lock_guard<std::mutex> wlk(io_write_mu_);
            rec_off = slab_end_offset_;
        }
        std::vector<uint8_t> payload;
        static const std::unordered_map<uint64_t, std::vector<SlabExtent>> kEmpty;
        serialize_footer_payload_locked(kEmpty, false, rec_off, &payload);
        if (!append_record_locked(kOpFooter, 0, next_id_, 0, 0, now_filetime(), 0, {},
                                  payload.data(), payload.size(), payload.size(), nullptr)) {
            return false;
        }
        dirty_since_footer_ = false;
        return true;
    }

    bool try_load_from_tail_footer_locked(uint64_t file_size) {
        if (file_size < kFileHeaderSize + sizeof(RecordHeader) + sizeof(FooterTrailer)) {
            return false;
        }
        FooterTrailer tr{};
        if (!read_raw_locked(file_size - sizeof(FooterTrailer), &tr, sizeof(tr))) {
            return false;
        }
        if (tr.trailer_magic != kTrailerMagic || tr.footer_version != kFooterVersion ||
            tr.trailer_crc32 != compute_trailer_crc(tr)) {
            return false;
        }
        if (tr.footer_record_offset < kFileHeaderSize ||
            tr.footer_record_offset + sizeof(RecordHeader) + tr.footer_body_len + sizeof(FooterTrailer) != file_size) {
            return false;
        }

        RecordHeader hdr{};
        if (!read_raw_locked(tr.footer_record_offset, &hdr, sizeof(hdr))) return false;
        if (hdr.magic != kRecordMagic || hdr.op != kOpFooter || hdr.name_len != 0 ||
            hdr.stored_len != tr.footer_body_len + sizeof(FooterTrailer)) {
            return false;
        }

        std::vector<uint8_t> buf(hdr.stored_len);
        if (!read_raw_locked(tr.footer_record_offset + sizeof(hdr), buf.data(), buf.size())) {
            return false;
        }
        if (compute_record_crc(hdr, nullptr, 0, buf.data(), buf.size()) != hdr.crc32) {
            return false;
        }

        // Deserialize body [0 .. tr.footer_body_len)
        size_t pos = 0;
        const size_t limit = tr.footer_body_len;
        auto read_pod = [&](void *dst, size_t n) -> bool {
            if (pos + n > limit) return false;
            std::memcpy(dst, buf.data() + pos, n);
            pos += n;
            return true;
        };

        uint64_t saved_next_id = 0;
        uint32_t node_count = 0;
        uint32_t cp_count = 0;
        if (!read_pod(&saved_next_id, sizeof(saved_next_id)) ||
            !read_pod(&node_count, sizeof(node_count)) ||
            !read_pod(&cp_count, sizeof(cp_count))) {
            return false;
        }

        by_id_.clear();
        root_ = nullptr;
        checkpoints_.clear();
        file_count_ = 0;
        dir_count_ = 0;
        init_root_locked();

        uint64_t comp_chunks = 0;
        uint64_t comp_raw = 0;
        uint64_t comp_stored = 0;

        for (uint32_t i = 0; i < node_count; ++i) {
            FooterNodeWire nw{};
            if (!read_pod(&nw, sizeof(nw))) return false;
            if (pos + nw.name_len > limit) return false;
            const std::wstring name_w =
                utf8_to_wide(reinterpret_cast<const char *>(buf.data() + pos), nw.name_len);
            pos += nw.name_len;

            auto pit = by_id_.find(nw.parent_id);
            if (pit == by_id_.end() || !pit->second->is_dir) return false;

            auto node = std::make_unique<SlabNode>();
            node->id = nw.id;
            node->parent_id = nw.parent_id;
            node->is_dir = (nw.node_flags & kNodeFlagDir) != 0;
            node->is_external_blob = (nw.node_flags & kNodeFlagExternalBlob) != 0;
            node->is_sparse_cow = (nw.node_flags & kNodeFlagSparseCow) != 0;
            node->name = name_w;
            node->folded_name = fold_leaf(name_w);
            node->stat.file_size = nw.file_size;
            node->stat.alloc_size = align_alloc_size(nw.file_size);
            node->stat.creation_time = nw.creation_time;
            node->stat.last_access_time = nw.last_access_time;
            node->stat.last_write_time = nw.last_write_time;
            node->stat.attributes = nw.attributes;
            node->stat.index_number = nw.id;
            node->stat.is_directory = node->is_dir;

            node->extents.reserve(nw.extent_count);
            for (uint32_t j = 0; j < nw.extent_count; ++j) {
                FooterExtentWire ew{};
                if (!read_pod(&ew, sizeof(ew))) return false;
                SlabExtent e{};
                e.file_offset = ew.file_offset;
                e.slab_offset = ew.slab_offset;
                e.raw_length = ew.raw_length;
                e.stored_length = ew.stored_length;
                e.block_raw_length = ew.block_raw_length;
                e.inner_offset = ew.inner_offset;
                e.compressed = ew.compressed != 0;
                if (e.compressed) {
                    comp_chunks++;
                    comp_raw += e.raw_length;
                    comp_stored += e.stored_length;
                }
                node->extents.push_back(e);
            }

            SlabNode *raw = node.get();
            pit->second->children[raw->folded_name] = raw;
            by_id_[raw->id] = std::move(node);
            if (raw->is_dir) dir_count_++; else file_count_++;
            if (raw->id >= next_id_) next_id_ = raw->id + 1;
        }

        for (uint32_t i = 0; i < cp_count; ++i) {
            uint16_t clen = 0;
            uint64_t coff = 0;
            if (!read_pod(&clen, sizeof(clen)) || !read_pod(&coff, sizeof(coff))) return false;
            if (pos + clen > limit) return false;
            const std::wstring cname =
                utf8_to_wide(reinterpret_cast<const char *>(buf.data() + pos), clen);
            pos += clen;
            checkpoints_[fold_leaf(cname)] = coff;
        }

        if (saved_next_id > next_id_) next_id_ = saved_next_id;
        compressed_chunks_.store(comp_chunks, std::memory_order_relaxed);
        compressed_raw_bytes_.store(comp_raw, std::memory_order_relaxed);
        compressed_stored_bytes_.store(comp_stored, std::memory_order_relaxed);
        loaded_from_footer_ = true;
        return true;
    }

    bool write_chunked_wal_locked(SlabNode *node, uint64_t offset,
                                  const uint8_t *src, size_t size, uint64_t ts) {
        size_t done = 0;
        while (done < size) {
            const size_t chunk = std::min<size_t>(size - done, kLz4ChunkBytes);
            const uint8_t *raw_ptr = src + done;
            const void *store_ptr = raw_ptr;
            size_t store_len = chunk;
            uint8_t flags = 0;

#ifdef PLYFS_HAVE_LZ4
            if (chunk >= kLz4MinBytes) {
                const int max_dst = LZ4_compressBound(static_cast<int>(chunk));
                if (max_dst > 0) {
                    lz4_scratch_.resize(static_cast<size_t>(max_dst));
                    const int clen = LZ4_compress_default(
                        reinterpret_cast<const char *>(raw_ptr),
                        reinterpret_cast<char *>(lz4_scratch_.data()),
                        static_cast<int>(chunk),
                        max_dst);
                    if (clen > 0 && static_cast<size_t>(clen) <= (chunk * 85u) / 100u) {
                        store_ptr = lz4_scratch_.data();
                        store_len = static_cast<size_t>(clen);
                        flags = kFlagCompressedLz4;
                    }
                }
            }
#endif

            uint64_t data_slab_off = 0;
            if (!append_record_locked(kOpWrite, flags, node->id, 0, offset + done, ts, 0,
                                      {}, store_ptr, chunk, store_len, &data_slab_off)) {
                return false;
            }
            SlabExtent ext{};
            ext.file_offset = offset + done;
            ext.slab_offset = data_slab_off;
            ext.raw_length = static_cast<uint32_t>(chunk);
            ext.stored_length = static_cast<uint32_t>(store_len);
            ext.block_raw_length = static_cast<uint32_t>(chunk);
            ext.inner_offset = 0;
            ext.compressed = (flags & kFlagCompressedLz4) != 0;
            insert_extent(node->extents, ext);

            if (ext.compressed) {
                compressed_chunks_.fetch_add(1, std::memory_order_relaxed);
                compressed_raw_bytes_.fetch_add(chunk, std::memory_order_relaxed);
                compressed_stored_bytes_.fetch_add(store_len, std::memory_order_relaxed);
            }
            done += chunk;
        }
        return true;
    }

    bool flush_node_pending_locked(SlabNode *node) {
        if (!node || !node->has_pending) return true;
        const bool ok = write_chunked_wal_locked(
            node, node->pending_offset, node->pending_buf.data(),
            node->pending_buf.size(), node->pending_ts);
        node->pending_buf.clear();
        node->has_pending = false;
        return ok;
    }

    bool flush_all_pending_locked() {
        for (auto &kv : by_id_) {
            SlabNode *node = kv.second.get();
            if (node && node->has_pending && !node->unlinked) {
                if (!flush_node_pending_locked(node)) return false;
            }
        }
        return true;
    }

    void open_and_replay_slab() {
        std::unique_lock<std::shared_mutex> lk(mu_);
        std::lock_guard<std::mutex> wlk(io_write_mu_);
        std::lock_guard<std::mutex> rlk(io_read_mu_);

        uint64_t file_size = 0;
#ifdef _WIN32
        if (read_only_) {
            read_handle_ = CreateFileW(
                slab_file_path_.c_str(), GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (read_handle_ == INVALID_HANDLE_VALUE) return;
            LARGE_INTEGER fsz{};
            if (!GetFileSizeEx(read_handle_, &fsz)) return;
            file_size = static_cast<uint64_t>(fsz.QuadPart);
        } else {
            write_handle_ = CreateFileW(
                slab_file_path_.c_str(), GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (write_handle_ == INVALID_HANDLE_VALUE) return;
            read_handle_ = CreateFileW(
                slab_file_path_.c_str(), GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            LARGE_INTEGER fsz{};
            if (!GetFileSizeEx(write_handle_, &fsz)) return;
            file_size = static_cast<uint64_t>(fsz.QuadPart);
        }
#else
        const std::string p8 = wide_to_utf8(slab_file_path_);
        fd_ = ::open(p8.c_str(), read_only_ ? O_RDONLY : (O_RDWR | O_CREAT), 0644);
        if (fd_ < 0) return;
        struct stat st{};
        if (::fstat(fd_, &st) != 0) return;
        file_size = static_cast<uint64_t>(st.st_size);
#endif

        if (file_size < kFileHeaderSize) {
            if (read_only_) return;
            uint8_t header[kFileHeaderSize]{};
            std::memcpy(header, kFileMagic, sizeof(kFileMagic));
            truncate_slab_file_locked(0);
            write_raw_at_locked(0, header, kFileHeaderSize);
            slab_end_offset_ = kFileHeaderSize;
            slab_end_offset_atomic_.store(slab_end_offset_, std::memory_order_relaxed);
            return;
        }

        uint8_t header[kFileHeaderSize]{};
        if (!read_raw_locked(0, header, kFileHeaderSize) ||
            std::memcmp(header, kFileMagic, sizeof(kFileMagic)) != 0) {
            if (read_only_) return;
            std::memset(header, 0, sizeof(header));
            std::memcpy(header, kFileMagic, sizeof(kFileMagic));
            truncate_slab_file_locked(0);
            write_raw_at_locked(0, header, kFileHeaderSize);
            slab_end_offset_ = kFileHeaderSize;
            slab_end_offset_atomic_.store(slab_end_offset_, std::memory_order_relaxed);
            return;
        }

        // Fast path: O(live_nodes) cold reopen from Tail Index Footer!
        if (try_load_from_tail_footer_locked(file_size)) {
            slab_end_offset_ = file_size;
            slab_end_offset_atomic_.store(file_size, std::memory_order_relaxed);
            return;
        }

        // Fallback: full CRC32-verified WAL replay (unclean shutdown / mid-write tail)
        by_id_.clear();
        root_ = nullptr;
        checkpoints_.clear();
        file_count_ = 0;
        dir_count_ = 0;
        init_root_locked();
        const uint64_t valid_end = replay_locked(file_size);
        if (!read_only_ && valid_end < file_size) {
            truncate_slab_file_locked(valid_end);
        }
        slab_end_offset_ = valid_end;
        slab_end_offset_atomic_.store(slab_end_offset_, std::memory_order_relaxed);
    }

    uint64_t replay_locked(uint64_t limit_offset) {
        uint64_t pos = kFileHeaderSize;
        std::vector<uint8_t> name_buf;
        while (pos + sizeof(RecordHeader) <= limit_offset) {
            RecordHeader hdr{};
            if (!read_raw_locked(pos, &hdr, sizeof(hdr))) break;
            if (hdr.magic != kRecordMagic) break;

            const uint64_t body_len =
                static_cast<uint64_t>(hdr.name_len) + static_cast<uint64_t>(hdr.stored_len);
            if (pos + sizeof(hdr) + body_len > limit_offset) break;

            name_buf.resize(hdr.name_len);
            if (hdr.name_len > 0 &&
                !read_raw_locked(pos + sizeof(hdr), name_buf.data(), hdr.name_len)) {
                break;
            }

            const uint64_t data_slab_off = pos + sizeof(hdr) + hdr.name_len;
            RecordHeader hdr_zero = hdr;
            hdr_zero.crc32 = 0;
            uint32_t crc = crc32_update(0, reinterpret_cast<const uint8_t *>(&hdr_zero), sizeof(hdr_zero));
            if (hdr.name_len > 0) {
                crc = crc32_update(crc, name_buf.data(), hdr.name_len);
            }
            bool io_ok = true;
            if (hdr.stored_len > 0) {
                uint8_t chunk[65536];
                uint64_t rem = hdr.stored_len;
                uint64_t cur = data_slab_off;
                while (rem > 0) {
                    const size_t n = static_cast<size_t>(std::min<uint64_t>(rem, sizeof(chunk)));
                    if (!read_raw_locked(cur, chunk, n)) {
                        io_ok = false;
                        break;
                    }
                    crc = crc32_update(crc, chunk, n);
                    cur += n;
                    rem -= n;
                }
            }
            if (!io_ok || crc != hdr.crc32) break;

            if (hdr.op != kOpFooter) {
                const std::wstring name_w =
                    utf8_to_wide(reinterpret_cast<const char *>(name_buf.data()), hdr.name_len);
                apply_replayed_record_locked(hdr, name_w, data_slab_off);
                record_count_.fetch_add(1, std::memory_order_relaxed);
            }
            pos += sizeof(hdr) + body_len;
        }
        return pos;
    }

    void apply_replayed_record_locked(const RecordHeader &hdr,
                                      const std::wstring &name_w,
                                      uint64_t data_slab_off) {
        if (hdr.node_id >= next_id_) {
            next_id_ = hdr.node_id + 1;
        }
        switch (hdr.op) {
            case kOpCreateFile:
            case kOpMkdir: {
                auto pit = by_id_.find(hdr.parent_id);
                if (pit == by_id_.end() || !pit->second->is_dir) return;
                const std::wstring folded = fold_leaf(name_w);
                if (pit->second->children.find(folded) != pit->second->children.end()) return;

                auto node = std::make_unique<SlabNode>();
                node->id = hdr.node_id;
                node->parent_id = hdr.parent_id;
                node->is_dir = (hdr.op == kOpMkdir);
                node->name = name_w;
                node->folded_name = folded;
                node->stat.attributes = hdr.attrs ? hdr.attrs : (node->is_dir ? kAttrDirectory : kAttrArchive);
                node->stat.creation_time = hdr.timestamp;
                node->stat.last_access_time = hdr.timestamp;
                node->stat.last_write_time = hdr.timestamp;
                node->stat.index_number = node->id;
                node->stat.is_directory = node->is_dir;

                SlabNode *raw = node.get();
                pit->second->children[folded] = raw;
                by_id_[raw->id] = std::move(node);
                if (raw->is_dir) dir_count_++; else file_count_++;
                break;
            }
            case kOpWrite: {
                auto it = by_id_.find(hdr.node_id);
                if (it == by_id_.end() || it->second->is_dir) return;
                SlabNode *node = it->second.get();
                SlabExtent ext{};
                ext.file_offset = hdr.offset;
                ext.slab_offset = data_slab_off;
                ext.raw_length = hdr.raw_len;
                ext.stored_length = hdr.stored_len;
                ext.block_raw_length = hdr.raw_len;
                ext.inner_offset = 0;
                ext.compressed = (hdr.flags & kFlagCompressedLz4) != 0;
                insert_extent(node->extents, ext);
                const uint64_t end_off = hdr.offset + hdr.raw_len;
                if (end_off > node->stat.file_size) {
                    node->stat.file_size = end_off;
                    node->stat.alloc_size = align_alloc_size(end_off);
                }
                node->stat.last_write_time = hdr.timestamp;
                if (ext.compressed) {
                    compressed_chunks_.fetch_add(1, std::memory_order_relaxed);
                    compressed_raw_bytes_.fetch_add(hdr.raw_len, std::memory_order_relaxed);
                    compressed_stored_bytes_.fetch_add(hdr.stored_len, std::memory_order_relaxed);
                }
                break;
            }
            case kOpBlobPromote: {
                auto it = by_id_.find(hdr.node_id);
                if (it == by_id_.end() || it->second->is_dir) return;
                SlabNode *node = it->second.get();
                node->is_external_blob = true;
                node->extents.clear();
                node->stat.file_size = hdr.offset;
                node->stat.alloc_size = align_alloc_size(hdr.offset);
                node->stat.last_write_time = hdr.timestamp;
                break;
            }
            case kOpTruncate: {
                auto it = by_id_.find(hdr.node_id);
                if (it == by_id_.end() || it->second->is_dir) return;
                SlabNode *node = it->second.get();
                if (!node->is_external_blob && hdr.offset < node->stat.file_size) {
                    truncate_extents(node->extents, hdr.offset);
                }
                node->stat.file_size = hdr.offset;
                node->stat.alloc_size = align_alloc_size(hdr.offset);
                node->stat.last_write_time = hdr.timestamp;
                break;
            }
            case kOpUnlink:
            case kOpRmdir: {
                auto it = by_id_.find(hdr.node_id);
                if (it == by_id_.end()) return;
                SlabNode *node = it->second.get();
                if (SlabNode *parent = parent_of_locked(node)) {
                    parent->children.erase(node->folded_name);
                }
                const bool was_dir = node->is_dir;
                by_id_.erase(it);
                if (was_dir) { if (dir_count_ > 0) dir_count_--; }
                else { if (file_count_ > 0) file_count_--; }
                break;
            }
            case kOpRename: {
                auto it = by_id_.find(hdr.node_id);
                auto tpit = by_id_.find(hdr.parent_id);
                if (it == by_id_.end() || tpit == by_id_.end() || !tpit->second->is_dir) return;
                SlabNode *node = it->second.get();
                SlabNode *to_parent = tpit->second.get();
                const std::wstring to_folded = fold_leaf(name_w);
                const bool same_slot = (to_parent->id == node->parent_id && to_folded == node->folded_name);
                if (!same_slot) {
                    auto tit = to_parent->children.find(to_folded);
                    if (tit != to_parent->children.end()) {
                        SlabNode *target = tit->second;
                        const bool tdir = target->is_dir;
                        const uint64_t tid = target->id;
                        to_parent->children.erase(tit);
                        by_id_.erase(tid);
                        if (tdir) { if (dir_count_ > 0) dir_count_--; }
                        else { if (file_count_ > 0) file_count_--; }
                    }
                    if (SlabNode *old_parent = parent_of_locked(node)) {
                        old_parent->children.erase(node->folded_name);
                    }
                    node->parent_id = to_parent->id;
                    node->name = name_w;
                    node->folded_name = to_folded;
                    to_parent->children[to_folded] = node;
                } else {
                    node->name = name_w;
                }
                node->stat.last_write_time = hdr.timestamp;
                break;
            }
            case kOpCheckpoint: {
                if (!name_w.empty()) {
                    checkpoints_[fold_leaf(name_w)] = hdr.offset;
                }
                break;
            }
            case kOpSetAttr: {
                auto it = by_id_.find(hdr.node_id);
                if (it == by_id_.end()) return;
                SlabNode *node = it->second.get();
                if ((hdr.flags & kSetAttrFlagAttrs) != 0) {
                    node->stat.attributes = node->is_dir
                        ? (hdr.attrs | kAttrDirectory)
                        : (hdr.attrs & ~kAttrDirectory);
                }
                if ((hdr.flags & kSetAttrFlagMtime) != 0) {
                    node->stat.last_write_time = hdr.timestamp;
                }
                if ((hdr.flags & kSetAttrFlagAtime) != 0) {
                    node->stat.last_access_time = hdr.offset;
                }
                break;
            }
            default:
                break;
        }
    }

    bool append_record_locked(RecordOp op,
                              uint8_t flags,
                              uint64_t node_id,
                              uint64_t parent_id,
                              uint64_t offset,
                              uint64_t timestamp,
                              uint32_t attrs,
                              const std::string &name_utf8,
                              const void *stored_data,
                              size_t raw_len,
                              size_t stored_len,
                              uint64_t *out_data_slab_offset) {
        if (name_utf8.size() > UINT16_MAX || raw_len > UINT32_MAX || stored_len > UINT32_MAX) {
            return false;
        }

        RecordHeader hdr{};
        hdr.magic = kRecordMagic;
        hdr.op = static_cast<uint8_t>(op);
        hdr.flags = flags;
        hdr.name_len = static_cast<uint16_t>(name_utf8.size());
        hdr.node_id = node_id;
        hdr.parent_id = parent_id;
        hdr.offset = offset;
        hdr.timestamp = timestamp;
        hdr.raw_len = static_cast<uint32_t>(raw_len);
        hdr.stored_len = static_cast<uint32_t>(stored_len);
        hdr.attrs = attrs;
        hdr.crc32 = compute_record_crc(
            hdr, name_utf8.data(), name_utf8.size(), stored_data, stored_len);

        const size_t meta_total = sizeof(hdr) + name_utf8.size();

        std::lock_guard<std::mutex> wlk(io_write_mu_);
        const uint64_t start_off = slab_end_offset_;
        if (out_data_slab_offset) {
            *out_data_slab_offset = start_off + meta_total;
        }

        if (meta_total + stored_len <= 262144u) {
            write_scratch_.resize(meta_total + stored_len);
            std::memcpy(write_scratch_.data(), &hdr, sizeof(hdr));
            if (!name_utf8.empty()) {
                std::memcpy(write_scratch_.data() + sizeof(hdr), name_utf8.data(), name_utf8.size());
            }
            if (stored_len > 0) {
                std::memcpy(write_scratch_.data() + meta_total, stored_data, stored_len);
            }
            if (!write_raw_at_locked(start_off, write_scratch_.data(), write_scratch_.size())) {
                return false;
            }
        } else {
            write_scratch_.resize(meta_total);
            std::memcpy(write_scratch_.data(), &hdr, sizeof(hdr));
            if (!name_utf8.empty()) {
                std::memcpy(write_scratch_.data() + sizeof(hdr), name_utf8.data(), name_utf8.size());
            }
            if (!write_raw_at_locked(start_off, write_scratch_.data(), meta_total)) {
                return false;
            }
            if (stored_len > 0 &&
                !write_raw_at_locked(start_off + meta_total, stored_data, stored_len)) {
                return false;
            }
        }

        slab_end_offset_ = start_off + meta_total + stored_len;
        slab_end_offset_atomic_.store(slab_end_offset_, std::memory_order_relaxed);
        record_count_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    bool write_raw_at_locked(uint64_t offset, const void *buf, size_t len) {
#ifdef _WIN32
        return raw_write_at_handle(write_handle_, offset, buf, len);
#else
        return raw_write_at_handle(fd_, offset, buf, len);
#endif
    }

    bool read_slab_exact(uint64_t offset, void *buf, size_t len) {
        if (len == 0) return true;
#ifdef _WIN32
        std::lock_guard<std::mutex> rlk(io_read_mu_);
        return read_raw_locked(offset, buf, len);
#else
        return read_raw_locked(offset, buf, len);
#endif
    }

    bool read_raw_locked(uint64_t offset, void *buf, size_t len) {
#ifdef _WIN32
        HANDLE h = (read_handle_ != INVALID_HANDLE_VALUE) ? read_handle_ : write_handle_;
        return raw_read_at_handle(h, offset, buf, len);
#else
        return raw_read_at_handle(fd_, offset, buf, len);
#endif
    }

    bool truncate_slab_file_locked(uint64_t new_size) {
#ifdef _WIN32
        if (write_handle_ == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER li{};
        li.QuadPart = static_cast<LONGLONG>(new_size);
        return SetFilePointerEx(write_handle_, li, nullptr, FILE_BEGIN) != 0 &&
               SetEndOfFile(write_handle_) != 0;
#else
        return fd_ >= 0 && ::ftruncate(fd_, static_cast<off_t>(new_size)) == 0;
#endif
    }

    void close_slab_handles() {
        std::lock_guard<std::mutex> wlk(io_write_mu_);
        std::lock_guard<std::mutex> rlk(io_read_mu_);
#ifdef _WIN32
        if (read_handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(read_handle_);
            read_handle_ = INVALID_HANDLE_VALUE;
        }
        if (write_handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(write_handle_);
            write_handle_ = INVALID_HANDLE_VALUE;
        }
#else
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
#endif
    }

    std::wstring base_path_;
    std::wstring slab_file_path_;
    std::wstring blobs_dir_path_;
    bool read_only_ = false;
    bool loaded_from_footer_ = false;
    bool dirty_since_footer_ = false;
    uint64_t large_blob_threshold_ = kDefaultLargeBlobThresholdBytes;

    mutable std::shared_mutex mu_;
    SlabNode *root_ = nullptr;
    std::unordered_map<uint64_t, std::unique_ptr<SlabNode>> by_id_;
    std::unordered_map<std::wstring, uint64_t> checkpoints_;
    HotReadCache hot_cache_;
    std::vector<uint8_t> lz4_scratch_;
    uint64_t next_id_ = 1;
    uint64_t file_count_ = 0;
    uint64_t dir_count_ = 0;

    std::mutex io_write_mu_;
    std::mutex io_read_mu_;
    std::vector<uint8_t> write_scratch_;
    uint64_t slab_end_offset_ = 0;
    std::atomic<uint64_t> slab_end_offset_atomic_{0};
    std::atomic<uint64_t> record_count_{0};
    std::atomic<uint64_t> compressed_chunks_{0};
    std::atomic<uint64_t> compressed_raw_bytes_{0};
    std::atomic<uint64_t> compressed_stored_bytes_{0};
    std::atomic<uint64_t> compactions_{0};

#ifdef _WIN32
    HANDLE write_handle_ = INVALID_HANDLE_VALUE;
    HANDLE read_handle_ = INVALID_HANDLE_VALUE;
#else
    int fd_ = -1;
#endif
};

#ifndef PLYFS_SLAB_STANDALONE
struct SlabBackendRegistrar {
    SlabBackendRegistrar() {
        BackendDescriptor desc;
        desc.name = "slab";
        desc.capabilities = BACKEND_CAP_WRITABLE;
        desc.extensions = {".slab"};
        desc.creator = [](const std::wstring &path) -> std::unique_ptr<Backend> {
            return make_slab_backend(path);
        };
        vfsbridge_register_backend_desc(desc);
    }
} g_slab_registrar;
#endif

} // namespace

std::unique_ptr<Backend> make_slab_backend(const std::wstring &path) {
    return std::make_unique<SlabBackend>(path, false);
}

std::unique_ptr<Backend> make_slab_backend_readonly(const std::wstring &path) {
    return std::make_unique<SlabBackend>(path, true);
}

bool slab_backend_is_slab(const Backend *backend) {
    return dynamic_cast<const SlabBackend *>(backend) != nullptr;
}

bool slab_backend_exact_path(Backend *backend,
                             const std::wstring &rel,
                             std::wstring *out_exact_path,
                             std::wstring *out_exact_basename) {
    auto *sb = dynamic_cast<SlabBackend *>(backend);
    if (!sb) return false;
    return sb->exact_path_lookup(rel, out_exact_path, out_exact_basename);
}

bool slab_backend_checkpoint(Backend *backend,
                             const std::wstring &name,
                             uint64_t *out_offset) {
    auto *sb = dynamic_cast<SlabBackend *>(backend);
    if (!sb) return false;
    return sb->create_checkpoint(name, out_offset);
}

bool slab_backend_rollback(Backend *backend, const std::wstring &name) {
    auto *sb = dynamic_cast<SlabBackend *>(backend);
    if (!sb) return false;
    return sb->rollback_to_checkpoint(name);
}

bool slab_backend_sync(Backend *backend) {
    auto *sb = dynamic_cast<SlabBackend *>(backend);
    if (!sb) return false;
    return sb->sync_slab();
}

bool slab_backend_write_footer(Backend *backend) {
    auto *sb = dynamic_cast<SlabBackend *>(backend);
    if (!sb) return false;
    return sb->write_footer();
}

bool slab_backend_compact(Backend *backend) {
    auto *sb = dynamic_cast<SlabBackend *>(backend);
    if (!sb) return false;
    return sb->compact_slab();
}

bool slab_backend_stats(const Backend *backend, SlabStats *out) {
    auto *sb = dynamic_cast<const SlabBackend *>(backend);
    if (!sb || !out) return false;
    sb->fill_stats(out);
    return true;
}

int slab_backend_set_attrs(Backend *backend,
                           const std::wstring &path,
                           bool update_attrs, uint32_t attrs,
                           bool update_mtime, uint64_t mtime_ft,
                           bool update_atime, uint64_t atime_ft) {
    auto *sb = dynamic_cast<SlabBackend *>(backend);
    if (!sb) return EINVAL;
    return sb->set_node_attrs(path, update_attrs, attrs, update_mtime, mtime_ft, update_atime, atime_ft);
}

int slab_backend_create_symlink(Backend *backend,
                                const std::wstring &path,
                                const std::string &target) {
    auto *sb = dynamic_cast<SlabBackend *>(backend);
    if (!sb || target.empty()) return EINVAL;
    const uint32_t attrs = slab_encode_posix_attrs(kSlabAttrArchive | kSlabAttrSymlink, 0777u);
    FileHandle fh = nullptr;
    int rc = sb->create(path, attrs, &fh);
    if (rc != 0) return rc;
    size_t written = 0;
    rc = sb->write(fh, target.data(), target.size(), 0, &written);
    sb->close(fh);
    if (rc != 0 || written != target.size()) {
        sb->unlink(path);
        return rc != 0 ? rc : EIO;
    }
    return 0;
}

int slab_backend_read_symlink(Backend *backend,
                              const std::wstring &path,
                              std::string *target_out) {
    auto *sb = dynamic_cast<SlabBackend *>(backend);
    if (!sb || !target_out) return EINVAL;
    target_out->clear();
    FileStat st{};
    int rc = sb->stat(path, &st);
    if (rc != 0) return rc;
    if (st.is_directory || !slab_is_symlink_attrs(st.attributes)) return EINVAL;
    if (st.file_size == 0) return 0;
    if (st.file_size > 65536u) return EIO;
    FileHandle fh = nullptr;
    rc = sb->open(path, &fh, false);
    if (rc != 0) return rc;
    std::string buf(static_cast<size_t>(st.file_size), '\0');
    size_t got = 0;
    rc = sb->read(fh, buf.data(), buf.size(), 0, &got);
    sb->close(fh);
    if (rc != 0) return rc;
    buf.resize(got);
    *target_out = std::move(buf);
    return 0;
}

} // namespace plyfs
