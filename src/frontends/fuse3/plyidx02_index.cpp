/**
 * @file plyidx02_index.cpp
 *
 * Pure-C++17 RFC 7693 BLAKE2b-64 + zlib CRC32 + zero-copy mmap PLYIDX02 reader
 * and IndexedLowerSource decorator for plyfs-fuse-overlay.
 */

#include "plyidx02_index.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

namespace plyfs_fuse {

namespace {

constexpr size_t kHeaderSize = 48;
constexpr size_t kEntrySize = 32;
constexpr char kMagic[8] = {'P', 'L', 'Y', 'I', 'D', 'X', '0', '2'};
constexpr uint32_t kVersion = 2;

inline uint16_t read_u16_le(const uint8_t *p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t read_u32_le(const uint8_t *p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t read_u64_le(const uint8_t *p) noexcept {
    return static_cast<uint64_t>(read_u32_le(p)) |
           (static_cast<uint64_t>(read_u32_le(p + 4)) << 32);
}

inline uint64_t rotr64(uint64_t x, unsigned int n) noexcept {
    return (x >> n) | (x << (64u - n));
}

constexpr uint64_t kBlake2bIV[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
    0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
};

constexpr uint8_t kBlake2bSigma[12][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
};

void blake2b_compress(uint64_t h[8],
                      const uint8_t block[128],
                      uint64_t t_lo,
                      uint64_t t_hi,
                      bool last) noexcept {
    uint64_t m[16];
    for (int i = 0; i < 16; ++i) {
        m[i] = read_u64_le(block + i * 8);
    }
    uint64_t v[16];
    for (int i = 0; i < 8; ++i) {
        v[i] = h[i];
        v[i + 8] = kBlake2bIV[i];
    }
    v[12] ^= t_lo;
    v[13] ^= t_hi;
    if (last) {
        v[14] = ~v[14];
    }

    auto G = [&](int a, int b, int c, int d, uint64_t x, uint64_t y) {
        v[a] = v[a] + v[b] + x;
        v[d] = rotr64(v[d] ^ v[a], 32);
        v[c] = v[c] + v[d];
        v[b] = rotr64(v[b] ^ v[c], 24);
        v[a] = v[a] + v[b] + y;
        v[d] = rotr64(v[d] ^ v[a], 16);
        v[c] = v[c] + v[d];
        v[b] = rotr64(v[b] ^ v[c], 63);
    };

    for (int r = 0; r < 12; ++r) {
        const uint8_t *s = kBlake2bSigma[r];
        G(0, 4, 8, 12, m[s[0]], m[s[1]]);
        G(1, 5, 9, 13, m[s[2]], m[s[3]]);
        G(2, 6, 10, 14, m[s[4]], m[s[5]]);
        G(3, 7, 11, 15, m[s[6]], m[s[7]]);
        G(0, 5, 10, 15, m[s[8]], m[s[9]]);
        G(1, 6, 11, 12, m[s[10]], m[s[11]]);
        G(2, 7, 8, 13, m[s[12]], m[s[13]]);
        G(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (int i = 0; i < 8; ++i) {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

bool symlink_escapes_root(std::string_view rel_link_path,
                          std::string_view target) noexcept {
    if (target.empty()) return true;
    if (target[0] == '/') return true;
    int depth = 0;
    // Count parent directory depth of rel_link_path (e.g., "a/b/link" -> depth 2)
    size_t slash = rel_link_path.rfind('/');
    if (slash != std::string_view::npos) {
        size_t pos = 0;
        while (pos < slash) {
            size_t next = rel_link_path.find('/', pos);
            if (next == std::string_view::npos || next > slash) next = slash;
            if (next > pos) ++depth;
            pos = next + 1;
        }
    }
    size_t pos = 0;
    while (pos < target.size()) {
        size_t next = target.find('/', pos);
        if (next == std::string_view::npos) next = target.size();
        std::string_view seg = target.substr(pos, next - pos);
        if (seg == "..") {
            --depth;
            if (depth < 0) return true;
        } else if (!seg.empty() && seg != ".") {
            ++depth;
        }
        pos = next + 1;
    }
    return false;
}

} // namespace

uint64_t plyidx02_blake2b64(const void *data, size_t len) noexcept {
    uint64_t h[8];
    for (int i = 0; i < 8; ++i) h[i] = kBlake2bIV[i];
    // Parameter block: digest_len=8, key_len=0, fanout=1, depth=1 -> 0x01010008
    h[0] ^= 0x01010008ULL;

    const auto *bytes = static_cast<const uint8_t *>(data);
    uint64_t t_lo = 0;
    uint64_t t_hi = 0;
    size_t off = 0;
    while (len - off > 128) {
        t_lo += 128;
        if (t_lo < 128) ++t_hi;
        blake2b_compress(h, bytes + off, t_lo, t_hi, false);
        off += 128;
    }
    uint8_t final_block[128]{};
    const size_t rem = len - off;
    if (rem > 0) {
        std::memcpy(final_block, bytes + off, rem);
    }
    t_lo += rem;
    if (t_lo < rem) ++t_hi;
    blake2b_compress(h, final_block, t_lo, t_hi, true);
    return h[0];
}

PlyIdx02Index::~PlyIdx02Index() {
    close();
}

void PlyIdx02Index::close() noexcept {
    dir_children_.clear();
    if (mapped_) {
        ::munmap(const_cast<uint8_t *>(mapped_), file_size_);
        mapped_ = nullptr;
    }
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    file_size_ = 0;
    entry_count_ = 0;
    strings_offset_ = 0;
    strings_bytes_ = 0;
    generation_ = 0;
    flags_ = 0;
    crc32_ = 0;
    resolved_path_.clear();
}

bool PlyIdx02Index::open(const std::string &path,
                         bool verify_crc,
                         std::string *err_out) {
    close();

    std::string target = path;
    struct stat st{};
    if (::stat(target.c_str(), &st) != 0) {
        if (err_out) *err_out = std::string("stat failed: ") + std::strerror(errno);
        return false;
    }
    if (S_ISDIR(st.st_mode)) {
        std::string ptr_path = target;
        if (!ptr_path.empty() && ptr_path.back() != '/') ptr_path.push_back('/');
        ptr_path += "index.current";
        std::ifstream pf(ptr_path);
        if (!pf.is_open()) {
            if (err_out) *err_out = "missing index.current in directory: " + target;
            return false;
        }
        std::string gen_name;
        std::getline(pf, gen_name);
        while (!gen_name.empty() &&
               (gen_name.back() == '\r' || gen_name.back() == '\n' ||
                gen_name.back() == ' ' || gen_name.back() == '\t')) {
            gen_name.pop_back();
        }
        if (gen_name.empty() || gen_name.find('/') != std::string::npos ||
            gen_name.find("..") != std::string::npos) {
            if (err_out) *err_out = "invalid index.current pointer: " + gen_name;
            return false;
        }
        if (!target.empty() && target.back() != '/') target.push_back('/');
        target += gen_name;
    }

    const int fd = ::open(target.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (err_out) *err_out = std::string("open failed: ") + std::strerror(errno);
        return false;
    }
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        if (err_out) *err_out = "PLYIDX02 path is not a regular file: " + target;
        return false;
    }
    const size_t fsize = static_cast<size_t>(st.st_size);
    if (fsize < kHeaderSize) {
        ::close(fd);
        if (err_out) *err_out = "truncated PLYIDX02 file (< 48 bytes)";
        return false;
    }

    void *mm = ::mmap(nullptr, fsize, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mm == MAP_FAILED) {
        const int saved = errno;
        ::close(fd);
        if (err_out) *err_out = std::string("mmap failed: ") + std::strerror(saved);
        return false;
    }

    fd_ = fd;
    mapped_ = static_cast<const uint8_t *>(mm);
    file_size_ = fsize;
    resolved_path_ = target;

    if (std::memcmp(mapped_, kMagic, 8) != 0) {
        if (err_out) *err_out = "invalid PLYIDX02 magic";
        close();
        return false;
    }
    const uint32_t ver = read_u32_le(mapped_ + 8);
    if (ver != kVersion) {
        if (err_out) *err_out = "unsupported PLYIDX02 version";
        close();
        return false;
    }

    flags_ = read_u32_le(mapped_ + 12);
    generation_ = read_u64_le(mapped_ + 16);
    entry_count_ = read_u32_le(mapped_ + 24);
    strings_offset_ = read_u32_le(mapped_ + 28);
    strings_bytes_ = read_u32_le(mapped_ + 32);
    crc32_ = read_u32_le(mapped_ + 36);

    const uint64_t expected_str_off =
        static_cast<uint64_t>(kHeaderSize) +
        static_cast<uint64_t>(entry_count_) * kEntrySize;
    if (strings_offset_ != expected_str_off ||
        static_cast<uint64_t>(strings_offset_) + strings_bytes_ != file_size_) {
        if (err_out) *err_out = "corrupt PLYIDX02 layout bounds";
        close();
        return false;
    }

    if (verify_crc) {
        uLong crc = ::crc32(0L, Z_NULL, 0);
        crc = ::crc32(crc, mapped_, 36);
        const size_t body_len = file_size_ - kHeaderSize;
        if (body_len > 0) {
            crc = ::crc32(crc, mapped_ + kHeaderSize, static_cast<uInt>(body_len));
        }
        if (static_cast<uint32_t>(crc & 0xFFFFFFFFu) != crc32_) {
            if (err_out) *err_out = "PLYIDX02 CRC32 mismatch";
            close();
            return false;
        }
    }

    // Validate all entry string bounds upfront so runtime lookup/readdir never OOB-reads
    for (uint32_t i = 0; i < entry_count_; ++i) {
        Entry e;
        if (!decode_entry(i, &e)) {
            if (err_out) *err_out = "corrupt PLYIDX02 entry bounds at index " + std::to_string(i);
            close();
            return false;
        }
    }

    build_dir_children();
    return true;
}

std::string PlyIdx02Index::normalize_rel(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    for (char c : raw) {
        out.push_back(c == '\\' ? '/' : c);
    }
    size_t start = 0;
    while (start < out.size() && out[start] == '/') ++start;
    size_t end = out.size();
    while (end > start && out[end - 1] == '/') --end;
    return out.substr(start, end - start);
}

bool PlyIdx02Index::decode_entry(uint32_t idx, Entry *out) const noexcept {
    if (!mapped_ || idx >= entry_count_) return false;
    const uint8_t *ep = mapped_ + kHeaderSize + static_cast<size_t>(idx) * kEntrySize;
    const uint32_t p_off = read_u32_le(ep + 8);
    const uint16_t p_len = read_u16_le(ep + 12);
    const uint8_t kind = ep[14];
    const uint8_t mflags = ep[15];
    const uint64_t size = read_u64_le(ep + 16);
    const uint32_t t_off = read_u32_le(ep + 24);
    const uint16_t t_len = read_u16_le(ep + 28);

    if (static_cast<uint64_t>(p_off) + p_len > strings_bytes_) return false;
    if (t_len > 0 && static_cast<uint64_t>(t_off) + t_len > strings_bytes_) return false;

    const char *pool = reinterpret_cast<const char *>(mapped_ + strings_offset_);
    out->path = std::string_view(pool + p_off, p_len);
    out->target = t_len > 0 ? std::string_view(pool + t_off, t_len) : std::string_view();
    out->kind = kind;
    out->mode_flags = mflags;
    out->size = size;
    return true;
}

void PlyIdx02Index::build_dir_children() {
    dir_children_.clear();
    dir_children_[std::string_view()];
    for (uint32_t i = 0; i < entry_count_; ++i) {
        Entry e;
        if (!decode_entry(i, &e)) continue;
        if (e.kind == 'D') {
            dir_children_[e.path];
        }
        const size_t slash = e.path.rfind('/');
        const std::string_view parent =
            (slash == std::string_view::npos) ? std::string_view() : e.path.substr(0, slash);
        dir_children_[parent].push_back(i);
    }
    for (auto &kv : dir_children_) {
        auto &vec = kv.second;
        std::sort(vec.begin(), vec.end(), [&](uint32_t a, uint32_t b) {
            Entry ea, eb;
            decode_entry(a, &ea);
            decode_entry(b, &eb);
            return ea.path < eb.path;
        });
    }
}

bool PlyIdx02Index::lookup(std::string_view rel_path, Entry *out) const noexcept {
    if (!mapped_ || entry_count_ == 0) return false;
    // Fast-path strip leading/trailing '/' without allocation for normal POSIX paths
    while (!rel_path.empty() && rel_path.front() == '/') rel_path.remove_prefix(1);
    while (!rel_path.empty() && rel_path.back() == '/') rel_path.remove_suffix(1);
    if (rel_path.empty()) return false;

    const uint64_t target_hash = plyidx02_blake2b64(rel_path.data(), rel_path.size());
    const char *pool = reinterpret_cast<const char *>(mapped_ + strings_offset_);

    uint32_t lo = 0;
    uint32_t hi = entry_count_;
    while (lo < hi) {
        const uint32_t mid = lo + (hi - lo) / 2;
        const uint8_t *ep = mapped_ + kHeaderSize + static_cast<size_t>(mid) * kEntrySize;
        const uint64_t h = read_u64_le(ep);
        if (h < target_hash) {
            lo = mid + 1;
        } else if (h > target_hash) {
            hi = mid;
        } else {
            const uint32_t p_off = read_u32_le(ep + 8);
            const uint16_t p_len = read_u16_le(ep + 12);
            const std::string_view cand(pool + p_off, p_len);
            const int cmp = cand.compare(rel_path);
            if (cmp < 0) {
                lo = mid + 1;
            } else if (cmp > 0) {
                hi = mid;
            } else {
                if (out) decode_entry(mid, out);
                return true;
            }
        }
    }
    return false;
}

bool PlyIdx02Index::list_children(std::string_view dir_rel,
                                  std::vector<Entry> *out) const {
    if (!mapped_ || !out) return false;
    out->clear();
    while (!dir_rel.empty() && dir_rel.front() == '/') dir_rel.remove_prefix(1);
    while (!dir_rel.empty() && dir_rel.back() == '/') dir_rel.remove_suffix(1);
    auto it = dir_children_.find(dir_rel);
    if (it == dir_children_.end()) return false;
    out->reserve(it->second.size());
    for (uint32_t idx : it->second) {
        Entry e;
        if (decode_entry(idx, &e)) {
            out->push_back(e);
        }
    }
    return true;
}

// ---- IndexedLowerSource ----

IndexedLowerSource::IndexedLowerSource(std::shared_ptr<LowerSource> inner,
                                       std::shared_ptr<PlyIdx02Index> index)
    : inner_(std::move(inner)), index_(std::move(index)) {}

void IndexedLowerSource::set_symlink_policy(SymlinkPolicy policy) noexcept {
    if (inner_) inner_->set_symlink_policy(policy);
}

SymlinkPolicy IndexedLowerSource::symlink_policy() const noexcept {
    return inner_ ? inner_->symlink_policy() : SymlinkPolicy::RejectEscape;
}

int IndexedLowerSource::stat_path(const char *fuse_path,
                                  struct stat *st_out) const {
    if (!fuse_path || fuse_path[0] != '/' || !st_out) return -EINVAL;
    if (std::strchr(fuse_path, '\\') != nullptr) return -ENOENT;

    std::string_view rel(fuse_path);
    while (!rel.empty() && rel.front() == '/') rel.remove_prefix(1);
    while (!rel.empty() && rel.back() == '/') rel.remove_suffix(1);

    if (rel.empty()) {
        return inner_ ? inner_->stat_path(fuse_path, st_out) : -EBADF;
    }
    if (!index_ || !index_->is_open()) {
        return inner_ ? inner_->stat_path(fuse_path, st_out) : -EBADF;
    }

    PlyIdx02Index::Entry e;
    if (!index_->lookup(rel, &e)) {
        return -ENOENT;
    }

    std::memset(st_out, 0, sizeof(*st_out));
    st_out->st_uid = ::geteuid();
    st_out->st_gid = ::getegid();
    st_out->st_blksize = 4096;
    if (e.kind == 'D') {
        st_out->st_mode = S_IFDIR | 0555;
        st_out->st_nlink = 2;
    } else if (e.kind == 'L') {
        st_out->st_mode = S_IFLNK | 0777;
        st_out->st_nlink = 1;
        st_out->st_size = static_cast<off_t>(e.target.size());
    } else {
        st_out->st_mode = S_IFREG | ((e.mode_flags & 1u) ? 0555 : 0444);
        st_out->st_nlink = 1;
        st_out->st_size = static_cast<off_t>(e.size);
        st_out->st_blocks = static_cast<blkcnt_t>((e.size + 511u) / 512u);
    }
    return 0;
}

int IndexedLowerSource::list_dir(const char *fuse_path,
                                 std::vector<plyfs::ViewEntry> *entries_out) const {
    if (!fuse_path || fuse_path[0] != '/' || !entries_out) return -EINVAL;
    if (!index_ || !index_->is_open()) {
        return inner_ ? inner_->list_dir(fuse_path, entries_out) : -EBADF;
    }

    std::vector<PlyIdx02Index::Entry> children;
    if (!index_->list_children(fuse_path, &children)) {
        // Distinguish ENOTDIR vs ENOENT
        PlyIdx02Index::Entry self;
        if (index_->lookup(fuse_path, &self)) {
            return -ENOTDIR;
        }
        return -ENOENT;
    }

    entries_out->clear();
    entries_out->reserve(children.size());
    for (const auto &c : children) {
        const size_t slash = c.path.rfind('/');
        const std::string_view base =
            (slash == std::string_view::npos) ? c.path : c.path.substr(slash + 1);
        plyfs::ViewEntry ve;
        ve.name.assign(base.data(), base.size());
        if (c.kind == 'D') {
            ve.kind = plyfs::ViewEntryKind::Directory;
            ve.size = 0;
        } else if (c.kind == 'L') {
            ve.kind = plyfs::ViewEntryKind::Symlink;
            ve.size = 0;
        } else {
            ve.kind = plyfs::ViewEntryKind::File;
            ve.size = c.size;
        }
        entries_out->push_back(std::move(ve));
    }
    return 0;
}

int IndexedLowerSource::read_symlink(const char *fuse_path,
                                     std::string *target_out) const {
    if (!fuse_path || fuse_path[0] != '/' || !target_out) return -EINVAL;
    if (!index_ || !index_->is_open()) {
        return inner_ ? inner_->read_symlink(fuse_path, target_out) : -EBADF;
    }
    std::string_view rel(fuse_path);
    while (!rel.empty() && rel.front() == '/') rel.remove_prefix(1);
    while (!rel.empty() && rel.back() == '/') rel.remove_suffix(1);

    PlyIdx02Index::Entry e;
    if (!index_->lookup(rel, &e)) return -ENOENT;
    if (e.kind != 'L') return -EINVAL;
    if (symlink_policy() == SymlinkPolicy::RejectEscape &&
        symlink_escapes_root(rel, e.target)) {
        return -EACCES;
    }
    target_out->assign(e.target.data(), e.target.size());
    return 0;
}

int IndexedLowerSource::open_readonly_file(const char *fuse_path,
                                           uint64_t *handle_out,
                                           uint64_t *size_out) const {
    return inner_ ? inner_->open_readonly_file(fuse_path, handle_out, size_out) : -EBADF;
}

ssize_t IndexedLowerSource::pread_handle(uint64_t handle,
                                         void *buf,
                                         size_t size,
                                         uint64_t offset) const {
    return inner_ ? inner_->pread_handle(handle, buf, size, offset) : -EBADF;
}

void IndexedLowerSource::close_handle(uint64_t handle) const {
    if (inner_) inner_->close_handle(handle);
}

int IndexedLowerSource::stat_fs(struct statvfs *st_out) const {
    return inner_ ? inner_->stat_fs(st_out) : -EBADF;
}

} // namespace plyfs_fuse
