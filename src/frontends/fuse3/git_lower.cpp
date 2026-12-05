/**
 * @file git_lower.cpp
 *
 * FA12 LNX-5：POSIX Git 只读对象库 LowerSource 实现。
 */

#include "git_lower.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_set>
#include <zlib.h>

namespace plyfs_fuse {

namespace {

constexpr int kMaxDeltaDepth = 50;
constexpr uint64_t kMaxObjectSize = 256ull * 1024u * 1024u;
constexpr uint64_t kMaxIdxFileSize = 256ull * 1024u * 1024u;

uint32_t get_be32(const uint8_t *p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

uint64_t get_be64(const uint8_t *p) {
    return (static_cast<uint64_t>(get_be32(p)) << 32) |
           static_cast<uint64_t>(get_be32(p + 4));
}

uint64_t stable_ino(const std::string &path) {
    uint64_t h = 14695981039346656037ull;
    for (unsigned char c : path) {
        h ^= c;
        h *= 1099511628211ull;
    }
    return h ? h : 1ull;
}

std::string trim_ascii_whitespace(std::string s) {
    while (!s.empty() &&
           (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' ||
            s.back() == '\t')) {
        s.pop_back();
    }
    std::size_t start = 0;
    while (start < s.size() &&
           (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' ||
            s[start] == '\n')) {
        ++start;
    }
    return s.substr(start);
}

bool normalize_hex40(const std::string &in, std::string *out_lower) {
    if (in.size() != 40) return false;
    std::string res;
    res.reserve(40);
    for (unsigned char c : in) {
        if (c >= '0' && c <= '9') {
            res.push_back(static_cast<char>(c));
        } else if (c >= 'a' && c <= 'f') {
            res.push_back(static_cast<char>(c));
        } else if (c >= 'A' && c <= 'F') {
            res.push_back(static_cast<char>(c - 'A' + 'a'));
        } else {
            return false;
        }
    }
    if (out_lower) *out_lower = std::move(res);
    return true;
}

bool hex_to_raw20(const std::string &hex, uint8_t raw[20]) {
    if (hex.size() != 40) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (int i = 0; i < 20; ++i) {
        const int hi = nib(hex[static_cast<std::size_t>(i * 2)]);
        const int lo = nib(hex[static_cast<std::size_t>(i * 2 + 1)]);
        if (hi < 0 || lo < 0) return false;
        raw[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

std::string raw20_to_hex(const uint8_t raw[20]) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(40, '0');
    for (int i = 0; i < 20; ++i) {
        out[static_cast<std::size_t>(i * 2)] = kHex[(raw[i] >> 4) & 0x0f];
        out[static_cast<std::size_t>(i * 2 + 1)] = kHex[raw[i] & 0x0f];
    }
    return out;
}

int read_small_file(const std::string &path,
                    std::size_t max_bytes,
                    std::vector<uint8_t> *out) {
    if (!out) return -EINVAL;
    out->clear();
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct stat st{};
    if (::fstat(fd, &st) != 0) {
        const int saved = errno;
        ::close(fd);
        return -saved;
    }
    if (!S_ISREG(st.st_mode)) {
        ::close(fd);
        return -EIO;
    }
    if (st.st_size < 0 || static_cast<uint64_t>(st.st_size) > max_bytes) {
        ::close(fd);
        return -EIO;
    }
    out->resize(static_cast<std::size_t>(st.st_size));
    std::size_t done = 0;
    while (done < out->size()) {
        const ssize_t n = ::read(fd, out->data() + done, out->size() - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            const int saved = errno;
            ::close(fd);
            return -saved;
        }
        if (n == 0) break;
        done += static_cast<std::size_t>(n);
    }
    ::close(fd);
    out->resize(done);
    return 0;
}

int pread_exact_or_eof(int fd,
                       uint64_t offset,
                       void *buf,
                       std::size_t len,
                       std::size_t *got_out) {
    if (got_out) *got_out = 0;
    uint8_t *dst = static_cast<uint8_t *>(buf);
    std::size_t done = 0;
    while (done < len) {
        const ssize_t n = ::pread(
            fd, dst + done, len - done, static_cast<off_t>(offset + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) break;
        done += static_cast<std::size_t>(n);
    }
    if (got_out) *got_out = done;
    return 0;
}

bool pack_type_to_git(int t, GitObjType *out) {
    switch (t) {
    case 1: *out = GitObjType::Commit; return true;
    case 2: *out = GitObjType::Tree; return true;
    case 3: *out = GitObjType::Blob; return true;
    case 4: *out = GitObjType::Tag; return true;
    default: return false;
    }
}

bool parse_loose_header(const uint8_t *buf,
                        std::size_t len,
                        GitObjType *type_out,
                        uint64_t *size_out,
                        std::size_t *hdr_end_out) {
    const void *nul = std::memchr(buf, '\0', len);
    if (!nul) return false;
    const std::size_t hdr_len =
        static_cast<const uint8_t *>(nul) - buf;
    const std::string hdr(reinterpret_cast<const char *>(buf), hdr_len);
    const std::size_t sp = hdr.find(' ');
    if (sp == std::string::npos || sp == 0 || sp + 1 >= hdr.size()) {
        return false;
    }
    const std::string tstr = hdr.substr(0, sp);
    if (tstr == "blob") *type_out = GitObjType::Blob;
    else if (tstr == "tree") *type_out = GitObjType::Tree;
    else if (tstr == "commit") *type_out = GitObjType::Commit;
    else if (tstr == "tag") *type_out = GitObjType::Tag;
    else return false;

    uint64_t sz = 0;
    for (std::size_t i = sp + 1; i < hdr.size(); ++i) {
        const unsigned char ch = static_cast<unsigned char>(hdr[i]);
        if (ch < '0' || ch > '9') return false;
        if (sz > (kMaxObjectSize / 10u)) return false;
        sz = sz * 10u + static_cast<uint64_t>(ch - '0');
    }
    if (sz > kMaxObjectSize) return false;
    *size_out = sz;
    *hdr_end_out = hdr_len + 1u;
    return true;
}

bool read_delta_hdr(const uint8_t **dp, const uint8_t *end, uint64_t *out) {
    const uint8_t *d = *dp;
    uint64_t sz = 0;
    int shift = 0;
    uint8_t cmd = 0;
    do {
        if (d >= end) return false;
        cmd = *d++;
        if (shift > 57) return false;
        sz |= static_cast<uint64_t>(cmd & 0x7fu) << shift;
        shift += 7;
    } while (cmd & 0x80u);
    *dp = d;
    *out = sz;
    return true;
}

int patch_delta(const uint8_t *delta,
                std::size_t delta_len,
                const std::vector<uint8_t> &base,
                std::vector<uint8_t> *out) {
    const uint8_t *d = delta;
    const uint8_t *end = delta + delta_len;
    uint64_t src_size = 0;
    uint64_t dst_size = 0;
    if (!read_delta_hdr(&d, end, &src_size) ||
        !read_delta_hdr(&d, end, &dst_size)) {
        return -EIO;
    }
    if (src_size != base.size() || dst_size > kMaxObjectSize) return -EIO;
    out->resize(static_cast<std::size_t>(dst_size));
    std::size_t out_pos = 0;
    while (d < end) {
        const uint8_t cmd = *d++;
        if (cmd & 0x80u) {
            uint64_t cp_off = 0;
            uint64_t cp_size = 0;
            for (int i = 0; i < 4; ++i) {
                if (cmd & (1u << i)) {
                    if (d >= end) return -EIO;
                    cp_off |= static_cast<uint64_t>(*d++) << (8 * i);
                }
            }
            for (int i = 0; i < 3; ++i) {
                if (cmd & (0x10u << i)) {
                    if (d >= end) return -EIO;
                    cp_size |= static_cast<uint64_t>(*d++) << (8 * i);
                }
            }
            if (cp_size == 0) cp_size = 0x10000u;
            if (cp_off > base.size() || cp_size > base.size() - cp_off) {
                return -EIO;
            }
            if (out_pos > out->size() || cp_size > out->size() - out_pos) {
                return -EIO;
            }
            std::memcpy(out->data() + out_pos,
                        base.data() + static_cast<std::size_t>(cp_off),
                        static_cast<std::size_t>(cp_size));
            out_pos += static_cast<std::size_t>(cp_size);
        } else if (cmd != 0) {
            if (cmd > static_cast<std::size_t>(end - d)) return -EIO;
            if (out_pos > out->size() || cmd > out->size() - out_pos) {
                return -EIO;
            }
            std::memcpy(out->data() + out_pos, d, cmd);
            d += cmd;
            out_pos += cmd;
        } else {
            return -EIO;
        }
    }
    if (d != end || out_pos != out->size()) return -EIO;
    return 0;
}

int parse_ofs_delta_offset(const uint8_t *buf,
                           std::size_t len,
                           std::size_t *pos,
                           uint64_t cur_offset,
                           uint64_t *base_offset) {
    if (*pos >= len) return -EIO;
    uint8_t c = buf[(*pos)++];
    uint64_t neg = c & 0x7fu;
    while (c & 0x80u) {
        neg += 1u;
        if (neg == 0 || (neg >> 57) != 0) return -EIO;
        if (*pos >= len) return -EIO;
        c = buf[(*pos)++];
        neg = (neg << 7) + (c & 0x7fu);
    }
    if (neg == 0 || neg >= cur_offset) return -EIO;
    *base_offset = cur_offset - neg;
    return 0;
}

int parse_commit_body(const std::vector<uint8_t> &body,
                      std::string *tree_hex_out,
                      int64_t *mtime_sec_out) {
    const std::string txt(reinterpret_cast<const char *>(body.data()), body.size());
    std::string tree_hex;
    int64_t mtime = 0;

    std::size_t pos = 0;
    while (pos < txt.size()) {
        std::size_t nl = txt.find('\n', pos);
        if (nl == std::string::npos) nl = txt.size();
        const std::string line = txt.substr(pos, nl - pos);
        pos = (nl < txt.size()) ? nl + 1 : nl;
        if (line.empty()) break;

        if (line.rfind("tree ", 0) == 0) {
            if (!normalize_hex40(line.substr(5), &tree_hex)) return -EIO;
        } else if (line.rfind("committer ", 0) == 0) {
            const std::size_t gt = line.rfind('>');
            if (gt != std::string::npos && gt + 2 < line.size()) {
                const char *p = line.c_str() + gt + 1;
                while (*p == ' ') ++p;
                char *endp = nullptr;
                const long long ts = std::strtoll(p, &endp, 10);
                if (endp != p && ts > 0) mtime = static_cast<int64_t>(ts);
            }
        }
    }
    if (tree_hex.empty()) return -EIO;
    *tree_hex_out = std::move(tree_hex);
    if (mtime_sec_out) *mtime_sec_out = mtime;
    return 0;
}

int parse_tree_body(const std::vector<uint8_t> &body,
                    std::vector<GitTreeItem> *items_out) {
    items_out->clear();
    const uint8_t *p = body.data();
    const uint8_t *end = p + body.size();
    while (p < end) {
        const void *sp_ptr = std::memchr(p, ' ', static_cast<std::size_t>(end - p));
        if (!sp_ptr) return -EIO;
        const uint8_t *sp = static_cast<const uint8_t *>(sp_ptr);
        if (sp == p) return -EIO;

        uint32_t mode = 0;
        for (const uint8_t *m = p; m < sp; ++m) {
            if (*m < '0' || *m > '7') return -EIO;
            mode = (mode << 3) | static_cast<uint32_t>(*m - '0');
        }

        const uint8_t *name_start = sp + 1;
        if (name_start >= end) return -EIO;
        const void *nul_ptr =
            std::memchr(name_start, '\0', static_cast<std::size_t>(end - name_start));
        if (!nul_ptr) return -EIO;
        const uint8_t *nul = static_cast<const uint8_t *>(nul_ptr);
        const std::string name(reinterpret_cast<const char *>(name_start),
                               static_cast<std::size_t>(nul - name_start));
        if (name.empty() || name == "." || name == "..") return -EIO;

        if (static_cast<std::size_t>(end - (nul + 1)) < 20) return -EIO;
        GitTreeItem item;
        item.mode = mode;
        item.name = std::move(name);
        item.sha_hex = raw20_to_hex(nul + 1);
        items_out->push_back(std::move(item));
        p = nul + 1 + 20;
    }
    return 0;
}

mode_t git_mode_to_posix(uint32_t gmode) {
    if (gmode == 040000 || gmode == 0160000) return S_IFDIR | 0555;
    if (gmode == 0120000) return S_IFLNK | 0777;
    if (gmode == 0100755) return S_IFREG | 0555;
    return S_IFREG | 0444;
}

plyfs::ViewEntryKind git_mode_to_view_kind(uint32_t gmode) {
    if (gmode == 040000 || gmode == 0160000) {
        return plyfs::ViewEntryKind::Directory;
    }
    if (gmode == 0120000) return plyfs::ViewEntryKind::Symlink;
    return plyfs::ViewEntryKind::File;
}

} // namespace

GitLowerSource::~GitLowerSource() {
    close();
}

bool GitLowerSource::open(const std::string &git_dir, std::string *err_out) {
    close();
    if (git_dir.empty()) {
        if (err_out) *err_out = "git_dir is empty";
        return false;
    }

    char resolved[4096];
    if (!::realpath(git_dir.c_str(), resolved)) {
        if (err_out) {
            *err_out = std::string("realpath git_dir failed: ") +
                       std::strerror(errno);
        }
        return false;
    }
    const std::string canon(resolved);

    struct stat gst{};
    if (::stat(canon.c_str(), &gst) != 0 || !S_ISDIR(gst.st_mode)) {
        if (err_out) *err_out = "git_dir is not a directory";
        return false;
    }
    struct stat hst{};
    const std::string head_path = canon + "/HEAD";
    if (::lstat(head_path.c_str(), &hst) != 0 || !S_ISREG(hst.st_mode)) {
        if (err_out) *err_out = "missing regular HEAD in git_dir";
        return false;
    }
    std::string common_canon = canon;
    {
        std::vector<uint8_t> craw;
        if (read_small_file(canon + "/commondir", 4096u, &craw) == 0) {
            std::string rel = trim_ascii_whitespace(
                std::string(reinterpret_cast<const char *>(craw.data()), craw.size()));
            if (!rel.empty()) {
                const std::string joined =
                    (rel[0] == '/') ? rel : (canon + "/" + rel);
                char cresolved[4096];
                if (::realpath(joined.c_str(), cresolved)) {
                    common_canon = cresolved;
                }
            }
        }
    }
    struct stat ost{};
    if (::stat((common_canon + "/objects").c_str(), &ost) != 0 ||
        !S_ISDIR(ost.st_mode)) {
        if (err_out) *err_out = "missing objects directory in git_dir";
        return false;
    }

    git_dir_ = canon;
    common_git_dir_ = common_canon;
    gitfile_content_ = "gitdir: " + canon + "\n";
    git_dir_mtime_sec_ = static_cast<int64_t>(hst.st_mtim.tv_sec);
    owner_uid_ = ::geteuid();
    owner_gid_ = ::getegid();
    open_ok_ = true;
    l2_hits_.store(0, std::memory_order_relaxed);
    l2_misses_.store(0, std::memory_order_relaxed);
    l2_puts_.store(0, std::memory_order_relaxed);
    l2_errors_.store(0, std::memory_order_relaxed);
    l0_blob_decompresses_.store(0, std::memory_order_relaxed);

    const std::string primary_objs = common_git_dir_ + "/objects";
    primary_repo_key_ = fgoc::fgoc_compute_repo_key(primary_objs);
    fgoc_.init_from_env();

    std::string c_sha, t_sha;
    int64_t mt = 0;
    std::lock_guard<std::mutex> lk(state_mu_);
    load_alternates_locked();
    effective_repo_key_ =
        alternates_.empty() ? primary_repo_key_ : alternates_.back().repo_key;
    rescan_packs_for_dir_locked(primary_objs + "/pack", &packs_, &packs_scanned_);
    const int rc = refresh_head_locked(&c_sha, &t_sha, &mt);
    if (rc != 0) {
        if (err_out) {
            *err_out = "failed to resolve HEAD in git_dir: " +
                       std::string(std::strerror(-rc));
        }
        open_ok_ = false;
        git_dir_.clear();
        common_git_dir_.clear();
        gitfile_content_.clear();
        for (auto &p : packs_) {
            if (p.pack_fd >= 0) {
                ::close(p.pack_fd);
                p.pack_fd = -1;
            }
        }
        packs_.clear();
        packs_scanned_ = false;
        for (auto &alt : alternates_) {
            for (auto &p : alt.packs) {
                if (p.pack_fd >= 0) {
                    ::close(p.pack_fd);
                    p.pack_fd = -1;
                }
            }
        }
        alternates_.clear();
        return false;
    }
    return true;
}

void GitLowerSource::close() noexcept {
    {
        std::lock_guard<std::mutex> hlk(handles_mu_);
        handles_.clear();
    }
    {
        std::lock_guard<std::mutex> slk(state_mu_);
        for (auto &p : packs_) {
            if (p.pack_fd >= 0) {
                ::close(p.pack_fd);
                p.pack_fd = -1;
            }
        }
        packs_.clear();
        packs_scanned_ = false;
        for (auto &alt : alternates_) {
            for (auto &p : alt.packs) {
                if (p.pack_fd >= 0) {
                    ::close(p.pack_fd);
                    p.pack_fd = -1;
                }
            }
        }
        alternates_.clear();
        primary_repo_key_.clear();
        effective_repo_key_.clear();
        cached_head_commit_.clear();
        cached_root_tree_.clear();
        cached_commit_mtime_ = 0;
        tree_cache_.clear();
        obj_lru_.clear();
        obj_map_.clear();
        obj_cache_bytes_ = 0;
    }
    open_ok_ = false;
    git_dir_.clear();
    common_git_dir_.clear();
    gitfile_content_.clear();
}

bool GitLowerSource::is_protected_path(const char *fuse_path) const noexcept {
    if (!fuse_path) return false;
    if (std::strcmp(fuse_path, "/.git") == 0 ||
        std::strcmp(fuse_path, ".git") == 0 ||
        std::strncmp(fuse_path, "/.git/", 6) == 0 ||
        std::strncmp(fuse_path, ".git/", 5) == 0) {
        return true;
    }
    return false;
}

std::string GitLowerSource::head_commit() const {
    if (!open_ok_) return {};
    std::lock_guard<std::mutex> lk(state_mu_);
    std::string c, t;
    int64_t mt = 0;
    if (refresh_head_locked(&c, &t, &mt) != 0) return {};
    return c;
}

int GitLowerSource::parse_segments(const char *fuse_path,
                                   std::vector<std::string> *segs_out) const {
    if (!fuse_path || fuse_path[0] != '/' || !segs_out) return -EINVAL;
    if (std::strchr(fuse_path, '\\') != nullptr) return -ENOENT;
    const plyfs::PathResult pr = plyfs::Path::parse(
        fuse_path, plyfs::PathFlavor::Filesystem,
        plyfs::CasePolicy::Sensitive, plyfs::HostPlatform::Posix);
    if (!pr.ok()) {
        return pr.error == plyfs::Error::PathEscapesRoot ? -EACCES : -EINVAL;
    }
    const plyfs::PathResult nr = pr.value.normalized();
    if (!nr.ok()) {
        return nr.error == plyfs::Error::PathEscapesRoot ? -EACCES : -EINVAL;
    }
    *segs_out = nr.value.segments();
    return 0;
}

int GitLowerSource::resolve_ref_locked(const std::string &ref_rel,
                                       std::string *commit_hex_out) const {
    if (ref_rel.empty() || ref_rel[0] == '/' ||
        ref_rel.find("..") != std::string::npos ||
        ref_rel.find('\\') != std::string::npos) {
        return -EIO;
    }
    std::vector<uint8_t> raw;
    int lrc = read_small_file(git_dir_ + "/" + ref_rel, 1024u, &raw);
    if (lrc == -ENOENT && common_git_dir_ != git_dir_) {
        lrc = read_small_file(common_git_dir_ + "/" + ref_rel, 1024u, &raw);
    }
    if (lrc == 0) {
        const std::string txt = trim_ascii_whitespace(
            std::string(reinterpret_cast<const char *>(raw.data()), raw.size()));
        if (!normalize_hex40(txt, commit_hex_out)) return -EIO;
        return 0;
    }
    if (lrc != -ENOENT) return lrc;

    // 回退查 packed-refs
    std::vector<uint8_t> packed;
    const int prc = read_small_file(common_git_dir_ + "/packed-refs",
                                    16u * 1024u * 1024u, &packed);
    if (prc == -ENOENT) {
        commit_hex_out->clear();
        return -ENOENT;
    }
    if (prc != 0) return prc;

    const std::string body(reinterpret_cast<const char *>(packed.data()),
                           packed.size());
    std::size_t pos = 0;
    while (pos < body.size()) {
        std::size_t nl = body.find('\n', pos);
        if (nl == std::string::npos) nl = body.size();
        std::string line = body.substr(pos, nl - pos);
        pos = (nl < body.size()) ? nl + 1 : nl;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#' || line[0] == '^') continue;
        const std::size_t sp = line.find(' ');
        if (sp == std::string::npos || sp != 40) continue;
        const std::string rname = line.substr(sp + 1);
        if (rname == ref_rel) {
            if (!normalize_hex40(line.substr(0, 40), commit_hex_out)) {
                return -EIO;
            }
            return 0;
        }
    }
    commit_hex_out->clear();
    return -ENOENT;
}

int GitLowerSource::refresh_head_locked(std::string *commit_hex_out,
                                        std::string *root_tree_hex_out,
                                        int64_t *mtime_sec_out) const {
    std::vector<uint8_t> hraw;
    const int hrc = read_small_file(git_dir_ + "/HEAD", 4096u, &hraw);
    if (hrc != 0) return -EIO;

    const std::string htxt = trim_ascii_whitespace(
        std::string(reinterpret_cast<const char *>(hraw.data()), hraw.size()));
    std::string commit_hex;
    if (htxt.rfind("ref: ", 0) == 0) {
        const std::string ref_rel = trim_ascii_whitespace(htxt.substr(5));
        const int rrc = resolve_ref_locked(ref_rel, &commit_hex);
        if (rrc == -ENOENT) {
            // unborn 空分支
            cached_head_commit_.clear();
            cached_root_tree_.clear();
            cached_commit_mtime_ = git_dir_mtime_sec_;
            *commit_hex_out = "";
            *root_tree_hex_out = "";
            if (mtime_sec_out) *mtime_sec_out = cached_commit_mtime_;
            return 0;
        }
        if (rrc != 0) return -EIO;
    } else {
        if (!normalize_hex40(htxt, &commit_hex)) return -EIO;
    }

    if (commit_hex == cached_head_commit_ && !cached_root_tree_.empty()) {
        *commit_hex_out = cached_head_commit_;
        *root_tree_hex_out = cached_root_tree_;
        if (mtime_sec_out) *mtime_sec_out = cached_commit_mtime_;
        return 0;
    }

    GitObjType ctype = GitObjType::Commit;
    std::shared_ptr<const std::vector<uint8_t>> cdata;
    const int crc = read_object_locked(commit_hex, &ctype, &cdata);
    if (crc != 0 || ctype != GitObjType::Commit || !cdata) {
        return -EIO;
    }

    std::string tree_hex;
    int64_t cmtime = git_dir_mtime_sec_;
    if (parse_commit_body(*cdata, &tree_hex, &cmtime) != 0) {
        return -EIO;
    }

    cached_head_commit_ = commit_hex;
    cached_root_tree_ = tree_hex;
    cached_commit_mtime_ = cmtime;
    *commit_hex_out = cached_head_commit_;
    *root_tree_hex_out = cached_root_tree_;
    if (mtime_sec_out) *mtime_sec_out = cached_commit_mtime_;
    return 0;
}

int GitLowerSource::read_loose_from_dir(const std::string &objects_dir,
                                          const std::string &hex_sha,
                                          GitObjType *type_out,
                                          std::vector<uint8_t> *data_out) const {
    const std::string p =
        objects_dir + "/" + hex_sha.substr(0, 2) + "/" + hex_sha.substr(2);
    const int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;

    z_stream strm{};
    if (inflateInit(&strm) != Z_OK) {
        ::close(fd);
        return -EIO;
    }

    std::vector<uint8_t> buf;
    std::vector<uint8_t> in(16384);
    std::vector<uint8_t> out(16384);
    int zret = Z_OK;
    int err = 0;

    while (zret != Z_STREAM_END) {
        if (strm.avail_in == 0) {
            const ssize_t n = ::read(fd, in.data(), in.size());
            if (n < 0) {
                if (errno == EINTR) continue;
                err = -errno;
                break;
            }
            if (n == 0) {
                err = -EIO;
                break;
            }
            strm.next_in = in.data();
            strm.avail_in = static_cast<uInt>(n);
        }
        strm.next_out = out.data();
        strm.avail_out = static_cast<uInt>(out.size());
        zret = inflate(&strm, Z_NO_FLUSH);
        if (zret != Z_OK && zret != Z_STREAM_END && zret != Z_BUF_ERROR) {
            err = -EIO;
            break;
        }
        const std::size_t produced = out.size() - strm.avail_out;
        if (buf.size() + produced > kMaxObjectSize + 64u) {
            err = -EIO;
            break;
        }
        buf.insert(buf.end(), out.data(), out.data() + produced);
        if (zret == Z_BUF_ERROR) {
            if (strm.avail_in == 0) continue;
            if (produced == 0) {
                err = -EIO;
                break;
            }
        }
    }

    inflateEnd(&strm);
    ::close(fd);
    if (err != 0) return err;

    uint64_t decl = 0;
    std::size_t hdr_end = 0;
    if (!parse_loose_header(buf.data(), buf.size(), type_out, &decl, &hdr_end)) {
        return -EIO;
    }
    if (buf.size() - hdr_end != decl) return -EIO;
    data_out->assign(buf.begin() + static_cast<std::ptrdiff_t>(hdr_end),
                     buf.end());
    return 0;
}

int GitLowerSource::stat_loose_from_dir(const std::string &objects_dir,
                                          const std::string &hex_sha,
                                          GitObjType *type_out,
                                          uint64_t *size_out) const {
    const std::string p =
        objects_dir + "/" + hex_sha.substr(0, 2) + "/" + hex_sha.substr(2);
    const int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;

    z_stream strm{};
    if (inflateInit(&strm) != Z_OK) {
        ::close(fd);
        return -EIO;
    }

    uint8_t in[4096];
    uint8_t out[128];
    std::vector<uint8_t> prefix;
    int zret = Z_OK;
    int err = 0;
    std::size_t hdr_end = 0;
    uint64_t decl = 0;
    bool got_hdr = false;

    while (!got_hdr && zret != Z_STREAM_END) {
        if (strm.avail_in == 0) {
            const ssize_t n = ::read(fd, in, sizeof(in));
            if (n < 0) {
                if (errno == EINTR) continue;
                err = -errno;
                break;
            }
            if (n == 0) {
                err = -EIO;
                break;
            }
            strm.next_in = in;
            strm.avail_in = static_cast<uInt>(n);
        }
        strm.next_out = out;
        strm.avail_out = sizeof(out);
        zret = inflate(&strm, Z_NO_FLUSH);
        if (zret != Z_OK && zret != Z_STREAM_END && zret != Z_BUF_ERROR) {
            err = -EIO;
            break;
        }
        const std::size_t produced = sizeof(out) - strm.avail_out;
        prefix.insert(prefix.end(), out, out + produced);
        if (parse_loose_header(prefix.data(), prefix.size(), type_out, &decl,
                               &hdr_end)) {
            got_hdr = true;
            break;
        }
        if (prefix.size() > 64u) {
            err = -EIO;
            break;
        }
    }

    inflateEnd(&strm);
    ::close(fd);
    if (err != 0 || !got_hdr) return err ? err : -EIO;
    if (size_out) *size_out = decl;
    return 0;
}

void GitLowerSource::load_alternates_locked() {
    for (auto &alt : alternates_) {
        for (auto &p : alt.packs) {
            if (p.pack_fd >= 0) {
                ::close(p.pack_fd);
                p.pack_fd = -1;
            }
        }
    }
    alternates_.clear();

    const std::string root_objs = fgoc::fgoc_canonicalize_posix_path(common_git_dir_ + "/objects");
    if (root_objs.empty()) return;

    std::unordered_set<std::string> visited;
    visited.insert(root_objs);

    std::deque<std::pair<std::string, int>> queue;
    queue.emplace_back(root_objs, 0);

    auto unquote_line = [](const std::string &s) -> std::string {
        if (s.size() >= 2 && s.front() == '"' && s.back() == '"') {
            std::string out;
            out.reserve(s.size() - 2);
            for (std::size_t i = 1; i + 1 < s.size(); ++i) {
                if (s[i] == '\\' && i + 2 < s.size()) {
                    const char esc = s[++i];
                    if (esc == 'n') out.push_back('\n');
                    else if (esc == 't') out.push_back('\t');
                    else if (esc == 'r') out.push_back('\r');
                    else out.push_back(esc);
                } else {
                    out.push_back(s[i]);
                }
            }
            return out;
        }
        return s;
    };

    while (!queue.empty()) {
        const auto cur = std::move(queue.front());
        queue.pop_front();
        if (cur.second >= 5) continue;

        std::vector<uint8_t> raw;
        if (read_small_file(cur.first + "/info/alternates", 1024u * 1024u, &raw) != 0) {
            continue;
        }
        const std::string txt(reinterpret_cast<const char *>(raw.data()), raw.size());
        std::size_t pos = 0;
        while (pos < txt.size()) {
            std::size_t nl = txt.find('\n', pos);
            if (nl == std::string::npos) nl = txt.size();
            std::string line = trim_ascii_whitespace(txt.substr(pos, nl - pos));
            pos = (nl < txt.size()) ? nl + 1 : nl;
            if (line.empty() || line[0] == '#') continue;

            std::string target = unquote_line(line);
            if (target.empty()) continue;
            if (target[0] != '/') {
                target = cur.first + "/" + target;
            }
            const std::string canon = fgoc::fgoc_canonicalize_posix_path(target);
            if (canon.empty()) continue;
            struct stat st{};
            if (::stat(canon.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) continue;
            if (!visited.insert(canon).second) continue;

            AlternateObjectsDir alt;
            alt.objects_dir = canon;
            alt.repo_key = fgoc::fgoc_compute_repo_key(canon);
            alternates_.push_back(std::move(alt));
            queue.emplace_back(canon, cur.second + 1);
        }
    }
}

void GitLowerSource::rescan_packs_for_dir_locked(
    const std::string &pack_dir,
    std::vector<PackFileEntry> *packs_out,
    bool *scanned_flag) const {
    for (auto &p : *packs_out) {
        if (p.pack_fd >= 0) {
            ::close(p.pack_fd);
            p.pack_fd = -1;
        }
    }
    packs_out->clear();
    if (scanned_flag) *scanned_flag = true;

    DIR *dp = ::opendir(pack_dir.c_str());
    if (!dp) return;

    std::vector<std::string> idx_files;
    while (true) {
        struct dirent *de = ::readdir(dp);
        if (!de) break;
        const std::string name = de->d_name;
        if (name.size() > 4 &&
            name.compare(name.size() - 4, 4, ".idx") == 0) {
            idx_files.push_back(pack_dir + "/" + name);
        }
    }
    ::closedir(dp);
    std::sort(idx_files.begin(), idx_files.end());

    for (const auto &idx_path : idx_files) {
        PackFileEntry pf;
        pf.idx_path = idx_path;
        pf.pack_path = idx_path.substr(0, idx_path.size() - 4) + ".pack";
        if (read_small_file(idx_path, kMaxIdxFileSize, &pf.idx) != 0) {
            continue;
        }
        if (pf.idx.size() >= 8 && get_be32(pf.idx.data()) == 0xff744f63u) {
            if (get_be32(pf.idx.data() + 4) != 2u) continue;
            pf.version = 2;
            if (pf.idx.size() < 8u + 1024u) continue;
            pf.count = get_be32(pf.idx.data() + 8u + 255u * 4u);
            const uint64_t need = 8ull + 1024ull +
                                  static_cast<uint64_t>(pf.count) * 28ull;
            if (pf.idx.size() < need) continue;
        } else if (pf.idx.size() >= 1024u + 4u) {
            pf.version = 1;
            pf.count = get_be32(pf.idx.data() + 255u * 4u);
            const uint64_t need =
                1024ull + static_cast<uint64_t>(pf.count) * 24ull;
            if (pf.idx.size() < need) continue;
        } else {
            continue;
        }
        packs_out->push_back(std::move(pf));
    }
}

bool GitLowerSource::find_in_packs_list_locked(const std::vector<PackFileEntry> &packs,
                                               const uint8_t raw_sha[20],
                                               std::size_t *pack_idx_out,
                                               uint64_t *offset_out) const {
    for (std::size_t i = 0; i < packs.size(); ++i) {
        const PackFileEntry &p = packs[i];
        if (p.idx.empty()) continue;
        const uint8_t *idx = p.idx.data();
        const uint8_t *fanout = (p.version == 2) ? idx + 8 : idx;
        const uint32_t first = raw_sha[0];
        uint32_t lo = (first == 0) ? 0u : get_be32(fanout + (first - 1u) * 4u);
        uint32_t hi = get_be32(fanout + first * 4u);
        if (hi > p.count || lo > hi) continue;

        const uint8_t *sha_table =
            (p.version == 2) ? idx + 8 + 1024 : idx + 1024;
        while (lo < hi) {
            const uint32_t mid = lo + (hi - lo) / 2u;
            const uint8_t *cmp_sha =
                (p.version == 2)
                    ? (sha_table + static_cast<std::size_t>(mid) * 20u)
                    : (sha_table + static_cast<std::size_t>(mid) * 24u + 4u);
            const int cmp = std::memcmp(cmp_sha, raw_sha, 20);
            if (cmp < 0) {
                lo = mid + 1u;
            } else if (cmp > 0) {
                hi = mid;
            } else {
                if (p.version == 2) {
                    const uint8_t *off_table =
                        sha_table + static_cast<std::size_t>(p.count) * 24u;
                    const uint32_t off32 =
                        get_be32(off_table + static_cast<std::size_t>(mid) * 4u);
                    if (off32 & 0x80000000u) {
                        const uint32_t li = off32 & 0x7fffffffu;
                        const uint8_t *large =
                            off_table + static_cast<std::size_t>(p.count) * 4u;
                        const std::size_t avail =
                            p.idx.size() - static_cast<std::size_t>(large - idx);
                        if (static_cast<uint64_t>(li) * 8ull + 8ull > avail) {
                            return false;
                        }
                        *offset_out = get_be64(large + static_cast<std::size_t>(li) * 8u);
                    } else {
                        *offset_out = off32;
                    }
                } else {
                    *offset_out = get_be32(
                        sha_table + static_cast<std::size_t>(mid) * 24u);
                }
                *pack_idx_out = i;
                return true;
            }
        }
    }
    return false;
}

int GitLowerSource::read_pack_object_at_locked(std::vector<PackFileEntry> &packs,
                                               std::size_t pack_idx,
                                               uint64_t offset,
                                               int depth,
                                               GitObjType *type_out,
                                               std::vector<uint8_t> *data_out) const {
    if (depth > kMaxDeltaDepth || pack_idx >= packs.size()) return -EIO;
    PackFileEntry &p = packs[pack_idx];
    if (p.broken) return -EIO;
    if (p.pack_fd < 0) {
        const int fd = ::open(p.pack_path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            p.broken = true;
            return errno == ENOENT ? -ENOENT : -EIO;
        }
        struct stat st{};
        if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 12) {
            ::close(fd);
            p.broken = true;
            return -EIO;
        }
        p.pack_fd = fd;
        p.file_size = static_cast<uint64_t>(st.st_size);
    }

    if (offset >= p.file_size) return -EIO;
    uint8_t hdr[64];
    std::size_t got = 0;
    const std::size_t to_read =
        (std::min)(sizeof(hdr), static_cast<std::size_t>(p.file_size - offset));
    if (pread_exact_or_eof(p.pack_fd, offset, hdr, to_read, &got) != 0 ||
        got == 0) {
        return -EIO;
    }

    std::size_t pos = 0;
    uint8_t c = hdr[pos++];
    const int obj_type = (c >> 4) & 7;
    uint64_t decl = c & 0x0fu;
    int shift = 4;
    while (c & 0x80u) {
        if (pos >= got || shift > 57) return -EIO;
        c = hdr[pos++];
        decl += static_cast<uint64_t>(c & 0x7fu) << shift;
        shift += 7;
    }
    if (decl > kMaxObjectSize) return -EIO;

    auto pack_inflate = [&](uint64_t data_off, std::vector<uint8_t> *out) -> int {
        z_stream strm{};
        if (inflateInit(&strm) != Z_OK) return -EIO;
        std::vector<uint8_t> in(16384);
        std::vector<uint8_t> tmp(16384);
        uint64_t fpos = data_off;
        int zret = Z_OK;
        int err = 0;
        while (zret != Z_STREAM_END) {
            if (strm.avail_in == 0) {
                if (fpos >= p.file_size) {
                    err = -EIO;
                    break;
                }
                std::size_t chunk_got = 0;
                const std::size_t want = (std::min)(
                    in.size(), static_cast<std::size_t>(p.file_size - fpos));
                if (pread_exact_or_eof(p.pack_fd, fpos, in.data(), want, &chunk_got) != 0 ||
                    chunk_got == 0) {
                    err = -EIO;
                    break;
                }
                fpos += chunk_got;
                strm.next_in = in.data();
                strm.avail_in = static_cast<uInt>(chunk_got);
            }
            strm.next_out = tmp.data();
            strm.avail_out = static_cast<uInt>(tmp.size());
            zret = inflate(&strm, Z_NO_FLUSH);
            if (zret != Z_OK && zret != Z_STREAM_END && zret != Z_BUF_ERROR) {
                err = -EIO;
                break;
            }
            const std::size_t produced = tmp.size() - strm.avail_out;
            if (out->size() + produced > decl) {
                err = -EIO;
                break;
            }
            out->insert(out->end(), tmp.data(), tmp.data() + produced);
            if (zret == Z_BUF_ERROR) {
                if (strm.avail_in == 0) continue;
                if (produced == 0) {
                    err = -EIO;
                    break;
                }
            }
        }
        inflateEnd(&strm);
        if (err != 0) return err;
        return out->size() == decl ? 0 : -EIO;
    };

    if (obj_type >= 1 && obj_type <= 4) {
        GitObjType gt{};
        if (!pack_type_to_git(obj_type, &gt)) return -EIO;
        std::vector<uint8_t> data;
        const int rc = pack_inflate(offset + pos, &data);
        if (rc != 0) return rc;
        *type_out = gt;
        *data_out = std::move(data);
        return 0;
    }

    if (obj_type == 6 /* OFS_DELTA */ || obj_type == 7 /* REF_DELTA */) {
        std::vector<PackFileEntry> *base_packs = &packs;
        std::size_t base_pidx = pack_idx;
        uint64_t base_off = 0;
        if (obj_type == 6) {
            if (parse_ofs_delta_offset(hdr, got, &pos, offset, &base_off) != 0) {
                return -EIO;
            }
        } else {
            if (got < pos + 20u) return -EIO;
            bool found_base = find_in_packs_list_locked(packs, hdr + pos, &base_pidx, &base_off);
            if (!found_base) {
                found_base = find_in_packs_list_locked(packs_, hdr + pos, &base_pidx, &base_off);
                if (found_base) base_packs = &packs_;
            }
            if (!found_base) {
                for (auto &alt : alternates_) {
                    if (!alt.packs_scanned) {
                        rescan_packs_for_dir_locked(alt.objects_dir + "/pack", &alt.packs, &alt.packs_scanned);
                    }
                    if (find_in_packs_list_locked(alt.packs, hdr + pos, &base_pidx, &base_off)) {
                        base_packs = &alt.packs;
                        found_base = true;
                        break;
                    }
                }
            }
            if (!found_base) {
                const std::string base_hex = raw20_to_hex(hdr + pos);
                pos += 20u;
                std::vector<uint8_t> delta;
                const int drc = pack_inflate(offset + pos, &delta);
                if (drc != 0) return drc;

                std::vector<uint8_t> base;
                GitObjType btype{};
                int brc = read_loose_from_dir(common_git_dir_ + "/objects", base_hex, &btype, &base);
                if (brc == -ENOENT) {
                    for (const auto &alt : alternates_) {
                        brc = read_loose_from_dir(alt.objects_dir, base_hex, &btype, &base);
                        if (brc != -ENOENT) break;
                    }
                }
                if (brc != 0) return brc;

                std::vector<uint8_t> target;
                const int prc = patch_delta(delta.data(), delta.size(), base, &target);
                if (prc != 0) return prc;
                *type_out = btype;
                *data_out = std::move(target);
                return 0;
            }
            pos += 20u;
        }

        std::vector<uint8_t> delta;
        const int drc = pack_inflate(offset + pos, &delta);
        if (drc != 0) return drc;

        std::vector<uint8_t> base;
        GitObjType btype{};
        const int brc = read_pack_object_at_locked(
            *base_packs, base_pidx, base_off, depth + 1, &btype, &base);
        if (brc != 0) return brc;

        std::vector<uint8_t> target;
        const int prc = patch_delta(delta.data(), delta.size(), base, &target);
        if (prc != 0) return prc;
        *type_out = btype;
        *data_out = std::move(target);
        return 0;
    }

    return -EIO;
}

int GitLowerSource::stat_pack_object_at_locked(std::vector<PackFileEntry> &packs,
                                               std::size_t pack_idx,
                                               uint64_t offset,
                                               GitObjType *type_out,
                                               uint64_t *size_out) const {
    if (pack_idx >= packs.size()) return -EIO;
    PackFileEntry &p = packs[pack_idx];
    if (p.broken) return -EIO;
    if (p.pack_fd < 0) {
        const int fd = ::open(p.pack_path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            p.broken = true;
            return errno == ENOENT ? -ENOENT : -EIO;
        }
        struct stat st{};
        if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 12) {
            ::close(fd);
            p.broken = true;
            return -EIO;
        }
        p.pack_fd = fd;
        p.file_size = static_cast<uint64_t>(st.st_size);
    }

    if (offset >= p.file_size) return -EIO;
    uint8_t hdr[64];
    std::size_t got = 0;
    const std::size_t to_read =
        (std::min)(sizeof(hdr), static_cast<std::size_t>(p.file_size - offset));
    if (pread_exact_or_eof(p.pack_fd, offset, hdr, to_read, &got) != 0 ||
        got == 0) {
        return -EIO;
    }

    std::size_t pos = 0;
    uint8_t c = hdr[pos++];
    const int obj_type = (c >> 4) & 7;
    uint64_t decl = c & 0x0fu;
    int shift = 4;
    while (c & 0x80u) {
        if (pos >= got || shift > 57) return -EIO;
        c = hdr[pos++];
        decl += static_cast<uint64_t>(c & 0x7fu) << shift;
        shift += 7;
    }

    if (obj_type >= 1 && obj_type <= 4) {
        GitObjType gt{};
        if (!pack_type_to_git(obj_type, &gt)) return -EIO;
        if (type_out) *type_out = gt;
        if (size_out) *size_out = decl;
        return 0;
    }
    if (obj_type == 6 || obj_type == 7) {
        if (obj_type == 6) {
            uint64_t base_off = 0;
            if (parse_ofs_delta_offset(hdr, got, &pos, offset, &base_off) != 0) {
                return -EIO;
            }
        } else {
            if (got < pos + 20u) return -EIO;
            pos += 20u;
        }

        z_stream strm{};
        if (inflateInit(&strm) != Z_OK) return -EIO;
        uint8_t in[4096];
        uint8_t out[64];
        std::vector<uint8_t> prefix;
        uint64_t fpos = offset + pos;
        int zret = Z_OK;
        int err = 0;
        while (prefix.size() < 20u && zret != Z_STREAM_END) {
            if (strm.avail_in == 0) {
                if (fpos >= p.file_size) {
                    err = -EIO;
                    break;
                }
                std::size_t cgot = 0;
                const std::size_t want = (std::min)(
                    sizeof(in), static_cast<std::size_t>(p.file_size - fpos));
                if (pread_exact_or_eof(p.pack_fd, fpos, in, want, &cgot) != 0 ||
                    cgot == 0) {
                    err = -EIO;
                    break;
                }
                fpos += cgot;
                strm.next_in = in;
                strm.avail_in = static_cast<uInt>(cgot);
            }
            strm.next_out = out;
            strm.avail_out = sizeof(out);
            zret = inflate(&strm, Z_NO_FLUSH);
            if (zret != Z_OK && zret != Z_STREAM_END && zret != Z_BUF_ERROR) {
                err = -EIO;
                break;
            }
            const std::size_t produced = sizeof(out) - strm.avail_out;
            prefix.insert(prefix.end(), out, out + produced);
            if (zret == Z_BUF_ERROR && strm.avail_in > 0 && produced == 0) {
                err = -EIO;
                break;
            }
        }
        inflateEnd(&strm);
        if (err != 0 || prefix.empty()) return err ? err : -EIO;

        const uint8_t *dp = prefix.data();
        const uint8_t *de = prefix.data() + prefix.size();
        uint64_t src_sz = 0;
        uint64_t dst_sz = 0;
        if (!read_delta_hdr(&dp, de, &src_sz) ||
            !read_delta_hdr(&dp, de, &dst_sz) ||
            dst_sz > kMaxObjectSize) {
            return -EIO;
        }
        if (type_out) *type_out = GitObjType::Blob;
        if (size_out) *size_out = dst_sz;
        return 0;
    }
    return -EIO;
}

int GitLowerSource::read_object_locked(
    const std::string &hex_sha,
    GitObjType *type_out,
    std::shared_ptr<const std::vector<uint8_t>> *data_out) const {
    auto it = obj_map_.find(hex_sha);
    if (it != obj_map_.end()) {
        obj_lru_.splice(obj_lru_.begin(), obj_lru_, it->second);
        *type_out = it->second->second.type;
        *data_out = std::make_shared<std::vector<uint8_t>>(it->second->second.data);
        return 0;
    }

    GitObjType gt = GitObjType::Blob;
    std::vector<uint8_t> raw;
    bool from_l2 = false;

    if (fgoc_.enabled() && !effective_repo_key_.empty()) {
        if (fgoc_.get(effective_repo_key_, hex_sha, &raw)) {
            l2_hits_.fetch_add(1, std::memory_order_relaxed);
            gt = GitObjType::Blob;
            from_l2 = true;
        } else {
            l2_misses_.fetch_add(1, std::memory_order_relaxed);
        }
    }

    int rc = from_l2 ? 0 : -ENOENT;
    if (!from_l2) {
        const std::string primary_objs = common_git_dir_ + "/objects";
        rc = read_loose_from_dir(primary_objs, hex_sha, &gt, &raw);
        if (rc == -ENOENT) {
            if (!packs_scanned_) {
                rescan_packs_for_dir_locked(primary_objs + "/pack", &packs_, &packs_scanned_);
            }
            uint8_t sha20[20]{};
            if (!hex_to_raw20(hex_sha, sha20)) return -EINVAL;

            std::size_t pidx = 0;
            uint64_t off = 0;
            if (find_in_packs_list_locked(packs_, sha20, &pidx, &off)) {
                rc = read_pack_object_at_locked(packs_, pidx, off, 0, &gt, &raw);
            }
            // 兼容挂载期间运行 git gc：重扫主库 pack 目录重试一次
            if (rc == -ENOENT) {
                rescan_packs_for_dir_locked(primary_objs + "/pack", &packs_, &packs_scanned_);
                if (find_in_packs_list_locked(packs_, sha20, &pidx, &off)) {
                    rc = read_pack_object_at_locked(packs_, pidx, off, 0, &gt, &raw);
                }
            }
            // 回退遍历 alternates (loose -> pack)
            for (auto &alt : alternates_) {
                if (rc != -ENOENT) break;
                rc = read_loose_from_dir(alt.objects_dir, hex_sha, &gt, &raw);
                if (rc != -ENOENT) break;
                if (!alt.packs_scanned) {
                    rescan_packs_for_dir_locked(alt.objects_dir + "/pack", &alt.packs, &alt.packs_scanned);
                }
                if (find_in_packs_list_locked(alt.packs, sha20, &pidx, &off)) {
                    rc = read_pack_object_at_locked(alt.packs, pidx, off, 0, &gt, &raw);
                }
                if (rc == -ENOENT) {
                    rescan_packs_for_dir_locked(alt.objects_dir + "/pack", &alt.packs, &alt.packs_scanned);
                    if (find_in_packs_list_locked(alt.packs, sha20, &pidx, &off)) {
                        rc = read_pack_object_at_locked(alt.packs, pidx, off, 0, &gt, &raw);
                    }
                }
            }
        }
        if (rc != 0) return rc;
        if (gt == GitObjType::Blob) {
            l0_blob_decompresses_.fetch_add(1, std::memory_order_relaxed);
            if (fgoc_.enabled() && !effective_repo_key_.empty()) {
                if (fgoc_.put(effective_repo_key_, hex_sha, raw.data(), raw.size())) {
                    l2_puts_.fetch_add(1, std::memory_order_relaxed);
                } else {
                    l2_errors_.fetch_add(1, std::memory_order_relaxed);
                }
            }
        }
    }

    if (raw.size() <= kObjectCacheMaxBytes) {
        while (!obj_lru_.empty() &&
               obj_cache_bytes_ + raw.size() > kObjectCacheMaxBytes) {
            auto last = std::prev(obj_lru_.end());
            obj_cache_bytes_ -= last->second.data.size();
            obj_map_.erase(last->first);
            obj_lru_.pop_back();
        }
        CacheItem item;
        item.type = gt;
        item.data = raw;
        obj_cache_bytes_ += item.data.size();
        obj_lru_.emplace_front(hex_sha, std::move(item));
        obj_map_[hex_sha] = obj_lru_.begin();
    }

    *type_out = gt;
    *data_out = std::make_shared<std::vector<uint8_t>>(std::move(raw));
    return 0;
}

int GitLowerSource::stat_object_locked(const std::string &hex_sha,
                                       GitObjType *type_out,
                                       uint64_t *size_out) const {
    auto it = obj_map_.find(hex_sha);
    if (it != obj_map_.end()) {
        if (type_out) *type_out = it->second->second.type;
        if (size_out) *size_out = it->second->second.data.size();
        return 0;
    }

    const std::string primary_objs = common_git_dir_ + "/objects";
    int rc = stat_loose_from_dir(primary_objs, hex_sha, type_out, size_out);
    if (rc == -ENOENT) {
        if (!packs_scanned_) {
            rescan_packs_for_dir_locked(primary_objs + "/pack", &packs_, &packs_scanned_);
        }
        uint8_t sha20[20]{};
        if (!hex_to_raw20(hex_sha, sha20)) return -EINVAL;

        std::size_t pidx = 0;
        uint64_t off = 0;
        if (find_in_packs_list_locked(packs_, sha20, &pidx, &off)) {
            rc = stat_pack_object_at_locked(packs_, pidx, off, type_out, size_out);
        }
        if (rc == -ENOENT) {
            rescan_packs_for_dir_locked(primary_objs + "/pack", &packs_, &packs_scanned_);
            if (find_in_packs_list_locked(packs_, sha20, &pidx, &off)) {
                rc = stat_pack_object_at_locked(packs_, pidx, off, type_out, size_out);
            }
        }
        for (auto &alt : alternates_) {
            if (rc != -ENOENT) break;
            rc = stat_loose_from_dir(alt.objects_dir, hex_sha, type_out, size_out);
            if (rc != -ENOENT) break;
            if (!alt.packs_scanned) {
                rescan_packs_for_dir_locked(alt.objects_dir + "/pack", &alt.packs, &alt.packs_scanned);
            }
            if (find_in_packs_list_locked(alt.packs, sha20, &pidx, &off)) {
                rc = stat_pack_object_at_locked(alt.packs, pidx, off, type_out, size_out);
            }
            if (rc == -ENOENT) {
                rescan_packs_for_dir_locked(alt.objects_dir + "/pack", &alt.packs, &alt.packs_scanned);
                if (find_in_packs_list_locked(alt.packs, sha20, &pidx, &off)) {
                    rc = stat_pack_object_at_locked(alt.packs, pidx, off, type_out, size_out);
                }
            }
        }
    }
    return rc;
}

int GitLowerSource::read_tree_locked(const std::string &tree_sha,
                                     std::vector<GitTreeItem> *items_out) const {
    auto it = tree_cache_.find(tree_sha);
    if (it != tree_cache_.end()) {
        *items_out = it->second;
        return 0;
    }

    GitObjType gt = GitObjType::Tree;
    std::shared_ptr<const std::vector<uint8_t>> tdata;
    const int rc = read_object_locked(tree_sha, &gt, &tdata);
    if (rc != 0 || gt != GitObjType::Tree || !tdata) return rc ? rc : -EIO;

    std::vector<GitTreeItem> parsed;
    if (parse_tree_body(*tdata, &parsed) != 0) return -EIO;
    if (tree_cache_.size() > 4096) tree_cache_.clear();
    tree_cache_[tree_sha] = parsed;
    *items_out = std::move(parsed);
    return 0;
}

int GitLowerSource::resolve_node_locked(const std::vector<std::string> &segs,
                                        ResolvedNode *out,
                                        int64_t *mtime_sec_out) const {
    *out = ResolvedNode{};
    if (segs.size() == 1 && segs[0] == ".git") {
        out->is_gitfile = true;
        out->size = gitfile_content_.size();
        if (mtime_sec_out) *mtime_sec_out = git_dir_mtime_sec_;
        return 0;
    }

    std::string csha, tsha;
    int64_t cmtime = git_dir_mtime_sec_;
    const int hrc = refresh_head_locked(&csha, &tsha, &cmtime);
    if (hrc != 0) return hrc;
    if (mtime_sec_out) *mtime_sec_out = cmtime;

    if (segs.empty()) {
        out->is_root = true;
        out->item.mode = 040000;
        out->item.sha_hex = tsha;
        return 0;
    }
    if (tsha.empty()) return -ENOENT;

    std::string cur_tree = tsha;
    for (std::size_t i = 0; i < segs.size(); ++i) {
        if (cur_tree.empty()) return -ENOENT;
        std::vector<GitTreeItem> items;
        const int trc = read_tree_locked(cur_tree, &items);
        if (trc != 0) return trc;

        const GitTreeItem *hit = nullptr;
        for (const auto &it : items) {
            if (it.name == segs[i]) {
                hit = &it;
                break;
            }
        }
        if (!hit) return -ENOENT;

        if (i + 1 == segs.size()) {
            out->item = *hit;
            if (hit->is_dir() || hit->is_gitlink()) {
                out->size = 0;
                return 0;
            }
            GitObjType bt = GitObjType::Blob;
            const int src = stat_object_locked(hit->sha_hex, &bt, &out->size);
            if (src != 0) return -EIO;
            return 0;
        }
        if (!hit->is_dir()) {
            return hit->is_gitlink() ? -ENOENT : -ENOTDIR;
        }
        cur_tree = hit->sha_hex;
    }
    return -ENOENT;
}

int GitLowerSource::check_symlink_escape(const std::vector<std::string> &segs,
                                         const std::string &target) const {
    if (symlink_policy_ != SymlinkPolicy::RejectEscape) return 0;
    if (target.empty() || target[0] == '/' ||
        target.find('\\') != std::string::npos) {
        return -EACCES;
    }
    std::string combined;
    for (std::size_t i = 0; i + 1 < segs.size(); ++i) {
        if (!combined.empty()) combined.push_back('/');
        combined += segs[i];
    }
    if (!combined.empty()) combined.push_back('/');
    combined += target;

    const plyfs::PathResult pr = plyfs::Path::parse(
        combined, plyfs::PathFlavor::Filesystem,
        plyfs::CasePolicy::Sensitive, plyfs::HostPlatform::Posix);
    if (!pr.ok()) return -EACCES;
    const plyfs::PathResult nr = pr.value.normalized();
    if (!nr.ok()) return -EACCES;
    return 0;
}

int GitLowerSource::stat_path(const char *fuse_path, struct stat *st_out) const {
    if (!open_ok_ || !st_out) return -EBADF;
    std::vector<std::string> segs;
    const int pr = parse_segments(fuse_path, &segs);
    if (pr != 0) return pr;

    std::lock_guard<std::mutex> lk(state_mu_);
    ResolvedNode node;
    int64_t mtime_sec = git_dir_mtime_sec_;
    const int rrc = resolve_node_locked(segs, &node, &mtime_sec);
    if (rrc != 0) return rrc;

    std::memset(st_out, 0, sizeof(*st_out));
    st_out->st_uid = owner_uid_;
    st_out->st_gid = owner_gid_;
    st_out->st_ino = stable_ino(fuse_path);
    st_out->st_atim.tv_sec = mtime_sec;
    st_out->st_mtim.tv_sec = mtime_sec;
    st_out->st_ctim.tv_sec = mtime_sec;

    if (node.is_gitfile) {
        st_out->st_mode = S_IFREG | 0444;
        st_out->st_nlink = 1;
        st_out->st_size = static_cast<off_t>(node.size);
        return 0;
    }
    if (node.is_root || node.item.is_dir() || node.item.is_gitlink()) {
        st_out->st_mode = S_IFDIR | 0555;
        st_out->st_nlink = 2;
        return 0;
    }
    st_out->st_mode = git_mode_to_posix(node.item.mode);
    st_out->st_nlink = 1;
    st_out->st_size = static_cast<off_t>(node.size);
    return 0;
}

int GitLowerSource::list_dir(const char *fuse_path,
                             std::vector<plyfs::ViewEntry> *entries_out) const {
    if (!open_ok_ || !entries_out) return -EBADF;
    entries_out->clear();
    std::vector<std::string> segs;
    const int pr = parse_segments(fuse_path, &segs);
    if (pr != 0) return pr;

    std::lock_guard<std::mutex> lk(state_mu_);
    ResolvedNode node;
    int64_t mtime_sec = git_dir_mtime_sec_;
    const int rrc = resolve_node_locked(segs, &node, &mtime_sec);
    if (rrc != 0) return rrc;
    if (node.is_gitfile ||
        (!node.is_root && !node.item.is_dir() && !node.item.is_gitlink())) {
        return -ENOTDIR;
    }

    plyfs::ViewLayerSnapshot snap;
    snap.layer_name = "git";
    if (node.is_root) {
        plyfs::ViewEntry gve;
        gve.name = ".git";
        gve.kind = plyfs::ViewEntryKind::File;
        gve.size = gitfile_content_.size();
        gve.mtime_ns = git_dir_mtime_sec_ * 1000000000LL;
        gve.has_data = true;
        snap.entries.push_back(std::move(gve));
    }

    if (!node.item.is_gitlink() && !node.item.sha_hex.empty()) {
        std::vector<GitTreeItem> items;
        const int trc = read_tree_locked(node.item.sha_hex, &items);
        if (trc != 0) return trc;
        for (const auto &it : items) {
            if (node.is_root && it.name == ".git") continue;
            plyfs::ViewEntry ve;
            ve.name = it.name;
            ve.kind = git_mode_to_view_kind(it.mode);
            ve.mtime_ns = mtime_sec * 1000000000LL;
            if (ve.kind == plyfs::ViewEntryKind::File ||
                ve.kind == plyfs::ViewEntryKind::Symlink) {
                uint64_t sz = 0;
                GitObjType bt = GitObjType::Blob;
                if (stat_object_locked(it.sha_hex, &bt, &sz) == 0) {
                    ve.size = sz;
                }
                ve.has_data = true;
            }
            snap.entries.push_back(std::move(ve));
        }
    }

    plyfs::OverlayMergeOptions opts;
    opts.case_policy = plyfs::CasePolicy::Sensitive;
    opts.host_platform = plyfs::HostPlatform::Posix;
    opts.filter_other_kinds = true;
    plyfs::MergeDirectoryResult merged;
    if (plyfs::merge_directory_layers({snap}, opts, &merged) !=
        plyfs::Error::Ok) {
        return -EIO;
    }
    *entries_out = std::move(merged.entries);
    return 0;
}

int GitLowerSource::read_symlink(const char *fuse_path,
                                 std::string *target_out) const {
    if (!open_ok_ || !target_out) return -EBADF;
    target_out->clear();
    std::vector<std::string> segs;
    const int pr = parse_segments(fuse_path, &segs);
    if (pr != 0) return pr;
    if (segs.empty()) return -EINVAL;

    std::lock_guard<std::mutex> lk(state_mu_);
    ResolvedNode node;
    const int rrc = resolve_node_locked(segs, &node, nullptr);
    if (rrc != 0) return rrc;
    if (node.is_gitfile || !node.item.is_symlink()) return -EINVAL;

    GitObjType gt = GitObjType::Blob;
    std::shared_ptr<const std::vector<uint8_t>> data;
    const int orc = read_object_locked(node.item.sha_hex, &gt, &data);
    if (orc != 0 || !data) return orc ? orc : -EIO;

    std::string target(reinterpret_cast<const char *>(data->data()),
                       data->size());
    const int chk = check_symlink_escape(segs, target);
    if (chk != 0) return chk;
    *target_out = std::move(target);
    return 0;
}

int GitLowerSource::open_readonly_file(const char *fuse_path,
                                         uint64_t *handle_out,
                                         uint64_t *size_out) const {
    if (!open_ok_ || !handle_out) return -EBADF;
    std::vector<std::string> segs;
    const int pr = parse_segments(fuse_path, &segs);
    if (pr != 0) return pr;

    std::lock_guard<std::mutex> lk(state_mu_);
    ResolvedNode node;
    const int rrc = resolve_node_locked(segs, &node, nullptr);
    if (rrc != 0) return rrc;
    if (node.is_root || node.item.is_dir() || node.item.is_gitlink()) {
        return -EISDIR;
    }
    if (!node.is_gitfile && node.item.is_symlink()) return -ELOOP;

    OpenGitHandle h;
    h.is_gitfile = node.is_gitfile;
    h.blob_sha = node.item.sha_hex;
    h.size = node.size;

    uint64_t id = 0;
    {
        std::lock_guard<std::mutex> hlk(handles_mu_);
        id = next_handle_++;
        handles_.emplace(id, std::move(h));
    }
    *handle_out = id;
    if (size_out) *size_out = node.size;
    return 0;
}

ssize_t GitLowerSource::pread_handle(uint64_t handle,
                                     void *buf,
                                     size_t size,
                                     uint64_t offset) const {
    if (!open_ok_) return -EBADF;
    OpenGitHandle h;
    {
        std::lock_guard<std::mutex> hlk(handles_mu_);
        auto it = handles_.find(handle);
        if (it == handles_.end()) return -EBADF;
        h = it->second;
    }
    if (size == 0) return 0;
    if (!buf) return -EINVAL;

    if (h.is_gitfile) {
        if (offset >= gitfile_content_.size()) return 0;
        const std::size_t avail =
            gitfile_content_.size() - static_cast<std::size_t>(offset);
        const std::size_t n = (std::min)(size, avail);
        std::memcpy(buf, gitfile_content_.data() + offset, n);
        return static_cast<ssize_t>(n);
    }

    GitObjType gt = GitObjType::Blob;
    std::shared_ptr<const std::vector<uint8_t>> data;
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        const int rc = read_object_locked(h.blob_sha, &gt, &data);
        if (rc != 0 || !data) return rc ? rc : -EIO;
    }
    if (offset >= data->size()) return 0;
    const std::size_t avail = data->size() - static_cast<std::size_t>(offset);
    const std::size_t n = (std::min)(size, avail);
    std::memcpy(buf, data->data() + offset, n);
    return static_cast<ssize_t>(n);
}

void GitLowerSource::close_handle(uint64_t handle) const {
    std::lock_guard<std::mutex> hlk(handles_mu_);
    handles_.erase(handle);
}

int GitLowerSource::stat_fs(struct statvfs *st_out) const {
    if (!open_ok_ || !st_out) return -EBADF;
    if (::statvfs(git_dir_.c_str(), st_out) != 0) return -errno;
    st_out->f_flag |= ST_RDONLY;
    st_out->f_bfree = 0;
    st_out->f_bavail = 0;
    st_out->f_ffree = 0;
    st_out->f_favail = 0;
    return 0;
}

int GitLowerSource::verify_tree_recursive_locked(const std::string &tree_sha,
                                                 std::string *err_out) const {
    std::vector<GitTreeItem> items;
    const int trc = read_tree_locked(tree_sha, &items);
    if (trc != 0) {
        if (err_out) *err_out = "corrupt or missing tree " + tree_sha;
        return trc;
    }
    for (const auto &it : items) {
        if (it.is_gitlink()) continue;
        if (it.is_dir()) {
            const int sub = verify_tree_recursive_locked(it.sha_hex, err_out);
            if (sub != 0) return sub;
        } else {
            GitObjType bt = GitObjType::Blob;
            uint64_t sz = 0;
            const int src = stat_object_locked(it.sha_hex, &bt, &sz);
            if (src != 0) {
                if (err_out) *err_out = "corrupt or missing blob " + it.sha_hex;
                return src;
            }
        }
    }
    return 0;
}

bool GitLowerSource::verify_head_tree(std::string *err_out) const {
    if (!open_ok_) {
        if (err_out) *err_out = "git lower not open";
        return false;
    }
    std::lock_guard<std::mutex> lk(state_mu_);
    cached_head_commit_.clear();
    cached_root_tree_.clear();
    rescan_packs_for_dir_locked(common_git_dir_ + "/objects/pack", &packs_, &packs_scanned_);
    for (auto &alt : alternates_) {
        rescan_packs_for_dir_locked(alt.objects_dir + "/pack", &alt.packs, &alt.packs_scanned);
    }

    std::string csha, tsha;
    int64_t mt = 0;
    const int hrc = refresh_head_locked(&csha, &tsha, &mt);
    if (hrc != 0) {
        if (err_out) *err_out = "HEAD resolution failed";
        return false;
    }
    if (tsha.empty()) return true; // unborn empty repo
    return verify_tree_recursive_locked(tsha, err_out) == 0;
}

int GitLowerSource::read_blob_for_path(const std::string &rel_posix_path,
                                         mode_t *mode_out,
                                         std::vector<uint8_t> *bytes_out) const {
    if (!open_ok_) return -EBADF;
    std::string fuse_p = "/";
    fuse_p += rel_posix_path;
    std::vector<std::string> segs;
    const int pr = parse_segments(fuse_p.c_str(), &segs);
    if (pr != 0) return pr;

    std::lock_guard<std::mutex> lk(state_mu_);
    ResolvedNode node;
    const int rrc = resolve_node_locked(segs, &node, nullptr);
    if (rrc != 0) return rrc;
    if (node.is_gitfile || node.is_root || node.item.is_dir() ||
        node.item.is_gitlink()) {
        return -EISDIR;
    }
    if (mode_out) {
        if (node.item.is_symlink()) *mode_out = S_IFLNK | 0777;
        else if (node.item.is_exec()) *mode_out = S_IFREG | 0755;
        else *mode_out = S_IFREG | 0644;
    }
    if (bytes_out) {
        GitObjType gt = GitObjType::Blob;
        std::shared_ptr<const std::vector<uint8_t>> data;
        const int rc = read_object_locked(node.item.sha_hex, &gt, &data);
        if (rc != 0 || !data) return rc ? rc : -EIO;
        *bytes_out = *data;
    }
    return 0;
}

int GitLowerSource::collect_tree_files_locked(const std::string &tree_sha,
                                              const std::string &prefix,
                                              std::vector<std::string> *out) const {
    std::vector<GitTreeItem> items;
    const int trc = read_tree_locked(tree_sha, &items);
    if (trc != 0) return trc;
    for (const auto &it : items) {
        if (it.is_gitlink()) continue;
        const std::string rel = prefix.empty() ? it.name : prefix + "/" + it.name;
        if (it.is_dir()) {
            const int sub = collect_tree_files_locked(it.sha_hex, rel, out);
            if (sub != 0) return sub;
        } else {
            out->push_back(rel);
        }
    }
    return 0;
}

int GitLowerSource::list_all_head_files(
    std::vector<std::string> *rel_paths_out) const {
    if (!open_ok_ || !rel_paths_out) return -EINVAL;
    rel_paths_out->clear();
    std::lock_guard<std::mutex> lk(state_mu_);
    std::string csha, tsha;
    int64_t mt = 0;
    const int hrc = refresh_head_locked(&csha, &tsha, &mt);
    if (hrc != 0) return hrc;
    if (tsha.empty()) return 0;
    return collect_tree_files_locked(tsha, "", rel_paths_out);
}

} // namespace plyfs_fuse
