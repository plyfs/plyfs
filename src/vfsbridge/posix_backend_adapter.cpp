#include "posix_backend_adapter.h"
#include "plyfs_path.h"

#include <cerrno>
#include <limits>
#include <utility>

namespace plyfs {
namespace {

constexpr uint32_t kWinAttrReadOnly = 0x00000001u;
constexpr uint32_t kWinAttrDirectory = 0x00000010u;
constexpr uint32_t kWinAttrArchive = 0x00000020u;
constexpr uint32_t kWinAttrReparsePoint = 0x00000400u;
constexpr int64_t kEpochDiff100Ns = 116444736000000000LL;

void append_utf8(uint32_t cp, std::string *out) {
    if (cp <= 0x7Fu) {
        out->push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out->push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out->push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out->push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out->push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

std::string wstring_to_posix_utf8(const std::wstring &ws, bool normalize_sep) {
    std::string out;
    out.reserve(ws.size());
    for (size_t i = 0; i < ws.size(); ++i) {
        uint32_t cp = static_cast<uint32_t>(ws[i]);
        if (sizeof(wchar_t) == 2 && cp >= 0xD800u && cp <= 0xDBFFu && i + 1 < ws.size()) {
            const uint32_t lo = static_cast<uint32_t>(ws[i + 1]);
            if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                ++i;
            }
        }
        if (normalize_sep && cp == static_cast<uint32_t>('\\')) {
            cp = static_cast<uint32_t>('/');
        }
        append_utf8(cp, &out);
    }
    if (normalize_sep) {
        while (!out.empty() && out.front() == '/')
            out.erase(out.begin());
        while (!out.empty() && out.back() == '/')
            out.pop_back();
    }
    return out;
}

bool sanitize_wide_vfs_path(const std::wstring &ws, std::string *clean_utf8_out) {
    for (wchar_t ch : ws) {
        if (ch == L'\0') {
            return false;
        }
    }
    const std::string raw = wstring_to_posix_utf8(ws, /*normalize_sep=*/false);
    return sanitize_relative_vfs_path(raw, clean_utf8_out, /*enforce_windows_rules=*/true);
}

std::wstring utf8_to_wstring(const std::string &s) {
    std::wstring out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        const uint8_t b0 = static_cast<uint8_t>(s[i]);
        uint32_t cp = 0xFFFDu;
        size_t adv = 1;
        if (b0 < 0x80u) {
            cp = b0;
        } else if ((b0 & 0xE0u) == 0xC0u && b0 >= 0xC2u && i + 1 < s.size()) {
            const uint8_t b1 = static_cast<uint8_t>(s[i + 1]);
            if ((b1 & 0xC0u) == 0x80u) {
                cp = ((b0 & 0x1Fu) << 6) | (b1 & 0x3Fu);
                adv = 2;
            }
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < s.size()) {
            const uint8_t b1 = static_cast<uint8_t>(s[i + 1]);
            const uint8_t b2 = static_cast<uint8_t>(s[i + 2]);
            if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u) {
                const uint32_t cand = ((b0 & 0x0Fu) << 12) |
                                      ((b1 & 0x3Fu) << 6) |
                                      (b2 & 0x3Fu);
                if (cand >= 0x800u && !(cand >= 0xD800u && cand <= 0xDFFFu)) {
                    cp = cand;
                    adv = 3;
                }
            }
        } else if ((b0 & 0xF8u) == 0xF0u && b0 <= 0xF4u && i + 3 < s.size()) {
            const uint8_t b1 = static_cast<uint8_t>(s[i + 1]);
            const uint8_t b2 = static_cast<uint8_t>(s[i + 2]);
            const uint8_t b3 = static_cast<uint8_t>(s[i + 3]);
            if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u && (b3 & 0xC0u) == 0x80u) {
                const uint32_t cand = ((b0 & 0x07u) << 18) |
                                      ((b1 & 0x3Fu) << 12) |
                                      ((b2 & 0x3Fu) << 6) |
                                      (b3 & 0x3Fu);
                if (cand >= 0x10000u && cand <= 0x10FFFFu) {
                    cp = cand;
                    adv = 4;
                }
            }
        }
        i += adv;
        if (sizeof(wchar_t) == 2 && cp >= 0x10000u) {
            cp -= 0x10000u;
            out.push_back(static_cast<wchar_t>(0xD800u + (cp >> 10)));
            out.push_back(static_cast<wchar_t>(0xDC00u + (cp & 0x3FFu)));
        } else {
            out.push_back(static_cast<wchar_t>(cp));
        }
    }
    return out;
}

uint64_t ns_to_filetime(int64_t ns) noexcept {
    if (ns <= 0)
        return 0;
    const uint64_t ticks = static_cast<uint64_t>(ns / 100);
    const uint64_t diff = static_cast<uint64_t>(kEpochDiff100Ns);
    if (ticks > std::numeric_limits<uint64_t>::max() - diff)
        return std::numeric_limits<uint64_t>::max();
    return ticks + diff;
}

uint32_t mode_to_win_attrs(bool is_dir, uint32_t mode, bool is_symlink = false) noexcept {
    uint32_t attrs = is_dir ? kWinAttrDirectory : kWinAttrArchive;
    if (is_symlink || ((mode & 0170000u) == 0120000u))
        attrs |= kWinAttrReparsePoint;
    if ((mode & 0222u) == 0)
        attrs |= kWinAttrReadOnly;
    return attrs;
}

} // namespace

PosixBackendAdapter::PosixBackendAdapter(std::unique_ptr<PosixFsOps> ops)
    : ops_(std::move(ops)) {}

PosixBackendAdapter::~PosixBackendAdapter() = default;

int PosixBackendAdapter::stat(const std::wstring &path, FileStat *out) {
    if (!ops_) return EIO;
    std::string p;
    if (!sanitize_wide_vfs_path(path, &p)) return EINVAL;
    PosixStat st{};
    const int rc = ops_->stat(p.c_str(), &st);
    if (rc != 0) return rc;
    if (out) {
        *out = {};
        out->is_directory = st.is_dir;
        out->file_size = st.is_dir ? 0 : st.size;
        if (st.is_dir) {
            out->alloc_size = 0;
        } else if (st.size > std::numeric_limits<uint64_t>::max() - 4095ull) {
            out->alloc_size = std::numeric_limits<uint64_t>::max() & ~4095ull;
        } else {
            out->alloc_size = (st.size + 4095ull) & ~4095ull;
        }
        out->creation_time = ns_to_filetime(st.ctime_ns);
        out->last_access_time = ns_to_filetime(st.atime_ns);
        out->last_write_time = ns_to_filetime(st.mtime_ns);
        out->attributes = mode_to_win_attrs(st.is_dir, st.mode, st.is_symlink);
        out->index_number = st.ino;
    }
    return 0;
}

int PosixBackendAdapter::open(const std::wstring &path, FileHandle *out, bool writeable) {
    if (!ops_) return EIO;
    if (!out) return EINVAL;
    *out = nullptr;
    std::string p;
    if (!sanitize_wide_vfs_path(path, &p)) return EINVAL;
    void *fh = nullptr;
    const int rc = ops_->open(p.c_str(), writeable, &fh);
    if (rc == 0)
        *out = static_cast<FileHandle>(fh);
    return rc;
}

int PosixBackendAdapter::create(const std::wstring &path, uint32_t file_attributes, FileHandle *out) {
    if (!ops_) return EIO;
    if (!out) return EINVAL;
    *out = nullptr;
    std::string p;
    if (!sanitize_wide_vfs_path(path, &p)) return EINVAL;
    const uint32_t mode = (file_attributes & kWinAttrReadOnly) ? 0444u : 0644u;
    void *fh = nullptr;
    const int rc = ops_->create(p.c_str(), mode, &fh);
    if (rc == 0)
        *out = static_cast<FileHandle>(fh);
    return rc;
}

int PosixBackendAdapter::read(FileHandle fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (!ops_) return EIO;
    return ops_->read(fh, buf, size, offset, bytes_read);
}

int PosixBackendAdapter::write(FileHandle fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) {
    if (!ops_) return EIO;
    return ops_->write(fh, buf, size, offset, bytes_written);
}

int PosixBackendAdapter::close(FileHandle fh) {
    if (!ops_) return EIO;
    return ops_->close(fh);
}

int PosixBackendAdapter::readdir(const std::wstring &path, std::vector<DirEntry> *out) {
    if (!ops_ || !out) return EIO;
    std::string p;
    if (!sanitize_wide_vfs_path(path, &p)) return EINVAL;
    std::vector<PosixDirEntry> raw;
    const int rc = ops_->readdir(p.c_str(), &raw);
    if (rc != 0) return rc;
    out->clear();
    out->reserve(raw.size());
    for (const auto &r : raw) {
        if (!is_safe_vfs_entry_name(r.name, /*enforce_windows_rules=*/true)) {
            continue;
        }
        DirEntry de;
        de.name = utf8_to_wstring(r.name);
        de.attributes = mode_to_win_attrs(r.is_dir, r.mode);
        de.file_size = r.is_dir ? 0 : r.size;
        de.creation_time = ns_to_filetime(r.ctime_ns);
        de.last_access_time = ns_to_filetime(r.atime_ns);
        de.last_write_time = ns_to_filetime(r.mtime_ns);
        out->push_back(std::move(de));
    }
    return 0;
}

int PosixBackendAdapter::mkdir(const std::wstring &path) {
    if (!ops_) return EIO;
    std::string p;
    if (!sanitize_wide_vfs_path(path, &p)) return EINVAL;
    return ops_->mkdir(p.c_str(), 0755u);
}

int PosixBackendAdapter::unlink(const std::wstring &path) {
    if (!ops_) return EIO;
    std::string p;
    if (!sanitize_wide_vfs_path(path, &p)) return EINVAL;
    return ops_->unlink(p.c_str());
}

int PosixBackendAdapter::rmdir(const std::wstring &path) {
    if (!ops_) return EIO;
    std::string p;
    if (!sanitize_wide_vfs_path(path, &p)) return EINVAL;
    return ops_->rmdir(p.c_str());
}

int PosixBackendAdapter::rename(const std::wstring &from, const std::wstring &to) {
    if (!ops_) return EIO;
    std::string f;
    std::string t;
    if (!sanitize_wide_vfs_path(from, &f) || !sanitize_wide_vfs_path(to, &t)) {
        return EINVAL;
    }
    return ops_->rename(f.c_str(), t.c_str());
}

bool PosixBackendAdapter::is_readonly() const {
    return ops_ ? ops_->is_readonly() : true;
}

std::wstring PosixBackendAdapter::base_path() const {
    return ops_ ? utf8_to_wstring(ops_->root_utf8()) : std::wstring();
}

int PosixBackendAdapter::create_sparse(const std::wstring &, uint64_t, uint32_t, FileHandle *) {
    return ENOTSUP;
}

int PosixBackendAdapter::query_block(const std::wstring &, uint64_t, bool *) {
    return ENOTSUP;
}

int PosixBackendAdapter::mark_block(const std::wstring &, uint64_t) {
    return ENOTSUP;
}

int PosixBackendAdapter::snapshot(const std::wstring &, const std::wstring &) {
    return ENOTSUP;
}

int PosixBackendAdapter::rollback(const std::wstring &, const std::wstring &) {
    return ENOTSUP;
}

void PosixBackendAdapter::configure_cache(const BackendCacheHints &hints) {
    if (ops_) ops_->configure_cache(hints);
}

void PosixBackendAdapter::trim_idle_caches(uint64_t idle_sec) {
    if (ops_) ops_->trim_idle_caches(idle_sec);
}

int PosixBackendAdapter::truncate(const std::wstring &path, uint64_t size) {
    if (!ops_) return EIO;
    std::string p;
    if (!sanitize_wide_vfs_path(path, &p)) return EINVAL;
    return ops_->truncate(p.c_str(), size);
}

int PosixBackendAdapter::flush(FileHandle fh) {
    if (!ops_) return EIO;
    if (!fh) return 0;
    return ops_->flush(fh);
}

} // namespace plyfs
