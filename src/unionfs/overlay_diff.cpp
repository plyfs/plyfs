#include "overlay_diff.h"

#include "../backends/ntfs_backend.h"
#include "overlayfs.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>

#include <zlib.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <utility>

namespace fastfs::diff {

namespace {

// ----------------------------------------------------------------------------
// 编码与路径安全辅助
// ----------------------------------------------------------------------------

bool wide_to_utf8(const std::wstring &ws, std::string *out) {
    if (!out) return false;
    out->clear();
    if (ws.empty()) return true;
    const int n = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, ws.data(), static_cast<int>(ws.size()),
        nullptr, 0, nullptr, nullptr);
    if (n <= 0) return false;
    out->resize(static_cast<size_t>(n));
    const int rc = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, ws.data(), static_cast<int>(ws.size()),
        out->data(), n, nullptr, nullptr);
    return rc == n;
}

bool utf8_to_wide(const std::string &s, std::wstring *out) {
    if (!out) return false;
    out->clear();
    if (s.empty()) return true;
    const int n = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()),
        nullptr, 0);
    if (n <= 0) return false;
    out->resize(static_cast<size_t>(n));
    const int rc = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()),
        out->data(), n);
    return rc == n;
}

std::string json_escape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8u);
    for (unsigned char c : s) {
        switch (c) {
        case '\"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20u) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                out += buf;
            } else {
                out.push_back(static_cast<char>(c));
            }
            break;
        }
    }
    return out;
}

bool has_suffix_ci(const std::wstring &s, const std::wstring &sfx) {
    if (s.size() < sfx.size()) return false;
    const size_t off = s.size() - sfx.size();
    return _wcsicmp(s.c_str() + off, sfx.c_str()) == 0;
}

bool ends_with(const std::wstring &s, const std::wstring &sfx) {
    return s.size() >= sfx.size() &&
           s.compare(s.size() - sfx.size(), sfx.size(), sfx) == 0;
}

std::wstring join_win_rel(const std::wstring &a, const std::wstring &b) {
    if (a.empty()) return b;
    if (b.empty()) return a;
    return a + L"\\" + b;
}

std::wstring join_fs_path(const std::wstring &base, const std::wstring &rel) {
    if (rel.empty()) return base;
    std::wstring res = base;
    if (!res.empty() && res.back() != L'\\' && res.back() != L'/')
        res.push_back(L'\\');
    for (wchar_t c : rel) {
        res.push_back(c == L'/' ? L'\\' : c);
    }
    return res;
}

// 严格规范化差异清单中的相对路径（UTF-8，'/' 分隔）：
// 拒绝绝对路径、盘符、'..', '.', 空路径、NUL 与控制字符。
bool normalize_diff_relpath(const std::string &raw, std::string *norm_out) {
    if (!norm_out) return false;
    norm_out->clear();
    if (raw.empty()) return false;
    if (raw.find(':') != std::string::npos) return false;
    for (unsigned char c : raw) {
        if (c < 0x20u || c == 0x7Fu) return false;
    }

    std::string slash = raw;
    std::replace(slash.begin(), slash.end(), '\\', '/');
    if (slash.front() == '/' || slash.back() == '/') return false;

    std::vector<std::string> parts;
    size_t pos = 0;
    while (pos < slash.size()) {
        size_t next = slash.find('/', pos);
        if (next == std::string::npos) next = slash.size();
        const std::string seg = slash.substr(pos, next - pos);
        if (seg.empty() || seg == "." || seg == "..") return false;
        parts.push_back(seg);
        pos = next + 1u;
    }
    if (parts.empty()) return false;

    for (size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) norm_out->push_back('/');
        *norm_out += parts[i];
    }
    return true;
}

bool relpath_utf8_to_win(const std::string &rel_utf8, std::wstring *win_rel) {
    std::string norm;
    if (!normalize_diff_relpath(rel_utf8, &norm)) return false;
    std::wstring w;
    if (!utf8_to_wide(norm, &w)) return false;
    std::replace(w.begin(), w.end(), L'/', L'\\');
    *win_rel = std::move(w);
    return true;
}

bool win_rel_to_utf8(const std::wstring &win_rel, std::string *utf8_rel) {
    std::string raw;
    if (!wide_to_utf8(win_rel, &raw)) return false;
    return normalize_diff_relpath(raw, utf8_rel);
}

bool ensure_directory_recursive(const std::wstring &dir) {
    if (dir.empty()) return false;
    const DWORD attrs = GetFileAttributesW(dir.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        return (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    }
    const size_t sep = dir.find_last_of(L"\\/");
    if (sep != std::wstring::npos && sep > 0) {
        const std::wstring parent = dir.substr(0, sep);
        if (!(parent.size() == 2 && parent[1] == L':')) {
            if (!ensure_directory_recursive(parent)) return false;
        }
    }
    if (CreateDirectoryW(dir.c_str(), nullptr)) return true;
    const DWORD again = GetFileAttributesW(dir.c_str());
    return again != INVALID_FILE_ATTRIBUTES && (again & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool remove_fs_tree(const std::wstring &path) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return true;
    if ((attrs & FILE_ATTRIBUTE_READONLY) != 0) {
        SetFileAttributesW(path.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return DeleteFileW(path.c_str()) != FALSE;
    }
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((path + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (std::wcscmp(fd.cFileName, L".") == 0 ||
                std::wcscmp(fd.cFileName, L"..") == 0) continue;
            if (!remove_fs_tree(path + L"\\" + fd.cFileName)) {
                FindClose(h);
                return false;
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    return RemoveDirectoryW(path.c_str()) != FALSE;
}

bool read_host_file(const std::wstring &path, std::vector<uint8_t> *out) {
    if (!out) return false;
    out->clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0) {
        CloseHandle(h);
        return false;
    }
    out->resize(static_cast<size_t>(sz.QuadPart));
    size_t done = 0;
    while (done < out->size()) {
        const DWORD chunk = static_cast<DWORD>(
            std::min<size_t>(out->size() - done, 16u * 1024u * 1024u));
        DWORD rd = 0;
        if (!ReadFile(h, out->data() + done, chunk, &rd, nullptr) || rd == 0) {
            CloseHandle(h);
            out->clear();
            return false;
        }
        done += rd;
    }
    CloseHandle(h);
    return true;
}

bool write_host_file(const std::wstring &path, const void *data, size_t size) {
    const size_t sep = path.find_last_of(L"\\/");
    if (sep != std::wstring::npos) {
        if (!ensure_directory_recursive(path.substr(0, sep))) return false;
    }
    const DWORD existing = GetFileAttributesW(path.c_str());
    if (existing != INVALID_FILE_ATTRIBUTES && (existing & FILE_ATTRIBUTE_READONLY) != 0) {
        SetFileAttributesW(path.c_str(), existing & ~FILE_ATTRIBUTE_READONLY);
    }
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    const auto *src = static_cast<const uint8_t *>(data);
    size_t done = 0;
    while (done < size) {
        const DWORD chunk = static_cast<DWORD>(
            std::min<size_t>(size - done, 16u * 1024u * 1024u));
        DWORD wr = 0;
        if (!WriteFile(h, src + done, chunk, &wr, nullptr) || wr != chunk) {
            CloseHandle(h);
            return false;
        }
        done += wr;
    }
    CloseHandle(h);
    return true;
}

struct ScopedTempDir {
    std::wstring path;
    ~ScopedTempDir() {
        if (!path.empty()) remove_fs_tree(path);
    }
};

std::wstring make_temp_dir(const wchar_t *prefix) {
    static std::atomic<uint64_t> seq{1};
    wchar_t tmp[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmp);
    std::wstring base = std::wstring(tmp) + prefix + L"_" +
                        std::to_wstring(GetCurrentProcessId()) + L"_" +
                        std::to_wstring(seq.fetch_add(1u));
    ensure_directory_recursive(base);
    return base;
}

bool compute_sha256_hex(const uint8_t *data, size_t len, std::string *hex_out) {
    if (!hex_out) return false;
    hex_out->clear();
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD obj_len = 0, cb_data = 0;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0)
        return false;
    bool ok = false;
    if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH,
                          reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len),
                          &cb_data, 0) == 0 && obj_len > 0) {
        std::vector<uint8_t> hash_obj(obj_len);
        if (BCryptCreateHash(alg, &hash, hash_obj.data(), obj_len, nullptr, 0, 0) == 0) {
            bool feed_ok = true;
            if (len > 0) {
                feed_ok = (BCryptHashData(hash, const_cast<PUCHAR>(data),
                                          static_cast<ULONG>(len), 0) == 0);
            }
            uint8_t digest[32]{};
            if (feed_ok && BCryptFinishHash(hash, digest, sizeof(digest), 0) == 0) {
                static constexpr char kHex[] = "0123456789abcdef";
                hex_out->reserve(64);
                for (uint8_t b : digest) {
                    hex_out->push_back(kHex[(b >> 4) & 0xFu]);
                    hex_out->push_back(kHex[b & 0xFu]);
                }
                ok = true;
            }
            BCryptDestroyHash(hash);
        }
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

// ----------------------------------------------------------------------------
// 非拥有 Backend 代理，供 OverlayFs 在不接管调用方所有权的前提下挂载 lower 列表
// ----------------------------------------------------------------------------

class NonOwningBackendProxy final : public Backend {
public:
    explicit NonOwningBackendProxy(Backend *target) : target_(target) {}

    int stat(const std::wstring &path, FileStat *out) override {
        return target_->stat(path, out);
    }
    int open(const std::wstring &path, FileHandle *out, bool writeable = false) override {
        return target_->open(path, out, writeable);
    }
    int create(const std::wstring &path, uint32_t attrs, FileHandle *out) override {
        return target_->create(path, attrs, out);
    }
    int read(FileHandle fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) override {
        return target_->read(fh, buf, size, offset, bytes_read);
    }
    int write(FileHandle fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) override {
        return target_->write(fh, buf, size, offset, bytes_written);
    }
    int close(FileHandle fh) override {
        return target_->close(fh);
    }
    int readdir(const std::wstring &path, std::vector<DirEntry> *out) override {
        return target_->readdir(path, out);
    }
    int mkdir(const std::wstring &path) override {
        return target_->mkdir(path);
    }
    int unlink(const std::wstring &path) override {
        return target_->unlink(path);
    }
    int rmdir(const std::wstring &path) override {
        return target_->rmdir(path);
    }
    int rename(const std::wstring &from, const std::wstring &to) override {
        return target_->rename(from, to);
    }
    bool is_readonly() const override {
        return target_->is_readonly();
    }
    std::wstring base_path() const override {
        return target_->base_path();
    }
    int snapshot_evidence(BackendSnapshotEvidence *out) override {
        return target_->snapshot_evidence(out);
    }
    int create_sparse(const std::wstring &path, uint64_t size, uint32_t attrs, FileHandle *out) override {
        return target_->create_sparse(path, size, attrs, out);
    }
    int query_block(const std::wstring &path, uint64_t block_index, bool *written) override {
        return target_->query_block(path, block_index, written);
    }
    int mark_block(const std::wstring &path, uint64_t block_index) override {
        return target_->mark_block(path, block_index);
    }
    int snapshot(const std::wstring &path, const std::wstring &snapshot_name) override {
        return target_->snapshot(path, snapshot_name);
    }
    int rollback(const std::wstring &path, const std::wstring &snapshot_name) override {
        return target_->rollback(path, snapshot_name);
    }

private:
    Backend *target_ = nullptr;
};

std::vector<std::unique_ptr<Backend>> wrap_non_owning_lowers(const std::vector<Backend *> &lowers) {
    std::vector<std::unique_ptr<Backend>> out;
    out.reserve(lowers.size());
    for (Backend *b : lowers) {
        if (b) out.push_back(std::make_unique<NonOwningBackendProxy>(b));
    }
    return out;
}

bool read_all_via_overlay(OverlayFs *ovl,
                          const std::wstring &wrel,
                          uint64_t expected_size,
                          std::vector<uint8_t> *out) {
    if (!ovl || !out) return false;
    FileHandle fh = nullptr;
    Layer layer = Layer::NotFound;
    int lower_idx = -1;
    if (ovl->open_ex(wrel, false, &fh, &layer, &lower_idx) != 0)
        return false;

    const bool is_sparse_cow = (ovl->sparse_cow_handles_.find(fh) != ovl->sparse_cow_handles_.end());
    Backend *bk = is_sparse_cow ? nullptr : ovl->backend_of(layer, lower_idx);

    out->resize(static_cast<size_t>(expected_size));
    uint64_t off = 0;
    bool ok = true;
    while (off < expected_size) {
        const size_t want = static_cast<size_t>(
            std::min<uint64_t>(expected_size - off, 1048576ull));
        size_t got = 0;
        const int rc = is_sparse_cow
            ? ovl->read(fh, out->data() + off, want, off, &got)
            : (bk ? bk->read(fh, out->data() + off, want, off, &got) : EIO);
        if (rc != 0 || got == 0) {
            ok = false;
            break;
        }
        off += got;
    }
    ovl->close_at(fh, layer, lower_idx);
    if (!ok) out->clear();
    return ok;
}

// ----------------------------------------------------------------------------
// 纯 MIT PKZIP 2.0 写入与只读校验解析（基于 zlib，支持 STORE / DEFLATE + UTF-8）
// ----------------------------------------------------------------------------

inline uint16_t rd16(const uint8_t *p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t rd32(const uint8_t *p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void wr16(std::vector<uint8_t> &buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>(v & 0xFFu));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
}

inline void wr32(std::vector<uint8_t> &buf, uint32_t v) {
    buf.push_back(static_cast<uint8_t>(v & 0xFFu));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    buf.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    buf.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
}

struct ZipBuildEntry {
    std::string name;
    bool is_dir = false;
    std::vector<uint8_t> data;
};

bool deflate_raw(const uint8_t *src, size_t len, std::vector<uint8_t> *out) {
    z_stream strm{};
    if (deflateInit2(&strm, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK)
        return false;
    out->resize(deflateBound(&strm, static_cast<uLong>(len)));
    strm.next_in = const_cast<Bytef *>(src);
    strm.avail_in = static_cast<uInt>(len);
    strm.next_out = out->data();
    strm.avail_out = static_cast<uInt>(out->size());
    const int rc = deflate(&strm, Z_FINISH);
    out->resize(strm.total_out);
    deflateEnd(&strm);
    return rc == Z_STREAM_END;
}

bool inflate_raw(const uint8_t *src, size_t comp_len, size_t uncomp_len, std::vector<uint8_t> *out) {
    out->assign(uncomp_len, 0);
    if (uncomp_len == 0) return true;
    z_stream strm{};
    if (inflateInit2(&strm, -15) != Z_OK) return false;
    strm.next_in = const_cast<Bytef *>(src);
    strm.avail_in = static_cast<uInt>(comp_len);
    strm.next_out = out->data();
    strm.avail_out = static_cast<uInt>(uncomp_len);
    const int rc = inflate(&strm, Z_FINISH);
    const bool ok = (rc == Z_STREAM_END && strm.total_out == uncomp_len);
    inflateEnd(&strm);
    return ok;
}

bool write_zip_archive(const std::wstring &dest_path,
                       const std::vector<ZipBuildEntry> &entries,
                       std::string *error_out) {
    struct CdRec {
        std::string name;
        bool is_dir = false;
        uint16_t method = 0;
        uint32_t crc = 0;
        uint32_t comp_sz = 0;
        uint32_t uncomp_sz = 0;
        uint32_t local_off = 0;
    };

    if (entries.size() > 0xFFFFu) {
        if (error_out) *error_out = "ZIP32 条目数量超过 65535 上限";
        return false;
    }

    std::vector<uint8_t> out;
    std::vector<CdRec> cd;
    cd.reserve(entries.size());

    for (const auto &e : entries) {
        CdRec rec{};
        rec.name = e.name;
        rec.is_dir = e.is_dir;
        if (rec.is_dir && !rec.name.empty() && rec.name.back() != '/') {
            rec.name.push_back('/');
        }
        if (rec.name.size() > 0xFFFFu) {
            if (error_out) *error_out = "ZIP32 文件名长度超过 65535 上限";
            return false;
        }
        if (out.size() > 0xFFFFFFFFull) {
            if (error_out) *error_out = "ZIP32 归档偏移超过 4 GiB 上限";
            return false;
        }
        rec.local_off = static_cast<uint32_t>(out.size());

        std::vector<uint8_t> payload;
        if (!e.is_dir && !e.data.empty()) {
            if (e.data.size() > 0xFFFFFFFFull) {
                if (error_out) *error_out = "ZIP32 单文件大小超过 4 GiB 上限";
                return false;
            }
            rec.uncomp_sz = static_cast<uint32_t>(e.data.size());
            rec.crc = static_cast<uint32_t>(crc32(0L, e.data.data(), rec.uncomp_sz));
            std::vector<uint8_t> comp;
            if (deflate_raw(e.data.data(), e.data.size(), &comp) && comp.size() < e.data.size()) {
                rec.method = 8u;
                payload = std::move(comp);
            } else {
                rec.method = 0u;
                payload = e.data;
            }
            rec.comp_sz = static_cast<uint32_t>(payload.size());
        }
        if (static_cast<uint64_t>(out.size()) + 30ull + rec.name.size() + payload.size() > 0xFFFFFFFFull) {
            if (error_out) *error_out = "ZIP32 归档总大小超过 4 GiB 上限";
            return false;
        }

        // Local File Header (30B + filename)
        wr32(out, 0x04034B50u);
        wr16(out, 20u);      // version needed
        wr16(out, 0x0800u);  // UTF-8 filename flag
        wr16(out, rec.method);
        wr16(out, 0x0000u);  // mod time
        wr16(out, 0x0021u);  // mod date (1980-01-01)
        wr32(out, rec.crc);
        wr32(out, rec.comp_sz);
        wr32(out, rec.uncomp_sz);
        wr16(out, static_cast<uint16_t>(rec.name.size()));
        wr16(out, 0u);
        out.insert(out.end(), rec.name.begin(), rec.name.end());
        out.insert(out.end(), payload.begin(), payload.end());

        cd.push_back(std::move(rec));
    }

    if (out.size() > 0xFFFFFFFFull) {
        if (error_out) *error_out = "ZIP32 Central Directory 偏移超过 4 GiB 上限";
        return false;
    }
    const uint32_t cd_offset = static_cast<uint32_t>(out.size());
    for (const auto &rec : cd) {
        if (static_cast<uint64_t>(out.size()) + 46ull + rec.name.size() > 0xFFFFFFFFull) {
            if (error_out) *error_out = "ZIP32 Central Directory 超过 4 GiB 上限";
            return false;
        }
        wr32(out, 0x02014B50u);
        wr16(out, 0x0014u); // version made by (DOS / 2.0)
        wr16(out, 20u);     // version needed
        wr16(out, 0x0800u); // UTF-8
        wr16(out, rec.method);
        wr16(out, 0x0000u);
        wr16(out, 0x0021u);
        wr32(out, rec.crc);
        wr32(out, rec.comp_sz);
        wr32(out, rec.uncomp_sz);
        wr16(out, static_cast<uint16_t>(rec.name.size()));
        wr16(out, 0u);
        wr16(out, 0u);
        wr16(out, 0u);
        wr16(out, 0u);
        wr32(out, rec.is_dir ? 0x10u : 0x20u); // DOS dir vs archive attr
        wr32(out, rec.local_off);
        out.insert(out.end(), rec.name.begin(), rec.name.end());
    }
    const uint32_t cd_size = static_cast<uint32_t>(out.size()) - cd_offset;

    // End of Central Directory (22B)
    wr32(out, 0x06054B50u);
    wr16(out, 0u);
    wr16(out, 0u);
    wr16(out, static_cast<uint16_t>(cd.size()));
    wr16(out, static_cast<uint16_t>(cd.size()));
    wr32(out, cd_size);
    wr32(out, cd_offset);
    wr16(out, 0u);

    if (!write_host_file(dest_path, out.data(), out.size())) {
        if (error_out) *error_out = "写入 ZIP 归档失败";
        return false;
    }
    return true;
}

bool read_zip_archive(const std::wstring &zip_path,
                      std::map<std::string, std::vector<uint8_t>> *out_files,
                      std::string *error_out) {
    std::vector<uint8_t> raw;
    if (!read_host_file(zip_path, &raw) || raw.size() < 22u) {
        if (error_out) *error_out = "读取 ZIP 文件失败或文件过小";
        return false;
    }

    size_t eocd_off = std::string::npos;
    const size_t min_search = raw.size() > 65557u ? (raw.size() - 65557u) : 0u;
    for (size_t i = raw.size() - 22u;; --i) {
        if (raw[i] == 0x50u && raw[i + 1] == 0x4Bu &&
            raw[i + 2] == 0x05u && raw[i + 3] == 0x06u) {
            const uint16_t comment_len = rd16(raw.data() + i + 20u);
            if (i + 22u + comment_len == raw.size()) {
                eocd_off = i;
                break;
            }
        }
        if (i == min_search) break;
    }
    if (eocd_off == std::string::npos) {
        if (error_out) *error_out = "无效 ZIP：未找到 EOCD";
        return false;
    }

    const uint16_t total_entries = rd16(raw.data() + eocd_off + 10u);
    const uint32_t cd_size = rd32(raw.data() + eocd_off + 12u);
    const uint32_t cd_offset = rd32(raw.data() + eocd_off + 16u);
    if (cd_offset > eocd_off || cd_size > eocd_off - cd_offset) {
        if (error_out) *error_out = "无效 ZIP：Central Directory 越界";
        return false;
    }

    out_files->clear();
    const size_t cd_end = static_cast<size_t>(cd_offset) + static_cast<size_t>(cd_size);
    size_t cur = cd_offset;
    for (uint16_t idx = 0; idx < total_entries; ++idx) {
        if (cd_end - cur < 46u || rd32(raw.data() + cur) != 0x02014B50u) {
            if (error_out) *error_out = "无效 ZIP：Central Directory 条目损坏";
            return false;
        }
        const uint16_t method = rd16(raw.data() + cur + 10u);
        const uint32_t crc = rd32(raw.data() + cur + 16u);
        const uint32_t comp_sz = rd32(raw.data() + cur + 20u);
        const uint32_t uncomp_sz = rd32(raw.data() + cur + 24u);
        const uint16_t name_len = rd16(raw.data() + cur + 28u);
        const uint16_t extra_len = rd16(raw.data() + cur + 30u);
        const uint16_t cmt_len = rd16(raw.data() + cur + 32u);
        const uint32_t lfh_off = rd32(raw.data() + cur + 42u);
        const size_t var_len = static_cast<size_t>(name_len) + extra_len + cmt_len;
        if (cd_end - cur - 46u < var_len) {
            if (error_out) *error_out = "无效 ZIP：文件名长度越界";
            return false;
        }
        const std::string name(reinterpret_cast<const char *>(raw.data() + cur + 46u), name_len);
        cur += 46u + var_len;

        if (!name.empty() && name.back() == '/') continue;
        std::string norm;
        if (!normalize_diff_relpath(name, &norm)) {
            if (error_out) *error_out = "ZIP 条目包含非法相对路径: " + name;
            return false;
        }

        if (lfh_off > cd_offset || cd_offset - lfh_off < 30u || rd32(raw.data() + lfh_off) != 0x04034B50u) {
            if (error_out) *error_out = "无效 ZIP：Local Header 损坏";
            return false;
        }
        const uint16_t l_name = rd16(raw.data() + lfh_off + 26u);
        const uint16_t l_extra = rd16(raw.data() + lfh_off + 28u);
        const size_t data_off = static_cast<size_t>(lfh_off) + 30u + l_name + l_extra;
        if (data_off > cd_offset || comp_sz > cd_offset - data_off) {
            if (error_out) *error_out = "无效 ZIP：载荷数据越界";
            return false;
        }

        std::vector<uint8_t> plain;
        if (method == 0u) {
            if (comp_sz != uncomp_sz) {
                if (error_out) *error_out = "无效 ZIP：STORE 条目尺寸不一致";
                return false;
            }
            plain.assign(raw.data() + data_off, raw.data() + data_off + comp_sz);
        } else if (method == 8u) {
            if (!inflate_raw(raw.data() + data_off, comp_sz, uncomp_sz, &plain)) {
                if (error_out) *error_out = "ZIP DEFLATE 解压失败: " + norm;
                return false;
            }
        } else {
            if (error_out) *error_out = "不支持的 ZIP 压缩方式: " + std::to_string(method);
            return false;
        }

        const uint32_t actual_crc = plain.empty() ? 0u : static_cast<uint32_t>(
            crc32(0L, plain.data(), static_cast<uInt>(plain.size())));
        if (actual_crc != crc) {
            if (error_out) *error_out = "ZIP CRC32 校验失败: " + norm;
            return false;
        }
        (*out_files)[norm] = std::move(plain);
    }
    return true;
}

// ----------------------------------------------------------------------------
// 严格 JSON 解析器（专门用于 manifest.json 校验）
// ----------------------------------------------------------------------------

struct JsonVal {
    enum class Type { Null, Bool, Number, String, Array, Object } type = Type::Null;
    bool bool_val = false;
    uint64_t uint_val = 0;
    std::string str_val;
    std::vector<JsonVal> arr_val;
    std::map<std::string, JsonVal> obj_val;
};

class StrictJsonParser {
public:
    explicit StrictJsonParser(const std::string &src) : s_(src) {}

    bool parse(JsonVal *out) {
        skip_ws();
        if (!parse_val(out)) return false;
        skip_ws();
        return pos_ == s_.size();
    }

private:
    void skip_ws() {
        while (pos_ < s_.size() &&
               (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n')) {
            ++pos_;
        }
    }

    bool parse_val(JsonVal *out) {
        skip_ws();
        if (pos_ >= s_.size()) return false;
        const char c = s_[pos_];
        if (c == '{') return parse_obj(out);
        if (c == '[') return parse_arr(out);
        if (c == '\"') {
            out->type = JsonVal::Type::String;
            return parse_str(&out->str_val);
        }
        if (c == 't' && s_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            out->type = JsonVal::Type::Bool;
            out->bool_val = true;
            return true;
        }
        if (c == 'f' && s_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            out->type = JsonVal::Type::Bool;
            out->bool_val = false;
            return true;
        }
        if (c == 'n' && s_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            out->type = JsonVal::Type::Null;
            return true;
        }
        if (c >= '0' && c <= '9') return parse_uint(out);
        return false;
    }

    bool parse_uint(JsonVal *out) {
        uint64_t v = 0;
        const size_t start = pos_;
        while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
            const uint64_t d = static_cast<uint64_t>(s_[pos_] - '0');
            if (v > (ULLONG_MAX - d) / 10ull) return false;
            v = v * 10ull + d;
            ++pos_;
        }
        if (pos_ == start) return false;
        out->type = JsonVal::Type::Number;
        out->uint_val = v;
        return true;
    }

    bool parse_str(std::string *out) {
        if (pos_ >= s_.size() || s_[pos_] != '\"') return false;
        ++pos_;
        out->clear();
        while (pos_ < s_.size()) {
            const char c = s_[pos_++];
            if (c == '\"') return true;
            if (static_cast<unsigned char>(c) < 0x20u) return false;
            if (c != '\\') {
                out->push_back(c);
                continue;
            }
            if (pos_ >= s_.size()) return false;
            const char esc = s_[pos_++];
            switch (esc) {
            case '\"': out->push_back('\"'); break;
            case '\\': out->push_back('\\'); break;
            case '/': out->push_back('/'); break;
            case 'b': out->push_back('\b'); break;
            case 'f': out->push_back('\f'); break;
            case 'n': out->push_back('\n'); break;
            case 'r': out->push_back('\r'); break;
            case 't': out->push_back('\t'); break;
            case 'u': {
                auto parse_hex4 = [&](uint32_t *val) -> bool {
                    if (pos_ + 4u > s_.size()) return false;
                    uint32_t v = 0;
                    for (int i = 0; i < 4; ++i) {
                        const char h = s_[pos_++];
                        v <<= 4;
                        if (h >= '0' && h <= '9') v |= static_cast<uint32_t>(h - '0');
                        else if (h >= 'a' && h <= 'f') v |= static_cast<uint32_t>(10 + h - 'a');
                        else if (h >= 'A' && h <= 'F') v |= static_cast<uint32_t>(10 + h - 'A');
                        else return false;
                    }
                    *val = v;
                    return true;
                };
                uint32_t cp = 0;
                if (!parse_hex4(&cp)) return false;
                if (cp >= 0xD800u && cp <= 0xDBFFu) {
                    // 高代理项必须紧跟低代理项 \uDC00..\uDFFF
                    if (pos_ + 2u > s_.size() || s_[pos_] != '\\' || s_[pos_ + 1] != 'u')
                        return false;
                    pos_ += 2u;
                    uint32_t lo = 0;
                    if (!parse_hex4(&lo) || lo < 0xDC00u || lo > 0xDFFFu)
                        return false;
                    cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                    return false; // 孤立低代理项非法
                }
                if (cp < 0x80u) {
                    out->push_back(static_cast<char>(cp));
                } else if (cp < 0x800u) {
                    out->push_back(static_cast<char>(0xC0u | (cp >> 6)));
                    out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                } else if (cp < 0x10000u) {
                    out->push_back(static_cast<char>(0xE0u | (cp >> 12)));
                    out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                    out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                } else {
                    out->push_back(static_cast<char>(0xF0u | (cp >> 18)));
                    out->push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
                    out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                    out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                }
                break;
            }
            default: return false;
            }
        }
        return false;
    }

    bool parse_arr(JsonVal *out) {
        ++pos_;
        out->type = JsonVal::Type::Array;
        out->arr_val.clear();
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == ']') {
            ++pos_;
            return true;
        }
        for (;;) {
            JsonVal elem;
            if (!parse_val(&elem)) return false;
            out->arr_val.push_back(std::move(elem));
            skip_ws();
            if (pos_ >= s_.size()) return false;
            if (s_[pos_] == ']') { ++pos_; return true; }
            if (s_[pos_] != ',') return false;
            ++pos_;
        }
    }

    bool parse_obj(JsonVal *out) {
        ++pos_;
        out->type = JsonVal::Type::Object;
        out->obj_val.clear();
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == '}') {
            ++pos_;
            return true;
        }
        for (;;) {
            skip_ws();
            std::string key;
            if (!parse_str(&key)) return false;
            skip_ws();
            if (pos_ >= s_.size() || s_[pos_] != ':') return false;
            ++pos_;
            JsonVal val;
            if (!parse_val(&val)) return false;
            out->obj_val[std::move(key)] = std::move(val);
            skip_ws();
            if (pos_ >= s_.size()) return false;
            if (s_[pos_] == '}') { ++pos_; return true; }
            if (s_[pos_] != ',') return false;
            ++pos_;
        }
    }

    const std::string &s_;
    size_t pos_ = 0;
};

bool parse_manifest_json(const std::string &json_text,
                         DiffManifest *out_manifest,
                         std::string *error_out) {
    JsonVal root;
    StrictJsonParser parser(json_text);
    if (!parser.parse(&root) || root.type != JsonVal::Type::Object) {
        if (error_out) *error_out = "manifest.json 语法非法或根节点不是对象";
        return false;
    }

    auto find_req = [&](const char *k, JsonVal::Type t) -> const JsonVal * {
        auto it = root.obj_val.find(k);
        if (it == root.obj_val.end() || it->second.type != t) return nullptr;
        return &it->second;
    };

    const JsonVal *sv = find_req("schema_version", JsonVal::Type::Number);
    const JsonVal *fmt = find_req("format", JsonVal::Type::String);
    if (!sv || sv->uint_val != 1u || !fmt || fmt->str_val != "fastfs-overlay-diff") {
        if (error_out) *error_out = "manifest.json 缺少合法的 schema_version/format";
        return false;
    }

    DiffManifest m{};
    m.schema_version = 1u;
    if (const JsonVal *hl = find_req("has_lower_baseline", JsonVal::Type::Bool)) {
        m.has_lower_baseline = hl->bool_val;
    }
    if (const JsonVal *scm = find_req("sparse_cow_materialized", JsonVal::Type::Number)) {
        m.sparse_cow_materialized = scm->uint_val;
    }

    auto parse_rel_arr = [&](const char *key, std::vector<std::string> *dst) -> bool {
        const JsonVal *a = find_req(key, JsonVal::Type::Array);
        if (!a) return true; // 可选字段兼容
        for (const auto &el : a->arr_val) {
            if (el.type != JsonVal::Type::String) {
                if (error_out) *error_out = std::string("manifest 字段类型无效: ") + key;
                return false;
            }
            std::string norm;
            if (!normalize_diff_relpath(el.str_val, &norm)) {
                if (error_out) *error_out = "manifest 包含越界或非法路径: " + el.str_val;
                return false;
            }
            dst->push_back(std::move(norm));
        }
        return true;
    };

    if (!parse_rel_arr("opaque_dirs", &m.opaque_dirs) ||
        !parse_rel_arr("deleted", &m.deleted) ||
        !parse_rel_arr("created_dirs", &m.created_dirs)) {
        return false;
    }

    if (const JsonVal *files = find_req("files", JsonVal::Type::Array)) {
        for (const auto &f : files->arr_val) {
            if (f.type != JsonVal::Type::Object) {
                if (error_out) *error_out = "manifest.files 元素必须是对象";
                return false;
            }
            auto fp = f.obj_val.find("path");
            auto fop = f.obj_val.find("op");
            auto fsz = f.obj_val.find("size");
            auto fsha = f.obj_val.find("sha256");
            if (fp == f.obj_val.end() || fp->second.type != JsonVal::Type::String ||
                fop == f.obj_val.end() || fop->second.type != JsonVal::Type::String ||
                fsz == f.obj_val.end() || fsz->second.type != JsonVal::Type::Number ||
                fsha == f.obj_val.end() || fsha->second.type != JsonVal::Type::String) {
                if (error_out) *error_out = "manifest.files 条目缺少必填字段";
                return false;
            }
            DiffFileEntry e{};
            if (!normalize_diff_relpath(fp->second.str_val, &e.path)) {
                if (error_out) *error_out = "manifest.files 包含非法相对路径: " + fp->second.str_val;
                return false;
            }
            e.op = fop->second.str_val;
            if (e.op != "add" && e.op != "modify" && e.op != "upsert") {
                if (error_out) *error_out = "manifest.files op 无效: " + e.op;
                return false;
            }
            e.size = fsz->second.uint_val;
            e.sha256 = fsha->second.str_val;
            if (e.sha256.size() != 64u) {
                if (error_out) *error_out = "manifest.files sha256 长度非法: " + e.path;
                return false;
            }
            m.total_payload_bytes += e.size;
            m.files.push_back(std::move(e));
        }
    }

    *out_manifest = std::move(m);
    return true;
}

// ----------------------------------------------------------------------------
// 内部收集与重打包遍历逻辑
// ----------------------------------------------------------------------------

bool path_exists_in_lowers(const std::vector<Backend *> &lowers, const std::wstring &wrel) {
    for (int i = static_cast<int>(lowers.size()) - 1; i >= 0; --i) {
        if (lowers[static_cast<size_t>(i)] && lowers[static_cast<size_t>(i)]->exists(wrel))
            return true;
    }
    return false;
}

bool ancestor_is_opaque(const std::set<std::string> &opaque_set, const std::string &norm_path) {
    if (opaque_set.find("") != opaque_set.end()) return true;
    size_t pos = norm_path.find('/');
    while (pos != std::string::npos) {
        if (opaque_set.find(norm_path.substr(0, pos)) != opaque_set.end()) return true;
        pos = norm_path.find('/', pos + 1u);
    }
    return false;
}

struct ExportCollectedFile {
    DiffFileEntry meta;
    std::vector<uint8_t> bytes;
};

bool collect_upper_diff(NtfsBackend &upper,
                        const std::wstring &rel_dir,
                        const std::vector<Backend *> &lowers,
                        OverlayFs *ovl,
                        std::set<std::string> *opaque_set,
                        std::set<std::string> *deleted_set,
                        std::set<std::string> *created_dirs_set,
                        std::vector<ExportCollectedFile> *files_out,
                        uint64_t *sparse_cow_count,
                        std::string *error_out) {
    std::vector<DirEntry> entries;
    const int rc = upper.readdir(rel_dir, &entries);
    if (rc != 0) {
        if (error_out) *error_out = "读取 upper 目录失败: errno=" + std::to_string(rc);
        return false;
    }

    std::sort(entries.begin(), entries.end(), [](const DirEntry &a, const DirEntry &b) {
        return a.name < b.name;
    });

    std::set<std::wstring> cowmap_targets;
    for (const auto &e : entries) {
        if (e.name == L"." || e.name == L"..") continue;
        if (ends_with(e.name, L".cowmap") && e.name.size() > 7u) {
            cowmap_targets.insert(e.name.substr(0, e.name.size() - 7u));
        }
    }

    for (const auto &e : entries) {
        if (e.name == L"." || e.name == L"..") continue;
        if (rel_dir.empty() && e.name == L".snapshots") continue;
        if (is_internal_tmp_name(e.name)) continue;
        if (ends_with(e.name, L".cowmap")) continue;

        const std::wstring child_wrel = join_win_rel(rel_dir, e.name);
        if (e.name == opaque_marker_name()) {
            if (rel_dir.empty()) {
                opaque_set->insert("");
            } else {
                std::string dir_utf8;
                if (!win_rel_to_utf8(rel_dir, &dir_utf8)) {
                    if (error_out) *error_out = "opaque 目录路径 UTF-8 规范化失败";
                    return false;
                }
                opaque_set->insert(dir_utf8);
            }
            continue;
        }

        if (is_whiteout_name(e.name)) {
            const std::wstring target_wrel = join_win_rel(rel_dir, from_whiteout_name(e.name));
            std::string target_utf8;
            if (!win_rel_to_utf8(target_wrel, &target_utf8)) {
                if (error_out) *error_out = "whiteout 路径 UTF-8 规范化失败";
                return false;
            }
            deleted_set->insert(target_utf8);
            continue;
        }

        const bool is_dir = (e.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (is_dir) {
            std::string dir_utf8;
            if (!win_rel_to_utf8(child_wrel, &dir_utf8)) {
                if (error_out) *error_out = "目录路径 UTF-8 规范化失败";
                return false;
            }
            created_dirs_set->insert(dir_utf8);
            if (!collect_upper_diff(upper, child_wrel, lowers, ovl,
                                    opaque_set, deleted_set, created_dirs_set,
                                    files_out, sparse_cow_count, error_out)) {
                return false;
            }
            continue;
        }

        std::string file_utf8;
        if (!win_rel_to_utf8(child_wrel, &file_utf8)) {
            if (error_out) *error_out = "文件路径 UTF-8 规范化失败";
            return false;
        }

        std::vector<uint8_t> content;
        const bool is_sparse_cow = cowmap_targets.find(e.name) != cowmap_targets.end();
        if (is_sparse_cow) {
            if (lowers.empty() || !ovl) {
                if (error_out) {
                    *error_out = "检测到稀疏 COW 文件（.cowmap），必须传入 lower 基线以物化完整差异: " +
                                 file_utf8;
                }
                return false;
            }
            FileStat st{};
            if (upper.stat(child_wrel, &st) != 0 ||
                !read_all_via_overlay(ovl, child_wrel, st.file_size, &content)) {
                if (error_out) *error_out = "读取并物化稀疏 COW 文件失败: " + file_utf8;
                return false;
            }
            ++(*sparse_cow_count);
        } else {
            const std::wstring host_file = join_fs_path(upper.base_path(), child_wrel);
            if (!read_host_file(host_file, &content)) {
                if (error_out) *error_out = "读取 upper 实体文件失败: " + file_utf8;
                return false;
            }
        }

        ExportCollectedFile rec{};
        rec.meta.path = std::move(file_utf8);
        rec.meta.size = content.size();
        if (!compute_sha256_hex(content.data(), content.size(), &rec.meta.sha256)) {
            if (error_out) *error_out = "计算 SHA-256 失败: " + rec.meta.path;
            return false;
        }
        rec.bytes = std::move(content);
        files_out->push_back(std::move(rec));
    }
    return true;
}

bool load_diff_package(const std::wstring &diff_path,
                       DiffManifest *out_manifest,
                       std::map<std::string, std::vector<uint8_t>> *out_payloads,
                       std::string *error_out) {
    const DWORD attrs = GetFileAttributesW(diff_path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        if (error_out) *error_out = "差异包路径不存在";
        return false;
    }

    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        std::vector<uint8_t> mbytes;
        if (!read_host_file(join_fs_path(diff_path, L"manifest.json"), &mbytes)) {
            if (error_out) *error_out = "差异目录缺少 manifest.json";
            return false;
        }
        const std::string mtxt(mbytes.begin(), mbytes.end());
        if (!parse_manifest_json(mtxt, out_manifest, error_out)) return false;

        if (out_payloads) {
            out_payloads->clear();
            for (const auto &f : out_manifest->files) {
                std::wstring wrel;
                if (!relpath_utf8_to_win(f.path, &wrel)) {
                    if (error_out) *error_out = "载荷相对路径非法: " + f.path;
                    return false;
                }
                const std::wstring fpath = join_fs_path(diff_path, L"files\\" + wrel);
                std::vector<uint8_t> bytes;
                if (!read_host_file(fpath, &bytes)) {
                    if (error_out) *error_out = "差异目录缺少载荷文件: " + f.path;
                    return false;
                }
                (*out_payloads)[f.path] = std::move(bytes);
            }
        }
        return true;
    }

    // ZIP 差异包
    std::map<std::string, std::vector<uint8_t>> zip_entries;
    if (!read_zip_archive(diff_path, &zip_entries, error_out)) return false;
    auto mit = zip_entries.find("manifest.json");
    if (mit == zip_entries.end()) {
        if (error_out) *error_out = "差异 ZIP 缺少 manifest.json";
        return false;
    }
    const std::string mtxt(mit->second.begin(), mit->second.end());
    if (!parse_manifest_json(mtxt, out_manifest, error_out)) return false;

    if (out_payloads) {
        out_payloads->clear();
        for (const auto &f : out_manifest->files) {
            const std::string key = "files/" + f.path;
            auto fit = zip_entries.find(key);
            if (fit == zip_entries.end()) {
                if (error_out) *error_out = "差异 ZIP 缺少载荷文件: " + key;
                return false;
            }
            (*out_payloads)[f.path] = std::move(fit->second);
        }
    }
    return true;
}

bool walk_overlay_for_repack(OverlayFs *ovl,
                             const std::wstring &rel_dir,
                             std::vector<std::string> *dirs_out,
                             std::vector<ZipBuildEntry> *zip_entries,
                             const std::wstring *dir_output_root,
                             RepackSummary *summary,
                             std::string *error_out) {
    std::vector<DirEntry> entries;
    const int rc = ovl->readdir(rel_dir, &entries);
    if (rc != 0) {
        if (error_out) *error_out = "合并目录遍历失败: errno=" + std::to_string(rc);
        return false;
    }
    std::sort(entries.begin(), entries.end(), [](const DirEntry &a, const DirEntry &b) {
        return a.name < b.name;
    });

    for (const auto &e : entries) {
        if (e.name == L"." || e.name == L"..") continue;
        if (rel_dir.empty() && e.name == L".snapshots") continue;
        if (ends_with(e.name, L".cowmap")) continue;

        const std::wstring child_wrel = join_win_rel(rel_dir, e.name);
        std::string child_utf8;
        if (!win_rel_to_utf8(child_wrel, &child_utf8)) {
            if (error_out) *error_out = "重打包路径 UTF-8 规范化失败";
            return false;
        }

        const bool is_dir = (e.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (is_dir) {
            if (dirs_out) dirs_out->push_back(child_utf8);
            if (dir_output_root) {
                if (!ensure_directory_recursive(join_fs_path(*dir_output_root, child_wrel))) {
                    if (error_out) *error_out = "创建重打包目录失败: " + child_utf8;
                    return false;
                }
            }
            if (zip_entries) {
                ZipBuildEntry ze{};
                ze.name = child_utf8 + "/";
                ze.is_dir = true;
                zip_entries->push_back(std::move(ze));
            }
            ++summary->dirs_written;
            if (!walk_overlay_for_repack(ovl, child_wrel, dirs_out, zip_entries,
                                         dir_output_root, summary, error_out)) {
                return false;
            }
            continue;
        }

        FileStat st{};
        std::vector<uint8_t> content;
        LookupResult lk = ovl->lookup(child_wrel);
        if (lk.layer == Layer::NotFound || lk.layer == Layer::Whiteouted) continue;
        st = lk.stat;
        if (!read_all_via_overlay(ovl, child_wrel, st.file_size, &content)) {
            if (error_out) *error_out = "重打包读取合并文件失败: " + child_utf8;
            return false;
        }

        if (dir_output_root) {
            if (!write_host_file(join_fs_path(*dir_output_root, child_wrel),
                                 content.data(), content.size())) {
                if (error_out) *error_out = "写入重打包文件失败: " + child_utf8;
                return false;
            }
        }
        if (zip_entries) {
            ZipBuildEntry ze{};
            ze.name = child_utf8;
            ze.is_dir = false;
            ze.data = std::move(content);
            zip_entries->push_back(std::move(ze));
        }
        ++summary->files_written;
        summary->total_bytes_written += st.file_size;
    }
    return true;
}

bool invoke_mkdwarfs(const std::wstring &mkdwarfs_exe,
                     const std::wstring &input_dir,
                     const std::wstring &output_image,
                     std::string *error_out) {
    std::wstring exe = mkdwarfs_exe;
    if (exe.empty()) {
        wchar_t found[MAX_PATH]{};
        if (SearchPathW(nullptr, L"mkdwarfs.exe", nullptr, MAX_PATH, found, nullptr) > 0) {
            exe = found;
        }
    }
    if (exe.empty() || GetFileAttributesW(exe.c_str()) == INVALID_FILE_ATTRIBUTES) {
        if (error_out) *error_out = "未找到 mkdwarfs.exe，请通过 --mkdwarfs 指定工具路径";
        return false;
    }

    const size_t sep = output_image.find_last_of(L"\\/");
    if (sep != std::wstring::npos) {
        ensure_directory_recursive(output_image.substr(0, sep));
    }

    std::wstring cmdline = L"\"" + exe + L"\" -i \"" + input_dir + L"\" -o \"" + output_image + L"\" -f";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe.c_str(), cmdline.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        if (error_out) *error_out = "启动 mkdwarfs.exe 失败";
        return false;
    }
    WaitForSingleObject(pi.hProcess, 120000);
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (exit_code != 0) {
        if (error_out) *error_out = "mkdwarfs.exe 退出码非 0: " + std::to_string(exit_code);
        return false;
    }
    return true;
}

} // namespace

// ----------------------------------------------------------------------------
// 公开 API 实现
// ----------------------------------------------------------------------------

std::string format_diff_manifest_json(const DiffManifest &manifest) {
    auto emit_arr = [](std::ostringstream &oss, const std::vector<std::string> &v) {
        oss << "[";
        for (size_t i = 0; i < v.size(); ++i) {
            if (i > 0) oss << ",";
            oss << "\"" << json_escape(v[i]) << "\"";
        }
        oss << "]";
    };

    std::ostringstream oss;
    oss << "{\"schema_version\":" << manifest.schema_version << ","
        << "\"format\":\"fastfs-overlay-diff\","
        << "\"has_lower_baseline\":" << (manifest.has_lower_baseline ? "true" : "false") << ","
        << "\"sparse_cow_materialized\":" << manifest.sparse_cow_materialized << ","
        << "\"total_payload_bytes\":" << manifest.total_payload_bytes << ","
        << "\"opaque_dirs\":";
    emit_arr(oss, manifest.opaque_dirs);
    oss << ",\"deleted\":";
    emit_arr(oss, manifest.deleted);
    oss << ",\"created_dirs\":";
    emit_arr(oss, manifest.created_dirs);
    oss << ",\"files\":[";
    for (size_t i = 0; i < manifest.files.size(); ++i) {
        if (i > 0) oss << ",";
        const auto &f = manifest.files[i];
        oss << "{\"path\":\"" << json_escape(f.path) << "\","
            << "\"op\":\"" << json_escape(f.op) << "\","
            << "\"size\":" << f.size << ","
            << "\"sha256\":\"" << json_escape(f.sha256) << "\"}";
    }
    oss << "]}";
    return oss.str();
}

std::string format_apply_summary_json(const ApplyDiffSummary &summary) {
    std::ostringstream oss;
    oss << "{\"ok\":true,\"command\":\"apply-diff\","
        << "\"opaque_dirs_applied\":" << summary.opaque_dirs_applied << ","
        << "\"whiteouts_applied\":" << summary.whiteouts_applied << ","
        << "\"dirs_created\":" << summary.dirs_created << ","
        << "\"files_written\":" << summary.files_written << ","
        << "\"bytes_written\":" << summary.bytes_written << "}";
    return oss.str();
}

std::string format_repack_summary_json(const RepackSummary &summary) {
    std::ostringstream oss;
    oss << "{\"ok\":true,\"command\":\"repack\","
        << "\"format\":\"" << json_escape(summary.format_name) << "\","
        << "\"dirs_written\":" << summary.dirs_written << ","
        << "\"files_written\":" << summary.files_written << ","
        << "\"total_bytes_written\":" << summary.total_bytes_written << "}";
    return oss.str();
}

bool export_overlay_diff(const ExportDiffOptions &opts,
                         DiffManifest *out_manifest,
                         std::string *error_out) {
    if (opts.upper_dir.empty() || opts.output_path.empty()) {
        if (error_out) *error_out = "export-diff 需要 upper_dir 与 output_path";
        return false;
    }
    const DWORD uattrs = GetFileAttributesW(opts.upper_dir.c_str());
    if (uattrs == INVALID_FILE_ATTRIBUTES || (uattrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        if (error_out) *error_out = "upper_dir 不存在或不是目录";
        return false;
    }

    DiffPackageFormat fmt = opts.format;
    if (fmt == DiffPackageFormat::Auto) {
        fmt = has_suffix_ci(opts.output_path, L".zip") ? DiffPackageFormat::Zip
                                                       : DiffPackageFormat::Dir;
    }

    NtfsBackend upper_probe(opts.upper_dir);
    std::unique_ptr<OverlayFs> ovl;
    if (!opts.lowers.empty()) {
        ovl = std::make_unique<OverlayFs>(
            std::make_unique<NtfsBackend>(opts.upper_dir),
            wrap_non_owning_lowers(opts.lowers));
    }

    std::set<std::string> opaque_set;
    std::set<std::string> deleted_set;
    std::set<std::string> created_dirs_set;
    std::vector<ExportCollectedFile> collected;
    uint64_t sparse_cow_count = 0;

    if (!collect_upper_diff(upper_probe, L"", opts.lowers, ovl.get(),
                            &opaque_set, &deleted_set, &created_dirs_set,
                            &collected, &sparse_cow_count, error_out)) {
        return false;
    }

    DiffManifest manifest{};
    manifest.schema_version = 1u;
    manifest.has_lower_baseline = !opts.lowers.empty();
    manifest.sparse_cow_materialized = sparse_cow_count;

    // 过滤根目录空字符串标记（如果存在）并按规范字典序固化
    for (const auto &od : opaque_set) {
        if (!od.empty()) manifest.opaque_dirs.push_back(od);
    }
    manifest.deleted.assign(deleted_set.begin(), deleted_set.end());
    manifest.created_dirs.assign(created_dirs_set.begin(), created_dirs_set.end());

    std::sort(collected.begin(), collected.end(), [](const auto &a, const auto &b) {
        return a.meta.path < b.meta.path;
    });

    for (auto &cf : collected) {
        if (!opts.lowers.empty()) {
            std::wstring wrel;
            if (!relpath_utf8_to_win(cf.meta.path, &wrel)) {
                if (error_out) *error_out = "内部路径规范化失败";
                return false;
            }
            const bool shadowed_by_opaque = ancestor_is_opaque(opaque_set, cf.meta.path);
            const bool existed = !shadowed_by_opaque && path_exists_in_lowers(opts.lowers, wrel);
            cf.meta.op = existed ? "modify" : "add";
        } else {
            cf.meta.op = "upsert";
        }
        manifest.total_payload_bytes += cf.meta.size;
        manifest.files.push_back(cf.meta);
    }

    const std::string manifest_json = format_diff_manifest_json(manifest) + "\n";
    if (fmt == DiffPackageFormat::Zip) {
        std::vector<ZipBuildEntry> zentries;
        zentries.reserve(1u + collected.size());
        ZipBuildEntry me{};
        me.name = "manifest.json";
        me.is_dir = false;
        me.data.assign(manifest_json.begin(), manifest_json.end());
        zentries.push_back(std::move(me));
        for (auto &cf : collected) {
            ZipBuildEntry fe{};
            fe.name = "files/" + cf.meta.path;
            fe.is_dir = false;
            fe.data = std::move(cf.bytes);
            zentries.push_back(std::move(fe));
        }
        if (!write_zip_archive(opts.output_path, zentries, error_out)) return false;
    } else {
        if (!remove_fs_tree(opts.output_path) || !ensure_directory_recursive(opts.output_path)) {
            if (error_out) *error_out = "创建差异输出目录失败";
            return false;
        }
        if (!write_host_file(join_fs_path(opts.output_path, L"manifest.json"),
                             manifest_json.data(), manifest_json.size())) {
            if (error_out) *error_out = "写入 manifest.json 失败";
            return false;
        }
        for (const auto &cf : collected) {
            std::wstring wrel;
            if (!relpath_utf8_to_win(cf.meta.path, &wrel)) return false;
            if (!write_host_file(join_fs_path(opts.output_path, L"files\\" + wrel),
                                 cf.bytes.data(), cf.bytes.size())) {
                if (error_out) *error_out = "写入差异载荷文件失败: " + cf.meta.path;
                return false;
            }
        }
    }

    if (out_manifest) *out_manifest = std::move(manifest);
    return true;
}

bool inspect_overlay_diff(const std::wstring &diff_path,
                          DiffManifest *out_manifest,
                          std::string *error_out) {
    if (!out_manifest) return false;
    return load_diff_package(diff_path, out_manifest, nullptr, error_out);
}

bool apply_overlay_diff(const std::wstring &diff_path,
                        const std::wstring &target_upper_dir,
                        ApplyDiffSummary *out_summary,
                        std::string *error_out) {
    if (diff_path.empty() || target_upper_dir.empty()) {
        if (error_out) *error_out = "apply-diff 需要 diff_path 与 target_upper_dir";
        return false;
    }

    DiffManifest manifest{};
    std::map<std::string, std::vector<uint8_t>> payloads;
    if (!load_diff_package(diff_path, &manifest, &payloads, error_out)) return false;

    // 应用前先全量校验每份载荷的长度与 SHA-256（fail-closed）
    for (const auto &f : manifest.files) {
        auto it = payloads.find(f.path);
        if (it == payloads.end()) {
            if (error_out) *error_out = "差异载荷缺失: " + f.path;
            return false;
        }
        if (it->second.size() != f.size) {
            if (error_out) *error_out = "差异载荷大小不匹配: " + f.path;
            return false;
        }
        std::string actual_sha;
        if (!compute_sha256_hex(it->second.data(), it->second.size(), &actual_sha) ||
            actual_sha != f.sha256) {
            if (error_out) *error_out = "差异载荷 SHA-256 校验失败: " + f.path;
            return false;
        }
    }

    if (!ensure_directory_recursive(target_upper_dir)) {
        if (error_out) *error_out = "创建目标 upper 目录失败";
        return false;
    }

    ApplyDiffSummary summary{};
    auto clear_stale_wh = [&](const std::wstring &wrel) {
        const std::wstring wh = join_fs_path(target_upper_dir, to_whiteout_name(wrel));
        if (GetFileAttributesW(wh.c_str()) != INVALID_FILE_ATTRIBUTES) {
            DeleteFileW(wh.c_str());
        }
    };

    // 1. opaque 目录标记
    for (const auto &od : manifest.opaque_dirs) {
        std::wstring wrel;
        if (!relpath_utf8_to_win(od, &wrel)) return false;
        clear_stale_wh(wrel);
        const std::wstring full_dir = join_fs_path(target_upper_dir, wrel);
        if (!ensure_directory_recursive(full_dir) ||
            !write_host_file(join_fs_path(full_dir, opaque_marker_name()), "", 0)) {
            if (error_out) *error_out = "写入 opaque 标记失败: " + od;
            return false;
        }
        ++summary.opaque_dirs_applied;
    }

    auto clear_stale_cowmap = [&](const std::wstring &wrel) {
        const std::wstring cm = join_fs_path(target_upper_dir, wrel + L".cowmap");
        if (GetFileAttributesW(cm.c_str()) != INVALID_FILE_ATTRIBUTES) {
            DeleteFileW(cm.c_str());
        }
    };

    // 2. 删除项（清理已有目标 + 残留 .cowmap + 写入 .wh）
    for (const auto &del : manifest.deleted) {
        std::wstring wrel;
        if (!relpath_utf8_to_win(del, &wrel)) return false;
        const std::wstring full_target = join_fs_path(target_upper_dir, wrel);
        if (!remove_fs_tree(full_target)) {
            if (error_out) *error_out = "清理被删除项既有 upper 状态失败: " + del;
            return false;
        }
        clear_stale_cowmap(wrel);
        const std::wstring wh = join_fs_path(target_upper_dir, to_whiteout_name(wrel));
        if (!write_host_file(wh, "", 0)) {
            if (error_out) *error_out = "写入 whiteout 标记失败: " + del;
            return false;
        }
        ++summary.whiteouts_applied;
    }

    // 3. 新建目录（包含空目录）
    for (const auto &d : manifest.created_dirs) {
        std::wstring wrel;
        if (!relpath_utf8_to_win(d, &wrel)) return false;
        clear_stale_wh(wrel);
        if (!ensure_directory_recursive(join_fs_path(target_upper_dir, wrel))) {
            if (error_out) *error_out = "创建目标目录失败: " + d;
            return false;
        }
        ++summary.dirs_created;
    }

    // 4. 实体文件载荷（同时清除同名稀疏 .cowmap 避免后续误把完整文件当稀疏 COW 读）
    for (const auto &f : manifest.files) {
        std::wstring wrel;
        if (!relpath_utf8_to_win(f.path, &wrel)) return false;
        clear_stale_wh(wrel);
        clear_stale_cowmap(wrel);
        const auto &bytes = payloads[f.path];
        if (!write_host_file(join_fs_path(target_upper_dir, wrel),
                             bytes.data(), bytes.size())) {
            if (error_out) *error_out = "写入目标文件失败: " + f.path;
            return false;
        }
        ++summary.files_written;
        summary.bytes_written += bytes.size();
    }

    if (out_summary) *out_summary = summary;
    return true;
}

bool repack_overlay_baseline(const RepackOptions &opts,
                             RepackSummary *out_summary,
                             std::string *error_out) {
    if (opts.lowers.empty() || opts.output_path.empty()) {
        if (error_out) *error_out = "repack 需要至少一个 lower 基线与 output_path";
        return false;
    }
    const bool has_upper = !opts.upper_dir.empty();
    const bool has_diff = !opts.diff_path.empty();
    if (has_upper == has_diff) {
        if (error_out) *error_out = "repack 必须二选一指定 upper_dir 或 diff_path";
        return false;
    }

    RepackFormat fmt = opts.format;
    if (fmt == RepackFormat::Auto) {
        if (has_suffix_ci(opts.output_path, L".dwarfs")) fmt = RepackFormat::Dwarfs;
        else if (has_suffix_ci(opts.output_path, L".zip")) fmt = RepackFormat::Zip;
        else fmt = RepackFormat::Dir;
    }

    ScopedTempDir diff_staging;
    std::wstring effective_upper = opts.upper_dir;
    if (has_diff) {
        diff_staging.path = make_temp_dir(L"fastfs_repack_diff");
        ApplyDiffSummary apply_sum{};
        if (!apply_overlay_diff(opts.diff_path, diff_staging.path, &apply_sum, error_out)) {
            return false;
        }
        effective_upper = diff_staging.path;
    }

    OverlayFs ovl(std::make_unique<NtfsBackend>(effective_upper),
                  wrap_non_owning_lowers(opts.lowers));

    RepackSummary summary{};
    if (fmt == RepackFormat::Dir) {
        summary.format_name = "dir";
        if (!remove_fs_tree(opts.output_path) || !ensure_directory_recursive(opts.output_path)) {
            if (error_out) *error_out = "创建重打包输出目录失败";
            return false;
        }
        if (!walk_overlay_for_repack(&ovl, L"", nullptr, nullptr, &opts.output_path,
                                     &summary, error_out)) {
            return false;
        }
    } else if (fmt == RepackFormat::Zip) {
        summary.format_name = "zip";
        std::vector<ZipBuildEntry> zentries;
        if (!walk_overlay_for_repack(&ovl, L"", nullptr, &zentries, nullptr,
                                     &summary, error_out)) {
            return false;
        }
        if (!write_zip_archive(opts.output_path, zentries, error_out)) return false;
    } else {
        summary.format_name = "dwarfs";
        ScopedTempDir dwarfs_staging;
        dwarfs_staging.path = make_temp_dir(L"fastfs_repack_dwarfs");
        if (!walk_overlay_for_repack(&ovl, L"", nullptr, nullptr, &dwarfs_staging.path,
                                     &summary, error_out)) {
            return false;
        }
        if (!invoke_mkdwarfs(opts.mkdwarfs_exe, dwarfs_staging.path, opts.output_path, error_out)) {
            return false;
        }
    }

    if (out_summary) *out_summary = summary;
    return true;
}

} // namespace fastfs::diff
