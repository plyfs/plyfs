#include "frontends/fskit/plyfs_fskit_bridge.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <sys/stat.h>
#include <unordered_map>
#include <vector>

#if !defined(_WIN32)
#include <fcntl.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;

namespace {

constexpr const char *kWhiteoutPrefix = ".wh.";
constexpr const char *kOpaqueMarker = ".wh..wh..opq";

bool is_whiteout_name(const std::string &name)
{
    return name.rfind(kWhiteoutPrefix, 0) == 0;
}

std::string join_child_path(const std::string &parent, const char *name)
{
    if (name == nullptr || name[0] == '\0' || std::strcmp(name, ".") == 0) {
        return parent;
    }
    if (parent.empty() || parent == "/") {
        return std::string("/") + name;
    }
    return parent + "/" + name;
}

bool is_valid_child_component(const char *name)
{
    if (name == nullptr || name[0] == '\0') return false;
    if (std::strcmp(name, ".") == 0 || std::strcmp(name, "..") == 0) return false;
    if (std::strncmp(name, kWhiteoutPrefix, std::strlen(kWhiteoutPrefix)) == 0) return false;
    for (const char *p = name; *p != '\0'; ++p) {
        if (*p == '/' || *p == '\\') return false;
    }
    return true;
}

std::vector<std::string> split_rel_components(const std::string &vfs_path)
{
    std::vector<std::string> parts;
    size_t i = 0;
    while (i < vfs_path.size()) {
        while (i < vfs_path.size() && vfs_path[i] == '/') ++i;
        if (i >= vfs_path.size()) break;
        size_t j = i;
        while (j < vfs_path.size() && vfs_path[j] != '/') ++j;
        parts.emplace_back(vfs_path.substr(i, j - i));
        i = j;
    }
    return parts;
}

fs::path upper_fs_path(const fs::path &upper_root, const std::string &vfs_path)
{
    fs::path p = upper_root;
    for (const auto &comp : split_rel_components(vfs_path)) {
        p /= comp;
    }
    return p;
}

fs::path whiteout_fs_path(const fs::path &upper_root, const std::string &vfs_path)
{
    auto parts = split_rel_components(vfs_path);
    if (parts.empty()) return {};
    fs::path p = upper_root;
    for (size_t i = 0; i + 1 < parts.size(); ++i) {
        p /= parts[i];
    }
    p /= std::string(kWhiteoutPrefix) + parts.back();
    return p;
}

bool stat_host_path(const fs::path &host_path, plyfs_vfs_stat_t *out_st)
{
    struct stat st{};
#if defined(_WIN32)
    if (::stat(host_path.string().c_str(), &st) != 0) return false;
#else
    if (::lstat(host_path.c_str(), &st) != 0) return false;
#endif
    std::memset(out_st, 0, sizeof(*out_st));
    out_st->size = static_cast<uint64_t>(st.st_size >= 0 ? st.st_size : 0);
    out_st->blocks = (out_st->size + 511u) / 512u;
    out_st->atime_ns = static_cast<int64_t>(st.st_atime) * 1000000000LL;
    out_st->mtime_ns = static_cast<int64_t>(st.st_mtime) * 1000000000LL;
    out_st->ctime_ns = static_cast<int64_t>(st.st_ctime) * 1000000000LL;
    out_st->mode = static_cast<uint32_t>(st.st_mode);
    out_st->nlink = static_cast<uint32_t>(st.st_nlink);
    out_st->uid = static_cast<uint32_t>(st.st_uid);
    out_st->gid = static_cast<uint32_t>(st.st_gid);
    out_st->ino = static_cast<uint64_t>(st.st_ino);
    out_st->is_dir = S_ISDIR(st.st_mode) ? 1u : 0u;
#if !defined(_WIN32)
    out_st->is_symlink = S_ISLNK(st.st_mode) ? 1u : 0u;
#else
    out_st->is_symlink = 0u;
#endif
    return true;
}

void fill_item_attr(uint64_t item_id,
                    uint64_t parent_id,
                    const plyfs_vfs_stat_t &st,
                    plyfs_fskit_item_attr_t *out_attr)
{
    std::memset(out_attr, 0, sizeof(*out_attr));
    out_attr->item_id = item_id;
    out_attr->parent_id = parent_id;
    out_attr->size = st.size;
    out_attr->blocks = st.blocks;
    out_attr->atime_ns = st.atime_ns;
    out_attr->mtime_ns = st.mtime_ns;
    out_attr->ctime_ns = st.ctime_ns;
    out_attr->mode = st.mode;
    out_attr->nlink = st.nlink;
    out_attr->uid = st.uid;
    out_attr->gid = st.gid;
    out_attr->is_dir = st.is_dir;
    out_attr->is_symlink = st.is_symlink;
}

} // namespace

struct plyfs_fskit_volume_t {
    struct InodeEntry {
        uint64_t id = 0;
        uint64_t parent_id = PLYFS_FSKIT_ROOT_ID;
        std::string path;
        uint32_t refcount = 0;
    };

    plyfs_vfs_t *vfs = nullptr;
    fs::path upper_dir;
    bool writable = false;
    std::string detected_format;
    mutable std::mutex mu;
    uint64_t next_id = PLYFS_FSKIT_ROOT_ID + 1u;
    std::unordered_map<uint64_t, InodeEntry> id_to_entry;
    std::unordered_map<std::string, uint64_t> path_to_id;

    plyfs_fskit_volume_t()
    {
        InodeEntry root;
        root.id = PLYFS_FSKIT_ROOT_ID;
        root.parent_id = PLYFS_FSKIT_ROOT_ID;
        root.path = "/";
        root.refcount = 1u;
        id_to_entry.emplace(PLYFS_FSKIT_ROOT_ID, root);
        path_to_id.emplace("/", PLYFS_FSKIT_ROOT_ID);
    }

    uint64_t intern_locked(const std::string &canonical_path,
                           uint64_t parent_id,
                           bool add_ref)
    {
        auto it = path_to_id.find(canonical_path);
        if (it != path_to_id.end()) {
            auto &entry = id_to_entry[it->second];
            if (add_ref) {
                ++entry.refcount;
            }
            return entry.id;
        }
        const uint64_t id = next_id++;
        InodeEntry entry;
        entry.id = id;
        entry.parent_id = parent_id;
        entry.path = canonical_path;
        entry.refcount = add_ref ? 1u : 0u;
        id_to_entry.emplace(id, entry);
        path_to_id.emplace(canonical_path, id);
        return id;
    }

    bool resolve_path_locked(uint64_t item_id,
                             std::string *out_path,
                             uint64_t *out_parent_id) const
    {
        auto it = id_to_entry.find(item_id);
        if (it == id_to_entry.end()) return false;
        if (out_path) *out_path = it->second.path;
        if (out_parent_id) *out_parent_id = it->second.parent_id;
        return true;
    }

    // Returns true if lower is hidden for vfs_path due to whiteout or opaque ancestor.
    bool lower_hidden_for(const std::string &vfs_path) const
    {
        if (!writable) return false;
        const auto parts = split_rel_components(vfs_path);
        fs::path cur = upper_dir;
        std::error_code ec;
        for (size_t i = 0; i < parts.size(); ++i) {
            if (fs::exists(cur / kOpaqueMarker, ec)) return true;
            if (fs::exists(cur / (std::string(kWhiteoutPrefix) + parts[i]), ec)) return true;
            cur /= parts[i];
        }
        return false;
    }

    bool stat_merged(const std::string &vfs_path,
                     plyfs_vfs_stat_t *out_st,
                     bool *out_from_upper = nullptr) const
    {
        if (out_from_upper) *out_from_upper = false;
        if (writable) {
            const fs::path up = upper_fs_path(upper_dir, vfs_path);
            if (vfs_path != "/") {
                std::error_code ec;
                const fs::path wh = whiteout_fs_path(upper_dir, vfs_path);
                if (!wh.empty() && fs::exists(wh, ec)) {
                    return false;
                }
            }
            if (stat_host_path(up, out_st)) {
                if (out_from_upper) *out_from_upper = true;
                return true;
            }
            if (lower_hidden_for(vfs_path)) {
                return false;
            }
        }
        return plyfs_vfs_stat(vfs, vfs_path.c_str(), out_st) == PLYFS_OK;
    }

    bool ensure_parent_dirs_upper(const std::string &vfs_path) const
    {
        const fs::path up = upper_fs_path(upper_dir, vfs_path);
        std::error_code ec;
        if (up.has_parent_path()) {
            fs::create_directories(up.parent_path(), ec);
            if (ec) return false;
        }
        return true;
    }

    plyfs_error_t copy_up_file(const std::string &vfs_path) const
    {
        if (!writable) return PLYFS_ERR_ACCESS_DENIED;
        const fs::path up = upper_fs_path(upper_dir, vfs_path);
        std::error_code ec;
        if (fs::exists(up, ec)) return PLYFS_OK;

        plyfs_vfs_stat_t st{};
        if (lower_hidden_for(vfs_path) ||
            plyfs_vfs_stat(vfs, vfs_path.c_str(), &st) != PLYFS_OK) {
            return PLYFS_ERR_NOT_FOUND;
        }
        if (st.is_dir) return PLYFS_ERR_INVALID_ARGUMENT;
        if (!ensure_parent_dirs_upper(vfs_path)) return PLYFS_ERR_IO_ERROR;

        std::ofstream ofs(up, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) return PLYFS_ERR_IO_ERROR;

        std::vector<char> chunk(65536);
        uint64_t off = 0;
        while (off < st.size) {
            const size_t want = static_cast<size_t>(
                std::min<uint64_t>(chunk.size(), st.size - off));
            size_t got = 0;
            const plyfs_error_t rc =
                plyfs_vfs_read(vfs, vfs_path.c_str(), off, chunk.data(), want, &got);
            if (rc != PLYFS_OK) return rc;
            if (got == 0) break;
            ofs.write(chunk.data(), static_cast<std::streamsize>(got));
            if (!ofs.good()) return PLYFS_ERR_IO_ERROR;
            off += got;
        }
        ofs.flush();
        return ofs.good() ? PLYFS_OK : PLYFS_ERR_IO_ERROR;
    }

    void update_renamed_inodes_locked(const std::string &old_path,
                                      const std::string &new_path,
                                      uint64_t new_parent_id)
    {
        const std::string old_prefix = old_path + "/";
        std::vector<std::pair<uint64_t, std::string>> updates;
        for (const auto &kv : id_to_entry) {
            if (kv.second.path == old_path) {
                updates.emplace_back(kv.first, new_path);
            } else if (kv.second.path.rfind(old_prefix, 0) == 0) {
                updates.emplace_back(
                    kv.first, new_path + kv.second.path.substr(old_path.size()));
            }
        }
        for (const auto &u : updates) {
            auto it = id_to_entry.find(u.first);
            if (it == id_to_entry.end()) continue;
            path_to_id.erase(it->second.path);
            it->second.path = u.second;
            if (u.second == new_path) {
                it->second.parent_id = new_parent_id;
            }
            path_to_id[u.second] = u.first;
        }
    }
};

uint32_t plyfs_fskit_bridge_abi_version(void)
{
    return PLYFS_FSKIT_BRIDGE_ABI_VERSION;
}

plyfs_error_t plyfs_fskit_probe(const char *source_utf8,
                                char *format_buf,
                                size_t format_buf_size)
{
    if (source_utf8 == nullptr || source_utf8[0] == '\0') {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }
    plyfs_vfs_open_opts_t opts;
    plyfs_vfs_open_opts_init(&opts);
    opts.read_only = 1u;
    opts.enable_cache = 0u;

    plyfs_vfs_t *vfs = nullptr;
    const plyfs_error_t rc = plyfs_vfs_open(source_utf8, &opts, &vfs);
    if (rc != PLYFS_OK || vfs == nullptr) {
        return rc != PLYFS_OK ? rc : PLYFS_ERR_IO_ERROR;
    }
    const char *fmt = plyfs_vfs_detected_format(vfs);
    if (format_buf != nullptr && format_buf_size > 0) {
        const char *src = (fmt != nullptr) ? fmt : "unknown";
        const size_t n = std::min(std::strlen(src), format_buf_size - 1u);
        std::memcpy(format_buf, src, n);
        format_buf[n] = '\0';
    }
    plyfs_vfs_close(vfs);
    return PLYFS_OK;
}

plyfs_error_t plyfs_fskit_open(const char *source_utf8,
                               const char *format_hint,
                               plyfs_fskit_volume_t **out_vol)
{
    return plyfs_fskit_open_cow(source_utf8, format_hint, nullptr, out_vol);
}

plyfs_error_t plyfs_fskit_open_cow(const char *source_utf8,
                                   const char *format_hint,
                                   const char *upper_dir_utf8,
                                   plyfs_fskit_volume_t **out_vol)
{
    if (source_utf8 == nullptr || source_utf8[0] == '\0' || out_vol == nullptr) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }
    *out_vol = nullptr;

    fs::path upper_path;
    bool writable = false;
    if (upper_dir_utf8 != nullptr && upper_dir_utf8[0] != '\0') {
        upper_path = fs::path(upper_dir_utf8);
        std::error_code ec;
        fs::create_directories(upper_path, ec);
        if (ec || !fs::is_directory(upper_path, ec)) {
            return PLYFS_ERR_IO_ERROR;
        }
        writable = true;
    }

    plyfs_vfs_open_opts_t opts;
    plyfs_vfs_open_opts_init(&opts);
    opts.format_hint = format_hint;
    opts.read_only = 1u;
    opts.enable_cache = 1u;

    plyfs_vfs_t *vfs = nullptr;
    const plyfs_error_t rc = plyfs_vfs_open(source_utf8, &opts, &vfs);
    if (rc != PLYFS_OK || vfs == nullptr) {
        return rc != PLYFS_OK ? rc : PLYFS_ERR_IO_ERROR;
    }

    auto *vol = new plyfs_fskit_volume_t();
    vol->vfs = vfs;
    vol->upper_dir = std::move(upper_path);
    vol->writable = writable;
    const char *fmt = plyfs_vfs_detected_format(vfs);
    vol->detected_format = (fmt != nullptr) ? fmt : "";
    *out_vol = vol;
    return PLYFS_OK;
}

plyfs_error_t plyfs_fskit_close(plyfs_fskit_volume_t *vol)
{
    if (vol == nullptr) return PLYFS_OK;
    if (vol->vfs != nullptr) {
        plyfs_vfs_close(vol->vfs);
        vol->vfs = nullptr;
    }
    delete vol;
    return PLYFS_OK;
}

const char *plyfs_fskit_detected_format(const plyfs_fskit_volume_t *vol)
{
    if (vol == nullptr) return "";
    return vol->detected_format.c_str();
}

int plyfs_fskit_is_writable(const plyfs_fskit_volume_t *vol)
{
    return (vol != nullptr && vol->writable) ? 1 : 0;
}

plyfs_error_t plyfs_fskit_getattr(plyfs_fskit_volume_t *vol,
                                  uint64_t item_id,
                                  plyfs_fskit_item_attr_t *out_attr)
{
    if (vol == nullptr || vol->vfs == nullptr || out_attr == nullptr) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }
    std::string path;
    uint64_t parent_id = PLYFS_FSKIT_ROOT_ID;
    {
        std::lock_guard<std::mutex> lock(vol->mu);
        if (!vol->resolve_path_locked(item_id, &path, &parent_id)) {
            return PLYFS_ERR_NOT_FOUND;
        }
    }
    plyfs_vfs_stat_t st{};
    if (!vol->stat_merged(path, &st)) return PLYFS_ERR_NOT_FOUND;
    fill_item_attr(item_id, parent_id, st, out_attr);
    return PLYFS_OK;
}

plyfs_error_t plyfs_fskit_lookup(plyfs_fskit_volume_t *vol,
                                 uint64_t parent_id,
                                 const char *name_utf8,
                                 plyfs_fskit_item_attr_t *out_attr)
{
    if (vol == nullptr || vol->vfs == nullptr || out_attr == nullptr ||
        !is_valid_child_component(name_utf8)) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }
    std::string parent_path;
    {
        std::lock_guard<std::mutex> lock(vol->mu);
        if (!vol->resolve_path_locked(parent_id, &parent_path, nullptr)) {
            return PLYFS_ERR_NOT_FOUND;
        }
    }
    const std::string child_path = join_child_path(parent_path, name_utf8);
    plyfs_vfs_stat_t st{};
    if (!vol->stat_merged(child_path, &st)) return PLYFS_ERR_NOT_FOUND;

    uint64_t child_id = 0;
    {
        std::lock_guard<std::mutex> lock(vol->mu);
        child_id = vol->intern_locked(child_path, parent_id, /*add_ref=*/true);
    }
    fill_item_attr(child_id, parent_id, st, out_attr);
    return PLYFS_OK;
}

plyfs_error_t plyfs_fskit_readdir(plyfs_fskit_volume_t *vol,
                                  uint64_t dir_id,
                                  uint64_t start_cookie,
                                  plyfs_fskit_readdir_cb cb,
                                  void *user_data,
                                  int *out_eof)
{
    if (vol == nullptr || vol->vfs == nullptr || cb == nullptr) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }
    if (out_eof != nullptr) *out_eof = 0;

    std::string dir_path;
    {
        std::lock_guard<std::mutex> lock(vol->mu);
        if (!vol->resolve_path_locked(dir_id, &dir_path, nullptr)) {
            return PLYFS_ERR_NOT_FOUND;
        }
    }

    struct CollectedEntry {
        std::string name;
        uint64_t size = 0;
        uint32_t mode = 0;
        uint32_t is_dir = 0;
        int64_t atime_ns = 0;
        int64_t mtime_ns = 0;
        int64_t ctime_ns = 0;
    };
    std::map<std::string, CollectedEntry> merged;
    std::set<std::string> whiteouts;
    bool opaque = false;

    if (vol->writable) {
        const fs::path up_dir = upper_fs_path(vol->upper_dir, dir_path);
        std::error_code ec;
        if (fs::is_directory(up_dir, ec)) {
            opaque = fs::exists(up_dir / kOpaqueMarker, ec);
            for (const auto &de : fs::directory_iterator(up_dir, ec)) {
                const std::string name = de.path().filename().string();
                if (name == kOpaqueMarker) continue;
                if (is_whiteout_name(name)) {
                    whiteouts.insert(name.substr(std::strlen(kWhiteoutPrefix)));
                    continue;
                }
                plyfs_vfs_stat_t st{};
                if (!stat_host_path(de.path(), &st)) continue;
                CollectedEntry ce;
                ce.name = name;
                ce.size = st.size;
                ce.mode = st.mode;
                ce.is_dir = st.is_dir;
                ce.atime_ns = st.atime_ns;
                ce.mtime_ns = st.mtime_ns;
                ce.ctime_ns = st.ctime_ns;
                merged[name] = std::move(ce);
            }
        }
    }

    if (!opaque && !vol->lower_hidden_for(dir_path)) {
        struct LowerCtx {
            std::map<std::string, CollectedEntry> *merged;
            const std::set<std::string> *whiteouts;
        } lctx{&merged, &whiteouts};

        auto collect_cb = [](const plyfs_vfs_dir_entry_t *e, void *ud) -> int {
            if (e == nullptr || e->name == nullptr) return 0;
            if (std::strcmp(e->name, ".") == 0 || std::strcmp(e->name, "..") == 0) {
                return 0;
            }
            auto *ctx = static_cast<LowerCtx *>(ud);
            const std::string name(e->name);
            if (ctx->whiteouts->count(name) != 0) return 0;
            if (ctx->merged->count(name) != 0) return 0;
            CollectedEntry ce;
            ce.name = name;
            ce.size = e->size;
            ce.mode = e->mode;
            ce.is_dir = e->is_dir;
            ce.atime_ns = e->atime_ns;
            ce.mtime_ns = e->mtime_ns;
            ce.ctime_ns = e->ctime_ns;
            ctx->merged->emplace(name, std::move(ce));
            return 0;
        };

        const plyfs_error_t rc =
            plyfs_vfs_readdir(vol->vfs, dir_path.c_str(), collect_cb, &lctx);
        if (rc != PLYFS_OK && !vol->writable) return rc;
    }

    std::vector<CollectedEntry> entries;
    entries.reserve(merged.size());
    for (auto &kv : merged) {
        entries.push_back(std::move(kv.second));
    }

    const size_t total = entries.size();
    const size_t begin_idx = static_cast<size_t>(std::min<uint64_t>(start_cookie, total));
    bool stopped_early = false;

    for (size_t i = begin_idx; i < total; ++i) {
        const auto &ce = entries[i];
        const std::string child_path = join_child_path(dir_path, ce.name.c_str());
        uint64_t child_id = 0;
        {
            std::lock_guard<std::mutex> lock(vol->mu);
            child_id = vol->intern_locked(child_path, dir_id, /*add_ref=*/false);
        }
        plyfs_fskit_dir_entry_t out{};
        out.name = ce.name.c_str();
        out.item_id = child_id;
        out.next_cookie = static_cast<uint64_t>(i + 1u);
        out.size = ce.size;
        out.mode = ce.mode;
        out.is_dir = ce.is_dir;
        out.is_symlink = ((ce.mode & 0170000u) == 0120000u) ? 1u : 0u;
        out.atime_ns = ce.atime_ns;
        out.mtime_ns = ce.mtime_ns;
        out.ctime_ns = ce.ctime_ns;
        if (cb(&out, user_data) != 0) {
            stopped_early = true;
            break;
        }
    }

    if (out_eof != nullptr) {
        *out_eof = stopped_early ? 0 : 1;
    }
    return PLYFS_OK;
}

plyfs_error_t plyfs_fskit_read(plyfs_fskit_volume_t *vol,
                               uint64_t item_id,
                               uint64_t offset,
                               void *buf,
                               size_t size,
                               size_t *bytes_read_out)
{
    if (vol == nullptr || vol->vfs == nullptr || (size > 0 && buf == nullptr)) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }
    if (bytes_read_out) *bytes_read_out = 0;
    std::string path;
    {
        std::lock_guard<std::mutex> lock(vol->mu);
        if (!vol->resolve_path_locked(item_id, &path, nullptr)) {
            return PLYFS_ERR_NOT_FOUND;
        }
    }
    if (vol->writable) {
        const fs::path up = upper_fs_path(vol->upper_dir, path);
        std::error_code ec;
        if (fs::is_regular_file(up, ec)) {
            std::ifstream ifs(up, std::ios::binary);
            if (!ifs.is_open()) return PLYFS_ERR_IO_ERROR;
            ifs.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
            if (!ifs.good()) {
                if (bytes_read_out) *bytes_read_out = 0;
                return PLYFS_OK;
            }
            ifs.read(static_cast<char *>(buf), static_cast<std::streamsize>(size));
            const std::streamsize got = ifs.gcount();
            if (bytes_read_out) *bytes_read_out = static_cast<size_t>(got > 0 ? got : 0);
            return PLYFS_OK;
        }
        if (vol->lower_hidden_for(path)) return PLYFS_ERR_NOT_FOUND;
    }
    return plyfs_vfs_read(vol->vfs, path.c_str(), offset, buf, size, bytes_read_out);
}

plyfs_error_t plyfs_fskit_readlink(plyfs_fskit_volume_t *vol,
                                   uint64_t item_id,
                                   char *buf,
                                   size_t buf_size,
                                   size_t *len_out)
{
    if (vol == nullptr || vol->vfs == nullptr || buf == nullptr || buf_size == 0) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }
    std::string path;
    {
        std::lock_guard<std::mutex> lock(vol->mu);
        if (!vol->resolve_path_locked(item_id, &path, nullptr)) {
            return PLYFS_ERR_NOT_FOUND;
        }
    }
#if !defined(_WIN32)
    if (vol->writable) {
        const fs::path up = upper_fs_path(vol->upper_dir, path);
        std::error_code ec;
        if (fs::is_symlink(up, ec)) {
            const ssize_t n = ::readlink(up.c_str(), buf, buf_size - 1u);
            if (n < 0) return PLYFS_ERR_IO_ERROR;
            buf[n] = '\0';
            if (len_out) *len_out = static_cast<size_t>(n);
            return PLYFS_OK;
        }
        if (vol->lower_hidden_for(path)) return PLYFS_ERR_NOT_FOUND;
    }
#endif
    return plyfs_vfs_readlink(vol->vfs, path.c_str(), buf, buf_size, len_out);
}

plyfs_error_t plyfs_fskit_create(plyfs_fskit_volume_t *vol,
                                 uint64_t parent_id,
                                 const char *name_utf8,
                                 uint32_t mode,
                                 plyfs_fskit_item_attr_t *out_attr)
{
    if (vol == nullptr || vol->vfs == nullptr || !is_valid_child_component(name_utf8)) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }
    if (!vol->writable) return PLYFS_ERR_ACCESS_DENIED;
    (void)mode;

    std::string parent_path;
    {
        std::lock_guard<std::mutex> lock(vol->mu);
        if (!vol->resolve_path_locked(parent_id, &parent_path, nullptr)) {
            return PLYFS_ERR_NOT_FOUND;
        }
    }
    const std::string child_path = join_child_path(parent_path, name_utf8);
    if (!vol->ensure_parent_dirs_upper(child_path)) return PLYFS_ERR_IO_ERROR;

    std::error_code ec;
    const fs::path wh = whiteout_fs_path(vol->upper_dir, child_path);
    if (!wh.empty()) fs::remove(wh, ec);

    const fs::path up = upper_fs_path(vol->upper_dir, child_path);
    std::ofstream ofs(up, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) return PLYFS_ERR_IO_ERROR;
    ofs.close();

    plyfs_vfs_stat_t st{};
    if (!stat_host_path(up, &st)) return PLYFS_ERR_IO_ERROR;

    uint64_t child_id = 0;
    {
        std::lock_guard<std::mutex> lock(vol->mu);
        child_id = vol->intern_locked(child_path, parent_id, /*add_ref=*/true);
    }
    if (out_attr) fill_item_attr(child_id, parent_id, st, out_attr);
    return PLYFS_OK;
}

plyfs_error_t plyfs_fskit_mkdir(plyfs_fskit_volume_t *vol,
                                uint64_t parent_id,
                                const char *name_utf8,
                                uint32_t mode,
                                plyfs_fskit_item_attr_t *out_attr)
{
    if (vol == nullptr || vol->vfs == nullptr || !is_valid_child_component(name_utf8)) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }
    if (!vol->writable) return PLYFS_ERR_ACCESS_DENIED;
    (void)mode;

    std::string parent_path;
    {
        std::lock_guard<std::mutex> lock(vol->mu);
        if (!vol->resolve_path_locked(parent_id, &parent_path, nullptr)) {
            return PLYFS_ERR_NOT_FOUND;
        }
    }
    const std::string child_path = join_child_path(parent_path, name_utf8);
    if (!vol->ensure_parent_dirs_upper(child_path)) return PLYFS_ERR_IO_ERROR;

    std::error_code ec;
    const fs::path wh = whiteout_fs_path(vol->upper_dir, child_path);
    const bool had_whiteout = !wh.empty() && fs::exists(wh, ec);
    if (had_whiteout) fs::remove(wh, ec);

    const fs::path up = upper_fs_path(vol->upper_dir, child_path);
    fs::create_directories(up, ec);
    if (ec) return PLYFS_ERR_IO_ERROR;

    if (had_whiteout) {
        // Recreating a previously deleted directory must hide lower children (.opaque)
        std::ofstream opq(up / kOpaqueMarker, std::ios::binary | std::ios::trunc);
        opq.close();
    }

    plyfs_vfs_stat_t st{};
    if (!stat_host_path(up, &st)) return PLYFS_ERR_IO_ERROR;

    uint64_t child_id = 0;
    {
        std::lock_guard<std::mutex> lock(vol->mu);
        child_id = vol->intern_locked(child_path, parent_id, /*add_ref=*/true);
    }
    if (out_attr) fill_item_attr(child_id, parent_id, st, out_attr);
    return PLYFS_OK;
}

plyfs_error_t plyfs_fskit_write(plyfs_fskit_volume_t *vol,
                                uint64_t item_id,
                                uint64_t offset,
                                const void *buf,
                                size_t size,
                                size_t *bytes_written_out)
{
    if (vol == nullptr || vol->vfs == nullptr || (size > 0 && buf == nullptr)) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }
    if (bytes_written_out) *bytes_written_out = 0;
    if (!vol->writable) return PLYFS_ERR_ACCESS_DENIED;

    std::string path;
    {
        std::lock_guard<std::mutex> lock(vol->mu);
        if (!vol->resolve_path_locked(item_id, &path, nullptr)) {
            return PLYFS_ERR_NOT_FOUND;
        }
    }
    const plyfs_error_t cu = vol->copy_up_file(path);
    if (cu != PLYFS_OK) return cu;

    const fs::path up = upper_fs_path(vol->upper_dir, path);
    if (size == 0) return PLYFS_OK;

#if !defined(_WIN32)
    const int fd = ::open(up.c_str(), O_RDWR);
    if (fd < 0) return PLYFS_ERR_IO_ERROR;
    const ssize_t n = ::pwrite(fd, buf, size, static_cast<off_t>(offset));
    ::close(fd);
    if (n < 0) return PLYFS_ERR_IO_ERROR;
    if (bytes_written_out) *bytes_written_out = static_cast<size_t>(n);
    return PLYFS_OK;
#else
    std::fstream fs_io(up, std::ios::binary | std::ios::in | std::ios::out);
    if (!fs_io.is_open()) return PLYFS_ERR_IO_ERROR;
    fs_io.seekp(static_cast<std::streamoff>(offset), std::ios::beg);
    fs_io.write(static_cast<const char *>(buf), static_cast<std::streamsize>(size));
    if (!fs_io.good()) return PLYFS_ERR_IO_ERROR;
    if (bytes_written_out) *bytes_written_out = size;
    return PLYFS_OK;
#endif
}

plyfs_error_t plyfs_fskit_truncate(plyfs_fskit_volume_t *vol,
                                   uint64_t item_id,
                                   uint64_t new_size)
{
    if (vol == nullptr || vol->vfs == nullptr) return PLYFS_ERR_INVALID_ARGUMENT;
    if (!vol->writable) return PLYFS_ERR_ACCESS_DENIED;

    std::string path;
    {
        std::lock_guard<std::mutex> lock(vol->mu);
        if (!vol->resolve_path_locked(item_id, &path, nullptr)) {
            return PLYFS_ERR_NOT_FOUND;
        }
    }
    const plyfs_error_t cu = vol->copy_up_file(path);
    if (cu != PLYFS_OK) return cu;

    std::error_code ec;
    fs::resize_file(upper_fs_path(vol->upper_dir, path), new_size, ec);
    return ec ? PLYFS_ERR_IO_ERROR : PLYFS_OK;
}

plyfs_error_t plyfs_fskit_unlink(plyfs_fskit_volume_t *vol,
                                 uint64_t parent_id,
                                 const char *name_utf8)
{
    if (vol == nullptr || vol->vfs == nullptr || !is_valid_child_component(name_utf8)) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }
    if (!vol->writable) return PLYFS_ERR_ACCESS_DENIED;

    std::string parent_path;
    {
        std::lock_guard<std::mutex> lock(vol->mu);
        if (!vol->resolve_path_locked(parent_id, &parent_path, nullptr)) {
            return PLYFS_ERR_NOT_FOUND;
        }
    }
    const std::string child_path = join_child_path(parent_path, name_utf8);
    plyfs_vfs_stat_t st{};
    if (!vol->stat_merged(child_path, &st)) return PLYFS_ERR_NOT_FOUND;
    if (st.is_dir) return PLYFS_ERR_INVALID_ARGUMENT;

    std::error_code ec;
    const fs::path up = upper_fs_path(vol->upper_dir, child_path);
    if (fs::exists(up, ec)) {
        fs::remove(up, ec);
        if (ec) return PLYFS_ERR_IO_ERROR;
    }

    plyfs_vfs_stat_t lower_st{};
    if (!vol->lower_hidden_for(child_path) &&
        plyfs_vfs_stat(vol->vfs, child_path.c_str(), &lower_st) == PLYFS_OK) {
        if (!vol->ensure_parent_dirs_upper(child_path)) return PLYFS_ERR_IO_ERROR;
        const fs::path wh = whiteout_fs_path(vol->upper_dir, child_path);
        std::ofstream ofs(wh, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) return PLYFS_ERR_IO_ERROR;
    }
    return PLYFS_OK;
}

plyfs_error_t plyfs_fskit_rmdir(plyfs_fskit_volume_t *vol,
                                uint64_t parent_id,
                                const char *name_utf8)
{
    if (vol == nullptr || vol->vfs == nullptr || !is_valid_child_component(name_utf8)) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }
    if (!vol->writable) return PLYFS_ERR_ACCESS_DENIED;

    std::string parent_path;
    {
        std::lock_guard<std::mutex> lock(vol->mu);
        if (!vol->resolve_path_locked(parent_id, &parent_path, nullptr)) {
            return PLYFS_ERR_NOT_FOUND;
        }
    }
    const std::string child_path = join_child_path(parent_path, name_utf8);
    plyfs_vfs_stat_t st{};
    if (!vol->stat_merged(child_path, &st)) return PLYFS_ERR_NOT_FOUND;
    if (!st.is_dir) return PLYFS_ERR_INVALID_ARGUMENT;

    std::error_code ec;
    const fs::path up = upper_fs_path(vol->upper_dir, child_path);
    if (fs::exists(up, ec)) {
        fs::remove_all(up, ec);
        if (ec) return PLYFS_ERR_IO_ERROR;
    }

    plyfs_vfs_stat_t lower_st{};
    if (!vol->lower_hidden_for(child_path) &&
        plyfs_vfs_stat(vol->vfs, child_path.c_str(), &lower_st) == PLYFS_OK) {
        if (!vol->ensure_parent_dirs_upper(child_path)) return PLYFS_ERR_IO_ERROR;
        const fs::path wh = whiteout_fs_path(vol->upper_dir, child_path);
        std::ofstream ofs(wh, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) return PLYFS_ERR_IO_ERROR;
    }
    return PLYFS_OK;
}

plyfs_error_t plyfs_fskit_rename(plyfs_fskit_volume_t *vol,
                                 uint64_t src_parent_id,
                                 const char *src_name_utf8,
                                 uint64_t dst_parent_id,
                                 const char *dst_name_utf8)
{
    if (vol == nullptr || vol->vfs == nullptr ||
        !is_valid_child_component(src_name_utf8) ||
        !is_valid_child_component(dst_name_utf8)) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }
    if (!vol->writable) return PLYFS_ERR_ACCESS_DENIED;

    std::string src_parent, dst_parent;
    {
        std::lock_guard<std::mutex> lock(vol->mu);
        if (!vol->resolve_path_locked(src_parent_id, &src_parent, nullptr) ||
            !vol->resolve_path_locked(dst_parent_id, &dst_parent, nullptr)) {
            return PLYFS_ERR_NOT_FOUND;
        }
    }
    const std::string src_path = join_child_path(src_parent, src_name_utf8);
    const std::string dst_path = join_child_path(dst_parent, dst_name_utf8);
    if (src_path == dst_path) return PLYFS_OK;

    plyfs_vfs_stat_t src_st{};
    if (!vol->stat_merged(src_path, &src_st)) return PLYFS_ERR_NOT_FOUND;
    if (src_st.is_dir) return PLYFS_ERR_UNSUPPORTED;

    const plyfs_error_t cu = vol->copy_up_file(src_path);
    if (cu != PLYFS_OK) return cu;
    if (!vol->ensure_parent_dirs_upper(dst_path)) return PLYFS_ERR_IO_ERROR;

    std::error_code ec;
    const fs::path dst_wh = whiteout_fs_path(vol->upper_dir, dst_path);
    if (!dst_wh.empty()) fs::remove(dst_wh, ec);

    const fs::path up_src = upper_fs_path(vol->upper_dir, src_path);
    const fs::path up_dst = upper_fs_path(vol->upper_dir, dst_path);
    fs::rename(up_src, up_dst, ec);
    if (ec) return PLYFS_ERR_IO_ERROR;

    plyfs_vfs_stat_t lower_src_st{};
    if (!vol->lower_hidden_for(src_path) &&
        plyfs_vfs_stat(vol->vfs, src_path.c_str(), &lower_src_st) == PLYFS_OK) {
        if (!vol->ensure_parent_dirs_upper(src_path)) return PLYFS_ERR_IO_ERROR;
        const fs::path src_wh = whiteout_fs_path(vol->upper_dir, src_path);
        std::ofstream ofs(src_wh, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) return PLYFS_ERR_IO_ERROR;
    }

    {
        std::lock_guard<std::mutex> lock(vol->mu);
        vol->update_renamed_inodes_locked(src_path, dst_path, dst_parent_id);
    }
    return PLYFS_OK;
}

plyfs_error_t plyfs_fskit_reclaim(plyfs_fskit_volume_t *vol, uint64_t item_id)
{
    if (vol == nullptr) return PLYFS_ERR_INVALID_ARGUMENT;
    if (item_id == PLYFS_FSKIT_ROOT_ID) return PLYFS_OK;

    std::lock_guard<std::mutex> lock(vol->mu);
    auto it = vol->id_to_entry.find(item_id);
    if (it == vol->id_to_entry.end()) return PLYFS_OK;
    if (it->second.refcount > 1u) {
        --it->second.refcount;
        return PLYFS_OK;
    }
    vol->path_to_id.erase(it->second.path);
    vol->id_to_entry.erase(it);
    return PLYFS_OK;
}

size_t plyfs_fskit_active_inode_count(const plyfs_fskit_volume_t *vol)
{
    if (vol == nullptr) return 0u;
    std::lock_guard<std::mutex> lock(vol->mu);
    return vol->id_to_entry.size();
}
