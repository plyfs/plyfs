#include "frontends/fskit/plyfs_fskit_bridge.h"

#include <algorithm>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

struct plyfs_fskit_volume_t {
    struct InodeEntry {
        uint64_t id = 0;
        uint64_t parent_id = PLYFS_FSKIT_ROOT_ID;
        std::string path;
        uint32_t refcount = 0;
    };

    plyfs_vfs_t *vfs = nullptr;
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
};

namespace {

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
    for (const char *p = name; *p != '\0'; ++p) {
        if (*p == '/' || *p == '\\') return false;
    }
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
    if (source_utf8 == nullptr || source_utf8[0] == '\0' || out_vol == nullptr) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }
    *out_vol = nullptr;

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
    const plyfs_error_t rc = plyfs_vfs_stat(vol->vfs, path.c_str(), &st);
    if (rc != PLYFS_OK) return rc;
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
    const plyfs_error_t rc = plyfs_vfs_stat(vol->vfs, child_path.c_str(), &st);
    if (rc != PLYFS_OK) return rc;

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
    std::vector<CollectedEntry> entries;

    auto collect_cb = [](const plyfs_vfs_dir_entry_t *e, void *ud) -> int {
        if (e == nullptr || e->name == nullptr) return 0;
        if (std::strcmp(e->name, ".") == 0 || std::strcmp(e->name, "..") == 0) {
            return 0;
        }
        auto *vec = static_cast<std::vector<CollectedEntry> *>(ud);
        CollectedEntry ce;
        ce.name = e->name;
        ce.size = e->size;
        ce.mode = e->mode;
        ce.is_dir = e->is_dir;
        ce.atime_ns = e->atime_ns;
        ce.mtime_ns = e->mtime_ns;
        ce.ctime_ns = e->ctime_ns;
        vec->push_back(std::move(ce));
        return 0;
    };

    const plyfs_error_t rc = plyfs_vfs_readdir(vol->vfs, dir_path.c_str(), collect_cb, &entries);
    if (rc != PLYFS_OK) return rc;

    std::sort(entries.begin(), entries.end(),
              [](const CollectedEntry &a, const CollectedEntry &b) {
                  return a.name < b.name;
              });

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
    std::string path;
    {
        std::lock_guard<std::mutex> lock(vol->mu);
        if (!vol->resolve_path_locked(item_id, &path, nullptr)) {
            return PLYFS_ERR_NOT_FOUND;
        }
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
    return plyfs_vfs_readlink(vol->vfs, path.c_str(), buf, buf_size, len_out);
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
