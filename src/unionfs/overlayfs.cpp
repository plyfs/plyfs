/**
 * @file overlayfs.cpp
 *
 * OverlayFs 实现 — 核心 overlay 语义。
 *
 * 参考 fuse-overlayfs 的架构设计：
 *   - lookup 优先 upper，回退 lower
 *   - copy-up 触发于在 lower 文件上执行写操作时
 *   - whiteout 采用 .wh 文件标记（而非 .overlay.db）
 *   - readdir 合并两层，过滤 whiteout
 */

#include "overlayfs.h"
#include <algorithm>
#include <cstring>
#include <cwchar>
#include <set>
#include <sstream>
#include <vector>
#include <windows.h>

/* ================================================================ */
/*  Win32 文件属性常量（overlay 层不直接 include windows.h）         */
/* ================================================================ */

static constexpr uint32_t kAttrReadonly = 0x1;   // FILE_ATTRIBUTE_READONLY
static constexpr uint32_t kAttrNormal   = 0x80;  // FILE_ATTRIBUTE_NORMAL

/* ================================================================ */
/*  构造                                                             */
/* ================================================================ */

OverlayFs::OverlayFs(std::unique_ptr<Backend> upper,
                     std::vector<std::unique_ptr<Backend>> lowers)
    : upper_(std::move(upper)), lowers_(std::move(lowers))
{
}

OverlayFs::OverlayFs(std::unique_ptr<Backend> upper,
                     std::unique_ptr<Backend> lower)
    : upper_(std::move(upper))
{
    if (lower)
        lowers_.push_back(std::move(lower));
}

/* ================================================================ */
/*  lookup                                                           */
/* ================================================================ */

/* ------------------------------------------------------------------ */
/*  内部辅助 — 检查 upper 中是否存在 whiteout                          */
/* ------------------------------------------------------------------ */
static bool has_whiteout(Backend *upper, const std::wstring &path) {
    size_t slash = path.rfind(L'\\');
    std::wstring name = (slash != std::wstring::npos) ? path.substr(slash + 1) : path;
    std::wstring parent = (slash != std::wstring::npos) ? path.substr(0, slash) : L"";
    std::wstring wh_path = parent.empty() ? to_whiteout_name(name)
                                          : parent + L"\\" + to_whiteout_name(name);
    return upper->exists(wh_path);
}

/* ================================================================ */
/*  lookup                                                           */
/* ================================================================ */

/* ------------------------------------------------------------------ */
/*  内部辅助 — 从高到低查找第一个存在该路径的 lower                     */
/* ------------------------------------------------------------------ */
int OverlayFs::find_lower(const std::wstring &path) const {
    for (int i = (int)lowers_.size() - 1; i >= 0; i--) {
        FileStat st;
        if (lowers_[i]->stat(path, &st) == 0)
            return i;
    }
    return -1;
}

LookupResult OverlayFs::lookup(const std::wstring &path) {
    LookupResult result;

    // 提取文件名（用于 whiteout 判断）
    size_t slash = path.rfind(L'\\');
    std::wstring name = (slash != std::wstring::npos) ? path.substr(slash + 1) : path;

    // whiteout 标记与内部临时文件本身不可见
    if (is_whiteout_name(name) || is_internal_tmp_name(name)) {
        result.layer = Layer::NotFound;
        return result;
    }

    // 每个 lookup 只做一次 whiteout 检查（此前 exists 与 whiteout 检查
    // 分离导致每次 lookup 4-5 次 CreateFileW）
    bool wh = has_whiteout(upper_.get(), path);

    // 1. 检查 upper（stat 一次同时完成存在性 + 属性获取）
    FileStat st;
    if (upper_->stat(path, &st) == 0) {
        if (wh) {
            result.layer = Layer::Whiteouted;
            return result;
        }
        result.stat = st;
        result.layer = Layer::Upper;
        return result;
    }

    // 2. 从高到低检查 lower（即使文件不在 upper 中，whiteout 标记可能在 upper 中）
    int li = find_lower(path);
    if (li >= 0) {
        if (wh) {
            result.layer = Layer::Whiteouted;
            return result;
        }
        lowers_[li]->stat(path, &st);
        result.stat = st;
        result.layer = Layer::Lower;
        return result;
    }

    result.layer = Layer::NotFound;
    return result;
}

/* ================================================================ */
/*  open                                                             */
/* ================================================================ */

int OverlayFs::open(const std::wstring &path, bool for_write,
                    FileHandle *out, Layer *out_layer)
{
    return open_ex(path, for_write, out, out_layer, nullptr);
}

int OverlayFs::open_ex(const std::wstring &path, bool for_write,
                       FileHandle *out, Layer *out_layer, int *out_lower_index)
{
    if (out_lower_index) *out_lower_index = -1;   // 默认：不属于任何 lower
    LookupResult r = lookup(path);

    if (r.layer == Layer::Whiteouted)
        return ENOENT;

    // 文件在 upper 中 → 直接打开
    if (r.layer == Layer::Upper) {
        int rc = upper_->open(path, out, for_write);
        if (rc == 0 && out_layer) *out_layer = Layer::Upper;
        // 如果文件是 sparse COW（存在 cowmap），注册 handle
        if (rc == 0 && *out) {
            bool dummy;
            int qr = upper_->query_block(path, 0, &dummy);
            if (qr == 0) {
                const int li = find_lower(path);
                std::lock_guard<std::mutex> lk(sparse_mutex_);
                sparse_cow_handles_[*out] = {path, li >= 0 ? li : 0};
            }
        }
        return rc;
    }

    // 文件在 lower 中
    if (r.layer == Layer::Lower) {
        if (for_write) {
            // 需要写入 → 先 copy-up，再从 upper 打开（可写）
            int li = find_lower(path);
            int rc = copy_up(path);
            if (rc != 0) return rc;
            rc = upper_->open(path, out, true);
            if (rc == 0 && out_layer) *out_layer = Layer::Upper;

            // 如果文件是 sparse COW（存在 cowmap），注册 handle
            if (rc == 0 && *out) {
                bool dummy;
                // query_block 返回 0 表示 cowmap 存在（稀疏 COW 文件）
                int qr = upper_->query_block(path, 0, &dummy);
                if (qr == 0) {
                    std::lock_guard<std::mutex> lk(sparse_mutex_);
                    sparse_cow_handles_[*out] = {path, li >= 0 ? li : 0};
                }
            }

            return rc;
        } else {
            // 只读 → 直接打开最上层含该文件的 lower
            int li = find_lower(path);
            if (li < 0) return ENOENT;
            int rc = lowers_[li]->open(path, out, false);
            if (rc == 0) {
                if (out_layer) *out_layer = Layer::Lower;
                if (out_lower_index) *out_lower_index = li;   // SL-9：记下来源层
            }
            return rc;
        }
    }

    return ENOENT;
}

/* ================================================================ */
/*  create                                                           */
/* ================================================================ */

int OverlayFs::create(const std::wstring &path, uint32_t attributes,
                      FileHandle *out)
{
    // 如果 lower 中有同名文件但没有 whiteout，需要先创建 whiteout？不需要。
    // create 语义是新建，应该成功（覆盖 lower 视图中的同名文件）。
    // 但如果有 whiteout，我们清除它。
    size_t slash = path.rfind(L'\\');
    std::wstring name = (slash != std::wstring::npos) ? path.substr(slash + 1) : path;
    std::wstring parent = (slash != std::wstring::npos) ? path.substr(0, slash) : L"";
    std::wstring wh_path = parent.empty() ? to_whiteout_name(name)
                                          : parent + L"\\" + to_whiteout_name(name);

    // 清除可能存在的 whiteout（之前删过又重建）
    if (upper_->exists(wh_path))
        upper_->unlink(wh_path);

    // 确保父目录在 upper 中存在（可能需要逐层创建）
    // 实际实现时，我们可能在文件系统中需要用 ensure_parent 来创建目录结构
    // 但这是 union create 的一个简化：假设父目录已经在 upper 中
    // 有个问题：如果父目录只在 lower 中存在，create 会失败。
    // 一种做法：ensure_parent 会在 upper 中创建缺失的父目录。
    // 但目录的 create 是由 mkdir 处理的。这里假设 create 只在已存在的
    // 目录下操作，或者适配器层会处理 ensure_parent。
    // 为了健壮性，我们试着直接在 upper 中 create。
    int rc = upper_->create(path, attributes, out);
    if (rc != 0) {
        // 可能是父目录不存在，尝试 ensure_parent 后重试
        int prc = ensure_parent(path);
        if (prc != 0)
            return prc;
        rc = upper_->create(path, attributes, out);
    }
    return rc;
}

/* ================================================================ */
/*  stat_handle / read / write / close                               */
/* ================================================================ */

int OverlayFs::stat_handle(FileHandle fh, Layer layer, FileStat *out) {
    Backend *bk = (layer == Layer::Lower) ? lower_backend() : upper_.get();
    if (!bk) return ENOENT;

    // Backend 没有直接从 handle stat 的方法，需要 path
    // 但 WinFsp adapter 中我们会直接使用 Win32 API 绕过后端
    // 所以这个函数主要留作接口一致性
    (void)fh;
    (void)out;
    return 0;  // adapter 层自己实现
}

int OverlayFs::read(FileHandle fh, void *buf, size_t size, uint64_t offset,
                    size_t *bytes_read)
{
    // 检查是否为稀疏 COW handle
    bool is_sparse = false;
    SparseCowInfo info{};
    {
        std::lock_guard<std::mutex> lk(sparse_mutex_);
        auto it = sparse_cow_handles_.find(fh);
        if (it != sparse_cow_handles_.end()) {
            is_sparse = true;
            info = it->second;
        }
    }
    if (is_sparse) {
        // Block-level COW 读：逐块检查 cowmap
        Backend *lower = lowers_[info.lower_idx].get();
        if (!lower) return EIO;

        uint64_t end = offset + size;
        uint64_t cur_offset = offset;
        size_t total_read = 0;
        int rc = 0;

        while (cur_offset < end) {
            uint64_t block_idx = cur_offset / COW_BLOCK_SIZE;
            uint64_t block_start = block_idx * COW_BLOCK_SIZE;
            uint64_t block_end = block_start + COW_BLOCK_SIZE;
            uint64_t read_end = std::min(end, block_end);
            uint64_t read_size = read_end - cur_offset;
            size_t buf_offset = (size_t)(cur_offset - offset);

            // 检查 cowmap：该块是否已写入 upper
            bool written = false;
            int qr = upper_->query_block(info.lower_path, block_idx, &written);
            if (qr != 0) written = false;  // cowmap 不存在 → 从 lower 读

            if (written) {
                // 从 upper（稀疏文件）读取
                size_t rd = 0;
                rc = upper_->read(fh, (char*)buf + buf_offset, read_size,
                                  cur_offset, &rd);
                if (rc != 0) return rc;
                total_read += rd;
            } else {
                // 从 lower 读取
                // 需要打开 lower 文件的临时 handle
                FileHandle lh = nullptr;
                rc = lower->open(info.lower_path, &lh, false);
                if (rc != 0 || !lh) {
                    // 如果 lower 中没有该文件，这不应该发生
                    break;
                }
                size_t rd = 0;
                rc = lower->read(lh, (char*)buf + buf_offset, read_size,
                                 cur_offset, &rd);
                lower->close(lh);
                if (rc != 0) return rc;
                total_read += rd;
            }

            cur_offset = read_end;
        }

        *bytes_read = total_read;
        return 0;
    }

    // 非稀疏 COW handle：adapter 层自己处理（此 stub 不应被调用）
    (void)fh;
    (void)buf;
    (void)size;
    (void)offset;
    (void)bytes_read;
    return 0;
}

int OverlayFs::write(FileHandle fh, const void *buf, size_t size,
                     uint64_t offset, size_t *bytes_written)
{
    // 先写入 upper
    int rc = upper_->write(fh, buf, size, offset, bytes_written);
    if (rc != 0) return rc;

    // 如果是稀疏 COW handle，标记 cowmap 块
    bool is_sparse = false;
    SparseCowInfo info{};
    {
        std::lock_guard<std::mutex> lk(sparse_mutex_);
        auto it = sparse_cow_handles_.find(fh);
        if (it != sparse_cow_handles_.end()) {
            is_sparse = true;
            info = it->second;
        }
    }
    if (is_sparse && *bytes_written > 0) {
        uint64_t end = offset + *bytes_written;
        uint64_t cur = offset;

        // 计算受影响的块范围并逐个标记
        uint64_t first_block = cur / COW_BLOCK_SIZE;
        uint64_t last_block = (end - 1) / COW_BLOCK_SIZE;
        for (uint64_t bi = first_block; bi <= last_block; bi++) {
            upper_->mark_block(info.lower_path, bi);
        }
    }

    return 0;
}

Backend *OverlayFs::backend_of(Layer layer, int lower_index) const {
    if (layer == Layer::Upper) return upper_.get();
    if (layer != Layer::Lower) return nullptr;
    if (lower_index >= 0 && (size_t)lower_index < lowers_.size())
        return lowers_[(size_t)lower_index].get();
    // 兼容旧调用（只知 Layer::Lower）：回退最上层 lower
    return lowers_.empty() ? nullptr : lowers_.back().get();
}

int OverlayFs::close_at(FileHandle fh, Layer layer, int lower_index) {
    // 清理稀疏 COW 跟踪
    {
        std::lock_guard<std::mutex> lk(sparse_mutex_);
        sparse_cow_handles_.erase(fh);
    }

    Backend *bk = backend_of(layer, lower_index);
    if (!bk) return EIO;
    return bk->close(fh);
}

int OverlayFs::close(FileHandle fh, Layer layer) {
    return close_at(fh, layer, -1);
}

/* ================================================================ */
/*  mkdir                                                            */
/* ================================================================ */

int OverlayFs::mkdir(const std::wstring &path) {
    LookupResult r = lookup(path);
    if (r.layer == Layer::Upper || r.layer == Layer::Lower)
        return EEXIST;

    size_t slash = path.rfind(L'\\');
    std::wstring name = (slash != std::wstring::npos) ? path.substr(slash + 1) : path;
    std::wstring parent = (slash != std::wstring::npos) ? path.substr(0, slash) : L"";
    std::wstring wh_path = parent.empty() ? to_whiteout_name(name)
                                          : parent + L"\\" + to_whiteout_name(name);
    if (upper_->exists(wh_path))
        upper_->unlink(wh_path);

    int prc = ensure_parent(path);
    if (prc != 0) return prc;
    return upper_->mkdir(path);
}

/* ================================================================ */
/*  delete_path — 删除 overlay 中的路径                               */
/* ================================================================ */

int OverlayFs::delete_path(const std::wstring &path) {
    LookupResult r = lookup(path);

    if (r.layer == Layer::NotFound || r.layer == Layer::Whiteouted)
        return ENOENT;

    // 从文件名提取基础名，用于 whiteout
    size_t slash = path.rfind(L'\\');
    std::wstring name = (slash != std::wstring::npos) ? path.substr(slash + 1) : path;
    std::wstring parent = (slash != std::wstring::npos) ? path.substr(0, slash) : L"";

    // 如果文件在 upper 中 → 先删除 upper 中的文件
    if (r.layer == Layer::Upper) {
        if (r.stat.is_directory)
            upper_->rmdir(path);
        else
            upper_->unlink(path);
    }

    // 如果文件在 lower（或原本在 lower 中）→ 需要遮挡 lower 中的文件
    bool lower_exists = find_lower(path) >= 0;
    if (r.layer == Layer::Lower || lower_exists) {
        if (r.stat.is_directory) {
            // 目录遮挡：在 upper 中创建空目录，并添加 .opaque 标记
            // 使 readdir 完全忽略 lower 层中的同名目录
            if (!upper_->exists(path)) {
                int rc = ensure_parent(path);
                if (rc != 0) return rc;
                rc = upper_->mkdir(path);
                if (rc != 0) return rc;
            }
            // 添加 .opaque 标记
            std::wstring opaque_path = path.empty() ? opaque_marker_name()
                                                     : path + L"\\" + opaque_marker_name();
            if (!upper_->exists(opaque_path)) {
                FileHandle oh = nullptr;
                int rc = upper_->create(opaque_path, 0, &oh);
                if (rc == 0 && oh) upper_->close(oh);
            }
        } else {
            // 文件：创建 whiteout 标记（空文件）
            std::wstring wh_path = parent.empty() ? to_whiteout_name(name)
                                                  : parent + L"\\" + to_whiteout_name(name);
            int prc = ensure_parent(wh_path);
            if (prc != 0) return prc;
            if (!upper_->exists(wh_path)) {
                FileHandle wh_handle = nullptr;
                int rc = upper_->create(wh_path, 0, &wh_handle);
                if (rc == 0 && wh_handle)
                    upper_->close(wh_handle);
                else if (rc != 0 && rc != EEXIST && !upper_->exists(wh_path))
                    return rc;
            }
        }
    }

    return 0;
}

/* ================================================================ */
/*  rename                                                           */
/* ================================================================ */

int OverlayFs::rename(const std::wstring &from, const std::wstring &to) {
    LookupResult r = lookup(from);

    if (r.layer == Layer::NotFound || r.layer == Layer::Whiteouted)
        return ENOENT;

    if (r.layer == Layer::Lower) {
        // 文件在 lower 中 → 先 copy-up，再 rename
        int rc = copy_up(from);
        if (rc != 0) return rc;
    }

    int prc = ensure_parent(to);
    if (prc != 0) return prc;
    {
        size_t tslash = to.rfind(L'\\');
        std::wstring tname = (tslash != std::wstring::npos) ? to.substr(tslash + 1) : to;
        std::wstring tparent = (tslash != std::wstring::npos) ? to.substr(0, tslash) : L"";
        std::wstring to_wh = tparent.empty() ? to_whiteout_name(tname)
                                             : tparent + L"\\" + to_whiteout_name(tname);
        if (upper_->exists(to_wh))
            upper_->unlink(to_wh);
    }

    // 现在文件一定在 upper 中，执行 rename
    int rc = upper_->rename(from, to);
    if (rc != 0) return rc;

    // 如果原文件在 lower 中存在，在 from 位置留下 whiteout
    if (find_lower(from) >= 0) {
        size_t slash = from.rfind(L'\\');
        std::wstring name = (slash != std::wstring::npos) ? from.substr(slash + 1) : from;
        std::wstring parent = (slash != std::wstring::npos) ? from.substr(0, slash) : L"";
        std::wstring wh = parent.empty() ? to_whiteout_name(name)
                                         : parent + L"\\" + to_whiteout_name(name);
        int wprc = ensure_parent(wh);
        if (wprc != 0) return wprc;
        FileHandle wh_handle = nullptr;
        int wrc = upper_->create(wh, 0, &wh_handle);
        if (wrc == 0 && wh_handle)
            upper_->close(wh_handle);
        else if (wrc != 0 && wrc != EEXIST && !upper_->exists(wh))
            return wrc;
    }

    return 0;
}

/* ================================================================ */
/*  readdir — Union 视图                                             */
/* ================================================================ */

int OverlayFs::readdir(const std::wstring &path, std::vector<DirEntry> *out) {
    // 收集 upper 中的条目
    std::vector<DirEntry> upper_entries;
    bool upper_has_dir = false;
    if (upper_->exists(path) || path.empty()) {
        // 路径在 upper 中必须是目录
        FileStat st;
        if (!path.empty() && 0 == upper_->stat(path, &st) && st.is_directory) {
            upper_has_dir = true;
            upper_->readdir(path, &upper_entries);
        } else if (path.empty()) {
            // 根目录始终存在
            upper_has_dir = true;
            upper_->readdir(path, &upper_entries);
        }
    } else {
        upper_->readdir(path, &upper_entries);
    }

    // 检查 opaque 标记：如果 upper 目录中存在 .opaque 文件，
    // 则完全忽略 lower 层（类似 Docker overlayfs 的 opaque xattr）
    bool opaque = upper_has_dir && is_opaque_dir(upper_.get(), path);

    // 构建 whiteout 集合
    std::set<std::wstring> whiteouts;
    std::set<std::wstring> upper_names;
    for (const auto &e : upper_entries) {
        if (is_internal_tmp_name(e.name))
            continue;
        upper_names.insert(e.name);
        if (is_whiteout_name(e.name)) {
            whiteouts.insert(from_whiteout_name(e.name));
        }
    }

    // 合并：先加入所有 upper 的非 whiteout 条目（同时过滤 .opaque 标记与内部临时文件）
    for (const auto &e : upper_entries) {
        if (!is_whiteout_name(e.name) && e.name != opaque_marker_name() && !is_internal_tmp_name(e.name))
            out->push_back(e);
    }

    // 如果目录是 opaque，跳过所有 lower 层
    if (!opaque) {
        // 收集所有 lower 的条目（从高到低，高层优先）
        std::vector<DirEntry> lower_entries;
        for (int i = (int)lowers_.size() - 1; i >= 0; i--) {
            FileStat st;
            if (path.empty() ||
                (0 == lowers_[i]->stat(path, &st) && st.is_directory)) {
                std::vector<DirEntry> layer_entries;
                lowers_[i]->readdir(path, &layer_entries);
                lower_entries.insert(lower_entries.end(),
                                     layer_entries.begin(), layer_entries.end());
            }
        }

        // 再加入 lower 中未被 upper 覆盖、未被 whiteout、且未在更高层 lower 出现
        // 的条目（多 lower 层叠：高层 lower 优先于低层）
        std::set<std::wstring> seen;
        for (const auto &e : lower_entries) {
            if (e.name == L"." || e.name == L"..")
                continue;
            if (seen.find(e.name) != seen.end())
                continue;   // 更高层 lower 已有同名条目
            seen.insert(e.name);
            if (upper_names.find(e.name) == upper_names.end() &&
                whiteouts.find(e.name) == whiteouts.end())
            {
                out->push_back(e);
            }
        }
    }

    return 0;
}

int OverlayFs::read_visible(const std::wstring &path, void *buf, size_t size,
                            uint64_t offset, size_t *bytes_read) {
    if (!bytes_read || (size != 0 && !buf))
        return EINVAL;
    *bytes_read = 0;

    LookupResult result = lookup(path);
    Backend *backend = nullptr;
    if (result.layer == Layer::Upper) {
        backend = upper_.get();
    } else if (result.layer == Layer::Lower) {
        int lower_index = find_lower(path);
        if (lower_index < 0)
            return ENOENT;
        backend = lowers_[(size_t)lower_index].get();
    } else {
        return ENOENT;
    }
    if (result.stat.is_directory)
        return EISDIR;

    FileHandle handle = nullptr;
    int rc = backend->open(path, &handle, false);
    if (rc != 0)
        return rc;
    rc = backend->read(handle, buf, size, offset, bytes_read);
    int close_rc = backend->close(handle);
    return rc != 0 ? rc : close_rc;
}

/* ================================================================ */
/*  Snapshot / Rollback                                              */
/* ================================================================ */

int OverlayFs::snapshot_all(const std::wstring &snapshot_name) {
    // 扫描 upper 中所有带 cowmap 的文件
    std::vector<DirEntry> all_entries;
    int rc = scan_cowmap_files(L"", &all_entries);
    if (rc != 0) return rc;

    size_t count = 0;
    for (auto &e : all_entries) {
        // e.name 形如 "snap.dat.cowmap"，去掉后缀得到原始路径
        std::wstring path = e.name;
        if (path.size() > 7 && path.substr(path.size() - 7) == L".cowmap")
            path = path.substr(0, path.size() - 7);
        else
            continue;
        rc = upper_->snapshot(path, snapshot_name);
        if (rc == 0) count++;
        // ENOENT 表示文件无 cowmap，跳过（非错误）
    }
    return 0;
}

int OverlayFs::rollback_all(const std::wstring &snapshot_name) {
    // 遍历快照目录中的 cowmap 文件
    std::wstring sd = upper_->base_path() + L"\\.snapshots\\" + snapshot_name;
    std::vector<DirEntry> snap_entries;
    int rc = scan_snap_dir(sd, L"", &snap_entries);
    if (rc != 0) return rc;

    for (auto &e : snap_entries) {
        // 去掉 .cowmap 后缀得到原始路径
        std::wstring path = e.name;
        if (path.size() > 7 && path.substr(path.size() - 7) == L".cowmap")
            path = path.substr(0, path.size() - 7);
        else
            continue;
        rc = upper_->rollback(path, snapshot_name);
        if (rc != 0) return rc;
    }
    return 0;
}

std::vector<std::wstring> OverlayFs::list_snapshots() {
    std::vector<std::wstring> result;
    std::wstring snap_root = upper_->base_path() + L"\\.snapshots";
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((snap_root + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE)
        return result;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            result.push_back(fd.cFileName);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return result;
}

/* ================================================================ */
/*  内部辅助                                                         */
/* ================================================================ */

static size_t cow_lock_index(const std::wstring &path) {
    uint64_t h = 14695981039346656037ULL;
    for (wchar_t ch : path) {
        if (ch == L'/') ch = L'\\';
        else if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch - L'A' + L'a');
        h ^= static_cast<uint64_t>(ch);
        h *= 1099511628211ULL;
    }
    return static_cast<size_t>(h & 63ULL);
}

int OverlayFs::copy_up(const std::wstring &path) {
    std::lock_guard<std::mutex> lk(cow_locks_[cow_lock_index(path)]);

    if (upper_->exists(path) && !has_whiteout(upper_.get(), path))
        return 0;

    // 从最上层含有该路径的 lower 拷贝
    int li = find_lower(path);
    if (li < 0)
        return ENOENT;
    Backend *lower = lowers_[li].get();

    // 确保父目录在 upper 中
    int rc = ensure_parent(path);
    if (rc != 0) return rc;

    // 获取文件信息
    FileStat st;
    rc = lower->stat(path, &st);
    if (rc != 0) return rc;

    if (st.is_directory) {
        // 目录：在 upper 中创建
        int mrc = upper_->mkdir(path);
        if (mrc != 0) {
            FileStat ust{};
            if (upper_->stat(path, &ust) == 0 && ust.is_directory)
                return 0;
        }
        return mrc;
    }

    // 不继承 lower 的只读属性
    uint32_t attrs = st.attributes & ~kAttrReadonly;
    if (attrs == 0) attrs = kAttrNormal;

    // 大文件（>4MB）使用 sparse COW，避免全量拷贝
    if (st.file_size > SPARSE_COW_THRESHOLD) {
        FileHandle sparse_handle = nullptr;
        rc = upper_->create_sparse(path, st.file_size, attrs, &sparse_handle);
        if (rc == 0 && sparse_handle) {
            // 创建成功，关闭 handle（open 时会重新打开并注册 sparse COW）
            upper_->close(sparse_handle);
            return 0;
        }
        // create_sparse 失败 → 回退到全量拷贝
    }

    // 小文件（≤4MB）或 sparse 创建失败：写入线程唯一临时文件并原子 rename 发布
    FileHandle lower_handle = nullptr;
    rc = lower->open(path, &lower_handle);
    if (rc != 0) return rc;

    std::wstring tmp_path = path + L".cowtmp." +
        std::to_wstring(GetCurrentThreadId()) + L"." +
        std::to_wstring(++tmp_seq_);

    FileHandle upper_handle = nullptr;
    rc = upper_->create(tmp_path, attrs, &upper_handle);
    if (rc != 0) {
        lower->close(lower_handle);
        return rc;
    }

    // 拷贝数据：64KB 缓冲区
    char buf[65536];
    uint64_t offset = 0;
    for (;;) {
        size_t bytes_read = 0;
        rc = lower->read(lower_handle, buf, sizeof(buf), offset, &bytes_read);
        if (rc != 0) break;
        if (bytes_read == 0) break;  // EOF

        size_t bytes_written = 0;
        rc = upper_->write(upper_handle, buf, bytes_read, offset, &bytes_written);
        if (rc != 0) break;
        if (bytes_written != bytes_read) {
            rc = EIO;
            break;
        }

        offset += bytes_written;
    }

    lower->close(lower_handle);
    int close_rc = upper_->close(upper_handle);
    if (rc != 0 || close_rc != 0) {
        upper_->unlink(tmp_path);
        return rc != 0 ? rc : close_rc;
    }

    int rrc = upper_->rename(tmp_path, path);
    if (rrc != 0) {
        upper_->unlink(tmp_path);
        return rrc;
    }

    return 0;
}

int OverlayFs::ensure_parent(const std::wstring &path) {
    // 找到父目录路径
    size_t slash = path.rfind(L'\\');
    if (slash == std::wstring::npos)
        return 0;  // 根目录级别的文件，父目录就是根，肯定存在

    std::wstring parent = path.substr(0, slash);

    // 如果 upper 中已有父目录，不需要创建
    if (upper_->exists(parent)) {
        FileStat st;
        if (upper_->stat(parent, &st) == 0 && st.is_directory)
            return 0;
    }

    // 递归创建
    int rc = ensure_parent(parent);
    if (rc != 0) return rc;

    int mrc = upper_->mkdir(parent);
    if (mrc != 0) {
        FileStat st;
        if (upper_->stat(parent, &st) == 0 && st.is_directory)
            return 0;
    }
    return mrc;
}

// 递归扫描 upper 中所有带 cowmap 后缀的文件
int OverlayFs::scan_cowmap_files(const std::wstring &dir,
                                  std::vector<DirEntry> *out) {
    std::vector<DirEntry> entries;
    int rc = upper_->readdir(dir, &entries);
    if (rc != 0) return rc;

    for (auto &e : entries) {
        if (e.attributes & FILE_ATTRIBUTE_DIRECTORY) {
            std::wstring sub = dir.empty() ? e.name : dir + L"\\" + e.name;
            rc = scan_cowmap_files(sub, out);
            if (rc != 0) return rc;
        } else if (e.name.size() > 7 &&
                   e.name.substr(e.name.size() - 7) == L".cowmap") {
            // 相对路径
            DirEntry de;
            de.name = dir.empty() ? e.name : dir + L"\\" + e.name;
            out->push_back(de);
        }
    }
    return 0;
}

// 递归扫描快照目录中的文件
int OverlayFs::scan_snap_dir(const std::wstring &snap_root,
                              const std::wstring &rel,
                              std::vector<DirEntry> *out) {
    std::wstring search = snap_root;
    if (!rel.empty()) search += L"\\" + rel;
    search += L"\\*";

    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(search.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE)
        return 0;  // 空目录

    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        std::wstring name = fd.cFileName;
        std::wstring full_rel = rel.empty() ? name : rel + L"\\" + name;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            scan_snap_dir(snap_root, full_rel, out);
        } else {
            DirEntry de;
            de.name = full_rel;
            out->push_back(de);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return 0;
}
