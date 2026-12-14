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
#include <limits>
#include <set>
#include <sstream>
#include <vector>
#include <windows.h>

/* ================================================================ */
/*  Win32 文件属性常量（overlay 层不直接 include windows.h）         */
/* ================================================================ */

static constexpr uint32_t kAttrReadonly = 0x1;   // FILE_ATTRIBUTE_READONLY
static constexpr uint32_t kAttrNormal   = 0x80;  // FILE_ATTRIBUTE_NORMAL

static inline uint32_t sanitize_writable_lower_attrs(uint32_t attrs) noexcept {
    attrs &= ~kAttrReadonly;
    if (attrs == 0) attrs = kAttrNormal;
    return attrs;
}

static size_t cow_lock_index(const std::wstring &path);

/* ================================================================ */
/*  构造                                                             */
/* ================================================================ */

OverlayFs::OverlayFs(std::unique_ptr<Backend> upper,
                     std::vector<std::unique_ptr<Backend>> lowers)
    : upper_(std::move(upper)),
      lowers_(std::move(lowers)),
      empty_ro_upper_(upper_ && upper_->is_readonly() && !upper_->exists(L""))
{
}

OverlayFs::OverlayFs(std::unique_ptr<Backend> upper,
                     std::unique_ptr<Backend> lower)
    : upper_(std::move(upper)),
      empty_ro_upper_(upper_ && upper_->is_readonly() && !upper_->exists(L""))
{
    if (lower)
        lowers_.push_back(std::move(lower));
}

namespace {

std::wstring normalize_rel_lower(const std::wstring &raw) {
    std::wstring s = raw;
    for (wchar_t &c : s) {
        if (c == L'/') c = L'\\';
        else if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    }
    while (!s.empty() && s.front() == L'\\') s.erase(s.begin());
    while (!s.empty() && s.back() == L'\\') s.pop_back();
    return s;
}

} // namespace

void OverlayFs::add_protected_path(const std::wstring &rel_path) {
    std::wstring norm = normalize_rel_lower(rel_path);
    if (norm.empty()) return;
    if (std::find(protected_paths_lower_.begin(), protected_paths_lower_.end(), norm) ==
        protected_paths_lower_.end()) {
        protected_paths_lower_.push_back(std::move(norm));
    }
}

bool OverlayFs::is_protected_path(const std::wstring &rel_path) const {
    if (protected_paths_lower_.empty()) return false;
    const std::wstring norm = normalize_rel_lower(rel_path);
    if (norm.empty()) return false;
    for (const auto &p : protected_paths_lower_) {
        if (norm == p) return true;
        if (norm.size() > p.size() &&
            norm.compare(0, p.size(), p) == 0 &&
            norm[p.size()] == L'\\') {
            return true;
        }
    }
    return false;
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
int OverlayFs::find_lower(const std::wstring &path, FileStat *out_stat) const {
    for (int i = (int)lowers_.size() - 1; i >= 0; i--) {
        FileStat st{};
        if (lowers_[i]->stat(path, &st) == 0) {
            if (out_stat) *out_stat = st;
            return i;
        }
    }
    return -1;
}

bool OverlayFs::is_lower_blocked_by_ancestor(const std::wstring &path) const {
    if (empty_ro_upper_) {
        return false;
    }
    if (!path.empty() && is_opaque_dir(upper_.get(), L"")) {
        return true;
    }
    size_t pos = 0;
    while ((pos = path.find(L'\\', pos)) != std::wstring::npos) {
        std::wstring anc = path.substr(0, pos);
        if (!anc.empty()) {
            if (has_whiteout(upper_.get(), anc)) {
                return true;
            }
            // .wh 是同级文件，必须先查；缺失的 upper 目录下不会再有
            // .opaque 或更深的遮挡。只在本次查找内短路，不缓存负结果。
            FileStat ust{};
            const int rc = upper_->stat(anc, &ust);
            if (rc == ENOENT) return false;
            if ((rc == 0 && !ust.is_directory) || is_opaque_dir(upper_.get(), anc)) {
                return true;
            }
        }
        ++pos;
    }
    return false;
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

    // 纯只读空 upper（如 NullReadOnlyUpperBackend）快路径：跳过全部 upper/whiteout/祖先检查，仅一次 lower stat
    if (empty_ro_upper_) {
        FileStat st{};
        const int li = find_lower(path, &st);
        if (li >= 0) {
            result.stat = st;
            result.layer = Layer::Lower;
            result.lower_index = li;
        }
        return result;
    }

    // 1. 检查 upper（stat 一次同时完成存在性 + 属性获取）
    FileStat st{};
    if (upper_->stat(path, &st) == 0) {
        if (has_whiteout(upper_.get(), path)) {
            result.layer = Layer::Whiteouted;
            return result;
        }
        result.stat = st;
        result.layer = Layer::Upper;
        return result;
    }

    // 2. 从高到低检查 lower（复用 find_lower 取回的 FileStat，避免二次 stat）。
    //    若所有 lower 均不存在该路径，无需再检查 .wh 或逐级祖先的 .wh/.opaque 遮挡。
    const int li = find_lower(path, &st);
    if (li < 0) {
        result.layer = Layer::NotFound;
        return result;
    }

    if (has_whiteout(upper_.get(), path)) {
        result.layer = Layer::Whiteouted;
        return result;
    }

    // 若祖先目录已被 upper 的 opaque/whiteout/非目录文件遮挡，不再穿透到 lower
    if (is_lower_blocked_by_ancestor(path)) {
        result.layer = Layer::NotFound;
        return result;
    }

    // 可写 COW 视图下剥离只读 lower 镜像（ISO/WIM/ZIP 等）的 FILE_ATTRIBUTE_READONLY，
    // 避免 Windows 内核在触发 copy-up / whiteout 前直接拒绝写与删除（受保护路径除外）。
    if (upper_ && !upper_->is_readonly() && !is_protected_path(path)) {
        st.attributes = sanitize_writable_lower_attrs(st.attributes);
    }
    result.stat = st;
    result.layer = Layer::Lower;
    result.lower_index = li;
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
    if (for_write && is_protected_path(path))
        return EROFS;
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
                auto res = sparse_cow_handles_.insert_or_assign(*out, SparseCowInfo{path, li});
                if (res.second) {
                    sparse_handle_count_.fetch_add(1, std::memory_order_release);
                }
            }
        }
        return rc;
    }

    // 文件在 lower 中
    if (r.layer == Layer::Lower) {
        const int li = (r.lower_index >= 0) ? r.lower_index : find_lower(path);
        if (for_write) {
            // 需要写入 → 先 copy-up，再从 upper 打开（可写）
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
                    auto res = sparse_cow_handles_.insert_or_assign(*out, SparseCowInfo{path, li});
                    if (res.second) {
                        sparse_handle_count_.fetch_add(1, std::memory_order_release);
                    }
                }
            }

            return rc;
        } else {
            // 只读 → 直接打开最上层含该文件的 lower（复用 lookup 返回的 lower_index）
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
    if (is_protected_path(path))
        return EROFS;
    // 如果 lower 中有同名文件但没有 whiteout，需要先创建 whiteout？不需要。
    // create 语义是新建，应该成功（覆盖 lower 视图中的同名文件）。
    // 但如果有 whiteout，我们清除它。
    size_t slash = path.rfind(L'\\');
    std::wstring name = (slash != std::wstring::npos) ? path.substr(slash + 1) : path;
    std::wstring parent = (slash != std::wstring::npos) ? path.substr(0, slash) : L"";
    std::wstring wh_path = parent.empty() ? to_whiteout_name(name)
                                          : parent + L"\\" + to_whiteout_name(name);

    // 清除可能存在的 whiteout（之前删过又重建）以及遗留 .cowmap
    if (upper_->exists(wh_path))
        upper_->unlink(wh_path);
    const std::wstring stale_cm = path + L".cowmap";
    if (upper_->exists(stale_cm))
        upper_->unlink(stale_cm);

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
    if (bytes_read) *bytes_read = 0;
    if (size > 0 && !buf) return EINVAL;

    // 检查是否为稀疏 COW handle（无活跃稀疏句柄时零锁快路径）
    bool is_sparse = false;
    SparseCowInfo info{};
    if (sparse_handle_count_.load(std::memory_order_acquire) != 0) {
        std::lock_guard<std::mutex> lk(sparse_mutex_);
        auto it = sparse_cow_handles_.find(fh);
        if (it != sparse_cow_handles_.end()) {
            is_sparse = true;
            info = it->second;
        }
    }
    if (is_sparse) {
        if (size == 0) return 0;
        if (size > std::numeric_limits<uint64_t>::max() - offset)
            return EINVAL;

        // Block-level COW 读：逐块检查 cowmap
        if (info.lower_idx < 0 || static_cast<size_t>(info.lower_idx) >= lowers_.size())
            return EIO;
        Backend *lower = lowers_[static_cast<size_t>(info.lower_idx)].get();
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

            size_t rd = 0;
            if (written) {
                // 从 upper（稀疏文件）读取
                rc = upper_->read(fh, (char*)buf + buf_offset, read_size,
                                  cur_offset, &rd);
                if (rc != 0) return rc;
            } else {
                // 从 lower 读取
                FileHandle lh = nullptr;
                rc = lower->open(info.lower_path, &lh, false);
                if (rc != 0 || !lh) {
                    return rc != 0 ? rc : EIO;
                }
                rc = lower->read(lh, (char*)buf + buf_offset, read_size,
                                 cur_offset, &rd);
                lower->close(lh);
                if (rc != 0) return rc;
            }

            total_read += rd;
            if (rd < read_size) {
                break;  // 到达 EOF
            }
            cur_offset = read_end;
        }

        if (bytes_read) *bytes_read = total_read;
        return 0;
    }

    // 非稀疏 COW handle：adapter 层应直接走 backend_of()，此处不返回伪成功
    return ENOTSUP;
}

int OverlayFs::write(FileHandle fh, const void *buf, size_t size,
                     uint64_t offset, size_t *bytes_written)
{
    size_t local_written = 0;
    size_t *out_written = bytes_written ? bytes_written : &local_written;
    *out_written = 0;

    // 检查是否为稀疏 COW handle（无活跃稀疏句柄时零锁快路径）
    bool is_sparse = false;
    SparseCowInfo info{};
    if (sparse_handle_count_.load(std::memory_order_acquire) != 0) {
        std::lock_guard<std::mutex> lk(sparse_mutex_);
        auto it = sparse_cow_handles_.find(fh);
        if (it != sparse_cow_handles_.end()) {
            is_sparse = true;
            info = it->second;
        }
    }

    if (!is_sparse) {
        return upper_->write(fh, buf, size, offset, out_written);
    }

    if (size == 0) {
        return upper_->write(fh, buf, size, offset, out_written);
    }
    if (size > std::numeric_limits<uint64_t>::max() - offset) {
        return EINVAL;
    }

    std::lock_guard<std::mutex> blk_lk(cow_locks_[cow_lock_index(info.lower_path)]);

    const uint64_t req_end = offset + size;
    const uint64_t req_first_block = offset / COW_BLOCK_SIZE;
    const uint64_t req_last_block = (req_end - 1) / COW_BLOCK_SIZE;

    // 部分块写入前先从 lower 回填该 64 KiB 块未覆盖的字节，避免标记整块为脏后出现伪零洞
    auto hydrate_partial_block = [&](uint64_t bi) -> int {
        const uint64_t block_start = bi * COW_BLOCK_SIZE;
        const uint64_t block_end = block_start + COW_BLOCK_SIZE;
        if (offset <= block_start && req_end >= block_end) {
            return 0;
        }
        bool written = false;
        int qr = upper_->query_block(info.lower_path, bi, &written);
        if (qr != 0 || written) {
            return 0;
        }
        if (info.lower_idx < 0 || static_cast<size_t>(info.lower_idx) >= lowers_.size()) {
            return EIO;
        }
        Backend *lower = lowers_[static_cast<size_t>(info.lower_idx)].get();
        if (!lower) return EIO;

        FileHandle lh = nullptr;
        int lrc = lower->open(info.lower_path, &lh, false);
        if (lrc != 0 || !lh) {
            return lrc != 0 ? lrc : EIO;
        }
        std::vector<char> block_buf(COW_BLOCK_SIZE);
        size_t rd = 0;
        lrc = lower->read(lh, block_buf.data(), COW_BLOCK_SIZE, block_start, &rd);
        lower->close(lh);
        if (lrc != 0) return lrc;

        if (rd > 0) {
            size_t bw = 0;
            int wrc = upper_->write(fh, block_buf.data(), rd, block_start, &bw);
            if (wrc != 0) return wrc;
            if (bw != rd) return EIO;
        }
        return 0;
    };

    int hrc = hydrate_partial_block(req_first_block);
    if (hrc != 0) return hrc;
    if (req_last_block != req_first_block) {
        hrc = hydrate_partial_block(req_last_block);
        if (hrc != 0) return hrc;
    }

    // 写入 upper
    int rc = upper_->write(fh, buf, size, offset, out_written);
    if (rc != 0) return rc;

    if (*out_written > 0) {
        if (*out_written > std::numeric_limits<uint64_t>::max() - offset)
            return EINVAL;
        uint64_t end = offset + *out_written;
        uint64_t cur = offset;

        // 计算受影响的块范围并逐个标记
        uint64_t first_block = cur / COW_BLOCK_SIZE;
        uint64_t last_block = (end - 1) / COW_BLOCK_SIZE;
        for (uint64_t bi = first_block; bi <= last_block; bi++) {
            int mrc = upper_->mark_block(info.lower_path, bi);
            if (mrc != 0) return mrc;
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
    // 清理稀疏 COW 跟踪（无活跃稀疏句柄时跳过加锁）
    if (sparse_handle_count_.load(std::memory_order_acquire) != 0) {
        std::lock_guard<std::mutex> lk(sparse_mutex_);
        if (sparse_cow_handles_.erase(fh) > 0) {
            sparse_handle_count_.fetch_sub(1, std::memory_order_release);
        }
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
    if (is_protected_path(path))
        return EROFS;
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
    int mrc = upper_->mkdir(path);
    if (mrc != 0) return mrc;

    // 若同路径（未被祖先遮挡）在 lower 中存在目录，写入 .opaque 防止旧 lower 子项复活
    if (!is_lower_blocked_by_ancestor(path) && find_lower(path) >= 0) {
        std::wstring opaque_path = path.empty() ? opaque_marker_name()
                                                : path + L"\\" + opaque_marker_name();
        if (!upper_->exists(opaque_path)) {
            FileHandle oh = nullptr;
            int orc = upper_->create(opaque_path, 0, &oh);
            if (orc == 0 && oh) upper_->close(oh);
            else if (orc != 0 && orc != EEXIST && !upper_->exists(opaque_path))
                return orc;
        }
    }
    return 0;
}

/* ================================================================ */
/*  delete_path — 删除 overlay 中的路径                               */
/* ================================================================ */

int OverlayFs::delete_path(const std::wstring &path) {
    if (is_protected_path(path))
        return EROFS;
    LookupResult r = lookup(path);

    if (r.layer == Layer::NotFound || r.layer == Layer::Whiteouted)
        return ENOENT;

    // 从文件名提取基础名，用于 whiteout
    size_t slash = path.rfind(L'\\');
    std::wstring name = (slash != std::wstring::npos) ? path.substr(slash + 1) : path;
    std::wstring parent = (slash != std::wstring::npos) ? path.substr(0, slash) : L"";

    // 如果文件在 upper 中 → 先删除 upper 中的文件/目录并检查错误码
    if (r.layer == Layer::Upper) {
        if (r.stat.is_directory) {
            // 若 overlay 视图仍可见子项则不可删；否则先清理 upper 中的 .wh / .opaque / .cowtmp 内部标记
            std::vector<DirEntry> visible;
            if (readdir(path, &visible) == 0 && !visible.empty())
                return ENOTEMPTY;
            std::vector<DirEntry> raw;
            if (upper_->readdir(path, &raw) == 0) {
                for (const auto &e : raw) {
                    if (e.name == L"." || e.name == L"..") continue;
                    if ((e.attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
                        (is_whiteout_name(e.name) ||
                         e.name == opaque_marker_name() ||
                         is_internal_tmp_name(e.name))) {
                        upper_->unlink(path.empty() ? e.name : path + L"\\" + e.name);
                    }
                }
            }
        }
        int del_rc = r.stat.is_directory ? upper_->rmdir(path) : upper_->unlink(path);
        if (del_rc != 0)
            return del_rc;
        if (!r.stat.is_directory) {
            const std::wstring cm = path + L".cowmap";
            if (upper_->exists(cm))
                upper_->unlink(cm);
        }
    }

    // 如果路径在 lower 中存在（无论文件还是目录）→ 创建 .wh 遮挡标记，使目录真正在视图中消失
    int li = is_lower_blocked_by_ancestor(path) ? -1 : find_lower(path);
    if (r.layer == Layer::Lower || li >= 0) {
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

    return 0;
}

/* ================================================================ */
/*  rename                                                           */
/* ================================================================ */

int OverlayFs::materialize_sparse_cow(const std::wstring &path) {
    const std::wstring cm = path + L".cowmap";
    if (!upper_->exists(cm))
        return 0;

    FileStat st{};
    int rc = upper_->stat(path, &st);
    if (rc != 0) return rc;

    FileHandle fh = nullptr;
    Layer layer = Layer::NotFound;
    int li = -1;
    rc = open_ex(path, false, &fh, &layer, &li);
    if (rc != 0) return rc;

    uint32_t attrs = st.attributes & ~kAttrReadonly;
    if (attrs == 0) attrs = kAttrNormal;

    std::wstring tmp_path = path + L".cowtmp." +
        std::to_wstring(GetCurrentThreadId()) + L"." +
        std::to_wstring(++tmp_seq_);

    FileHandle th = nullptr;
    rc = upper_->create(tmp_path, attrs, &th);
    if (rc != 0) {
        close_at(fh, layer, li);
        return rc;
    }

    std::vector<char> buf(65536);
    uint64_t offset = 0;
    while (offset < st.file_size) {
        const size_t want = static_cast<size_t>(
            std::min<uint64_t>(st.file_size - offset, buf.size()));
        size_t got = 0;
        rc = read(fh, buf.data(), want, offset, &got);
        if (rc != 0) break;
        if (got == 0) break;
        size_t wr = 0;
        rc = upper_->write(th, buf.data(), got, offset, &wr);
        if (rc != 0) break;
        if (wr != got) {
            rc = EIO;
            break;
        }
        offset += wr;
    }

    close_at(fh, layer, li);
    int close_rc = upper_->close(th);
    if (rc != 0 || close_rc != 0) {
        upper_->unlink(tmp_path);
        return rc != 0 ? rc : close_rc;
    }

    int rrc = upper_->rename(tmp_path, path);
    if (rrc != 0) {
        upper_->unlink(tmp_path);
        return rrc;
    }
    upper_->unlink(cm);
    return 0;
}

int OverlayFs::copy_up_dir_tree(const std::wstring &dir) {
    int rc = copy_up(dir);
    if (rc != 0) return rc;

    std::vector<DirEntry> entries;
    rc = readdir(dir, &entries);
    if (rc != 0) return rc;

    for (const auto &e : entries) {
        if (e.name == L"." || e.name == L"..") continue;
        std::wstring child = dir.empty() ? e.name : dir + L"\\" + e.name;
        if ((e.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            rc = copy_up_dir_tree(child);
            if (rc != 0) return rc;
        } else {
            LookupResult lr = lookup(child);
            if (lr.layer == Layer::Lower) {
                rc = copy_up(child);
                if (rc != 0) return rc;
            }
            if (upper_->exists(child + L".cowmap")) {
                rc = materialize_sparse_cow(child);
                if (rc != 0) return rc;
            }
        }
    }
    return 0;
}

int OverlayFs::rename(const std::wstring &from, const std::wstring &to) {
    if (is_protected_path(from) || is_protected_path(to))
        return EROFS;
    LookupResult r = lookup(from);

    if (r.layer == Layer::NotFound || r.layer == Layer::Whiteouted)
        return ENOENT;

    // Resolve existing parent directory segments of `to` to canonical case
    // when a case-insensitive frontend (e.g. WinFsp) uppercases parent segments
    // on top of a case-sensitive PosixBackendAdapter upper backend.
    std::wstring resolved_to = to;
    const size_t last_sep = to.rfind(L'\\');
    if (last_sep != std::wstring::npos && last_sep > 0) {
        const std::wstring parent_part = to.substr(0, last_sep);
        std::wstring cur;
        size_t pos = 0;
        while (pos < parent_part.size()) {
            const size_t next = parent_part.find(L'\\', pos);
            const std::wstring seg = (next == std::wstring::npos)
                ? parent_part.substr(pos)
                : parent_part.substr(pos, next - pos);
            pos = (next == std::wstring::npos) ? parent_part.size() : (next + 1);
            if (seg.empty()) continue;

            std::wstring exact = cur.empty() ? seg : (cur + L"\\" + seg);
            LookupResult plr = lookup(exact);
            if (plr.layer == Layer::Upper || plr.layer == Layer::Lower) {
                cur = std::move(exact);
            } else {
                std::vector<DirEntry> entries;
                std::wstring matched;
                if (readdir(cur, &entries) == 0) {
                    for (const auto &e : entries) {
                        if ((e.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                            _wcsicmp(e.name.c_str(), seg.c_str()) == 0) {
                            matched = e.name;
                            break;
                        }
                    }
                }
                if (!matched.empty()) {
                    cur = cur.empty() ? matched : (cur + L"\\" + matched);
                } else {
                    cur = std::move(exact);
                }
            }
        }
        resolved_to = cur.empty()
            ? to.substr(last_sep + 1)
            : (cur + L"\\" + to.substr(last_sep + 1));
        if (is_protected_path(resolved_to))
            return EROFS;
    }

    if (r.stat.is_directory) {
        // 目录 rename：先递归 copy-up 可见子树，确保 lower 子项完整随目录迁出
        int rc = copy_up_dir_tree(from);
        if (rc != 0) return rc;
    } else {
        if (r.layer == Layer::Lower) {
            // 文件在 lower 中 → 先 copy-up，再 rename
            int rc = copy_up(from);
            if (rc != 0) return rc;
        }
        // 若为稀疏 COW 文件，先物化并清理 .cowmap，避免重命名后与 lower 路径脱节
        if (upper_->exists(from + L".cowmap")) {
            int rc = materialize_sparse_cow(from);
            if (rc != 0) return rc;
        }
    }

    int prc = ensure_parent(resolved_to);
    if (prc != 0) return prc;
    {
        size_t tslash = resolved_to.rfind(L'\\');
        std::wstring tname = (tslash != std::wstring::npos) ? resolved_to.substr(tslash + 1) : resolved_to;
        std::wstring tparent = (tslash != std::wstring::npos) ? resolved_to.substr(0, tslash) : L"";
        std::wstring to_wh = tparent.empty() ? to_whiteout_name(tname)
                                             : tparent + L"\\" + to_whiteout_name(tname);
        if (upper_->exists(to_wh))
            upper_->unlink(to_wh);
        const std::wstring to_cm = resolved_to + L".cowmap";
        if (!r.stat.is_directory && upper_->exists(to_cm))
            upper_->unlink(to_cm);
    }

    // 现在文件/目录一定在 upper 中，执行 rename
    int rc = upper_->rename(from, resolved_to);
    if (rc != 0) return rc;

    // 若目标路径在 lower 中存在目录，标记 .opaque 防止旧 lower 目录项穿透
    if (r.stat.is_directory && !is_lower_blocked_by_ancestor(resolved_to)) {
        int to_li = find_lower(resolved_to);
        if (to_li >= 0) {
            std::wstring opaque_path = resolved_to.empty() ? opaque_marker_name()
                                                           : resolved_to + L"\\" + opaque_marker_name();
            if (!upper_->exists(opaque_path)) {
                FileHandle oh = nullptr;
                int orc = upper_->create(opaque_path, 0, &oh);
                if (orc == 0 && oh) upper_->close(oh);
            }
        }
    }

    // 如果原路径在 lower 中存在，在 from 位置留下 whiteout（确保原路径立即从视图中消失）
    if (!is_lower_blocked_by_ancestor(from) && find_lower(from) >= 0) {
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
    if (!out) return EINVAL;

    LookupResult lr{};
    if (!path.empty()) {
        lr = lookup(path);
        if (lr.layer == Layer::NotFound || lr.layer == Layer::Whiteouted)
            return ENOENT;
        if (!lr.stat.is_directory)
            return ENOTDIR;
    }

    // 收集 upper 中的条目（空只读 upper 或已知命中 Lower 的目录直接跳过 upper 查询）
    std::vector<DirEntry> upper_entries;
    bool upper_has_dir = false;
    bool opaque = false;
    if (!empty_ro_upper_) {
        if (path.empty()) {
            upper_has_dir = true;
            upper_->readdir(path, &upper_entries);
            opaque = is_opaque_dir(upper_.get(), path);
        } else if (lr.layer == Layer::Upper) {
            upper_has_dir = true;
            upper_->readdir(path, &upper_entries);
            opaque = is_opaque_dir(upper_.get(), path) ||
                     is_lower_blocked_by_ancestor(path);
        }
        // 注：当 !path.empty() && lr.layer == Layer::Lower 时，lookup() 已确认 upper 中不存在该目录
        // 且未被任一祖先遮挡，故 upper_has_dir == false && opaque == false。
    }

    const bool strip_lower_ro = (upper_ && !upper_->is_readonly());

    // 快路径：upper 无任何条目、非 opaque 且仅单个 lower，零 std::set 分配直接透传
    if (upper_entries.empty() && !opaque && lowers_.size() == 1) {
        FileStat st{};
        if (path.empty() || lr.lower_index == 0 ||
            (lowers_[0]->stat(path, &st) == 0 && st.is_directory)) {
            std::vector<DirEntry> layer_entries;
            lowers_[0]->readdir(path, &layer_entries);
            out->reserve(out->size() + layer_entries.size());
            for (auto &e : layer_entries) {
                if (e.name == L"." || e.name == L"..")
                    continue;
                if (strip_lower_ro) {
                    const std::wstring child = path.empty() ? e.name : (path + L"\\" + e.name);
                    if (!is_protected_path(child)) {
                        e.attributes = sanitize_writable_lower_attrs(e.attributes);
                    }
                }
                out->push_back(std::move(e));
            }
        }
        return 0;
    }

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
            FileStat st{};
            if (path.empty() || lr.lower_index == i ||
                (0 == lowers_[i]->stat(path, &st) && st.is_directory)) {
                std::vector<DirEntry> layer_entries;
                lowers_[i]->readdir(path, &layer_entries);
                lower_entries.insert(lower_entries.end(),
                                     std::make_move_iterator(layer_entries.begin()),
                                     std::make_move_iterator(layer_entries.end()));
            }
        }

        // 再加入 lower 中未被 upper 覆盖、未被 whiteout、且未在更高层 lower 出现
        // 的条目（多 lower 层叠：高层 lower 优先于低层）
        std::set<std::wstring> seen;
        for (auto &e : lower_entries) {
            if (e.name == L"." || e.name == L"..")
                continue;
            if (!seen.insert(e.name).second)
                continue;   // 更高层 lower 已有同名条目
            if (upper_names.find(e.name) == upper_names.end() &&
                whiteouts.find(e.name) == whiteouts.end())
            {
                if (strip_lower_ro) {
                    const std::wstring child = path.empty() ? e.name : (path + L"\\" + e.name);
                    if (!is_protected_path(child)) {
                        e.attributes = sanitize_writable_lower_attrs(e.attributes);
                    }
                }
                out->push_back(std::move(e));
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
        else if (rc != ENOENT) return rc;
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

    // 持锁后先复核 whiteout，防止并发 delete_path 后被 copy-up 复活
    if (has_whiteout(upper_.get(), path))
        return ENOENT;
    if (upper_->exists(path))
        return 0;
    if (is_lower_blocked_by_ancestor(path))
        return ENOENT;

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
        if (dir.empty() && e.name == L".snapshots")
            continue;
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
