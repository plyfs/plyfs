#include "cached_posix_fs_ops.h"
#include "plyfs_path.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>

namespace plyfs {

CachedPosixFsOps::CachedPosixFsOps(std::unique_ptr<PosixFsOps> inner,
                                   PosixCacheConfig config)
    : inner_(std::move(inner)),
      config_(config),
      meta_cache_(config.meta_capacity),
      handle_cache_(config.handle_capacity),
      data_cache_((std::numeric_limits<size_t>::max)()) {}

CachedPosixFsOps::~CachedPosixFsOps() {
    clear_cache();
}

std::string CachedPosixFsOps::normalize_key(const char *path) {
    if (!path) return {};
    std::string out;
    if (!sanitize_relative_vfs_path(path, &out, /*enforce_windows_rules=*/false)) {
        return {};
    }
    return out;
}

uint64_t CachedPosixFsOps::monotonic_ms() noexcept {
    return BoundedLruCache<std::string, CachedMetaEntry>::monotonic_ms();
}

void CachedPosixFsOps::invalidate_meta_path(const std::string &norm_path) {
    if (!config_.cache_meta_when_writable && (!inner_ || inner_->is_readonly()))
        return;
    std::lock_guard<std::mutex> lk(mu_);
    meta_cache_.erase(norm_path);
    if (!norm_path.empty()) {
        const size_t slash = norm_path.rfind('/');
        const std::string parent = (slash == std::string::npos) ? std::string() : norm_path.substr(0, slash);
        meta_cache_.erase(parent);
    }
}

void CachedPosixFsOps::invalidate_meta_prefix(const std::string &norm_path) {
    if (!config_.cache_meta_when_writable && (!inner_ || inner_->is_readonly()))
        return;
    std::lock_guard<std::mutex> lk(mu_);
    if (norm_path.empty()) {
        meta_cache_.clear();
        return;
    }
    const std::string prefix = norm_path + "/";
    meta_cache_.erase_if([&](const std::string &k, const CachedMetaEntry &) {
        return k == norm_path ||
               (k.size() >= prefix.size() && k.compare(0, prefix.size(), prefix) == 0);
    });
    const size_t slash = norm_path.rfind('/');
    const std::string parent = (slash == std::string::npos) ? std::string() : norm_path.substr(0, slash);
    meta_cache_.erase(parent);
}

void CachedPosixFsOps::invalidate_meta_all() {
    if (!config_.cache_meta_when_writable && (!inner_ || inner_->is_readonly()))
        return;
    std::lock_guard<std::mutex> lk(mu_);
    meta_cache_.clear();
}

void CachedPosixFsOps::invalidate_path(const char *path) {
    if (!path || path[0] == '\0') {
        clear_cache();
        return;
    }
    const std::string norm = normalize_key(path);
    if (norm.empty()) {
        clear_cache();
        return;
    }
    std::vector<std::shared_ptr<PooledHandle>> to_close;
    {
        std::lock_guard<std::mutex> lk(mu_);
        meta_cache_.erase(norm);
        const size_t slash = norm.rfind('/');
        const std::string parent = (slash == std::string::npos) ? std::string() : norm.substr(0, slash);
        meta_cache_.erase(parent);
        handle_cache_.erase_if([&](const std::string &k, std::shared_ptr<PooledHandle> &h) {
            if (k == norm) {
                to_close.push_back(std::move(h));
                return true;
            }
            return false;
        });
        data_cache_.erase_if([&](const DataCacheKey &k, std::shared_ptr<const std::vector<uint8_t>> &v) {
            if (k.path == norm) {
                const size_t sz = v ? v->size() : 0;
                data_bytes_ = (data_bytes_ >= sz) ? (data_bytes_ - sz) : 0;
                return true;
            }
            return false;
        });
    }
}

PosixCacheStats CachedPosixFsOps::cache_stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    PosixCacheStats copy = stats_;
    copy.cached_data_bytes = data_bytes_;
    copy.meta_entries = meta_cache_.size();
    copy.handle_entries = handle_cache_.size();
    copy.data_entries = data_cache_.size();
    return copy;
}

size_t CachedPosixFsOps::trim_idle_ms(uint64_t idle_ms) {
    if (idle_ms == 0) {
        size_t total = 0;
        {
            std::lock_guard<std::mutex> lk(mu_);
            total = meta_cache_.size() + handle_cache_.size() + data_cache_.size();
        }
        clear_cache();
        return total;
    }

    const uint64_t now = monotonic_ms();
    std::vector<std::shared_ptr<PooledHandle>> to_close;
    size_t evicted = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        evicted += data_cache_.trim_idle_ms(
            idle_ms,
            [&](const DataCacheKey &, std::shared_ptr<const std::vector<uint8_t>> &v) {
                const size_t sz = v ? v->size() : 0;
                data_bytes_ = (data_bytes_ >= sz) ? (data_bytes_ - sz) : 0;
            },
            now);
        evicted += handle_cache_.trim_idle_ms(
            idle_ms,
            [&](const std::string &, std::shared_ptr<PooledHandle> &h) {
                to_close.push_back(std::move(h));
            },
            now);
        evicted += meta_cache_.trim_idle_ms(idle_ms, now);
    }
    return evicted;
}

void CachedPosixFsOps::configure_cache(const BackendCacheHints &hints) {
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (hints.prefer_zero_data_cache) {
            config_.data_max_bytes = 0;
            data_cache_.clear();
            data_bytes_ = 0;
        } else if (hints.has_data_cache_mb) {
            const size_t cap = hints.data_cache_mb * 1024ULL * 1024ULL;
            config_.data_max_bytes = cap;
            if (cap == 0) {
                data_cache_.clear();
                data_bytes_ = 0;
            } else {
                evict_data_if_needed(0);
            }
        }
    }
    if (inner_) {
        inner_->configure_cache(hints);
    }
}

void CachedPosixFsOps::trim_idle_caches(uint64_t idle_sec) {
    trim_idle_ms(idle_sec * 1000ULL);
    if (inner_) {
        inner_->trim_idle_caches(idle_sec);
    }
}

void CachedPosixFsOps::clear_cache() {
    std::vector<std::shared_ptr<PooledHandle>> to_close;
    {
        std::lock_guard<std::mutex> lk(mu_);
        meta_cache_.clear();
        to_close.reserve(handle_cache_.size());
        handle_cache_.for_each([&](const std::string &, std::shared_ptr<PooledHandle> &h) {
            to_close.push_back(std::move(h));
        });
        handle_cache_.clear();
        data_cache_.clear();
        data_bytes_ = 0;
    }
}

void CachedPosixFsOps::evict_data_if_needed(size_t incoming) {
    while (!data_cache_.empty() &&
           (data_bytes_ + incoming > config_.data_max_bytes)) {
        const bool popped = data_cache_.pop_lru(
            [&](const DataCacheKey &, std::shared_ptr<const std::vector<uint8_t>> &v) {
                const size_t sz = v ? v->size() : 0;
                data_bytes_ = (data_bytes_ >= sz) ? (data_bytes_ - sz) : 0;
            });
        if (!popped) break;
    }
}

int CachedPosixFsOps::stat(const char *path, PosixStat *out) {
    if (!inner_) return EIO;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    if (!meta_caching_enabled())
        return inner_->stat(key.c_str(), out);
    const uint64_t now = monotonic_ms();
    {
        std::lock_guard<std::mutex> lk(mu_);
        CachedMetaEntry cached{};
        if (meta_cache_.get(key, &cached, now)) {
            const bool expired =
                config_.meta_ttl_ms > 0 &&
                now >= cached.stored_ms &&
                (now - cached.stored_ms) >= config_.meta_ttl_ms;
            if (!expired) {
                ++stats_.meta_hits;
                if (out) *out = cached.st;
                return 0;
            }
            meta_cache_.erase(key);
        }
        ++stats_.meta_misses;
    }

    PosixStat st{};
    const int rc = inner_->stat(key.c_str(), &st);
    if (rc != 0)
        return rc;

    if (config_.meta_capacity > 0) {
        const uint64_t store_now = monotonic_ms();
        std::lock_guard<std::mutex> lk(mu_);
        meta_cache_.put(key, CachedMetaEntry{st, store_now}, store_now);
    }
    if (out) *out = st;
    return 0;
}

int CachedPosixFsOps::open(const char *path, bool writeable, void **fh_out) {
    if (!inner_) return EIO;
    if (!fh_out) return EINVAL;
    *fh_out = nullptr;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    if (writeable && inner_->is_readonly())
        return EROFS;
    if (!caching_enabled())
        return inner_->open(key.c_str(), writeable, fh_out);

    std::shared_ptr<PooledHandle> pooled;
    uint64_t known_size = 0;
    bool has_size = false;

    const uint64_t now = monotonic_ms();
    {
        std::lock_guard<std::mutex> lk(mu_);
        CachedMetaEntry cached_meta{};
        if (meta_cache_.peek(key, &cached_meta) && !cached_meta.st.is_dir) {
            const bool expired =
                config_.meta_ttl_ms > 0 &&
                now >= cached_meta.stored_ms &&
                (now - cached_meta.stored_ms) >= config_.meta_ttl_ms;
            if (!expired) {
                known_size = cached_meta.st.size;
                has_size = true;
            }
        }
        if (handle_cache_.get(key, &pooled, now)) {
            ++stats_.handle_hits;
        } else {
            ++stats_.handle_misses;
        }
    }

    std::vector<std::shared_ptr<PooledHandle>> evicted;
    if (!pooled) {
        void *raw_fh = nullptr;
        const int rc = inner_->open(key.c_str(), false, &raw_fh);
        if (rc != 0)
            return rc;
        auto fresh = std::make_shared<PooledHandle>();
        fresh->owner = inner_;
        fresh->inner_fh = raw_fh;
        pooled = fresh;

        if (config_.handle_capacity > 0) {
            const uint64_t store_now = monotonic_ms();
            std::lock_guard<std::mutex> lk(mu_);
            if (!handle_cache_.contains(key)) {
                handle_cache_.put(
                    key, pooled,
                    [&](const std::string &, std::shared_ptr<PooledHandle> &victim) {
                        evicted.push_back(std::move(victim));
                    },
                    store_now);
            }
        }
    }
    // 锁外释放被淘汰的 pooled handle
    evicted.clear();

    auto *oh = new OpenHandle();
    oh->path = key;
    oh->pooled = std::move(pooled);
    oh->known_size.store(known_size, std::memory_order_relaxed);
    oh->has_known_size.store(has_size, std::memory_order_release);
    *fh_out = oh;
    return 0;
}

int CachedPosixFsOps::create(const char *path, uint32_t mode, void **fh_out) {
    if (!inner_) return EIO;
    if (!fh_out) return EINVAL;
    *fh_out = nullptr;
    if (inner_->is_readonly()) return EROFS;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    const int rc = inner_->create(key.c_str(), mode, fh_out);
    if (rc == 0) invalidate_meta_path(key);
    return rc;
}

int CachedPosixFsOps::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read) *bytes_read = 0;
    if (!inner_) return EIO;
    if (size > 0 && !buf) return EINVAL;
    if (!caching_enabled())
        return inner_->read(fh, buf, size, offset, bytes_read);

    auto *oh = static_cast<OpenHandle *>(fh);
    if (!oh || !oh->pooled || !oh->pooled->inner_fh)
        return EBADF;
    if (size == 0)
        return 0;

    // 1. 先获取已知文件大小，决定走小文件整读缓存还是大文件分块缓存
    bool have_size = oh->has_known_size.load(std::memory_order_acquire);
    uint64_t file_size = have_size ? oh->known_size.load(std::memory_order_relaxed) : 0;
    if (!have_size) {
        PosixStat st{};
        if (stat(oh->path.c_str(), &st) == 0 && !st.is_dir) {
            file_size = st.size;
            oh->known_size.store(file_size, std::memory_order_relaxed);
            oh->has_known_size.store(true, std::memory_order_release);
            have_size = true;
        }
    }
    if (have_size && (file_size == 0 || offset >= file_size)) {
        if (bytes_read) *bytes_read = 0;
        return 0;
    }

    size_t data_max_bytes_snap = 0;
    size_t data_max_per_file_snap = 0;
    size_t whole_preload_snap = 0;
    size_t chunk_size_snap = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        data_max_bytes_snap = config_.data_max_bytes;
        data_max_per_file_snap = config_.data_max_per_file;
        whole_preload_snap = config_.whole_file_preload_max;
        chunk_size_snap = config_.chunk_size;
    }

    const size_t whole_limit =
        (std::min)(data_max_bytes_snap, (std::min)(data_max_per_file_snap, whole_preload_snap));

    // 2. 小文件整文件预加载路径（<= whole_limit）
    if (have_size && file_size > 0 && file_size <= whole_limit) {
        const DataCacheKey whole_key{oh->path, kWholeFileChunk};
        std::shared_ptr<const std::vector<uint8_t>> cached_bytes;
        {
            const uint64_t now = monotonic_ms();
            std::lock_guard<std::mutex> lk(mu_);
            if (data_cache_.get(whole_key, &cached_bytes, now)) {
                ++stats_.data_hits;
            } else {
                ++stats_.data_misses;
            }
        }
        if (cached_bytes) {
            if (offset >= cached_bytes->size()) {
                if (bytes_read) *bytes_read = 0;
                return 0;
            }
            const size_t avail =
                std::min<size_t>(size, cached_bytes->size() - static_cast<size_t>(offset));
            std::memcpy(buf, cached_bytes->data() + offset, avail);
            if (bytes_read) *bytes_read = avail;
            return 0;
        }

        const size_t expected_size = static_cast<size_t>(file_size);
        std::vector<uint8_t> full(expected_size);
        size_t total_rd = 0;
        {
            std::lock_guard<std::mutex> io_lk(oh->pooled->io_mu);
            while (total_rd < full.size()) {
                size_t chunk = 0;
                const int rc = inner_->read(oh->pooled->inner_fh,
                                            full.data() + total_rd,
                                            full.size() - total_rd,
                                            total_rd,
                                            &chunk);
                if (rc != 0)
                    return rc;
                if (chunk == 0)
                    break;
                total_rd += chunk;
            }
        }
        full.resize(total_rd);

        if (offset < full.size()) {
            const size_t take = std::min<size_t>(size, full.size() - static_cast<size_t>(offset));
            std::memcpy(buf, full.data() + offset, take);
            if (bytes_read) *bytes_read = take;
        }

        // 仅在完整读满预期大小时才写入缓存，防止短读截断被长期污染缓存
        if (total_rd == expected_size) {
            auto vec_ptr = std::make_shared<const std::vector<uint8_t>>(std::move(full));
            const uint64_t store_now = monotonic_ms();
            std::lock_guard<std::mutex> lk(mu_);
            if (config_.data_max_bytes >= vec_ptr->size() &&
                !data_cache_.contains(whole_key)) {
                evict_data_if_needed(vec_ptr->size());
                data_bytes_ += vec_ptr->size();
                data_cache_.put(whole_key, std::move(vec_ptr), store_now);
            }
        }
        return 0;
    }

    // 3. 中/大文件分块对齐 LRU 缓存路径（覆盖 >whole_limit 与 >32 MiB 大文件，避免小读触发整文件预读）
    if (have_size && file_size > 0 &&
        chunk_size_snap > 0 &&
        data_max_bytes_snap >= chunk_size_snap &&
        size <= chunk_size_snap * 4) {
        const uint64_t remain = file_size - offset;
        const size_t target_bytes =
            static_cast<size_t>(std::min<uint64_t>(remain, static_cast<uint64_t>(size)));
        const uint64_t end = offset + target_bytes;
        uint64_t cur = offset;
        size_t copied = 0;
        auto *dst = static_cast<uint8_t *>(buf);

        while (cur < end) {
            const uint64_t chunk_idx = cur / chunk_size_snap;
            const uint64_t chunk_start = chunk_idx * chunk_size_snap;
            const size_t chunk_expected = static_cast<size_t>(
                std::min<uint64_t>(chunk_size_snap, file_size - chunk_start));
            const size_t in_off = static_cast<size_t>(cur - chunk_start);
            const size_t want = static_cast<size_t>(
                std::min<uint64_t>(end - cur, chunk_expected - in_off));
            const DataCacheKey chunk_key{oh->path, chunk_idx};

            std::shared_ptr<const std::vector<uint8_t>> cached_chunk;
            {
                const uint64_t now = monotonic_ms();
                std::lock_guard<std::mutex> lk(mu_);
                if (data_cache_.get(chunk_key, &cached_chunk, now)) {
                    ++stats_.data_hits;
                } else {
                    ++stats_.data_misses;
                }
            }

            if (cached_chunk) {
                if (in_off < cached_chunk->size()) {
                    const size_t avail =
                        std::min<size_t>(want, cached_chunk->size() - in_off);
                    std::memcpy(dst + copied, cached_chunk->data() + in_off, avail);
                    copied += avail;
                    cur += avail;
                    if (avail < want) break;
                } else {
                    break;
                }
                continue;
            }

            std::vector<uint8_t> chunk_buf(chunk_expected);
            size_t total_rd = 0;
            {
                std::lock_guard<std::mutex> io_lk(oh->pooled->io_mu);
                while (total_rd < chunk_buf.size()) {
                    size_t n = 0;
                    const int rc = inner_->read(oh->pooled->inner_fh,
                                                chunk_buf.data() + total_rd,
                                                chunk_buf.size() - total_rd,
                                                chunk_start + total_rd,
                                                &n);
                    if (rc != 0)
                        return rc;
                    if (n == 0)
                        break;
                    total_rd += n;
                }
            }
            chunk_buf.resize(total_rd);

            size_t avail = 0;
            if (in_off < chunk_buf.size()) {
                avail = std::min<size_t>(want, chunk_buf.size() - in_off);
                std::memcpy(dst + copied, chunk_buf.data() + in_off, avail);
                copied += avail;
                cur += avail;
            }

            if (total_rd == chunk_expected) {
                auto vec_ptr = std::make_shared<const std::vector<uint8_t>>(std::move(chunk_buf));
                const uint64_t store_now = monotonic_ms();
                std::lock_guard<std::mutex> lk(mu_);
                if (config_.data_max_bytes >= vec_ptr->size() &&
                    !data_cache_.contains(chunk_key)) {
                    evict_data_if_needed(vec_ptr->size());
                    data_bytes_ += vec_ptr->size();
                    data_cache_.put(chunk_key, std::move(vec_ptr), store_now);
                }
            }
            if (avail < want) break;
        }
        if (bytes_read) *bytes_read = copied;
        return 0;
    }

    // 4. 旁路直读（零缓存模式、单次超大流式读或未知文件大小）
    {
        std::lock_guard<std::mutex> lk(mu_);
        ++stats_.data_misses;
    }
    std::lock_guard<std::mutex> io_lk(oh->pooled->io_mu);
    return inner_->read(oh->pooled->inner_fh, buf, size, offset, bytes_read);
}

int CachedPosixFsOps::write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    const int rc = inner_->write(fh, buf, size, offset, bytes_written);
    if (rc == 0) invalidate_meta_all();
    return rc;
}

int CachedPosixFsOps::close(void *fh) {
    if (!inner_) return EIO;
    if (!caching_enabled())
        return inner_->close(fh);
    auto *oh = static_cast<OpenHandle *>(fh);
    delete oh;
    return 0;
}

int CachedPosixFsOps::readdir(const char *path, std::vector<PosixDirEntry> *out) {
    if (!inner_) return EIO;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    const int rc = inner_->readdir(key.c_str(), out);
    if (rc == 0 && out) {
        size_t keep = 0;
        for (size_t i = 0; i < out->size(); ++i) {
            if (is_safe_vfs_entry_name((*out)[i].name, false)) {
                if (keep != i)
                    (*out)[keep] = std::move((*out)[i]);
                ++keep;
            }
        }
        out->resize(keep);
    }
    return rc;
}

int CachedPosixFsOps::mkdir(const char *path, uint32_t mode) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    const int rc = inner_->mkdir(key.c_str(), mode);
    if (rc == 0) invalidate_meta_path(key);
    return rc;
}

int CachedPosixFsOps::unlink(const char *path) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    const int rc = inner_->unlink(key.c_str());
    if (rc == 0) invalidate_meta_path(key);
    return rc;
}

int CachedPosixFsOps::rmdir(const char *path) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    const int rc = inner_->rmdir(key.c_str());
    if (rc == 0) invalidate_meta_prefix(key);
    return rc;
}

int CachedPosixFsOps::rename(const char *from, const char *to) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string kf;
    std::string kt;
    if (!from || !to ||
        !sanitize_relative_vfs_path(from, &kf, false) ||
        !sanitize_relative_vfs_path(to, &kt, false)) {
        return EINVAL;
    }
    const int rc = inner_->rename(kf.c_str(), kt.c_str());
    if (rc == 0) {
        invalidate_meta_prefix(kf);
        invalidate_meta_prefix(kt);
    }
    return rc;
}

int CachedPosixFsOps::truncate(const char *path, uint64_t size) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    const int rc = inner_->truncate(key.c_str(), size);
    if (rc == 0) invalidate_meta_path(key);
    return rc;
}

int CachedPosixFsOps::ftruncate(void *fh, uint64_t size) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    if (!caching_enabled()) {
        const int rc = inner_->ftruncate(fh, size);
        if (rc == 0) invalidate_meta_all();
        return rc;
    }
    return EROFS;
}

int CachedPosixFsOps::flush(void *fh) {
    if (!inner_) return EIO;
    if (!caching_enabled()) return inner_->flush(fh);
    if (!fh) return 0;
    auto *oh = static_cast<OpenHandle *>(fh);
    if (!oh->pooled || !oh->pooled->inner_fh) return 0;
    std::lock_guard<std::mutex> io_lk(oh->pooled->io_mu);
    return inner_->flush(oh->pooled->inner_fh);
}

int CachedPosixFsOps::fsync(void *fh, bool datasync) {
    if (!inner_) return EIO;
    if (!caching_enabled()) return inner_->fsync(fh, datasync);
    if (!fh) return 0;
    auto *oh = static_cast<OpenHandle *>(fh);
    if (!oh->pooled || !oh->pooled->inner_fh) return 0;
    std::lock_guard<std::mutex> io_lk(oh->pooled->io_mu);
    return inner_->fsync(oh->pooled->inner_fh, datasync);
}

int CachedPosixFsOps::chmod(const char *path, uint32_t mode) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    const int rc = inner_->chmod(key.c_str(), mode);
    if (rc == 0) invalidate_meta_path(key);
    return rc;
}

int CachedPosixFsOps::chown(const char *path, uint32_t uid, uint32_t gid) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    const int rc = inner_->chown(key.c_str(), uid, gid);
    if (rc == 0) invalidate_meta_path(key);
    return rc;
}

int CachedPosixFsOps::utimens(const char *path, int64_t atime_ns, int64_t mtime_ns) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    const int rc = inner_->utimens(key.c_str(), atime_ns, mtime_ns);
    if (rc == 0) invalidate_meta_path(key);
    return rc;
}

int CachedPosixFsOps::statfs(PosixStatVfs *out) {
    if (!inner_) return EIO;
    return inner_->statfs(out);
}

int CachedPosixFsOps::access(const char *path, int mask) {
    if (!inner_) return EIO;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    return inner_->access(key.c_str(), mask);
}

int CachedPosixFsOps::link(const char *target, const char *linkpath) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string kt;
    std::string kl;
    if (!target || !linkpath ||
        !sanitize_relative_vfs_path(target, &kt, false) ||
        !sanitize_relative_vfs_path(linkpath, &kl, false)) {
        return EINVAL;
    }
    const int rc = inner_->link(kt.c_str(), kl.c_str());
    if (rc == 0) {
        invalidate_meta_path(kt);
        invalidate_meta_path(kl);
    }
    return rc;
}

int CachedPosixFsOps::symlink(const char *target, const char *linkpath) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string kl;
    if (!target || !linkpath || !sanitize_relative_vfs_path(linkpath, &kl, false)) {
        return EINVAL;
    }
    const int rc = inner_->symlink(target, kl.c_str());
    if (rc == 0) invalidate_meta_path(kl);
    return rc;
}

int CachedPosixFsOps::readlink(const char *path, std::string *target_out) {
    if (!inner_) return EIO;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    return inner_->readlink(key.c_str(), target_out);
}

bool CachedPosixFsOps::is_readonly() const {
    return !inner_ || inner_->is_readonly();
}

std::string CachedPosixFsOps::root_utf8() const {
    return inner_ ? inner_->root_utf8() : std::string();
}

} // namespace plyfs
