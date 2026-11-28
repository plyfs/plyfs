#include "projfs_view_source.h"

#include "../../runtime/security/mount_policy.h"

#include <windows.h>
#include <algorithm>
#include <bcrypt.h>
#include <cerrno>
#include <cstring>
#include <cwctype>
#include <string>
#include <vector>

namespace {

static void fnv_mix(uint64_t *hash, const void *data, size_t size) {
    const auto *bytes = static_cast<const uint8_t *>(data);
    for (size_t i = 0; i < size; ++i) {
        *hash ^= bytes[i];
        *hash *= 1099511628211ull;
    }
}

bool strict_sha256(const std::vector<std::pair<const void *, size_t>> &parts,
                   std::array<uint8_t, 32> *out) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD object_size = 0, unused = 0;
    std::vector<uint8_t> object;
    bool ok = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM,
                                          nullptr, 0) == 0 &&
        BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
                          reinterpret_cast<PUCHAR>(&object_size),
                          sizeof(object_size), &unused, 0) == 0;
    if (ok) object.resize(object_size);
    if (ok) ok = BCryptCreateHash(algorithm, &hash, object.data(), object_size,
                                  nullptr, 0, 0) == 0;
    for (const auto &part : parts) {
        if (ok && part.second != 0)
            ok = BCryptHashData(hash,
                const_cast<PUCHAR>(static_cast<const UCHAR *>(part.first)),
                static_cast<ULONG>(part.second), 0) == 0;
    }
    if (ok) ok = BCryptFinishHash(hash, out->data(),
                                  static_cast<ULONG>(out->size()), 0) == 0;
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    return ok;
}

template <typename T>
void append_le(std::vector<uint8_t> *bytes, T value) {
    for (size_t i = 0; i < sizeof(T); ++i)
        bytes->push_back(static_cast<uint8_t>(static_cast<uint64_t>(value) >> (i * 8)));
}

} // namespace

ProjFsViewSource::ProjFsViewSource(std::wstring root_path,
                                   ListDirectoryFn list_directory,
                                   ReadContentFn read_content)
    : root_path_(std::move(root_path)),
      list_directory_(std::move(list_directory)),
      read_content_(std::move(read_content)) {}

ProjFsViewSource::ProjFsViewSource(Backend *strict_backend,
                                   const BackendSnapshotEvidence &evidence,
                                   ValidateRootFn validate_root)
    : strict_backend_(strict_backend), strict_evidence_(evidence),
      strict_mode_(strict_backend != nullptr && evidence.valid() &&
                   static_cast<bool>(validate_root)),
      validate_strict_root_(std::move(validate_root)) {}

ProjFsViewSource::~ProjFsViewSource() {
    detach();
}

std::wstring ProjFsViewSource::parent_path(const std::wstring &path) {
    size_t slash = path.find_last_of(L'\\');
    return slash == std::wstring::npos ? L"" : path.substr(0, slash);
}

std::wstring ProjFsViewSource::join_path(const std::wstring &parent,
                                         const std::wstring &name) {
    return parent.empty() ? name : parent + L"\\" + name;
}

bool ProjFsViewSource::ordinal_less(const std::wstring &a,
                                    const std::wstring &b) {
    return CompareStringOrdinal(a.c_str(), static_cast<int>(a.size()),
                                b.c_str(), static_cast<int>(b.size()), TRUE) ==
           CSTR_LESS_THAN;
}

static bool ordinal_equal_path(const std::wstring &a,
                               const std::wstring &b) {
    return CompareStringOrdinal(a.c_str(), static_cast<int>(a.size()),
                                b.c_str(), static_cast<int>(b.size()), TRUE) ==
           CSTR_EQUAL;
}

bool ProjFsViewSource::is_under(const std::wstring &path,
                                const std::wstring &prefix) {
    if (prefix.empty())
        return true;
    if (path.size() < prefix.size() ||
        CompareStringOrdinal(path.c_str(), static_cast<int>(prefix.size()),
                             prefix.c_str(), static_cast<int>(prefix.size()),
                             TRUE) != CSTR_EQUAL)
        return false;
    return path.size() == prefix.size() ||
           path[prefix.size()] == L'\\';
}

uint64_t ProjFsViewSource::make_source_revision(
    const std::wstring &path, const FileStat &stat) {
    uint64_t hash = 1469598103934665603ull;
    for (wchar_t ch : path) {
        wchar_t folded = static_cast<wchar_t>(towlower(ch));
        fnv_mix(&hash, &folded, sizeof(folded));
    }
    fnv_mix(&hash, &stat.file_size, sizeof(stat.file_size));
    fnv_mix(&hash, &stat.last_write_time, sizeof(stat.last_write_time));
    fnv_mix(&hash, &stat.attributes, sizeof(stat.attributes));
    fnv_mix(&hash, &stat.index_number, sizeof(stat.index_number));
    return hash;
}

ContentId ProjFsViewSource::make_content_id(const std::wstring &path,
                                            const FileStat &stat) {
    ContentId id;
    uint64_t base = make_source_revision(path, stat);
    for (size_t lane = 0; lane < 4; ++lane) {
        uint64_t hash = base ^ (0x9e3779b97f4a7c15ull * (lane + 1));
        uint64_t lane_value = static_cast<uint64_t>(lane);
        fnv_mix(&hash, &lane_value, sizeof(lane_value));
        for (size_t i = 0; i < 8; ++i)
            id.bytes[lane * 8 + i] = static_cast<uint8_t>(hash >> (i * 8));
    }
    return id;
}

bool ProjFsViewSource::strict_stat_equal(const FileStat &a, const FileStat &b) {
    return a.file_size == b.file_size && a.alloc_size == b.alloc_size &&
           a.attributes == b.attributes && a.index_number == b.index_number &&
           a.is_directory == b.is_directory;
}

ContentId ProjFsViewSource::strict_content_id(
    const BackendSnapshotEvidence &evidence, const std::wstring &path,
    const FileStat &stat) {
    static const char domain[] = "unionfs-win:strict-projfs-content-id:v1";
    std::vector<uint8_t> contract;
    append_le(&contract, uint32_t{1});
    append_le(&contract, uint64_t{static_cast<uint64_t>(path.size())});
    for (wchar_t ch : path) append_le(&contract, static_cast<uint16_t>(ch));
    append_le(&contract, stat.file_size);
    append_le(&contract, stat.alloc_size);
    append_le(&contract, stat.attributes);
    append_le(&contract, stat.index_number);
    append_le(&contract, static_cast<uint8_t>(stat.is_directory ? 1 : 0));
    ContentId id;
    if (!strict_sha256({{domain, sizeof(domain)},
                        {evidence.source_digest.data(), evidence.source_digest.size()},
                        {evidence.backend_digest.data(), evidence.backend_digest.size()},
                        {contract.data(), contract.size()}}, &id.bytes))
        return {};
    return id;
}

bool ProjFsViewSource::is_mutable(const std::wstring &path) const {
    for (const auto &prefix : mutable_paths_) {
        if (is_under(path, prefix))
            return true;
    }
    return false;
}

bool ProjFsViewSource::is_dirty(const std::wstring &path) const {
    if (dirty_global_)
        return true;
    for (const auto &dirty : dirty_paths_) {
        if (ProjFsViewSource::is_under(path, dirty))
            return true;
    }
    return false;
}

int ProjFsViewSource::walk_directory(const std::wstring &path,
                                     ViewSnapshotSink &sink,
                                     uint64_t generation,
                                     std::set<std::wstring> *seen) {
    if (!list_directory_)
        return EAGAIN;
    std::vector<DirEntry> entries;
    int rc = list_directory_(path, &entries);
    if (rc != 0)
        return rc;
    std::sort(entries.begin(), entries.end(),
              [](const DirEntry &a, const DirEntry &b) {
                  return ProjFsViewSource::ordinal_less(a.name, b.name);
              });

    for (const auto &dir_entry : entries) {
        if (dir_entry.name.empty() || dir_entry.name == L"." ||
            dir_entry.name == L"..")
            continue;
        std::wstring child_path = join_path(path, dir_entry.name);
        bool duplicate = false;
        for (const auto &existing : *seen) {
            if (ordinal_equal_path(existing, child_path)) {
                duplicate = true;
                break;
            }
        }
        if (duplicate)
            continue;
        seen->insert(child_path);

        ViewEntry entry;
        entry.relative_path = child_path;
        entry.stat.file_size = dir_entry.file_size;
        entry.stat.creation_time = dir_entry.creation_time;
        entry.stat.last_access_time = dir_entry.last_access_time;
        entry.stat.last_write_time = dir_entry.last_write_time;
        entry.stat.attributes = dir_entry.attributes;
        entry.stat.is_directory =
            (dir_entry.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        entry.source_revision = make_source_revision(child_path, entry.stat);

        bool reparse =
            (dir_entry.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        if (entry.stat.is_directory && !reparse) {
            entry.kind = ViewEntryKind::Directory;
            // ProjFS 根下可能同时存在已 materialize 的 upper 项；在没有
            // 完整 upper 枚举证明前，目录一律标 partial。
            entry.completeness = DirectoryCompleteness::Partial;
        } else if (!reparse && !is_mutable(child_path)) {
            entry.kind = ViewEntryKind::ImmutableFile;
            entry.content_id = make_content_id(child_path, entry.stat);
            content_[entry.content_id] = {child_path, entry.stat};
        } else {
            entry.kind = ViewEntryKind::Passthrough;
        }

        rc = sink.add(entry);
        if (rc != 0)
            return rc;
        if (entry.kind == ViewEntryKind::Directory) {
            rc = walk_directory(child_path, sink, generation, seen);
            if (rc != 0)
                return rc;
        }
    }
    (void)generation;
    return 0;
}

int ProjFsViewSource::build_snapshot(ViewSnapshotSink &sink,
                                     uint64_t *generation) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!generation)
        return EINVAL;
    if (detached_ || !list_directory_ || root_path_.empty())
        return EAGAIN;

    uint64_t current = next_generation_++;
    ViewEntry root;
    root.kind = ViewEntryKind::Directory;
    root.stat.is_directory = true;
    root.stat.attributes = FILE_ATTRIBUTE_DIRECTORY;
    root.completeness = DirectoryCompleteness::Partial;
    root.source_revision = current;
    int rc = sink.add(root);
    if (rc != 0)
        return rc;

    content_.clear();
    // 读取 lower watcher 在上一代发布后留下的临时 dirty；当前 build
    // 持有 mutex，期间的新事件会排队到发布之后，由宿主 serial 再重试。
    dirty_paths_.clear();
    dirty_global_ = false;
    std::set<std::wstring> seen;
    rc = walk_directory(L"", sink, current, &seen);
    if (rc != 0)
        return rc;

    // 只发布仍然不可见且父目录已在快照中的 tombstone，避免制造孤立条目。
    for (const auto &path : tombstones_) {
        if (seen.find(path) != seen.end())
            continue;
        std::wstring parent = parent_path(path);
        if (!parent.empty() && seen.find(parent) == seen.end())
            continue;
        ViewEntry tombstone;
        tombstone.relative_path = path;
        tombstone.kind = ViewEntryKind::Tombstone;
        tombstone.source_revision = current;
        rc = sink.add(tombstone);
        if (rc != 0)
            return rc;
    }
    *generation = current;
    return 0;
}

int ProjFsViewSource::strict_walk_directory(const std::wstring &path,
                                             ViewSnapshotSink &sink,
                                             std::set<std::wstring> *seen,
                                             unsigned depth) {
    const auto &policy = fastfs::security::mount_audit_policy();
    const unsigned max_depth = policy.max_scan_depth == 0 ? 64u : policy.max_scan_depth;
    if (depth >= max_depth) {
        // 超深不再整单失败：停止递归并告警（绝不静默降级）。
        fastfs::security::report_policy_event(policy.reparse,
            "strict source walk stopped at depth limit " +
            std::to_string(max_depth) + "; deeper entries were not verified");
        return 0;
    }
    std::vector<DirEntry> entries;
    int rc = strict_backend_->readdir(path, &entries);
    if (rc != 0) return rc;
    std::sort(entries.begin(), entries.end(), [](const DirEntry &a, const DirEntry &b) {
        return ProjFsViewSource::ordinal_less(a.name, b.name);
    });
    for (const auto &listed : entries) {
        if (listed.name.empty() || listed.name == L"." || listed.name == L"..") return EIO;
        std::wstring child = join_path(path, listed.name);
        for (const auto &existing : *seen)
            if (ordinal_equal_path(existing, child)) return EIO;
        FileStat stat{};
        rc = strict_backend_->stat(child, &stat);
        if (rc != 0 ||
            stat.is_directory != ((listed.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0))
            return EIO;
        if ((stat.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            if (policy.reparse == fastfs::security::ReparsePolicy::kFail) return EIO;
            // warn/ignore：跳过该 reparse 条目并告警（第一版不跟随 target，
            // 不扩大只读源的可达范围）。
            fastfs::security::report_policy_event(policy.reparse,
                "strict source walk skipped a reparse entry "
                "(target not followed; entry not exposed)");
            continue;
        }
        seen->insert(child);
        ViewEntry entry;
        entry.relative_path = child;
        entry.stat = stat;
        entry.source_revision = strict_epoch_;
        if (stat.is_directory) {
            entry.kind = ViewEntryKind::Directory;
            entry.completeness = DirectoryCompleteness::Complete;
        } else {
            entry.kind = ViewEntryKind::ImmutableFile;
            entry.completeness = DirectoryCompleteness::Complete;
            entry.content_id = strict_content_id(strict_evidence_, child, stat);
            if (entry.content_id.empty()) return EIO;
            content_[entry.content_id] = {child, stat};
        }
        if ((rc = sink.add(entry)) != 0) return rc;
        if (stat.is_directory && (rc = strict_walk_directory(child, sink, seen, depth + 1)) != 0)
            return rc;
    }
    return 0;
}

int ProjFsViewSource::build_verified_snapshot(
    ViewSnapshotSink &sink, ViewSnapshotProvenance *provenance) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!provenance) return EINVAL;
    *provenance = {};
    /* 必须区分两种不同语义，否则 Worker 无法判断能否回退 legacy READY：
     * - 该 source 本身不具备 verified snapshot 能力（merged source /
     *   非 strict backend）→ ENOTSUP，与基类
     *   VfsViewSource::build_verified_snapshot 的默认“不支持”一致；
     * - strict source 已经建立但当前不可用（detached / mutation / root
     *   失效）→ EAGAIN，必须 fail closed，不能退回未经验证的 READY。 */
    if (!strict_mode_) return ENOTSUP;
    if (detached_ || strict_mutation_ || !strict_backend_ ||
        !validate_strict_root_)
        return EAGAIN;
    // 每次严格 build 都替换 ContentId 映射；失败不得留下上一轮或半轮内容。
    content_.clear();
    if (!validate_strict_root_()) {
        strict_mutation_ = true;
        ++strict_epoch_;
        return EAGAIN;
    }
    BackendSnapshotEvidence before{};
    if (strict_backend_->snapshot_evidence(&before) != 0 || !before.valid() ||
        before != strict_evidence_) {
        strict_mutation_ = true;
        ++strict_epoch_;
        return EAGAIN;
    }
    FileStat root_stat{};
    if (strict_backend_->stat(L"", &root_stat) != 0 || !root_stat.is_directory ||
        (root_stat.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return EIO;
    ViewEntry root;
    root.kind = ViewEntryKind::Directory;
    root.stat = root_stat;
    root.completeness = DirectoryCompleteness::Complete;
    root.source_revision = strict_epoch_;
    int rc = sink.add(root);
    if (rc != 0) return rc;
    std::set<std::wstring> seen;
    if ((rc = strict_walk_directory(L"", sink, &seen)) != 0) {
        content_.clear();
        return rc;
    }
    BackendSnapshotEvidence after{};
    if (strict_mutation_ || !validate_strict_root_() ||
        strict_backend_->snapshot_evidence(&after) != 0 || after != before) {
        content_.clear(); return EAGAIN;
    }
    static const char layer_domain[] = "unionfs-win:strict-projfs-layer:v1";
    static const char policy_domain[] = "unionfs-win:strict-projfs-policy:v1";
    std::vector<uint8_t> layer_contract;
    append_le(&layer_contract, uint32_t{1}); // contract version
    append_le(&layer_contract, uint32_t{1}); // ordered layer count
    std::vector<uint8_t> policy_contract;
    append_le(&policy_contract, uint32_t{1}); // contract version
    append_le(&policy_contract, uint8_t{1});  // read-only
    append_le(&policy_contract, uint8_t{0});  // no COW/upper
    append_le(&policy_contract, uint8_t{1});  // Complete-only
    append_le(&policy_contract, uint8_t{1});  // reject reparse
    append_le(&policy_contract, uint8_t{1});  // sticky mutation epoch
    provenance->schema_version = ViewSnapshotProvenance::kSchemaVersion;
    provenance->source_generation = strict_epoch_;
    provenance->source_digest = before.source_digest;
    provenance->backend_digest = before.backend_digest;
    if (!strict_sha256({{layer_domain, sizeof(layer_domain)},
                        {layer_contract.data(), layer_contract.size()},
                        {before.source_digest.data(), before.source_digest.size()},
                        {before.backend_digest.data(), before.backend_digest.size()}},
                       &provenance->layer_digest) ||
        !strict_sha256({{policy_domain, sizeof(policy_domain)},
                        {policy_contract.data(), policy_contract.size()}},
                       &provenance->policy_digest) || !provenance->valid())
        { content_.clear(); return EIO; }
    return 0;
}

int ProjFsViewSource::read_content(const ContentId &id, void *buffer,
                                   size_t size, uint64_t offset,
                                   size_t *bytes_read) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!bytes_read || (size != 0 && !buffer))
        return EINVAL;
    *bytes_read = 0;
    if (detached_ || (!strict_mode_ && !read_content_))
        return EAGAIN;
    auto it = content_.find(id);
    if (it == content_.end() || is_mutable(it->second.path))
        return EAGAIN;
    if (strict_mode_) {
        if (strict_mutation_ || !strict_backend_) return EAGAIN;
        BackendSnapshotEvidence before{};
        FileStat current{};
        if (strict_backend_->snapshot_evidence(&before) != 0 || before != strict_evidence_ ||
            strict_backend_->stat(it->second.path, &current) != 0 ||
            !strict_stat_equal(current, it->second.stat)) return EAGAIN;
        FileHandle fh = nullptr;
        int rc = strict_backend_->open(it->second.path, &fh, false);
        if (rc != 0) return rc;
        rc = strict_backend_->read(fh, buffer, size, offset, bytes_read);
        int close_rc = strict_backend_->close(fh);
        BackendSnapshotEvidence after{};
        if (rc != 0 || close_rc != 0 || strict_mutation_ ||
            strict_backend_->snapshot_evidence(&after) != 0 || after != before) {
            *bytes_read = 0;
            return EAGAIN;
        }
        return 0;
    }
    if (is_dirty(it->second.path))
        return EAGAIN;
    // lower 可能在没有 ProjFS notification 的情况下被外部进程修改。
    // 重新读取父目录的轻量 metadata，发现 revision 变化就拒绝旧内容，
    // 由宿主重建 generation，而不是把新旧字节混进同一个 ContentId。
    std::wstring parent = parent_path(it->second.path);
    std::wstring name = it->second.path.substr(
        parent.empty() ? 0 : parent.size() + 1);
    std::vector<DirEntry> current_entries;
    if (!list_directory_ || list_directory_(parent, &current_entries) != 0)
        return EAGAIN;
    bool found = false;
    for (const auto &entry : current_entries) {
        if (CompareStringOrdinal(entry.name.c_str(),
                                 static_cast<int>(entry.name.size()),
                                 name.c_str(), static_cast<int>(name.size()),
                                 TRUE) != CSTR_EQUAL)
            continue;
        FileStat current{};
        current.file_size = entry.file_size;
        current.creation_time = entry.creation_time;
        current.last_access_time = entry.last_access_time;
        current.last_write_time = entry.last_write_time;
        current.attributes = entry.attributes;
        current.is_directory =
            (entry.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        found = true;
        if (make_source_revision(it->second.path, current) !=
            make_source_revision(it->second.path, it->second.stat))
            return EAGAIN;
        break;
    }
    if (!found)
        return EAGAIN;
    return read_content_(it->second.path, buffer, size, offset, bytes_read);
}

void ProjFsViewSource::notify_change(const ViewChange &change) {
    ViewChange normalized = change;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (detached_)
            return;
        if (strict_mode_) {
            strict_mutation_ = true;
            ++strict_epoch_;
        }
        std::replace(normalized.relative_path.begin(),
                     normalized.relative_path.end(), L'/', L'\\');
        while (!normalized.relative_path.empty() &&
               normalized.relative_path.front() == L'\\')
            normalized.relative_path.erase(normalized.relative_path.begin());
        while (!normalized.relative_path.empty() &&
               normalized.relative_path.back() == L'\\')
            normalized.relative_path.pop_back();
        if (normalized.kind == ViewChangeKind::Global) {
            mutable_paths_.insert(L"");
        } else {
            mutable_paths_.insert(normalized.relative_path);
            std::wstring parent = parent_path(normalized.relative_path);
            if (!parent.empty())
                mutable_paths_.insert(std::move(parent));
        }
        if (normalized.kind == ViewChangeKind::Path)
            tombstones_.erase(normalized.relative_path);
    }
    changes_.publish(normalized);
}

void ProjFsViewSource::notify_tombstone(const std::wstring &path) {
    ViewChange change{ViewChangeKind::Subtree, path, 0};
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (detached_)
            return;
        if (strict_mode_) { strict_mutation_ = true; ++strict_epoch_; }
        change.relative_path = path;
        std::replace(change.relative_path.begin(), change.relative_path.end(),
                     L'/', L'\\');
        while (!change.relative_path.empty() &&
               change.relative_path.front() == L'\\')
            change.relative_path.erase(change.relative_path.begin());
        while (!change.relative_path.empty() &&
               change.relative_path.back() == L'\\')
            change.relative_path.pop_back();
        mutable_paths_.insert(change.relative_path);
        std::wstring parent = parent_path(change.relative_path);
        if (!parent.empty())
            mutable_paths_.insert(std::move(parent));
        tombstones_.insert(change.relative_path);
    }
    changes_.publish(change);
}

void ProjFsViewSource::notify_external_change(const ViewChange &change) {
    ViewChange normalized = change;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (detached_)
            return;
        if (strict_mode_) { strict_mutation_ = true; ++strict_epoch_; }
        std::replace(normalized.relative_path.begin(),
                     normalized.relative_path.end(), L'/', L'\\');
        while (!normalized.relative_path.empty() &&
               normalized.relative_path.front() == L'\\')
            normalized.relative_path.erase(normalized.relative_path.begin());
        while (!normalized.relative_path.empty() &&
               normalized.relative_path.back() == L'\\')
            normalized.relative_path.pop_back();
        if (normalized.kind == ViewChangeKind::Global) {
            dirty_global_ = true;
        } else {
            dirty_paths_.insert(normalized.relative_path);
            std::wstring parent = parent_path(normalized.relative_path);
            if (!parent.empty())
                dirty_paths_.insert(std::move(parent));
        }
    }
    changes_.publish(normalized);
}

void ProjFsViewSource::detach() {
    changes_.close();
    std::lock_guard<std::mutex> lock(mutex_);
    detached_ = true;
    if (strict_mode_) { strict_mutation_ = true; ++strict_epoch_; }
    list_directory_ = nullptr;
    read_content_ = nullptr;
    content_.clear();
    dirty_paths_.clear();
    dirty_global_ = false;
}
