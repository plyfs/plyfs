#include "overlay_view_source.h"

#include <windows.h>
#include <algorithm>
#include <cerrno>
#include <cwctype>
#include <set>

namespace {

static std::wstring join_path(const std::wstring &parent,
                              const std::wstring &name) {
    return parent.empty() ? name : parent + L"\\" + name;
}

static bool ordinal_less(const std::wstring &a, const std::wstring &b) {
    int result = CompareStringOrdinal(a.c_str(), (int)a.size(),
                                      b.c_str(), (int)b.size(), TRUE);
    return result == CSTR_LESS_THAN;
}

static void fnv_mix(uint64_t *hash, const void *data, size_t size) {
    const auto *bytes = static_cast<const uint8_t *>(data);
    for (size_t i = 0; i < size; ++i) {
        *hash ^= bytes[i];
        *hash *= 1099511628211ull;
    }
}

} // namespace

OverlayViewSource::OverlayViewSource(OverlayFs *overlay)
    : overlay_(overlay) {}

void OverlayViewSource::detach() {
    changes_.close();
    std::lock_guard<std::mutex> lock(mutex_);
    overlay_ = nullptr;
    content_.clear();
}

void OverlayViewSource::notify_change(const ViewChange &change) {
    // 变更事件只负责让订阅者进入 slow path；快照重建仍由宿主控制，
    // 因而不会在驱动回调线程里执行递归 readdir 或内容读取。
    changes_.publish(change);
}

uint64_t OverlayViewSource::make_source_revision(const std::wstring &path,
                                                 const FileStat &stat) {
    uint64_t hash = 1469598103934665603ull;
    for (wchar_t ch : path) {
        wchar_t folded = (wchar_t)towlower(ch);
        fnv_mix(&hash, &folded, sizeof(folded));
    }
    fnv_mix(&hash, &stat.file_size, sizeof(stat.file_size));
    fnv_mix(&hash, &stat.last_write_time, sizeof(stat.last_write_time));
    fnv_mix(&hash, &stat.attributes, sizeof(stat.attributes));
    fnv_mix(&hash, &stat.index_number, sizeof(stat.index_number));
    return hash;
}

ContentId OverlayViewSource::make_content_id(const std::wstring &path,
                                             const FileStat &stat) {
    ContentId id;
    uint64_t base = make_source_revision(path, stat);
    for (size_t lane = 0; lane < 4; ++lane) {
        uint64_t hash = base ^ (0x9e3779b97f4a7c15ull * (lane + 1));
        uint64_t lane_value = (uint64_t)lane;
        fnv_mix(&hash, &lane_value, sizeof(lane_value));
        for (size_t i = 0; i < 8; ++i)
            id.bytes[lane * 8 + i] = (uint8_t)(hash >> (i * 8));
    }
    return id;
}

bool OverlayViewSource::same_source(const FileStat &a, const FileStat &b) {
    return a.file_size == b.file_size &&
           a.last_write_time == b.last_write_time &&
           a.attributes == b.attributes &&
           a.index_number == b.index_number &&
           a.is_directory == b.is_directory;
}

int OverlayViewSource::build_snapshot(ViewSnapshotSink &sink,
                                      uint64_t *generation) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!generation)
        return EINVAL;
    if (!overlay_)
        return EAGAIN;

    uint64_t current = next_generation_.fetch_add(1);
    content_.clear();
    ViewEntry root;
    root.relative_path = L"";
    root.kind = ViewEntryKind::Directory;
    root.stat.is_directory = true;
    root.stat.attributes = FILE_ATTRIBUTE_DIRECTORY;
    root.completeness = DirectoryCompleteness::Complete;
    root.opaque = is_opaque_dir(overlay_->upper_backend(), L"");
    root.source_revision = current;
    int rc = sink.add(root);
    if (rc != 0)
        return rc;

    rc = walk_directory(L"", sink, current);
    if (rc != 0) {
        return rc;
    }
    *generation = current;
    return 0;
}

int OverlayViewSource::walk_directory(const std::wstring &path,
                                      ViewSnapshotSink &sink,
                                      uint64_t generation) {
    std::vector<DirEntry> visible;
    int rc = overlay_->readdir(path, &visible);
    if (rc != 0)
        return rc;
    std::sort(visible.begin(), visible.end(),
              [](const DirEntry &a, const DirEntry &b) {
                  return ordinal_less(a.name, b.name);
              });

    for (const auto &dir_entry : visible) {
        if (dir_entry.name == L"." || dir_entry.name == L"..")
            continue;
        std::wstring child_path = join_path(path, dir_entry.name);
        LookupResult lookup = overlay_->lookup(child_path);
        if (lookup.layer == Layer::NotFound ||
            lookup.layer == Layer::Whiteouted)
            return EAGAIN;

        ViewEntry entry;
        entry.relative_path = child_path;
        entry.stat = lookup.stat;
        entry.source_revision = make_source_revision(child_path, lookup.stat);

        bool reparse = (lookup.stat.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        Backend *lower_backend = lookup.layer == Layer::Lower
            ? overlay_->visible_lower_backend(child_path) : nullptr;
        if (lookup.stat.is_directory && !reparse) {
            entry.kind = ViewEntryKind::Directory;
            entry.completeness = DirectoryCompleteness::Complete;
            entry.opaque = is_opaque_dir(overlay_->upper_backend(), child_path);
        } else if (lower_backend && !reparse && lower_backend->is_readonly()) {
            entry.kind = ViewEntryKind::ImmutableFile;
            entry.content_id = make_content_id(child_path, lookup.stat);
            content_[entry.content_id] = {child_path, lookup.stat};
        } else {
            entry.kind = ViewEntryKind::Passthrough;
        }

        rc = sink.add(entry);
        if (rc != 0)
            return rc;
        if (entry.kind == ViewEntryKind::Directory) {
            rc = walk_directory(child_path, sink, generation);
            if (rc != 0)
                return rc;
        }
    }

    // OverlayFs::readdir 会隐藏 whiteout；manifest 额外保留显式 tombstone。
    std::vector<DirEntry> upper_entries;
    if (overlay_->upper_backend()->readdir(path, &upper_entries) == 0) {
        std::sort(upper_entries.begin(), upper_entries.end(),
                  [](const DirEntry &a, const DirEntry &b) {
                      return ordinal_less(a.name, b.name);
                  });
        for (const auto &entry : upper_entries) {
            if (!is_whiteout_name(entry.name))
                continue;
            ViewEntry tombstone;
            tombstone.relative_path = join_path(
                path, from_whiteout_name(entry.name));
            tombstone.kind = ViewEntryKind::Tombstone;
            tombstone.source_revision = generation;
            rc = sink.add(tombstone);
            if (rc != 0)
                return rc;
        }
    }
    return 0;
}

int OverlayViewSource::read_content(const ContentId &id, void *buffer,
                                    size_t size, uint64_t offset,
                                    size_t *bytes_read) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!bytes_read || (size != 0 && !buffer))
        return EINVAL;
    *bytes_read = 0;
    if (!overlay_)
        return EAGAIN;
    auto it = content_.find(id);
    if (it == content_.end())
        return ENOENT;

    LookupResult current = overlay_->lookup(it->second.path);
    if (current.layer != Layer::Lower ||
        !same_source(current.stat, it->second.stat))
        return EAGAIN;
    return overlay_->read_visible(it->second.path, buffer, size,
                                  offset, bytes_read);
}
