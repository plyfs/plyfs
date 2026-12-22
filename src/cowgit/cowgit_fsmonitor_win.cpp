#include "cowgit_fsmonitor_win.h"
#include "cowgit_index_seed_win.h"
#include "cowgit_git.h"
#include "gitfs/fsmonitor_pipe_win.h"
#include "unionfs/overlayfs.h"
#ifdef PLYFS_HAVE_SLAB_BACKEND
#include "unionfs/slab_backend.h"
#endif
#include "vfsbridge/vfsbridge.h"
#include "vfsbridge/view_mutation.h"
#include <objbase.h>

#include <algorithm>
#include <charconv>
#include <filesystem>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <vector>

namespace cowgit {
namespace {
using Paths = std::set<std::string>;

constexpr size_t kMaxEntries = 4096;
constexpr size_t kMaxScan = 65536;
constexpr size_t kDenseDirectory = 256;

// Git uses "dir/" to invalidate tracked descendants, but trims the slash
// before invalidating the untracked cache. Keep a real child to dirty that
// directory's own listing. Never discard a nested directory's evidence.
bool compact_siblings(Paths &paths) {
    if (paths.size() <= kDenseDirectory) return true;
    std::map<std::string, std::vector<Paths::iterator>> groups;
    for (auto it = paths.begin(); it != paths.end(); ++it) {
        const auto slash = it->rfind('/');
        if (slash == std::string::npos || slash == it->size() - 1) continue;
        groups[it->substr(0, slash)].push_back(it);
    }
    for (const auto &[dir, children] : groups) {
        if (children.size() <= kDenseDirectory) continue;
        for (size_t i = 1; i < children.size(); ++i) paths.erase(children[i]);
        paths.insert(dir);
        paths.insert(dir + "/");
    }
    return paths.size() <= kMaxEntries;
}

bool add_path(Paths &paths, std::wstring path, bool subtree) {
    for (auto &c : path) {
        if (c == L'\\') c = L'/';
        if (c < 32 || c > 126) return false;
    }
    if (path.empty() || path.size() > 1024 || path.front() == L'/' ||
        path.back() == L'/' || path.find(L':') != std::wstring::npos)
        return false;
    if (subtree) path.push_back(L'/');
    paths.emplace(path.begin(), path.end());
    return paths.size() <= kMaxEntries || compact_siblings(paths);
}

// A bypass writer can replace a tracked file with an empty directory. Report
// such directories, but not ordinary copy-up parents (e.g. the whole src/).
// Resolve the immutable tree once, never the mutable index or working tree.
using Directories = std::set<std::wstring>;

bool read_directories(const fs::path &gitdir, const std::string &commit_sha, Directories &dirs) {
    dirs.clear();
    const auto result = run_process({"git", "--no-lazy-fetch", "--no-replace-objects",
        "--git-dir", to_generic_string(gitdir), "ls-tree", "--full-tree", "-rdz",
        "--name-only", commit_sha});
    if (result.exit_code) return false;
    const auto &names = result.stdout_str;
    for (size_t start = 0; start < names.size();) {
        const auto end = names.find('\0', start);
        if (end == std::string::npos) return false;
        std::wstring dir(names.begin() + start, names.begin() + end);
        std::replace(dir.begin(), dir.end(), L'/', L'\\');
        dirs.insert(std::move(dir));
        start = end + 1;
    }
    return true;
}

bool diff_commits(const fs::path &gitdir, const std::string &old_sha,
                  const std::string &new_sha, Paths &paths) {
    const auto result = run_process({"git", "--no-lazy-fetch", "--no-replace-objects",
        "--git-dir", to_generic_string(gitdir), "diff-tree", "--no-commit-id",
        "-r", "--name-only", "-z", old_sha, new_sha});
    if (result.exit_code != 0) return false;
    const auto &names = result.stdout_str;
    for (size_t start = 0; start < names.size();) {
        const auto end = names.find('\0', start);
        if (end == std::string::npos) return false;
        std::wstring wp(names.begin() + start, names.begin() + end);
        if (!add_path(paths, wp, false)) return false;
        // Also invalidate potential subtree in case a file <-> dir replacement occurred.
        if (!add_path(paths, wp, true)) return false;
        start = end + 1;
    }
    return true;
}

bool is_hex_oid(const std::string &s) {
    return (s.size() == 40 || s.size() == 64) &&
           s.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos;
}

bool read_file_with_mtime(const fs::path &p, std::string *content_out, uint64_t *mtime_out) {
    HANDLE raw = CreateFileW(p.c_str(), GENERIC_READ,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (raw == INVALID_HANDLE_VALUE) return false;
    std::unique_ptr<void, decltype(&CloseHandle)> file(raw, CloseHandle);
    LARGE_INTEGER sz{};
    FILETIME ft{};
    if (!GetFileSizeEx(raw, &sz) || sz.QuadPart < 0 || sz.QuadPart > (16LL << 20) ||
        !GetFileTime(raw, nullptr, nullptr, &ft)) return false;
    std::string buf(static_cast<size_t>(sz.QuadPart), '\0');
    size_t off = 0;
    while (off < buf.size()) {
        DWORD got = 0;
        const DWORD want = static_cast<DWORD>(std::min<size_t>(buf.size() - off, 1u << 20));
        if (!ReadFile(raw, buf.data() + off, want, &got, nullptr)) return false;
        if (got == 0) break;
        off += got;
    }
    buf.resize(off);
    if (content_out) *content_out = std::move(buf);
    if (mtime_out) *mtime_out = (uint64_t(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    return true;
}

std::string trim_eol(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '\t')) {
        s.pop_back();
    }
    return s;
}

std::string lower_hex_oid(std::string s) {
    for (char &c : s) {
        if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

struct HeadState {
    bool is_detached = false;
    std::string commit_sha; // 40-char (SHA-1) or 64-char (SHA-256) lowercase hex; empty if unreadable/unborn
    std::string ref_name;   // e.g. "refs/heads/main" when symbolic
    uint64_t head_mtime = 0;
    std::string key;        // unique identity for change detection
};

HeadState read_head_state(const fs::path &gitdir) {
    HeadState st;
    std::string head_raw;
    uint64_t head_mtime = 0;
    if (!read_file_with_mtime(gitdir / "HEAD", &head_raw, &head_mtime)) return st;
    st.head_mtime = head_mtime;
    std::string line = trim_eol(std::move(head_raw));
    if (is_hex_oid(line)) {
        st.is_detached = true;
        st.commit_sha = lower_hex_oid(line);
        st.key = st.commit_sha + ":" + std::to_string(head_mtime);
        return st;
    }
    if (line.rfind("ref: ", 0) != 0) return st;
    std::string ref = trim_eol(line.substr(5));
    std::replace(ref.begin(), ref.end(), '\\', '/');
    if (ref.empty()) return st;

    // Resolve commondir for linked worktrees
    fs::path common = gitdir;
    std::string cd_raw;
    if (read_file_with_mtime(gitdir / "commondir", &cd_raw, nullptr)) {
        std::string cd = trim_eol(std::move(cd_raw));
        if (!cd.empty()) {
            fs::path p(cd);
            common = p.is_absolute() ? p : (gitdir / p).lexically_normal();
        }
    }

    auto try_loose_ref = [&](const fs::path &root) -> bool {
        std::string val;
        uint64_t rm = 0;
        if (!read_file_with_mtime(root / fs::u8path(ref), &val, &rm)) return false;
        val = trim_eol(std::move(val));
        if (!is_hex_oid(val)) return false;
        st.is_detached = false;
        st.ref_name = ref;
        st.commit_sha = lower_hex_oid(val);
        st.key = "ref:" + ref + ":" + st.commit_sha + ":" + std::to_string(rm) + ":" + std::to_string(head_mtime);
        return true;
    };
    if (try_loose_ref(gitdir) || (common != gitdir && try_loose_ref(common))) {
        return st;
    }

    // Fallback to packed-refs (supports both 40-char SHA-1 and 64-char SHA-256 OIDs)
    std::string packed;
    uint64_t pm = 0;
    if (read_file_with_mtime(common / "packed-refs", &packed, &pm)) {
        std::istringstream iss(packed);
        std::string pl;
        while (std::getline(iss, pl)) {
            pl = trim_eol(std::move(pl));
            if (pl.empty() || pl[0] == '#' || pl[0] == '^') continue;
            const auto sp = pl.find(' ');
            if (sp != std::string::npos && (sp == 40 || sp == 64) &&
                pl.compare(sp + 1, pl.size() - (sp + 1), ref) == 0 &&
                is_hex_oid(pl.substr(0, sp))) {
                st.is_detached = false;
                st.ref_name = ref;
                st.commit_sha = lower_hex_oid(pl.substr(0, sp));
                st.key = "ref:" + ref + ":" + st.commit_sha + ":p" + std::to_string(pm) + ":" + std::to_string(head_mtime);
                return st;
            }
        }
    }

    // Fallback to Git 3.0 reftable backend (HEAD stub is "ref: refs/heads/.invalid" or reftable/ exists)
    std::error_code rec;
    if (ref == "refs/heads/.invalid" ||
        fs::is_directory(common / "reftable", rec) ||
        fs::is_directory(gitdir / "reftable", rec)) {
        uint64_t tm_local = 0;
        uint64_t tm_common = 0;
        read_file_with_mtime(gitdir / "reftable" / "tables.list", nullptr, &tm_local);
        read_file_with_mtime(common / "reftable" / "tables.list", nullptr, &tm_common);
        auto rev = run_process({"git", "--no-lazy-fetch", "--no-replace-objects",
            "--git-dir", to_generic_string(gitdir), "rev-parse", "--verify", "-q", "HEAD"});
        std::string oid = trim_eol(std::move(rev.stdout_str));
        if (rev.exit_code == 0 && is_hex_oid(oid)) {
            auto sym = run_process({"git", "--no-lazy-fetch", "--no-replace-objects",
                "--git-dir", to_generic_string(gitdir), "symbolic-ref", "-q", "HEAD"});
            st.commit_sha = lower_hex_oid(std::move(oid));
            if (sym.exit_code == 0 && !trim_eol(sym.stdout_str).empty()) {
                st.is_detached = false;
                st.ref_name = trim_eol(std::move(sym.stdout_str));
                st.key = "reftable:" + st.ref_name + ":" + st.commit_sha + ":" +
                         std::to_string(tm_local) + ":" + std::to_string(tm_common);
            } else {
                st.is_detached = true;
                st.key = "reftable:" + st.commit_sha + ":" +
                         std::to_string(tm_local) + ":" + std::to_string(tm_common);
            }
            return st;
        }
    }
    return st;
}

#ifdef PLYFS_HAVE_SLAB_BACKEND
struct SlabStamp {
    uint64_t size = 0;
    uint64_t mtime = 0;
    bool operator==(const SlabStamp &o) const { return size == o.size && mtime == o.mtime; }
};

bool stat_slab_file(const fs::path &upper, SlabStamp *out) {
    const fs::path slab_file = upper / L"upper.slab";
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(slab_file.c_str(), GetFileExInfoStandard, &fad) ||
        (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return false;
    }
    if (out) {
        out->size = (uint64_t(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
        out->mtime = (uint64_t(fad.ftLastWriteTime.dwHighDateTime) << 32) | fad.ftLastWriteTime.dwLowDateTime;
    }
    return true;
}

bool collect_slab_upper(const fs::path &upper, const Directories &dirs, Paths &paths,
                        SlabStamp *cache_stamp, Paths *cache_paths, bool *cache_valid) {
    SlabStamp cur{};
    if (!stat_slab_file(upper, &cur)) return false;
    if (*cache_valid && cur == *cache_stamp) {
        paths = *cache_paths;
        return true;
    }

    auto slab = plyfs::make_slab_backend_readonly(upper.wstring());
    if (!slab) return false;

    Paths result;
    size_t entries = 0, directories = 0;
    std::vector<std::wstring> todo{L""};
    while (!todo.empty()) {
        auto rel_w = std::move(todo.back());
        todo.pop_back();
        std::vector<DirEntry> dir_entries;
        if (slab->readdir(rel_w, &dir_entries) != 0) return false;
        const std::wstring prefix = rel_w.empty() ? L"" : (rel_w + L"\\");
        for (const auto &de : dir_entries) {
            const std::wstring &name = de.name;
            if (name.empty() || name == L"." || name == L"..") continue;
            if (++entries > kMaxScan ||
                name == opaque_marker_name() || name == L".opaque" ||
                is_internal_tmp_name(name) || _wcsicmp(name.c_str(), L".git") == 0) {
                return false;
            }
            if (de.attributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (++directories > kMaxEntries ||
                    std::count(prefix.begin(), prefix.end(), L'\\') >= 64) return false;
                std::wstring child = prefix + name;
                if (!dirs.count(child) && !add_path(result, child, false)) return false;
                todo.push_back(std::move(child));
                continue;
            }
            bool deleted = false;
            std::wstring logical_name = name;
            if (is_whiteout_name(name)) {
                deleted = true;
                logical_name = from_whiteout_name(name);
            } else if (name.size() > 3 && name.compare(name.size() - 3, 3, L".wh") == 0) {
                deleted = true;
                logical_name = name.substr(0, name.size() - 3);
            }
            std::wstring path = prefix + logical_name;
            if (!add_path(result, path, false)) return false;
            if (deleted && !add_path(result, path, true)) return false;
        }
    }
    if (!compact_siblings(result)) return false;
    *cache_stamp = cur;
    *cache_paths = result;
    *cache_valid = true;
    paths = std::move(result);
    return true;
}
#endif

// Notifications arrive on close. Recheck the upper even for dense directories
// to cover bypass writes, unclosed files, nested caches and unsafe entries.
// Use attributes from enumeration instead of opening every path a second time.
bool collect_upper(const fs::path &upper, const Directories &dirs, Paths &paths) {
    size_t entries = 0, directories = 0;
    std::vector<std::wstring> todo{L""};
    while (!todo.empty()) {
        auto prefix = std::move(todo.back());
        todo.pop_back();
        auto dir = upper / prefix;
        if (GetFileAttributesW(dir.c_str()) & FILE_ATTRIBUTE_REPARSE_POINT) return false;
        WIN32_FIND_DATAW data;
        HANDLE raw = FindFirstFileExW((dir / L"*").c_str(), FindExInfoBasic, &data,
                                      FindExSearchNameMatch, nullptr, 0);
        if (raw == INVALID_HANDLE_VALUE) {
            if (GetLastError() == ERROR_FILE_NOT_FOUND) continue;
            return false;
        }
        std::unique_ptr<void, decltype(&FindClose)> search(raw, FindClose);
        do {
            std::wstring name(data.cFileName);
            if (name == L"." || name == L"..") continue;
            if (++entries > kMaxScan || (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
                name == opaque_marker_name() || is_internal_tmp_name(name) ||
                _wcsicmp(name.c_str(), L".git") == 0) return false;
            if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (++directories > kMaxEntries ||
                    std::count(prefix.begin(), prefix.end(), L'\\') >= 64) return false;
                auto child = prefix + name;
                if (!dirs.count(child) && !add_path(paths, child, false)) return false;
                child.push_back(L'\\');
                todo.push_back(std::move(child));
                continue;
            }
            const bool deleted = is_whiteout_name(name);
            auto path = prefix + (deleted ? from_whiteout_name(name) : name);
            if (!add_path(paths, path, false)) return false;
            // A whiteout alone does not say whether a whole directory vanished.
            if (deleted && !add_path(paths, path, true)) return false;
        } while (FindNextFileW(raw, &data));
        if (GetLastError() != ERROR_NO_MORE_FILES) return false;
    }
    return compact_siblings(paths);
}

std::string new_generation() {
    GUID id{};
    wchar_t guid[40]{};
    if (FAILED(CoCreateGuid(&id)) || !StringFromGUID2(id, guid, 40)) return {};
    return "cg:" + std::string(guid + 1, guid + 37) + ":";
}

} // namespace

// Each worker serves one mount. The lower factory runs on the frontend thread,
// before the pipe starts. Never recover the nonce from an on-disk index.
std::string fresh_monitor_generation(const std::string &head) {
    static const std::string nonce = new_generation();
    return nonce.empty() || head.empty() ? std::string{} : nonce + head + ":";
}

std::string detached_head(const fs::path &head, uint64_t *checkout) {
    // Read both values from the same file, preserving sub-second FILETIME.
    HANDLE raw = CreateFileW(head.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                             nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (raw == INVALID_HANDLE_VALUE) return {};
    std::unique_ptr<void, decltype(&CloseHandle)> file(raw, CloseHandle);
    char oid[66]{};
    DWORD bytes = 0;
    FILETIME time{};
    if (!ReadFile(raw, oid, sizeof(oid), &bytes, nullptr) ||
        !((bytes == 41 && oid[40] == '\n') || (bytes == 65 && oid[64] == '\n')) ||
        !GetFileTime(raw, nullptr, nullptr, &time)) return {};
    std::string value(oid, bytes - 1);
    if (value.find_first_not_of("0123456789abcdef") != std::string::npos) return {};
    const uint64_t ticks = (uint64_t(time.dwHighDateTime) << 32) | time.dwLowDateTime;
    if (checkout) *checkout = ticks;
    return value + ":" + std::to_string(ticks);
}

namespace {

class Monitor final : public WorktreeMonitor, private ViewMutationSink {
public:
    Monitor(const std::wstring &mount, const fs::path &upper, const fs::path &gitdir, bool detached_clock)
        : upper_(upper), gitdir_(gitdir), head_(gitdir / "HEAD"),
          detached_clock_(detached_clock),
          current_head_(read_head_state(gitdir)),
          server_(mount, fsmonitor::Host::CowGit,
                  [this](const std::string &token) { return query(token); }) {}

    bool start(ViewMutationSource &source, bool fresh_cursor) {
        if (current_head_.commit_sha.empty()) return false;
        if (fresh_cursor && current_head_.is_detached) {
            generation_ = fresh_monitor_generation(current_head_.key);
        } else {
            generation_ = new_generation();
        }
        if (generation_.empty()) return false;
        subscription_ = source.subscribe(*this);
        return subscription_ && read_directories(gitdir_, current_head_.commit_sha, dirs_) &&
               server_.start();
    }

    ~Monitor() override {
        server_.stop();
        if (subscription_) subscription_->stop();
    }

private:
    void on_mutation(const ViewMutation &change) override {
        std::lock_guard<std::mutex> guard(mu_);
        if (gap_) return;
        gap_ = !add_path(pending_, change.relative_path, change.scope == ViewMutationScope::Subtree);
        if (!gap_ && change.kind == ViewMutationKind::Renamed)
            gap_ = !add_path(pending_, change.destination_path,
                             change.destination_scope == ViewMutationScope::Subtree);
    }

    void source_unavailable() override {
        std::lock_guard<std::mutex> guard(mu_);
        unavailable_ = true;
    }

    bool collect_effective_upper(Paths &current) {
#ifdef PLYFS_HAVE_SLAB_BACKEND
        if (stat_slab_file(upper_, nullptr)) {
            return collect_slab_upper(upper_, dirs_, current,
                                      &slab_cache_stamp_, &slab_cache_paths_, &slab_cache_valid_);
        }
#endif
        return collect_upper(upper_, dirs_, current);
    }

    // Git need not persist the returned token on every status. Keep the last
    // change per path so concurrent readers and old indices can replay it.
    bool parse_cursor(const std::string &token, uint64_t &position) const {
        if (token.compare(0, generation_.size(), generation_) != 0) return false;
        const auto end = token.data() + token.size();
        auto parsed = std::from_chars(token.data() + generation_.size(), end, position);
        return parsed.ec == std::errc{} && parsed.ptr == end &&
               position >= floor_ && position <= sequence_;
    }

    std::string query(const std::string &token) {
        Paths changed, current;
        bool gap;
        bool unavail;
        {
            std::lock_guard<std::mutex> guard(mu_);
            changed.swap(pending_);
            gap = gap_ || unavailable_;
            unavail = unavailable_;
            gap_ = false;
        }

        // Check HEAD dynamically so branch worktrees, `git commit`, `git switch`,
        // and `git reset` keep FSMonitor healthy instead of permanently invalidating it.
        const HeadState cur_head = read_head_state(gitdir_);
        bool head_ok = !cur_head.commit_sha.empty();
        bool force_one_refresh = false;
        if (head_ok && cur_head.key != current_head_.key) {
            const bool commit_changed = (cur_head.commit_sha != current_head_.commit_sha);
            if (detached_clock_ && (cur_head.is_detached || current_head_.is_detached)) {
                // gitfs-detached projects HEAD mtime onto lower files; any detached HEAD
                // update shifts lower timestamps globally, so trigger ONE clean refresh
                // and then resume incremental tracking with a fresh cursor.
                force_one_refresh = true;
                if (commit_changed) {
                    if (!read_directories(gitdir_, cur_head.commit_sha, dirs_)) head_ok = false;
#ifdef PLYFS_HAVE_SLAB_BACKEND
                    slab_cache_valid_ = false;
#endif
                }
            } else if (commit_changed) {
                // Standard gitfs keeps a constant mount_time_ across branch commits:
                // diff-tree yields the exact changed paths (zero full scan on git commit!).
                if (!diff_commits(gitdir_, current_head_.commit_sha, cur_head.commit_sha, changed) ||
                    !read_directories(gitdir_, cur_head.commit_sha, dirs_)) {
                    force_one_refresh = true;
                }
#ifdef PLYFS_HAVE_SLAB_BACKEND
                slab_cache_valid_ = false;
#endif
            }
            if (head_ok) {
                current_head_ = cur_head;
            }
        }

        // Events during this scan stay pending for the next request.
        const bool upper_ok = head_ok && !unavail && collect_effective_upper(current);
        const bool valid = upper_ok && !gap;

        uint64_t since = 0;
        bool incremental = valid && !force_one_refresh && parse_cursor(token, since);
        // Only the pipe thread touches the journal; callbacks enqueue into pending_.
        for (const auto &path : previous_)
            if (!current.count(path)) changed.insert(path);
        previous_ = std::move(current);
        if (!changed.empty()) {
            ++sequence_;
            for (const auto &path : changed) journal_[path] = sequence_;
        }
        if (valid && !force_one_refresh && journal_.size() > kMaxEntries) {
            // Widen replay for old cursors, never move a notification earlier.
            Paths replay;
            for (const auto &entry : journal_) replay.insert(entry.first);
            if (compact_siblings(replay)) {
                journal_.clear();
                for (const auto &path : replay) journal_[path] = sequence_;
            }
        }
        if (!valid || force_one_refresh || journal_.size() > kMaxEntries) {
            journal_.clear();
            floor_ = ++sequence_;
            incremental = false;
        }
        // Issue a valid fresh cursor whenever upper_ok && head_ok && !unavail,
        // even after a one-time refresh (e.g. gap or detached HEAD transition),
        // so the very next `git status` immediately returns to fast incremental mode.
        const bool cursor_valid = upper_ok && head_ok && !unavail;
        std::string reply = cursor_valid ? (generation_ + std::to_string(sequence_)) : "cg:invalid";
        reply.push_back('\0');
        if (!incremental) {
            reply.append("/\0", 2);
        } else {
            Paths candidates = previous_;
            for (const auto &[path, seq] : journal_)
                if (seq > since) candidates.insert(path);
            compact_siblings(candidates);
            for (const auto &path : candidates) {
                reply += path;
                reply.push_back('\0');
            }
        }
        return reply;
    }

    fs::path upper_, gitdir_, head_;
    bool detached_clock_ = true;
    HeadState current_head_;
    std::string generation_;
    Directories dirs_;
#ifdef PLYFS_HAVE_SLAB_BACKEND
    SlabStamp slab_cache_stamp_{};
    Paths slab_cache_paths_;
    bool slab_cache_valid_ = false;
#endif
    std::map<std::string, uint64_t> journal_;
    uint64_t sequence_ = 0, floor_ = 0;
    Paths previous_;
    std::mutex mu_;
    Paths pending_;
    bool gap_ = false;
    bool unavailable_ = false;
    std::unique_ptr<ViewMutationSubscription> subscription_;
    fsmonitor::PipeServer server_;
};

} // namespace

std::unique_ptr<WorktreeMonitor> start_worktree_monitor(
    VfsFrontend &frontend, const std::wstring &mount, const std::wstring &upper,
    const std::wstring &gitdir, bool fresh_cursor, bool detached_clock) {
    std::error_code ec;
    const bool has_clock_marker = fs::is_regular_file(fs::path(gitdir) / kCheckoutClockMarker, ec);
    // If index seeding fell back to standard `gitfs` (no checkout-clock marker),
    // still start the monitor cleanly in standard dynamic-HEAD mode.
    const bool effective_detached_clock = detached_clock && has_clock_marker;
    const bool effective_fresh_cursor = fresh_cursor && has_clock_marker;
    auto source = frontend.mutation_source();
    if (!source) return {};
    auto monitor = std::make_unique<Monitor>(mount, upper, gitdir, effective_detached_clock);
    if (!monitor->start(*source, effective_fresh_cursor)) return {};
    return monitor;
}

int run_fsmonitor_hook(int argc, char **argv) {
    if (argc != 3 || std::string(argv[1]) != "2") return 1;
    return fsmonitor::hook(fsmonitor::Host::CowGit, argv[2]);
}

} // namespace cowgit
