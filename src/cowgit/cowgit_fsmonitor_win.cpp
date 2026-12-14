#include "cowgit_fsmonitor_win.h"
#include "cowgit_index_seed_win.h"
#include "cowgit_git.h"
#include "gitfs/fsmonitor_pipe_win.h"
#include "unionfs/overlayfs.h"
#include "vfsbridge/vfsbridge.h"
#include "vfsbridge/view_mutation.h"
#include <objbase.h>

#include <algorithm>
#include <charconv>
#include <filesystem>
#include <map>
#include <mutex>
#include <set>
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

bool read_directories(const fs::path &gitdir, const std::string &head, Directories &dirs) {
    const auto result = run_process({"git", "--no-lazy-fetch", "--no-replace-objects",
        "--git-dir", to_generic_string(gitdir), "ls-tree", "--full-tree", "-rdz",
        "--name-only", head.substr(0, 40)});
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
    char oid[42]{};
    DWORD bytes = 0;
    FILETIME time{};
    if (!ReadFile(raw, oid, sizeof(oid), &bytes, nullptr) || bytes != 41 || oid[40] != '\n' ||
        !GetFileTime(raw, nullptr, nullptr, &time)) return {};
    std::string value(oid, 40);
    if (value.find_first_not_of("0123456789abcdef") != std::string::npos) return {};
    const uint64_t ticks = (uint64_t(time.dwHighDateTime) << 32) | time.dwLowDateTime;
    if (checkout) *checkout = ticks;
    return value + ":" + std::to_string(ticks);
}

namespace {

class Monitor final : public WorktreeMonitor, private ViewMutationSink {
public:
    Monitor(const std::wstring &mount, const fs::path &upper, const fs::path &gitdir)
        : upper_(upper), head_(gitdir / "HEAD"), initial_head_(detached_head(head_)),
          server_(mount, fsmonitor::Host::CowGit,
                  [this](const std::string &token) { return query(token); }) {}

    bool start(ViewMutationSource &source, bool fresh_cursor) {
        generation_ = fresh_cursor ? fresh_monitor_generation(initial_head_) : new_generation();
        if (initial_head_.empty() || generation_.empty()) return false;
        subscription_ = source.subscribe(*this);
        return subscription_ && read_directories(head_.parent_path(), initial_head_, dirs_) &&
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
        {
            std::lock_guard<std::mutex> guard(mu_);
            changed.swap(pending_);
            gap = gap_ || unavailable_;
            gap_ = false;
        }
        // Events during this scan stay pending for the next request.
        const bool valid = !gap && collect_upper(upper_, dirs_, current) &&
                           detached_head(head_) == initial_head_;
        uint64_t since = 0;
        bool incremental = valid && parse_cursor(token, since);
        // Only the pipe thread touches the journal; callbacks enqueue into pending_.
        for (const auto &path : previous_)
            if (!current.count(path)) changed.insert(path);
        previous_ = std::move(current);
        if (!changed.empty()) {
            ++sequence_;
            for (const auto &path : changed) journal_[path] = sequence_;
        }
        if (valid && journal_.size() > kMaxEntries) {
            // Widen replay for old cursors, never move a notification earlier.
            Paths replay;
            for (const auto &entry : journal_) replay.insert(entry.first);
            if (compact_siblings(replay)) {
                journal_.clear();
                for (const auto &path : replay) journal_[path] = sequence_;
            }
        }
        if (!valid || journal_.size() > kMaxEntries) {
            journal_.clear();
            floor_ = ++sequence_;
            incremental = false;
        }
        std::string reply = valid ? generation_ + std::to_string(sequence_) : "cg:invalid";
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

    fs::path upper_, head_;
    std::string initial_head_, generation_;
    Directories dirs_;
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
    const std::wstring &gitdir, bool fresh_cursor) {
    std::error_code ec;
    if (!fs::is_regular_file(fs::path(gitdir) / kCheckoutClockMarker, ec)) return {};
    auto source = frontend.mutation_source();
    if (!source) return {};
    auto monitor = std::make_unique<Monitor>(mount, upper, gitdir);
    if (!monitor->start(*source, fresh_cursor)) return {};
    return monitor;
}

int run_fsmonitor_hook(int argc, char **argv) {
    if (argc != 3 || std::string(argv[1]) != "2") return 1;
    return fsmonitor::hook(fsmonitor::Host::CowGit, argv[2]);
}

} // namespace cowgit
