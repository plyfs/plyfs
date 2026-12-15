// Experimental first-status fast path for newly created Windows worktrees.
#include "cowgit_index_seed_win.h"
#include "cowgit_git.h"
#include "cowgit_fsmonitor_win.h"
#include "unionfs/overlayfs.h"
#include "vfsbridge/vfsbridge.h"

#include <windows.h>
#include <wincrypt.h>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace cowgit {
namespace {

constexpr size_t kChecksum = 20;
constexpr size_t kHeader = 12;
constexpr size_t kEntry = 62;
constexpr char kSeedCacheMagic[8] = {'C', 'G', 'S', 'D', '0', '0', '0', '1'};

fs::path g_seed_cache_dir;

struct PatchedEntry {
    uint32_t offset = 0;
    uint32_t file_size = 0;
};

std::string file_stamp_token(const fs::path &p) {
    if (p.empty()) return "none";
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &fad)) {
        return "absent";
    }
    const uint64_t sz = (uint64_t(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
    const uint64_t mt = (uint64_t(fad.ftLastWriteTime.dwHighDateTime) << 32) | fad.ftLastWriteTime.dwLowDateTime;
    return std::to_string(fad.dwFileAttributes) + ":" + std::to_string(sz) + ":" + std::to_string(mt);
}

fs::path resolve_common_dir(const fs::path &gitdir) {
    std::string cd;
    if (read_text_file(gitdir / "commondir", &cd)) {
        while (!cd.empty() && (cd.back() == '\n' || cd.back() == '\r' || cd.back() == ' ')) cd.pop_back();
        if (!cd.empty()) {
            fs::path p(cd);
            return p.is_absolute() ? p : (gitdir / p).lexically_normal();
        }
    }
    return gitdir;
}

bool check_seed_config_and_attrs_sig(const fs::path &dir, std::string *attrs_sig_out) {
    const auto gitdir = to_generic_string(dir);
    const auto config = run_process({"git", "--git-dir", gitdir, "config", "--get-regexp",
        R"(^(core\.(autocrlf|sparsecheckout|ignorestat|fsmonitor|trustctime)|extensions\.(partialclone|objectformat)|remote\..*\.promisor)$)"});
    if (config.exit_code != 0 && config.exit_code != 1) return false;
    // `git config --get-regexp` emits entries from lowest to highest precedence
    // (system -> global -> local -> worktree). Keep the last (effective) value
    // for each key so a repo-local `core.autocrlf false` properly overrides a
    // system `/etc/gitconfig` default.
    std::unordered_map<std::string, std::string> effective;
    std::istringstream settings(config.stdout_str);
    std::string line;
    while (std::getline(settings, line)) {
        while (!line.empty() && line.back() == '\r') line.pop_back();
        const size_t sp = line.find(' ');
        if (sp == std::string::npos) return false;
        effective[line.substr(0, sp)] = line.substr(sp + 1);
    }
    for (const auto &[k, v] : effective) {
        if (!((k == "core.autocrlf" && v == "false") ||
              (k == "core.trustctime" && v == "true"))) {
            return false;
        }
    }

    if (attrs_sig_out) {
        const fs::path common = resolve_common_dir(dir);
        std::string sig = "info=" + file_stamp_token(common / "info" / "attributes");
        const auto ga = run_process({"git", "--git-dir", gitdir, "config", "--path", "--get", "core.attributesfile"});
        if (ga.exit_code == 0) {
            std::string p = ga.stdout_str;
            while (!p.empty() && (p.back() == '\n' || p.back() == '\r')) p.pop_back();
            sig += "|cfg=" + file_stamp_token(fs::u8path(p));
        } else {
            sig += "|cfg=unset";
        }
        if (const char *xdg = std::getenv("XDG_CONFIG_HOME"); xdg && *xdg) {
            sig += "|xdg=" + file_stamp_token(fs::u8path(xdg) / "git" / "attributes");
        } else if (const char *home = std::getenv("USERPROFILE"); home && *home) {
            sig += "|xdg=" + file_stamp_token(fs::u8path(home) / ".config" / "git" / "attributes");
        }
        *attrs_sig_out = std::move(sig);
    }
    return true;
}

bool try_load_seed_cache(const fs::path &cache_file,
                         const std::string &commit_sha,
                         const std::string &expected_attrs_sig,
                         const std::string &raw,
                         std::vector<uint64_t> *dirty_out,
                         std::vector<PatchedEntry> *patches_out) {
    if (raw.size() < kHeader + kChecksum) return false;
    std::ifstream ifs(cache_file, std::ios::binary);
    if (!ifs) return false;
    std::string buf((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    size_t pos = 0;
    auto take = [&](void *dst, size_t n) -> bool {
        if (pos + n > buf.size()) return false;
        std::memcpy(dst, buf.data() + pos, n);
        pos += n;
        return true;
    };
    char magic[8]{};
    char sha[40]{};
    char idx_sha1[kChecksum]{};
    uint32_t sig_len = 0, dirty_n = 0, patch_n = 0;
    if (!take(magic, 8) || std::memcmp(magic, kSeedCacheMagic, 8) != 0) return false;
    if (!take(sha, 40) || commit_sha.size() != 40 || std::memcmp(sha, commit_sha.data(), 40) != 0) return false;
    if (!take(idx_sha1, kChecksum)) return false;
    if (std::memcmp(idx_sha1, raw.data() + raw.size() - kChecksum, kChecksum) != 0) return false;
    if (!take(&sig_len, 4) || sig_len > 4096 || pos + sig_len > buf.size()) return false;
    if (sig_len != expected_attrs_sig.size() ||
        std::memcmp(buf.data() + pos, expected_attrs_sig.data(), sig_len) != 0) return false;
    pos += sig_len;
    if (!take(&dirty_n, 4) || !take(&patch_n, 4)) return false;
    if (dirty_n > (1u << 20) || patch_n > (1u << 24)) return false;
    const size_t expected_rem = size_t(dirty_n) * sizeof(uint64_t) + size_t(patch_n) * sizeof(PatchedEntry);
    if (pos + expected_rem != buf.size()) return false;
    dirty_out->resize(dirty_n);
    if (dirty_n && !take(dirty_out->data(), size_t(dirty_n) * sizeof(uint64_t))) return false;
    patches_out->resize(patch_n);
    if (patch_n && !take(patches_out->data(), size_t(patch_n) * sizeof(PatchedEntry))) return false;
    return true;
}

void save_seed_cache(const fs::path &cache_file,
                     const std::string &commit_sha,
                     const char *raw_index_sha1,
                     const std::string &attrs_sig,
                     const std::vector<uint64_t> &dirty,
                     const std::vector<PatchedEntry> &patches) {
    if (cache_file.empty() || commit_sha.size() != 40) return;
    std::error_code ec;
    fs::create_directories(cache_file.parent_path(), ec);
    const fs::path tmp = cache_file.string() + ".tmp." + std::to_string(GetCurrentProcessId());
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs) return;
        const uint32_t sig_len = static_cast<uint32_t>(attrs_sig.size());
        const uint32_t dirty_n = static_cast<uint32_t>(dirty.size());
        const uint32_t patch_n = static_cast<uint32_t>(patches.size());
        ofs.write(kSeedCacheMagic, 8);
        ofs.write(commit_sha.data(), 40);
        ofs.write(raw_index_sha1, kChecksum);
        ofs.write(reinterpret_cast<const char *>(&sig_len), 4);
        ofs.write(attrs_sig.data(), sig_len);
        ofs.write(reinterpret_cast<const char *>(&dirty_n), 4);
        ofs.write(reinterpret_cast<const char *>(&patch_n), 4);
        if (dirty_n) ofs.write(reinterpret_cast<const char *>(dirty.data()), static_cast<std::streamsize>(size_t(dirty_n) * sizeof(uint64_t)));
        if (patch_n) ofs.write(reinterpret_cast<const char *>(patches.data()), static_cast<std::streamsize>(size_t(patch_n) * sizeof(PatchedEntry)));
        ofs.flush();
        if (!ofs) {
            ofs.close();
            fs::remove(tmp, ec);
            return;
        }
    }
    if (!MoveFileExW(tmp.wstring().c_str(), cache_file.wstring().c_str(), MOVEFILE_REPLACE_EXISTING)) {
        fs::remove(tmp, ec);
    }
}

uint32_t read_be(const char *p) {
    const auto *s = reinterpret_cast<const unsigned char *>(p);
    return (uint32_t(s[0]) << 24) | (uint32_t(s[1]) << 16) | (uint32_t(s[2]) << 8) | s[3];
}

void write_be(char *p, uint32_t n) {
    for (int i = 3; i >= 0; --i, n >>= 8) p[i] = static_cast<char>(n);
}

bool index_checksum(const std::string &bytes, BYTE *digest) {
    DWORD size = kChecksum;
    return CryptHashCertificate(0, CALG_SHA1, 0, reinterpret_cast<const BYTE *>(bytes.data()),
                                static_cast<DWORD>(bytes.size() - kChecksum), digest, &size) &&
           size == kChecksum;
}

bool write_time(char *p, uint64_t filetime) {
    constexpr uint64_t epoch = 116444736000000000ULL;
    if (filetime <= epoch) return false;
    uint64_t ticks = filetime - epoch;
    if (ticks / 10000000 > UINT32_MAX) return false;
    write_be(p, static_cast<uint32_t>(ticks / 10000000));
    write_be(p + 4, static_cast<uint32_t>(ticks % 10000000) * 100);
    return true;
}

// Build the exact ls-tree -rz representation of this very limited index
// subset. Reject nonzero stages, flags, already refreshed entries and any
// extension other than the cache tree. Never reconstruct the index itself.
struct Entry {
    size_t offset;
    uint32_t ordinal;
};
using Offsets = std::unordered_map<std::string, Entry>;

bool parse_fresh_index(const std::string &raw, Offsets &offsets,
                       std::string &tree, std::string &paths) {
    if (raw.size() < kHeader + kChecksum || raw.size() > MAXDWORD ||
        raw.compare(0, 4, "DIRC") || read_be(raw.data() + 4) != 2) return false;
    const size_t end = raw.size() - kChecksum;
    BYTE digest[kChecksum];
    if (!index_checksum(raw, digest) || std::memcmp(raw.data() + end, digest, kChecksum)) return false;

    size_t pos = kHeader;
    const uint32_t count = read_be(raw.data() + 8);
    if (!count || count > (end - pos) / 64) return false;
    offsets.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        if (end - pos <= kEntry) return false;
        const char *p = raw.data() + pos;
        const size_t length = (static_cast<unsigned char>(p[60]) << 8) |
                              static_cast<unsigned char>(p[61]);
        const size_t stride = (kEntry + length + 8) & ~size_t(7);
        const auto mode = read_be(p + 24);
        if (!length || length >= 0xfff || stride > end - pos || p[kEntry + length] ||
            (mode != 0100644 && mode != 0100755) ||
            std::any_of(p, p + 24, [](char c) { return c != 0; }) ||
            std::any_of(p + 28, p + 40, [](char c) { return c != 0; })) return false;
        std::string path(p + kEntry, length);
        if (!offsets.emplace(path, Entry{pos, i}).second) return false;
        paths.append(path).push_back('\0');
        tree += mode == 0100644 ? "100644 blob " : "100755 blob ";
        constexpr char hex[] = "0123456789abcdef";
        for (size_t j = 40; j < 60; ++j) {
            auto b = static_cast<unsigned char>(p[j]);
            tree += hex[b >> 4];
            tree += hex[b & 15];
        }
        tree.append("\t").append(path).push_back('\0');
        pos += stride;
    }
    return pos == end || (end - pos >= 8 && raw.compare(pos, 4, "TREE") == 0 &&
                          read_be(raw.data() + pos + 4) == end - pos - 8);
}

bool plain_detached_tree(const fs::path &dir, const std::string &tree, const std::string &paths,
                         const std::string &head, std::string *attrs_sig_out) {
    if (!check_seed_config_and_attrs_sig(dir, attrs_sig_out)) return false;
    const auto gitdir = to_generic_string(dir);
    const auto ls = run_process({"git", "--no-lazy-fetch", "--no-replace-objects", "--git-dir",
                                 gitdir, "ls-tree", "--full-tree", "-rz", head});
    if (ls.exit_code != 0 || ls.stdout_str != tree) return false;
    // Includes repository, global and info/attributes rules. Do not execute filters.
    const auto attrs = run_process_with_input({"git", "--no-lazy-fetch", "--git-dir", gitdir,
                                               "check-attr", "--cached", "--all", "-z", "--stdin"}, paths);
    return attrs.exit_code == 0 && attrs.stdout_str.empty() && attrs.stderr_str.empty();
}

// Use the local-only directory batch API. GitBackend::stat may fetch missing
// objects. A zero directory size for a file is ambiguous, so do not seed it.
bool project_stats(Backend &lower, Offsets &offsets, std::string &raw, uint64_t checkout,
                   std::vector<uint64_t> &dirty, bool &fresh_cursor,
                   std::vector<PatchedEntry> *patches_out) {
    // Leave time for the frontend to mount within the worker's 10 s startup window.
    const auto deadline = GetTickCount64() + 4000;
    if (patches_out) {
        patches_out->clear();
        patches_out->reserve(offsets.size());
    }
    std::vector<std::wstring> todo{L""};
    while (!todo.empty()) {
        auto dir = std::move(todo.back());
        todo.pop_back();
        std::vector<DirEntry> entries;
        if (lower.readdir(dir, &entries) || GetTickCount64() >= deadline) return false;
        std::unordered_set<std::wstring> names;
        for (const auto &entry : entries) {
            const auto &name = entry.name;
            if (name.empty() || name.back() == L'.' || name.back() == L' ' ||
                name.find_first_of(L"/\\:") != std::wstring::npos) return false;
            std::wstring folded = name;
            for (auto &c : folded) {
                if (c < 32 || c > 126) return false;
                if (c >= L'A' && c <= L'Z') c += L'a' - L'A';
            }
            if (folded == L".git" || folded == L".gitattributes" ||
                !names.emplace(folded).second) return false;
            auto path = dir.empty() ? name : dir + L"\\" + name;
            if (is_whiteout_name(name) || is_internal_tmp_name(name) ||
                name == opaque_marker_name() || path.size() > 1024 ||
                name.find_first_of(L"<>\"|?*") != std::wstring::npos)
                fresh_cursor = false;
            if (entry.attributes == FILE_ATTRIBUTE_DIRECTORY) {
                todo.push_back(std::move(path));
                continue;
            }
            if (entry.attributes != FILE_ATTRIBUTE_NORMAL || entry.file_size > UINT32_MAX ||
                entry.creation_time != checkout || entry.last_write_time != checkout)
                return false;
            std::replace(path.begin(), path.end(), L'\\', L'/');
            auto it = offsets.find(std::string(path.begin(), path.end()));
            if (it == offsets.end()) return false;
            // Match executable blobs against HEAD, but leave their stat
            // fields untouched. Git must evaluate the mode on this system.
            const auto &entry_pos = it->second;
            char *p = raw.data() + entry_pos.offset;
            if (entry.file_size && read_be(p + 24) == 0100644) {
                if (!write_time(p, entry.creation_time) || !write_time(p + 8, entry.last_write_time))
                    return false;
                write_be(p + 36, static_cast<uint32_t>(entry.file_size));
                if (patches_out && entry_pos.offset <= UINT32_MAX) {
                    patches_out->push_back({static_cast<uint32_t>(entry_pos.offset),
                                            static_cast<uint32_t>(entry.file_size)});
                }
            } else if (fresh_cursor) {
                if (dirty.empty()) dirty.resize((read_be(raw.data() + 8) + 63) / 64);
                dirty[entry_pos.ordinal / 64] |= uint64_t{1} << (entry_pos.ordinal % 64);
            }
            offsets.erase(it);
        }
    }
    return offsets.empty();
}

// Git FSMN v2: a NUL-terminated cursor followed by the EWAH bitmap of
// entries that Git must still check. Use one run-length word with literals;
// a completely clean index needs only the empty run-length word.
void append_fsmonitor(std::string &raw, const std::string &token,
                      const std::vector<uint64_t> &dirty) {
    const auto words = static_cast<uint32_t>(dirty.size());
    const uint32_t bitmap_size = 20 + 8 * words;
    const uint32_t payload = 4 + static_cast<uint32_t>(token.size()) + 1 + 4 + bitmap_size;
    if (raw.size() > MAXDWORD - payload - 8) return;
    const auto end = raw.size() - kChecksum;
    raw.resize(end + 8 + payload + kChecksum);
    auto p = raw.data() + end;
    std::memcpy(p, "FSMN", 4);
    write_be(p + 4, payload);
    write_be(p + 8, 2);
    std::memcpy(p + 12, token.c_str(), token.size() + 1);
    p += 12 + token.size() + 1;
    write_be(p, bitmap_size);
    write_be(p + 4, words ? read_be(raw.data() + 8) : 0);
    write_be(p + 8, 1 + words);
    write_be(p + 12, words << 1); // literal count starts at bit 33
    write_be(p + 16, 0);
    p += 20;
    for (auto word : dirty) {
        write_be(p, static_cast<uint32_t>(word >> 32));
        write_be(p + 4, static_cast<uint32_t>(word));
        p += 8;
    }
    write_be(p, 0); // position of the only run-length word
}

bool prepare(const fs::path &dir, Backend &lower, std::string &raw, bool fresh_cursor) {
    uint64_t checkout = 0;
    const auto head = detached_head(dir / "HEAD", &checkout);
    if (!checkout || head.size() < 40 || !read_text_file(dir / "index", &raw) ||
        raw.size() < kHeader + kChecksum) {
        return false;
    }
    const std::string commit_sha = head.substr(0, 40);
    std::vector<uint64_t> dirty;
    bool seeded_from_cache = false;

    // Fast path: HEAD-keyed `.seed.v1` cache avoids 100k ls-tree, check-attr, and readdir walk!
    if (!g_seed_cache_dir.empty()) {
        const fs::path cache_file = g_seed_cache_dir / (commit_sha + ".seed.v1");
        std::string attrs_sig;
        std::vector<PatchedEntry> cached_patches;
        if (check_seed_config_and_attrs_sig(dir, &attrs_sig) &&
            try_load_seed_cache(cache_file, commit_sha, attrs_sig, raw, &dirty, &cached_patches)) {
            const size_t end = raw.size() - kChecksum;
            bool ok = true;
            for (const auto &pe : cached_patches) {
                if (size_t(pe.offset) + kEntry > end) {
                    ok = false;
                    break;
                }
                char *p = raw.data() + pe.offset;
                if (!write_time(p, checkout) || !write_time(p + 8, checkout)) {
                    ok = false;
                    break;
                }
                write_be(p + 36, pe.file_size);
            }
            if (ok && detached_head(dir / "HEAD") == head) {
                seeded_from_cache = true;
            }
        }
    }

    if (!seeded_from_cache) {
        // Reload raw in case partial cache patch failed
        if (!read_text_file(dir / "index", &raw) || raw.size() < kHeader + kChecksum) return false;
        char raw_idx_sha1[kChecksum]{};
        std::memcpy(raw_idx_sha1, raw.data() + raw.size() - kChecksum, kChecksum);

        std::string tree, paths, attrs_sig;
        Offsets offsets;
        std::vector<PatchedEntry> patches;
        dirty.clear();
        if (!parse_fresh_index(raw, offsets, tree, paths) ||
            !plain_detached_tree(dir, tree, paths, commit_sha, &attrs_sig) ||
            !project_stats(lower, offsets, raw, checkout, dirty, fresh_cursor, &patches) ||
            detached_head(dir / "HEAD") != head) {
            return false;
        }
        if (!g_seed_cache_dir.empty() && fresh_cursor) {
            save_seed_cache(g_seed_cache_dir / (commit_sha + ".seed.v1"),
                            commit_sha, raw_idx_sha1, attrs_sig, dirty, patches);
        }
    }

    // FSMonitor-valid entries bypass Git's racy timestamp checks. Don't
    // certify a checkout from the current second, or wait for the next one.
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    const uint64_t ticks = (uint64_t(now.dwHighDateTime) << 32) | now.dwLowDateTime;
    if (fresh_cursor && checkout / 10000000 < ticks / 10000000) {
        const auto generation = fresh_monitor_generation(head);
        if (!generation.empty()) append_fsmonitor(raw, generation + "0", dirty);
    }
    return index_checksum(raw, reinterpret_cast<BYTE *>(raw.data() + raw.size() - kChecksum));
}

bool seed_index(const fs::path &dir, Backend &lower, bool fresh_cursor) {
    // Only linked worktree metadata managed by this factory, never an
    // alternate index or an object database selected by the caller.
    if (dir.parent_path().filename() != L"worktrees" ||
        GetEnvironmentVariableW(L"GIT_INDEX_FILE", nullptr, 0) ||
        GetEnvironmentVariableW(L"GIT_OBJECT_DIRECTORY", nullptr, 0) ||
        GetEnvironmentVariableW(L"GIT_COMMON_DIR", nullptr, 0)) return false;
    const auto lock = dir / "index.lock";
    HANDLE file = CreateFileW(lock.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    std::string raw;
    DWORD written = 0;
    bool ok = prepare(dir, lower, raw, fresh_cursor) &&
              WriteFile(file, raw.data(), static_cast<DWORD>(raw.size()), &written, nullptr) &&
              written == raw.size();
    if (CloseHandle(file) && ok &&
        MoveFileExW(lock.c_str(), (dir / "index").c_str(), MOVEFILE_REPLACE_EXISTING)) return true;
    DeleteFileW(lock.c_str());
    return false;
}

std::unique_ptr<Backend> fresh_lower(const std::wstring &git_dir, bool fresh_cursor) {
    // Only publish checkout-time metadata together with a successful seed.
    // Old plugins and ineligible views keep the standard mount-time backend.
    auto lower = vfsbridge_create_backend_by_name("gitfs-detached", git_dir);
    if (lower && seed_index(git_dir, *lower, fresh_cursor)) {
        // Remember the clock across remounts without ever seeding a second
        // time. Failure to create the marker only costs an extra refresh.
        HANDLE marker = CreateFileW((fs::path(git_dir) / kCheckoutClockMarker).c_str(),
                                    GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (marker != INVALID_HANDLE_VALUE) CloseHandle(marker);
        return lower;
    }
    return vfsbridge_create_backend_by_name("gitfs", git_dir);
}

} // namespace

void set_index_seed_cache_dir(const std::filesystem::path &cache_dir) {
    g_seed_cache_dir = cache_dir;
}

std::unique_ptr<Backend> create_fresh_git_lower(const std::wstring &git_dir) {
    return fresh_lower(git_dir, false);
}

std::unique_ptr<Backend> create_monitored_git_lower(const std::wstring &git_dir) {
    return fresh_lower(git_dir, true);
}

} // namespace cowgit
