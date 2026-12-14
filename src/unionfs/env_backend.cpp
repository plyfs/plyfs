#include "unionfs/env_backend.h"
#include "vfsbridge/vfsbridge.h"
#include <windows.h>
#include <algorithm>
#include <charconv>
#include <cstdio>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <list>
#include <map>
#include <mutex>
#include <set>

namespace {
struct Less {
    bool operator()(const std::wstring &a, const std::wstring &b) const {
        return CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(),
                                    static_cast<int>(b.size()), TRUE) == CSTR_LESS_THAN;
    }
};
struct Entry {
    FileStat stat;
    std::wstring name, segment, object;
    std::vector<std::wstring> children;
};
bool number(const std::string &s, uint64_t &out) {
    if (s.empty() || s.find_first_not_of("0123456789") != std::string::npos) return false;
    auto r = std::from_chars(s.data(), s.data() + s.size(), out);
    return r.ec == std::errc() && r.ptr == s.data() + s.size();
}
bool hex(const std::string &s, size_t n) {
    return s.size() == n && s.find_first_not_of("0123456789abcdef") == std::string::npos;
}
bool decode(const std::string &s, std::wstring &out) {
    if (s.empty() || s.size() > INT_MAX) return false;
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (!n) return false;
    out.resize(n);
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), &out[0], n) == n;
}
bool valid_path(const std::wstring &path) {
    size_t start = 0;
    while (start < path.size()) {
        size_t end = path.find(L'/', start);
        if (end == std::wstring::npos) end = path.size();
        auto part = path.substr(start, end - start);
        if (part.empty() || part == L"." || part == L".." || part.back() == L'.' || part.back() == L' ') return false;
        for (wchar_t c : part) if (c < 32 || (c >= 127 && c <= 159) || wcschr(L"<>:\"\\|?*", c)) return false;
        std::transform(part.begin(), part.end(), part.begin(),
                       [](wchar_t c) { return static_cast<wchar_t>(towupper(c)); });
        if (part == L".OPAQUE" || part.find(L".COWTMP.") != std::wstring::npos ||
            (part.size() >= 3 && part.compare(part.size() - 3, 3, L".WH") == 0)) return false;
        const auto stem = part.substr(0, part.find(L'.'));
        if (stem == L"CON" || stem == L"PRN" || stem == L"AUX" || stem == L"NUL" ||
            stem == L"CONIN$" || stem == L"CONOUT$" ||
            (stem.size() == 4 && (stem.substr(0, 3) == L"COM" || stem.substr(0, 3) == L"LPT") &&
             ((stem[3] >= L'1' && stem[3] <= L'9') || stem[3] == L'\u00b9' || stem[3] == L'\u00b2' || stem[3] == L'\u00b3'))) return false;
        if (end == path.size()) return true;
        start = end + 1;
    }
    return false;
}
std::wstring normalize(std::wstring path) {
    std::replace(path.begin(), path.end(), L'\\', L'/');
    while (!path.empty() && path.front() == L'/') path.erase(path.begin());
    while (!path.empty() && path.back() == L'/') path.pop_back();
    return path;
}
class EnvBackend final : public Backend {
    struct Handle {
        std::shared_ptr<Backend> reader;
        FileHandle file;
    };
    static constexpr size_t reader_slots = 4;
    std::wstring manifest_;
    std::filesystem::path directory_;
    std::map<std::wstring, Entry, Less> entries_;
    std::mutex readers_mutex_;
    std::list<std::pair<std::wstring, std::shared_ptr<Backend>>> readers_;
    BackendCacheHints hints_;

    std::shared_ptr<Backend> reader_for(const std::wstring &segment) {
        std::lock_guard<std::mutex> lock(readers_mutex_);
        for (auto it = readers_.begin(); it != readers_.end(); ++it) {
            if (it->first == segment) {
                readers_.splice(readers_.begin(), readers_, it);
                return readers_.front().second;
            }
        }
        auto reader = vfsbridge_create_backend_by_name(
            "dwarfs", (directory_ / (segment + L".dwarfs")).wstring());
        if (!reader) return {};
        reader->configure_cache(hints_);
        std::shared_ptr<Backend> shared(std::move(reader));
        readers_.emplace_front(segment, shared);
        if (readers_.size() > reader_slots) readers_.pop_back();
        return shared;
    }
public:
    explicit EnvBackend(const std::wstring &path)
        : manifest_(path), directory_(std::filesystem::path(path).parent_path()) {}
    bool load() {
        struct Diagnostic {
            const std::wstring &path;
            size_t line = 1;
            bool success = false;
            ~Diagnostic() {
                if (!success) std::fprintf(stderr, "plyenv: invalid index or missing segment: %ls (line %zu)\n", path.c_str(), line);
            }
        } diagnostic{manifest_};
        std::ifstream input(std::filesystem::path(manifest_), std::ios::binary);
        if (!input) return false;
        std::string line;
        if (!std::getline(input, line) || line != "PLYFS-ENV\t1" || input.eof()) return false;
        Entry root;
        root.stat.is_directory = true;
        root.stat.attributes = FILE_ATTRIBUTE_DIRECTORY;
        root.stat.index_number = 1;
        entries_.emplace(L"", std::move(root));
        std::set<std::wstring> segments;
        while (std::getline(input, line)) {
            ++diagnostic.line;
            if (input.eof() || line.empty()) return false;
            std::vector<std::string> fields;
            size_t start = 0;
            for (;;) {
                auto p = line.find('\t', start);
                fields.push_back(line.substr(start, p - start));
                if (p == std::string::npos) break;
                start = p + 1;
            }
            bool dir = fields[0] == "D";
            if ((!dir && fields[0] != "F") || fields.size() != (dir ? 3u : 6u)) return false;
            uint64_t mtime = 0, size = 0;
            if (!number(fields[1], mtime) || (!dir && (!number(fields[2], size) || !hex(fields[3], 32) || !hex(fields[4], 64)))) return false;
            std::wstring path;
            if (!decode(fields.back(), path) || !valid_path(path)) return false;
            auto slash = path.rfind(L'/');
            std::wstring parent = slash == std::wstring::npos ? L"" : path.substr(0, slash);
            auto it = entries_.find(parent);
            if (it == entries_.end() || !it->second.stat.is_directory || entries_.find(path) != entries_.end()) return false;
            Entry entry;
            entry.name = path.substr(slash == std::wstring::npos ? 0 : slash + 1);
            entry.stat.is_directory = dir;
            entry.stat.attributes = dir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
            entry.stat.file_size = size;
            entry.stat.alloc_size = size;
            entry.stat.index_number = entries_.size() + 1;
            entry.stat.creation_time = entry.stat.last_access_time = entry.stat.last_write_time = mtime;
            if (!dir) {
                entry.segment.assign(fields[3].begin(), fields[3].end());
                entry.object.assign(fields[4].begin(), fields[4].end());
                segments.insert(entry.segment);
            }
            it->second.children.push_back(path);
            entries_.emplace(path, std::move(entry));
        }
        if (input.bad()) return false;
        for (const auto &segment : segments) {
            auto image = directory_ / (segment + L".dwarfs");
            DWORD attr = GetFileAttributesW(image.c_str());
            if (attr == INVALID_FILE_ATTRIBUTES || (attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
                std::fprintf(stderr, "plyenv: missing or invalid segment: %ls\n", image.c_str());
                return false;
            }
        }
        diagnostic.success = true;
        return true;
    }
    int stat(const std::wstring &path, FileStat *out) override {
        if (!out) return EINVAL;
        auto it = entries_.find(normalize(path));
        if (it == entries_.end()) return ENOENT;
        *out = it->second.stat;
        return 0;
    }
    int readdir(const std::wstring &path, std::vector<DirEntry> *out) override {
        if (!out) return EINVAL;
        auto it = entries_.find(normalize(path));
        if (it == entries_.end()) return ENOENT;
        if (!it->second.stat.is_directory) return ENOTDIR;
        out->clear();
        for (const auto &key : it->second.children) {
            const auto &e = entries_.find(key)->second;
            DirEntry d;
            d.name = e.name;
            d.attributes = e.stat.attributes;
            d.file_size = e.stat.file_size;
            d.creation_time = e.stat.creation_time;
            d.last_access_time = e.stat.last_access_time;
            d.last_write_time = e.stat.last_write_time;
            out->push_back(std::move(d));
        }
        return 0;
    }
    int open(const std::wstring &path, FileHandle *out, bool writable) override {
        if (writable) return EROFS;
        if (!out) return EINVAL;
        *out = nullptr;
        auto it = entries_.find(normalize(path));
        if (it == entries_.end()) return ENOENT;
        if (it->second.stat.is_directory) return EISDIR;
        auto reader = reader_for(it->second.segment);
        if (!reader) {
            std::fprintf(stderr, "plyenv: failed to open segment %ls\n", it->second.segment.c_str());
            return EIO;
        }
        FileStat object_stat;
        if (reader->stat(it->second.object, &object_stat) || object_stat.is_directory ||
            object_stat.file_size != it->second.stat.file_size) {
            std::fprintf(stderr, "plyenv: missing or invalid object %ls in segment %ls\n",
                         it->second.object.c_str(), it->second.segment.c_str());
            return EIO;
        }
        FileHandle f = nullptr;
        int rc = reader->open(it->second.object, &f, false);
        if (rc) return rc;
        *out = new Handle{std::move(reader), f};
        return 0;
    }
    int read(FileHandle f, void *buf, size_t size, uint64_t off, size_t *done) override {
        auto *h = static_cast<Handle *>(f);
        return h->reader->read(h->file, buf, size, off, done);
    }
    int close(FileHandle f) override {
        auto *h = static_cast<Handle *>(f);
        int rc = h->reader->close(h->file);
        delete h;
        return rc;
    }
    int create(const std::wstring &, uint32_t, FileHandle *) override { return EROFS; }
    int write(FileHandle, const void *, size_t, uint64_t, size_t *) override { return EROFS; }
    int mkdir(const std::wstring &) override { return EROFS; }
    int unlink(const std::wstring &) override { return EROFS; }
    int rmdir(const std::wstring &) override { return EROFS; }
    int rename(const std::wstring &, const std::wstring &) override { return EROFS; }
    bool is_readonly() const override { return true; }
    std::wstring base_path() const override { return manifest_; }
    void configure_cache(const BackendCacheHints &hints) override {
        std::lock_guard<std::mutex> lock(readers_mutex_);
        hints_ = hints;
        // The hint is a budget for this backend, not for each cached image.
        if (hints_.has_data_cache_mb) hints_.data_cache_mb /= reader_slots;
        for (auto &reader : readers_) reader.second->configure_cache(hints_);
    }
    void trim_idle_caches(uint64_t idle_sec) override {
        std::lock_guard<std::mutex> lock(readers_mutex_);
        for (auto &reader : readers_) reader.second->trim_idle_caches(idle_sec);
        if (idle_sec == 0) readers_.clear();
    }
    int create_sparse(const std::wstring &, uint64_t, uint32_t, FileHandle *) override { return EROFS; }
    int query_block(const std::wstring &, uint64_t, bool *) override { return ENOENT; }
    int mark_block(const std::wstring &, uint64_t) override { return EROFS; }
    int snapshot(const std::wstring &, const std::wstring &) override { return EROFS; }
    int rollback(const std::wstring &, const std::wstring &) override { return EROFS; }
};
}
std::unique_ptr<Backend> make_env_backend(const std::wstring &manifest) {
    auto backend = std::make_unique<EnvBackend>(manifest);
    if (!backend->load()) return nullptr;
    return backend;
}
