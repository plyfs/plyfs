#include "env_idx02.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <regex>

#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace plyfs_env {

namespace {
inline void put_u16_le(uint8_t *p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}
inline void put_u32_le(uint8_t *p, uint32_t v) noexcept {
    for (int i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
}
inline void put_u64_le(uint8_t *p, uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
}
inline uint16_t get_u16_le(const uint8_t *p) noexcept {
    return uint16_t(p[0]) | (uint16_t(p[1]) << 8);
}
inline uint32_t get_u32_le(const uint8_t *p) noexcept {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
inline uint64_t get_u64_le(const uint8_t *p) noexcept {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= uint64_t(p[i]) << (i * 8);
    return v;
}

uint64_t next_generation(const fs::path &out_dir) {
    uint64_t best = 0;
    std::error_code ec;
    fs::path cur = out_dir / "index.current";
    if (fs::is_regular_file(cur, ec)) {
        try {
            std::string name = trim(read_file_bytes(cur));
            if (starts_with(name, "index.gen-") && ends_with(name, ".plyidx")) {
                std::string num = name.substr(10, name.size() - 10 - 7);
                best = std::max(best, static_cast<uint64_t>(std::stoull(num)));
            }
        } catch (...) {
        }
    }
    if (fs::is_directory(out_dir, ec)) {
        for (const auto &ent : fs::directory_iterator(out_dir, ec)) {
            std::string name = path_utf8(ent.path().filename());
            if (starts_with(name, "index.gen-") && ends_with(name, ".plyidx")) {
                try {
                    std::string num = name.substr(10, name.size() - 10 - 7);
                    best = std::max(best, static_cast<uint64_t>(std::stoull(num)));
                } catch (...) {
                }
            }
        }
    }
    return best + 1;
}

struct RawEntry {
    uint64_t path_hash = 0;
    std::string rel;
    uint8_t kind = 'F';
    uint8_t mode_flags = 0;
    uint64_t size = 0;
    std::string target_or_digest;
};
}  // namespace

Json build_plyidx02(const fs::path &source, const fs::path &out_dir, bool hash_files) {
    std::error_code ec;
    fs::path src = fs::weakly_canonical(source, ec);
    if (ec) src = fs::absolute(source);
    if (!fs::is_directory(src, ec)) {
        throw EnvError("source is not a directory: " + path_utf8(src));
    }
    fs::create_directories(out_dir);

    std::vector<RawEntry> entries;
    uint64_t n_dirs = 0, n_files = 0, n_symlinks = 0, source_bytes = 0;
    uint32_t flags = 0;

    fs::recursive_directory_iterator it(
        src, fs::directory_options::skip_permission_denied, ec);
    fs::recursive_directory_iterator end;
    for (; !ec && it != end; it.increment(ec)) {
        const fs::path p = it->path();
        fs::path rel_p = p.lexically_relative(src);
        std::string rel = to_generic_utf8(rel_p);
        if (rel.empty() || rel == ".") continue;

        std::error_code sec;
        auto st = fs::symlink_status(p, sec);
        if (sec) continue;

        RawEntry rec;
        rec.rel = rel;
        rec.path_hash = blake2b64_le(rel.data(), rel.size());

        if (fs::is_symlink(st)) {
            rec.kind = 'L';
            flags |= kPlyIdx02FlagHasSymlinks;
            std::error_code lec;
            fs::path tgt = fs::read_symlink(p, lec);
            rec.target_or_digest = lec ? "" : to_generic_utf8(tgt);
            rec.size = rec.target_or_digest.size();
            ++n_symlinks;
            entries.push_back(std::move(rec));
        } else if (fs::is_directory(st)) {
            rec.kind = 'D';
            rec.size = 0;
            ++n_dirs;
            entries.push_back(std::move(rec));
        } else if (fs::is_regular_file(st)) {
            rec.kind = 'F';
#ifndef _WIN32
            struct stat pst{};
            if (::lstat(p.c_str(), &pst) == 0) {
                if (pst.st_mode & 0111) rec.mode_flags |= 1u;
                rec.size = static_cast<uint64_t>(pst.st_size);
            }
#else
            auto sz = fs::file_size(p, sec);
            rec.size = sec ? 0 : sz;
#endif
            source_bytes += rec.size;
            if (hash_files) {
                rec.target_or_digest = blake2b_hex_file(p, 16);
            }
            ++n_files;
            entries.push_back(std::move(rec));
        }
    }

    std::sort(entries.begin(), entries.end(), [](const RawEntry &a, const RawEntry &b) {
        if (a.path_hash != b.path_hash) return a.path_hash < b.path_hash;
        return a.rel < b.rel;
    });

    std::string str_pool;
    std::vector<uint8_t> entry_table(entries.size() * kPlyIdx02EntrySize, 0);
    for (size_t i = 0; i < entries.size(); ++i) {
        const auto &e = entries[i];
        uint32_t p_off = static_cast<uint32_t>(str_pool.size());
        if (e.rel.size() > 65535) throw EnvError("path too long for PLYIDX02: " + e.rel);
        str_pool.append(e.rel);

        uint32_t t_off = 0;
        uint16_t t_len = 0;
        if (!e.target_or_digest.empty()) {
            if (e.target_or_digest.size() > 65535) {
                throw EnvError("target too long for PLYIDX02: " + e.rel);
            }
            t_off = static_cast<uint32_t>(str_pool.size());
            t_len = static_cast<uint16_t>(e.target_or_digest.size());
            str_pool.append(e.target_or_digest);
        }

        uint8_t *row = entry_table.data() + i * kPlyIdx02EntrySize;
        put_u64_le(row + 0, e.path_hash);
        put_u32_le(row + 8, p_off);
        put_u16_le(row + 12, static_cast<uint16_t>(e.rel.size()));
        row[14] = e.kind;
        row[15] = e.mode_flags;
        put_u64_le(row + 16, e.size);
        put_u32_le(row + 24, t_off);
        put_u16_le(row + 28, t_len);
        put_u16_le(row + 30, 0);
    }

    uint64_t gen = next_generation(out_dir);
    uint32_t entry_count = static_cast<uint32_t>(entries.size());
    uint32_t strings_offset = static_cast<uint32_t>(kPlyIdx02HeaderSize + entry_table.size());
    uint32_t strings_bytes = static_cast<uint32_t>(str_pool.size());

    uint8_t header[kPlyIdx02HeaderSize]{};
    std::memcpy(header, "PLYIDX02", 8);
    put_u32_le(header + 8, kPlyIdx02Version);
    put_u32_le(header + 12, flags);
    put_u64_le(header + 16, gen);
    put_u32_le(header + 24, entry_count);
    put_u32_le(header + 28, strings_offset);
    put_u32_le(header + 32, strings_bytes);

    uint32_t crc = crc32_update(0u, header, 36);
    crc = crc32_update(crc, entry_table.data(), entry_table.size());
    crc = crc32_update(crc, str_pool.data(), str_pool.size());
    put_u32_le(header + 36, crc);
    put_u64_le(header + 40, 0);

    std::string blob;
    blob.reserve(kPlyIdx02HeaderSize + entry_table.size() + str_pool.size());
    blob.append(reinterpret_cast<const char *>(header), kPlyIdx02HeaderSize);
    blob.append(reinterpret_cast<const char *>(entry_table.data()), entry_table.size());
    blob.append(str_pool);

    std::string gen_name = "index.gen-" + std::to_string(gen) + ".plyidx";
    fs::path idx_path = out_dir / gen_name;
    fs::path cur_path = out_dir / "index.current";
    atomic_write_string(idx_path, blob);
    atomic_write_string(cur_path, gen_name + "\n");

    char crc_hex[16];
    std::snprintf(crc_hex, sizeof(crc_hex), "%08x", crc);

    double bpi = entries.empty() ? 0.0 : static_cast<double>(blob.size()) / static_cast<double>(entries.size());
    Json res = Json::object();
    res.set("format", "PLYIDX02");
    res.set("generation", gen);
    res.set("index_path", path_utf8(idx_path));
    res.set("current_pointer", path_utf8(cur_path));
    res.set("entries", entries.size());
    res.set("dirs", n_dirs);
    res.set("files", n_files);
    res.set("symlinks", n_symlinks);
    res.set("source_bytes", source_bytes);
    res.set("index_bytes", blob.size());
    res.set("bytes_per_inode", std::round(bpi * 100.0) / 100.0);
    res.set("crc32", std::string(crc_hex));
    return res;
}

Json lookup_plyidx02(const fs::path &index_or_dir, const std::string &rel_path) {
    fs::path idx_path = index_or_dir;
    std::error_code ec;
    if (fs::is_directory(idx_path, ec)) {
        fs::path ptr = idx_path / "index.current";
        if (!fs::is_regular_file(ptr, ec)) {
            throw EnvError("missing index.current in " + path_utf8(idx_path));
        }
        std::string target = trim(read_file_bytes(ptr));
        idx_path = idx_path / path_from_utf8(target);
    }
    std::string raw = read_file_bytes(idx_path);
    if (raw.size() < kPlyIdx02HeaderSize) {
        throw EnvError("truncated PLYIDX02 file");
    }
    const auto *b = reinterpret_cast<const uint8_t *>(raw.data());
    if (std::memcmp(b, "PLYIDX02", 8) != 0) {
        throw EnvError("invalid PLYIDX02 magic");
    }
    uint32_t ver = get_u32_le(b + 8);
    if (ver != kPlyIdx02Version) {
        throw EnvError("unsupported PLYIDX02 version: " + std::to_string(ver));
    }
    uint64_t gen = get_u64_le(b + 16);
    uint32_t entry_count = get_u32_le(b + 24);
    uint32_t str_off = get_u32_le(b + 28);
    uint32_t str_bytes = get_u32_le(b + 32);
    uint32_t stored_crc = get_u32_le(b + 36);

    size_t expected_size = static_cast<size_t>(str_off) + static_cast<size_t>(str_bytes);
    if (str_off != kPlyIdx02HeaderSize + static_cast<size_t>(entry_count) * kPlyIdx02EntrySize ||
        raw.size() != expected_size) {
        throw EnvError("corrupt PLYIDX02 layout");
    }

    uint32_t calc = crc32_update(0u, b, 36);
    calc = crc32_update(calc, b + kPlyIdx02HeaderSize, raw.size() - kPlyIdx02HeaderSize);
    if (calc != stored_crc) {
        char msg[128];
        std::snprintf(msg, sizeof(msg), "PLYIDX02 CRC32 mismatch (expected %08x, got %08x)",
                      stored_crc, calc);
        throw EnvError(msg);
    }

    std::string norm = rel_path;
    std::replace(norm.begin(), norm.end(), '\\', '/');
    while (!norm.empty() && norm.front() == '/') norm.erase(norm.begin());
    uint64_t target_hash = blake2b64_le(norm.data(), norm.size());

    // Binary search by (path_hash, path)
    size_t lo = 0, hi = entry_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const uint8_t *row = b + kPlyIdx02HeaderSize + mid * kPlyIdx02EntrySize;
        uint64_t h = get_u64_le(row);
        if (h < target_hash) {
            lo = mid + 1;
        } else if (h > target_hash) {
            hi = mid;
        } else {
            uint32_t po = get_u32_le(row + 8);
            uint16_t pl = get_u16_le(row + 12);
            std::string ep(raw.data() + str_off + po, pl);
            if (ep < norm) lo = mid + 1;
            else if (ep > norm) hi = mid;
            else {
                uint8_t kind = row[14];
                uint8_t mflags = row[15];
                uint64_t sz = get_u64_le(row + 16);
                uint32_t to = get_u32_le(row + 24);
                uint16_t tl = get_u16_le(row + 28);

                Json ent = Json::object();
                ent.set("path", ep);
                ent.set("kind", std::string(1, static_cast<char>(kind)));
                ent.set("size", sz);
                ent.set("executable", (mflags & 1u) != 0);
                if (kind == 'L') {
                    ent.set("target", std::string(raw.data() + str_off + to, tl));
                } else if (kind == 'F' && tl > 0) {
                    ent.set("digest", std::string(raw.data() + str_off + to, tl));
                }
                Json res = Json::object();
                res.set("found", true);
                res.set("generation", gen);
                res.set("entry", std::move(ent));
                return res;
            }
        }
    }

    Json res = Json::object();
    res.set("found", false);
    res.set("generation", gen);
    res.set("entry", nullptr);
    return res;
}

}  // namespace plyfs_env
