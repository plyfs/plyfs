#include "env_cas.h"

#include <algorithm>
#include <chrono>
#include <set>
#include <vector>

namespace plyfs_env {

namespace {

bool is_valid_sha256_hex(const std::string &h) {
    if (h.size() != 64) return false;
    for (char c : h) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

void collect_sha256_refs(const Json &j, std::set<std::string> &refs) {
    if (j.is_string()) {
        const auto &s = j.as_string();
        if (is_valid_sha256_hex(s)) refs.insert(s);
    } else if (j.is_array()) {
        for (const auto &el : j.as_array()) collect_sha256_refs(el, refs);
    } else if (j.is_object()) {
        for (const auto &kv : j.as_object()) collect_sha256_refs(kv.second, refs);
    }
}

}  // namespace

fs::path cas_root_dir(const fs::path &store_root) {
    return store_root / "cas";
}

fs::path cas_blob_path(const fs::path &store_root, const std::string &sha256_hex) {
    if (!is_valid_sha256_hex(sha256_hex)) {
        throw EnvError("invalid sha256 hex digest: " + sha256_hex);
    }
    return cas_root_dir(store_root) / "blobs" / "sha256" / sha256_hex;
}

fs::path cas_manifest_path(const fs::path &store_root, const std::string &ns, const std::string &key) {
    check_component(ns);
    check_component(key);
    return cas_root_dir(store_root) / "manifests" / ns / (key + ".json");
}

std::string cas_put_bytes(const fs::path &store_root, const void *data, size_t len) {
    const std::string hex = sha256_hex_bytes(data, len);
    const fs::path dst = cas_blob_path(store_root, hex);
    std::error_code ec;
    if (!fs::is_regular_file(dst, ec)) {
        fs::create_directories(dst.parent_path(), ec);
        atomic_write_bytes(dst, data, len);
    }
    return hex;
}

std::string cas_put_file(const fs::path &store_root, const fs::path &src_file) {
    const std::string bytes = read_file_bytes(src_file);
    return cas_put_bytes(store_root, bytes.data(), bytes.size());
}

std::string cas_get_bytes(const fs::path &store_root,
                          const std::string &sha256_hex,
                          bool verify_sha256) {
    const fs::path p = cas_blob_path(store_root, sha256_hex);
    std::error_code ec;
    if (!fs::is_regular_file(p, ec)) {
        throw EnvError("CAS blob not found: " + sha256_hex);
    }
    std::string data = read_file_bytes(p);
    if (verify_sha256) {
        const std::string actual = sha256_hex_bytes(data.data(), data.size());
        if (actual != sha256_hex) {
            throw EnvError("CAS blob tamper detected for " + sha256_hex + " (actual " + actual + ")");
        }
    }
    return data;
}

void cas_put_manifest(const fs::path &store_root,
                      const std::string &ns,
                      const std::string &key,
                      const Json &manifest) {
    const fs::path p = cas_manifest_path(store_root, ns, key);
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    atomic_write_string(p, manifest.dump(2) + "\n");
}

std::optional<Json> cas_get_manifest(const fs::path &store_root,
                                     const std::string &ns,
                                     const std::string &key) {
    const fs::path p = cas_manifest_path(store_root, ns, key);
    std::error_code ec;
    if (!fs::is_regular_file(p, ec)) return std::nullopt;
    return Json::parse(read_file_bytes(p));
}

Json cas_gc(const fs::path &store_root, int64_t grace_ms, bool dry_run) {
    std::set<std::string> live_refs;
    const fs::path manifests_root = cas_root_dir(store_root) / "manifests";
    std::error_code ec;
    if (fs::is_directory(manifests_root, ec)) {
        for (fs::recursive_directory_iterator it(manifests_root, fs::directory_options::skip_permission_denied, ec), end;
             it != end; it.increment(ec)) {
            if (ec) { ec.clear(); continue; }
            if (it->is_regular_file(ec) && it->path().extension() == ".json") {
                try {
                    collect_sha256_refs(Json::parse(read_file_bytes(it->path())), live_refs);
                } catch (...) {
                }
            }
        }
    }

    const fs::path blobs_dir = cas_root_dir(store_root) / "blobs" / "sha256";
    const auto now = fs::file_time_type::clock::now();
    uint64_t kept = 0, removed = 0, reclaimed_bytes = 0;

    if (fs::is_directory(blobs_dir, ec)) {
        for (const auto &ent : fs::directory_iterator(blobs_dir, ec)) {
            if (ec) break;
            if (!ent.is_regular_file(ec)) continue;
            const std::string hex = path_utf8(ent.path().filename());
            if (live_refs.count(hex)) {
                ++kept;
                continue;
            }
            const auto mtime = ent.last_write_time(ec);
            if (!ec && grace_ms > 0) {
                const auto age_ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - mtime).count();
                if (age_ms < grace_ms) {
                    ++kept;
                    continue;
                }
            }
            const uint64_t sz = ent.file_size(ec);
            if (!dry_run) {
                fs::remove(ent.path(), ec);
            }
            ++removed;
            reclaimed_bytes += sz;
        }
    }

    Json res = Json::object();
    res.set("ok", true);
    res.set("dry_run", dry_run);
    res.set("grace_ms", grace_ms);
    res.set("kept_blobs", kept);
    res.set("removed_blobs", removed);
    res.set("reclaimed_bytes", reclaimed_bytes);
    return res;
}

Json cas_evict(const fs::path &store_root, uint64_t budget_bytes, bool dry_run) {
    struct BlobRec {
        fs::path path;
        uint64_t size = 0;
        fs::file_time_type mtime{};
    };
    std::vector<BlobRec> blobs;
    uint64_t total = 0;
    const fs::path blobs_dir = cas_root_dir(store_root) / "blobs" / "sha256";
    std::error_code ec;
    if (fs::is_directory(blobs_dir, ec)) {
        for (const auto &ent : fs::directory_iterator(blobs_dir, ec)) {
            if (ec) break;
            if (!ent.is_regular_file(ec)) continue;
            BlobRec r;
            r.path = ent.path();
            r.size = ent.file_size(ec);
            r.mtime = ent.last_write_time(ec);
            total += r.size;
            blobs.push_back(std::move(r));
        }
    }
    std::sort(blobs.begin(), blobs.end(), [](const BlobRec &a, const BlobRec &b) {
        return a.mtime < b.mtime;
    });

    uint64_t evicted = 0, reclaimed = 0;
    for (const auto &b : blobs) {
        if (total <= budget_bytes) break;
        if (!dry_run) {
            fs::remove(b.path, ec);
        }
        total -= b.size;
        reclaimed += b.size;
        ++evicted;
    }

    Json res = Json::object();
    res.set("ok", true);
    res.set("dry_run", dry_run);
    res.set("budget_bytes", budget_bytes);
    res.set("remaining_bytes", total);
    res.set("evicted_blobs", evicted);
    res.set("reclaimed_bytes", reclaimed);
    return res;
}

}  // namespace plyfs_env
