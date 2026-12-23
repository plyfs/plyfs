#include "env_memo.h"
#include "env_cas.h"

#include <algorithm>
#include <cstdlib>
#include <map>

namespace plyfs_env {

namespace {

std::map<std::string, std::string> snapshot_dir_hashes(const fs::path &dir) {
    std::map<std::string, std::string> out;
    std::error_code ec;
    if (!fs::is_directory(dir, ec)) return out;
    for (fs::recursive_directory_iterator it(dir, fs::directory_options::skip_permission_denied, ec), end;
         it != end; it.increment(ec)) {
        if (ec) { ec.clear(); continue; }
        if (!it->is_regular_file(ec)) continue;
        const std::string rel = to_generic_utf8(it->path().lexically_relative(dir));
        if (rel.empty() || starts_with(rel, ".git/")) continue;
        out[rel] = sha256_hex_file(it->path());
    }
    return out;
}

}  // namespace

std::string compute_tree_sha256(const fs::path &dir) {
    const auto hashes = snapshot_dir_hashes(dir);
    Sha256 h;
    for (const auto &kv : hashes) {
        h.update(kv.first.data(), kv.first.size());
        h.update("\0", 1);
        h.update(kv.second.data(), kv.second.size());
        h.update("\n", 1);
    }
    uint8_t digest[32]{};
    h.finalize(digest);
    return to_hex(digest, 32);
}

Json run_memoized_command(const MemoOptions &opts, const fs::path &store_root) {
    if (opts.argv.empty()) {
        throw EnvError("memo requires a command after --", 2);
    }
    std::error_code ec;
    const fs::path workdir = opts.workdir.empty() ? fs::current_path(ec) : opts.workdir;
    if (!fs::is_directory(workdir, ec)) {
        throw EnvError("memo workdir does not exist: " + path_utf8(workdir), 2);
    }

    const auto before = snapshot_dir_hashes(workdir);
    const std::string tree_hash = compute_tree_sha256(workdir);

    // Build deterministic memo key from (tree_sha256, argv, sorted allow_env)
    Sha256 key_hash;
    key_hash.update("PLYMEMO1\n", 9);
    key_hash.update(tree_hash.data(), tree_hash.size());
    key_hash.update("\n", 1);
    for (const auto &a : opts.argv) {
        key_hash.update(a.data(), a.size());
        key_hash.update("\0", 1);
    }
    std::vector<std::string> env_keys = opts.allow_env;
    std::sort(env_keys.begin(), env_keys.end());
    for (const auto &k : env_keys) {
        const char *v = std::getenv(k.c_str());
        std::string entry = k + "=" + (v ? v : "") + "\n";
        key_hash.update(entry.data(), entry.size());
    }
    uint8_t key_raw[32]{};
    key_hash.finalize(key_raw);
    const std::string memo_key = to_hex(key_raw, 32);

    // Check CAS manifest hit
    if (auto cached = cas_get_manifest(store_root, "memo", memo_key)) {
        const Json &m = *cached;
        std::string out_s, err_s;
        if (const Json *oh = m.get("stdout_sha256"); oh && oh->is_string() && !oh->as_string().empty()) {
            out_s = cas_get_bytes(store_root, oh->as_string(), opts.strict_verify);
        }
        if (const Json *eh = m.get("stderr_sha256"); eh && eh->is_string() && !eh->as_string().empty()) {
            err_s = cas_get_bytes(store_root, eh->as_string(), opts.strict_verify);
        }
        uint64_t restored_files = 0;
        if (const Json *files = m.get("outputs"); files && files->is_array()) {
            for (const auto &f : files->as_array()) {
                const std::string rel = f.get("path")->as_string();
                const std::string sha = f.get("sha256")->as_string();
                const std::string blob = cas_get_bytes(store_root, sha, opts.strict_verify);
                const fs::path dst = workdir / path_from_utf8(rel);
                fs::create_directories(dst.parent_path(), ec);
                atomic_write_bytes(dst, blob.data(), blob.size());
                ++restored_files;
            }
        }
        Json res = Json::object();
        res.set("ok", true);
        res.set("cache_hit", true);
        res.set("memo_key", memo_key);
        res.set("tree_sha256", tree_hash);
        res.set("exit_code", m.get("exit_code")->as_int());
        res.set("stdout", out_s);
        res.set("stderr", err_s);
        res.set("restored_files", restored_files);
        return res;
    }

    // Cache miss: execute command
    const ProcessResult pr = run_process(opts.argv, workdir);
    const auto after = snapshot_dir_hashes(workdir);

    Json outputs = Json::array();
    bool skipped_large = false;
    for (const auto &kv : after) {
        auto it = before.find(kv.first);
        if (it != before.end() && it->second == kv.second) continue;
        const fs::path p = workdir / path_from_utf8(kv.first);
        const uint64_t sz = fs::file_size(p, ec);
        if (!ec && sz > opts.max_cached_blob_bytes) {
            skipped_large = true;
            continue;
        }
        const std::string sha = cas_put_file(store_root, p);
        Json rec = Json::object();
        rec.set("path", kv.first);
        rec.set("sha256", sha);
        rec.set("size", sz);
        outputs.push_back(std::move(rec));
    }

    const std::string out_sha = cas_put_bytes(store_root, pr.stdout_data.data(), pr.stdout_data.size());
    const std::string err_sha = cas_put_bytes(store_root, pr.stderr_data.data(), pr.stderr_data.size());

    if (!skipped_large) {
        Json manifest = Json::object();
        manifest.set("schema", "plyfs-memo-v1");
        manifest.set("memo_key", memo_key);
        manifest.set("tree_sha256", tree_hash);
        manifest.set("exit_code", pr.exit_code);
        manifest.set("stdout_sha256", out_sha);
        manifest.set("stderr_sha256", err_sha);
        manifest.set("outputs", outputs);
        cas_put_manifest(store_root, "memo", memo_key, manifest);
    }

    Json res = Json::object();
    res.set("ok", true);
    res.set("cache_hit", false);
    res.set("cached", !skipped_large);
    res.set("memo_key", memo_key);
    res.set("tree_sha256", tree_hash);
    res.set("exit_code", pr.exit_code);
    res.set("stdout", pr.stdout_data);
    res.set("stderr", pr.stderr_data);
    res.set("output_files", outputs.as_array().size());
    return res;
}

}  // namespace plyfs_env
