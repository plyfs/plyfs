#include "env_container.h"

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace plyfs_env {

namespace {
constexpr uint8_t kSigEocd[4] = {'P', 'K', 0x05, 0x06};
constexpr uint8_t kSigCd[4] = {'P', 'K', 0x01, 0x02};
constexpr uint8_t kSigLfh[4] = {'P', 'K', 0x03, 0x04};
constexpr const char *kApkSigMagic = "APK Sig Block 42";

inline uint16_t u16le(const uint8_t *p) noexcept {
    return uint16_t(p[0]) | (uint16_t(p[1]) << 8);
}
inline uint32_t u32le(const uint8_t *p) noexcept {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
inline uint64_t u64le(const uint8_t *p) noexcept {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= uint64_t(p[i]) << (i * 8);
    return v;
}

std::string sanitize_entry_basename(const std::string &name) {
    std::string base = name;
    auto slash = base.find_last_of("/\\");
    if (slash != std::string::npos) base = base.substr(slash + 1);
    if (base.empty()) base = "entry";
    std::string out;
    out.reserve(std::min<size_t>(base.size(), 64));
    for (unsigned char c : base) {
        if (out.size() >= 64) break;
        if (std::isalnum(c) || c == '.' || c == '_' || c == '-') out.push_back(static_cast<char>(c));
        else out.push_back('_');
    }
    return out.empty() ? "entry" : out;
}
}  // namespace

std::optional<fs::path> find_preflate_bin() {
    std::error_code ec;
    if (const char *env = std::getenv("PLYFS_PREFLATE_BIN"); env && *env) {
        fs::path p = path_from_utf8(env);
        if (fs::is_regular_file(p, ec)) return p;
    }
    fs::path cached = user_home_dir() / ".cache" / "plyfs-poc" / "bin" / "preflate_util";
    if (fs::is_regular_file(cached, ec)) return cached;
#ifdef _WIN32
    fs::path cached_exe = user_home_dir() / ".cache" / "plyfs-poc" / "bin" / "preflate_util.exe";
    if (fs::is_regular_file(cached_exe, ec)) return cached_exe;
#endif
    return find_executable("preflate_util");
}

Json container_unpack(
    const fs::path &archive_path,
    const fs::path &out_dir,
    const std::string &codec) {
    if (codec != "store" && codec != "preflate") {
        throw EnvError("unsupported container codec: " + codec);
    }
    std::string raw = read_file_bytes(archive_path);
    const auto *b = reinterpret_cast<const uint8_t *>(raw.data());
    const size_t n = raw.size();
    if (n < 22) throw EnvError("archive too small to be a ZIP/JAR/APK");

    size_t min_pos = (n > 65557) ? (n - 65557) : 0;
    size_t eocd_pos = std::string::npos;
    for (size_t i = n - 22; ; --i) {
        if (std::memcmp(b + i, kSigEocd, 4) == 0) {
            uint16_t comment_len = u16le(b + i + 20);
            if (i + 22 + comment_len == n) {
                eocd_pos = i;
                break;
            }
        }
        if (i == min_pos) break;
    }
    if (eocd_pos == std::string::npos) {
        throw EnvError("EOCD signature not found in archive");
    }

    uint16_t total_entries = u16le(b + eocd_pos + 10);
    uint32_t cd_size = u32le(b + eocd_pos + 12);
    uint32_t cd_offset = u32le(b + eocd_pos + 16);
    if (total_entries == 0xFFFFu || cd_size == 0xFFFFFFFFu || cd_offset == 0xFFFFFFFFu) {
        throw EnvError("ZIP64 archives are not supported");
    }
    if (static_cast<size_t>(cd_offset) + static_cast<size_t>(cd_size) > eocd_pos) {
        throw EnvError("corrupt Central Directory bounds");
    }

    struct CdEntry {
        uint16_t method;
        uint32_t comp_size;
        uint32_t uncomp_size;
        uint32_t lfh_offset;
        std::string name;
    };
    std::vector<CdEntry> cd_entries;
    cd_entries.reserve(total_entries);

    size_t pos = cd_offset;
    for (uint16_t idx = 0; idx < total_entries; ++idx) {
        if (pos + 46 > static_cast<size_t>(cd_offset) + cd_size ||
            std::memcmp(b + pos, kSigCd, 4) != 0) {
            throw EnvError("corrupt Central Directory entry at index " + std::to_string(idx));
        }
        uint16_t method = u16le(b + pos + 10);
        uint32_t comp_size = u32le(b + pos + 20);
        uint32_t uncomp_size = u32le(b + pos + 24);
        uint16_t name_len = u16le(b + pos + 28);
        uint16_t extra_len = u16le(b + pos + 30);
        uint16_t comment_len = u16le(b + pos + 32);
        uint32_t lfh_off = u32le(b + pos + 42);
        if (comp_size == 0xFFFFFFFFu || uncomp_size == 0xFFFFFFFFu || lfh_off == 0xFFFFFFFFu) {
            throw EnvError("ZIP64 entry is not supported");
        }
        std::string ename(raw.data() + pos + 46, name_len);
        cd_entries.push_back({method, comp_size, uncomp_size, lfh_off, std::move(ename)});
        pos += 46 + name_len + extra_len + comment_len;
    }

    std::sort(cd_entries.begin(), cd_entries.end(), [](const CdEntry &a, const CdEntry &c) {
        return a.lfh_offset < c.lfh_offset;
    });

    size_t data_end = cd_offset;
    bool has_apk_sig = false;
    size_t signing_block_off = cd_offset;
    size_t signing_block_len = 0;

    if (cd_offset >= 24 && std::memcmp(b + cd_offset - 16, kApkSigMagic, 16) == 0) {
        uint64_t footer_sz = u64le(b + cd_offset - 24);
        if (footer_sz >= 24 && footer_sz + 8 <= cd_offset) {
            size_t start_off = static_cast<size_t>(cd_offset - footer_sz - 8);
            uint64_t header_sz = u64le(b + start_off);
            if (header_sz == footer_sz) {
                has_apk_sig = true;
                signing_block_off = start_off;
                signing_block_len = static_cast<size_t>(footer_sz + 8);
                data_end = start_off;
            }
        }
    }

    fs::path entries_dir = out_dir / "entries";
    fs::path meta_dir = out_dir / ".plyfs-container";
    fs::create_directories(entries_dir);
    fs::create_directories(meta_dir);

    auto preflate_bin = (codec == "preflate") ? find_preflate_bin() : std::nullopt;
    std::string preflate_fallback_reason;
    if (codec == "preflate" && !preflate_bin.has_value()) {
        preflate_fallback_reason = "preflate_util not found";
    }

    size_t prefix_bytes = cd_entries.empty() ? data_end : cd_entries[0].lfh_offset;
    if (prefix_bytes > 0) {
        write_file_bytes(meta_dir / "prefix.bin", raw.data(), prefix_bytes);
    }
    if (has_apk_sig) {
        write_file_bytes(meta_dir / "signing_block.bin", raw.data() + signing_block_off, signing_block_len);
    }
    size_t cd_eocd_bytes = n - cd_offset;
    write_file_bytes(meta_dir / "central_dir_eocd.bin", raw.data() + cd_offset, cd_eocd_bytes);

    std::string headers_blob;
    std::string descriptors_blob;
    Json entries_json = Json::array();
    uint64_t store_entries = 0, deflate_entries = 0, preflate_entries = 0;

    for (size_t i = 0; i < cd_entries.size(); ++i) {
        const auto &ce = cd_entries[i];
        size_t lfh_off = ce.lfh_offset;
        if (lfh_off + 30 > data_end || std::memcmp(b + lfh_off, kSigLfh, 4) != 0) {
            throw EnvError("corrupt Local File Header for entry: " + ce.name);
        }
        uint16_t fn_len = u16le(b + lfh_off + 26);
        uint16_t ex_len = u16le(b + lfh_off + 28);
        size_t hdr_len = 30 + fn_len + ex_len;
        size_t payload_off = lfh_off + hdr_len;
        size_t payload_end = payload_off + ce.comp_size;
        size_t next_off = (i + 1 < cd_entries.size()) ? cd_entries[i + 1].lfh_offset : data_end;
        if (payload_end > next_off) {
            throw EnvError("overlapping payload for entry: " + ce.name);
        }
        size_t desc_len = next_off - payload_end;

        size_t hdr_off_in_blob = headers_blob.size();
        headers_blob.append(raw.data() + lfh_off, hdr_len);
        size_t desc_off_in_blob = descriptors_blob.size();
        if (desc_len > 0) descriptors_blob.append(raw.data() + payload_end, desc_len);

        char idx_prefix[32];
        std::snprintf(idx_prefix, sizeof(idx_prefix), "%06zu_", i);
        std::string ent_rel = "entries/" + std::string(idx_prefix) + sanitize_entry_basename(ce.name);
        fs::path ent_abs = out_dir / path_from_utf8(ent_rel);

        std::string used_codec;
        std::string recon_rel;

        if (ce.method == 0) {
            ++store_entries;
            used_codec = "store";
            write_file_bytes(ent_abs, raw.data() + payload_off, ce.comp_size);
        } else if (ce.method == 8) {
            ++deflate_entries;
            bool preflated = false;
            if (preflate_bin.has_value() && ce.comp_size >= 64) {
                fs::path tmp_raw = meta_dir / (".pf-raw-" + random_hex(6));
                fs::path tmp_unc = meta_dir / (".pf-unc-" + random_hex(6));
                fs::path tmp_rec = meta_dir / (".pf-rec-" + random_hex(6));
                write_file_bytes(tmp_raw, raw.data() + payload_off, ce.comp_size);
                auto pr = run_process(
                    {path_utf8(*preflate_bin), "decode", path_utf8(tmp_raw),
                     path_utf8(tmp_unc), path_utf8(tmp_rec)},
                    std::nullopt, {}, std::nullopt, true, 15);
                std::error_code ec;
                if (pr.exit_code == 0 && fs::is_regular_file(tmp_unc, ec) &&
                    fs::is_regular_file(tmp_rec, ec)) {
                    fs::rename(tmp_unc, ent_abs, ec);
                    recon_rel = ent_rel + ".recon";
                    fs::path recon_abs = meta_dir / path_from_utf8(recon_rel);
                    fs::create_directories(recon_abs.parent_path());
                    fs::rename(tmp_rec, recon_abs, ec);
                    used_codec = "preflate";
                    ++preflate_entries;
                    preflated = true;
                }
                fs::remove(tmp_raw, ec);
                fs::remove(tmp_unc, ec);
                fs::remove(tmp_rec, ec);
            }
            if (!preflated) {
                used_codec = "deflate_verbatim";
                write_file_bytes(ent_abs, raw.data() + payload_off, ce.comp_size);
            }
        } else {
            used_codec = "raw_verbatim";
            write_file_bytes(ent_abs, raw.data() + payload_off, ce.comp_size);
        }

        Json ej = Json::object();
        ej.set("index", i);
        ej.set("name", ce.name);
        ej.set("file", ent_rel);
        ej.set("comp_method", ce.method);
        ej.set("codec", used_codec);
        if (recon_rel.empty()) ej.set("recon", nullptr);
        else ej.set("recon", recon_rel);
        ej.set("hdr_off", hdr_off_in_blob);
        ej.set("hdr_len", hdr_len);
        ej.set("desc_off", desc_off_in_blob);
        ej.set("desc_len", desc_len);
        ej.set("comp_size", ce.comp_size);
        ej.set("uncomp_size", ce.uncomp_size);
        entries_json.push_back(std::move(ej));
    }

    if (codec == "preflate" && preflate_entries == 0 && deflate_entries > 0 &&
        preflate_fallback_reason.empty()) {
        preflate_fallback_reason = "preflate_util per-entry decode unavailable; fell back to deflate_verbatim";
    }

    write_file_bytes(meta_dir / "headers.bin", headers_blob.data(), headers_blob.size());
    write_file_bytes(meta_dir / "descriptors.bin", descriptors_blob.data(), descriptors_blob.size());

    std::string orig_sha = sha256_hex_bytes(raw.data(), raw.size());
    Json manifest = Json::object();
    manifest.set("format", "plyfs-container-v1");
    manifest.set("source_name", path_utf8(archive_path.filename()));
    manifest.set("requested_codec", codec);
    manifest.set("preflate_available", preflate_bin.has_value());
    manifest.set("original_size", n);
    manifest.set("original_sha256", orig_sha);
    manifest.set("prefix_bytes", prefix_bytes);
    manifest.set("signing_block_bytes", signing_block_len);
    manifest.set("has_apk_sig_block", has_apk_sig);
    manifest.set("central_dir_eocd_bytes", cd_eocd_bytes);
    manifest.set("entries_count", cd_entries.size());
    manifest.set("store_entries", store_entries);
    manifest.set("deflate_entries", deflate_entries);
    manifest.set("preflate_entries", preflate_entries);
    manifest.set("entries", std::move(entries_json));
    atomic_write_string(meta_dir / "manifest.json", manifest.dump(2) + "\n");

    Json res = Json::object();
    res.set("ok", true);
    res.set("source", path_utf8(archive_path));
    res.set("out_dir", path_utf8(out_dir));
    res.set("original_size", n);
    res.set("original_sha256", orig_sha);
    res.set("entries", cd_entries.size());
    res.set("store_entries", store_entries);
    res.set("deflate_entries", deflate_entries);
    res.set("preflate_entries", preflate_entries);
    if (preflate_fallback_reason.empty()) res.set("preflate_fallback_reason", nullptr);
    else res.set("preflate_fallback_reason", preflate_fallback_reason);
    res.set("signing_block_bytes", signing_block_len);
    res.set("has_apk_sig_block", has_apk_sig);
    return res;
}

Json container_repack(
    const fs::path &unpacked_dir,
    const fs::path &out_archive) {
    fs::path meta_dir = unpacked_dir / ".plyfs-container";
    Json manifest = Json::parse(read_file_bytes(meta_dir / "manifest.json"));
    if (!manifest.get("format") || manifest.get("format")->as_string() != "plyfs-container-v1") {
        throw EnvError("unsupported container manifest format");
    }

    std::string headers_blob = read_file_bytes(meta_dir / "headers.bin");
    std::string descriptors_blob = read_file_bytes(meta_dir / "descriptors.bin");
    std::string cd_eocd_blob = read_file_bytes(meta_dir / "central_dir_eocd.bin");

    std::string out_buf;
    size_t orig_size = static_cast<size_t>(manifest.get("original_size")->as_int());
    out_buf.reserve(orig_size);

    size_t prefix_bytes = static_cast<size_t>(manifest.get("prefix_bytes")->as_int());
    if (prefix_bytes > 0) {
        out_buf.append(read_file_bytes(meta_dir / "prefix.bin"));
    }

    auto preflate_bin = find_preflate_bin();
    const auto &entries = manifest.get("entries")->as_array();
    for (const auto &e : entries) {
        size_t hdr_off = static_cast<size_t>(e.get("hdr_off")->as_int());
        size_t hdr_len = static_cast<size_t>(e.get("hdr_len")->as_int());
        size_t desc_off = static_cast<size_t>(e.get("desc_off")->as_int());
        size_t desc_len = static_cast<size_t>(e.get("desc_len")->as_int());
        std::string codec = e.get("codec")->as_string();
        fs::path ent_file = unpacked_dir / path_from_utf8(e.get("file")->as_string());

        out_buf.append(headers_blob.data() + hdr_off, hdr_len);
        if (codec == "preflate") {
            if (!preflate_bin.has_value()) {
                throw EnvError("preflate_util required to repack preflate entry");
            }
            fs::path recon_file = meta_dir / path_from_utf8(e.get("recon")->as_string());
            fs::path tmp_out = meta_dir / (".pf-recomp-" + random_hex(6));
            auto pr = run_process(
                {path_utf8(*preflate_bin), "encode", path_utf8(ent_file),
                 path_utf8(recon_file), path_utf8(tmp_out)},
                std::nullopt, {}, std::nullopt, true, 15);
            if (pr.exit_code != 0) {
                std::error_code ec;
                fs::remove(tmp_out, ec);
                throw EnvError("preflate encode failed for " + e.get("name")->as_string());
            }
            out_buf.append(read_file_bytes(tmp_out));
            std::error_code ec;
            fs::remove(tmp_out, ec);
        } else {
            out_buf.append(read_file_bytes(ent_file));
        }
        if (desc_len > 0) {
            out_buf.append(descriptors_blob.data() + desc_off, desc_len);
        }
    }

    bool has_apk_sig = manifest.get("has_apk_sig_block")->as_bool();
    if (has_apk_sig) {
        out_buf.append(read_file_bytes(meta_dir / "signing_block.bin"));
    }
    out_buf.append(cd_eocd_blob);

    write_file_bytes(out_archive, out_buf.data(), out_buf.size());
    std::string repacked_sha = sha256_hex_bytes(out_buf.data(), out_buf.size());
    std::string orig_sha = manifest.get("original_sha256")->as_string();
    bool bit_exact = (repacked_sha == orig_sha) && (out_buf.size() == orig_size);

    Json res = Json::object();
    res.set("ok", bit_exact);
    res.set("bit_exact", bit_exact);
    res.set("out_archive", path_utf8(out_archive));
    res.set("original_sha256", orig_sha);
    res.set("repacked_sha256", repacked_sha);
    res.set("original_size", orig_size);
    res.set("repacked_size", out_buf.size());
    res.set("has_apk_sig_block", has_apk_sig);
    res.set("entries", manifest.get("entries_count")->as_int());
    res.set("store_entries", manifest.get("store_entries")->as_int());
    res.set("deflate_entries", manifest.get("deflate_entries")->as_int());
    res.set("preflate_entries", manifest.get("preflate_entries")->as_int());
    return res;
}

Json container_verify_preflate(const fs::path &target, int level) {
    auto pf = find_preflate_bin();
    if (!pf.has_value()) {
        throw EnvError("preflate_util not found (set PLYFS_PREFLATE_BIN or install to ~/.cache/plyfs-poc/bin/preflate_util)");
    }
    std::error_code ec;
    if (!fs::exists(target, ec)) {
        throw EnvError("target does not exist: " + path_utf8(target));
    }
    auto pr = run_process(
        {path_utf8(*pf), path_utf8(target), "-c", std::to_string(level), "--verify", "--baseline"},
        std::nullopt, {}, std::nullopt, true, 180);

    std::string combined = pr.stdout_data + "\n" + pr.stderr_data;
    auto lines = split_lines(combined);
    uint64_t files_processed = 0;
    uint64_t mismatches = 0;
    std::vector<std::string> non_empty;
    for (const auto &l : lines) {
        std::string t = trim(l);
        if (t.empty()) continue;
        non_empty.push_back(t);
        if (t.find("Processing file:") != std::string::npos) ++files_processed;
        std::string low = to_lower(t);
        if (low.find("mismatch") != std::string::npos ||
            low.find("panic") != std::string::npos ||
            low.find("assert") != std::string::npos ||
            low.find("verification failed") != std::string::npos) {
            ++mismatches;
        }
    }

    Json tail = Json::array();
    size_t start = non_empty.size() > 10 ? non_empty.size() - 10 : 0;
    for (size_t i = start; i < non_empty.size(); ++i) tail.push_back(non_empty[i]);

    bool ok = (pr.exit_code == 0 && mismatches == 0);
    Json res = Json::object();
    res.set("ok", ok);
    res.set("returncode", pr.exit_code);
    res.set("preflate_bin", path_utf8(*pf));
    res.set("target", path_utf8(target));
    res.set("level", level);
    res.set("files_processed", files_processed);
    res.set("mismatches", mismatches);
    res.set("output_tail", std::move(tail));
    return res;
}

}  // namespace plyfs_env
