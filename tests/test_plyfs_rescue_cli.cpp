/**
 * @file test_plyfs_rescue_cli.cpp
 * @brief End-to-end smoke test for the standalone portable `plyfs-rescue` CLI.
 *
 * Tests --version, --help (en/zh), status, diff, salvage [--repair], and history
 * against both `local` directory overlays and `PLYSLAB3` (`.slab`) overlays with
 * zero kernel driver requirements.
 *
 * Usage: test_plyfs_rescue_cli [path_to_plyfs_rescue_exe]
 */

#include "unionfs/slab_backend.h"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

#ifdef _WIN32
#define POPEN _popen
#define PCLOSE _pclose
#else
#define POPEN popen
#define PCLOSE pclose
#endif

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::cerr << "CHECK failed at line " << __LINE__ << ": " #cond << "\n";                \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

namespace fs = std::filesystem;

static std::string read_file_str(const fs::path &p) {
    std::ifstream ifs(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
}

static int run_cmd_capture(const std::string &cmd, std::string *out) {
#ifdef _WIN32
    // cmd.exe strips the first and last quote when more than two quotes appear.
    std::string wrapped = "\"" + cmd + "\"";
    FILE *pipe = POPEN(wrapped.c_str(), "r");
#else
    FILE *pipe = POPEN(cmd.c_str(), "r");
#endif
    if (!pipe) return -1;
    out->clear();
    char buf[512];
    while (std::fgets(buf, sizeof(buf), pipe) != nullptr) {
        *out += buf;
    }
    int rc = PCLOSE(pipe);
#ifndef _WIN32
    if (rc != -1) rc = (rc >> 8) & 0xFF;
#endif
    return rc;
}

static std::string q(const fs::path &p) {
    return "\"" + p.string() + "\"";
}

int main(int argc, char *argv[]) {
    std::string rescue_bin = (argc >= 2) ? argv[1] : "./plyfs-rescue";
    std::string cmd_prefix = "\"" + rescue_bin + "\"";

    const fs::path tmp_root = fs::temp_directory_path() / "plyfs_test_rescue_cli";
    std::error_code ec;
    fs::remove_all(tmp_root, ec);
    fs::create_directories(tmp_root, ec);

    std::string out;

    // 1. --version & --help
    {
        int rc = run_cmd_capture(cmd_prefix + " --version", &out);
        if (rc != 0 || out.find("plyfs-rescue") == std::string::npos) {
            std::cerr << "--version failed (rc=" << rc << "): " << out << "\n";
            return 1;
        }
        rc = run_cmd_capture(cmd_prefix + " --help", &out);
        if (rc != 0 || out.find("salvage") == std::string::npos) {
            std::cerr << "--help failed (rc=" << rc << "): " << out << "\n";
            return 1;
        }
        rc = run_cmd_capture(cmd_prefix + " history --json", &out);
        if (rc != 0 || out.find("\"ok\":true") == std::string::npos) {
            std::cerr << "history --json failed (rc=" << rc << "): " << out << "\n";
            return 1;
        }
        std::cout << "[PASS] --version, --help, history --json\n";
    }

    // 2. local directory overlay: status, diff, salvage
    {
        const fs::path local_cow = tmp_root / "local_upper";
        const fs::path local_out = tmp_root / "local_salvage";
        fs::create_directories(local_cow / "nested", ec);
        {
            std::ofstream(local_cow / "readme.txt", std::ios::binary) << "rescue local ok";
            std::ofstream(local_cow / "nested" / "data.bin", std::ios::binary) << "abcdef1234";
            std::ofstream(local_cow / ".wh.removed.txt", std::ios::binary) << "";
            std::ofstream(local_cow / ".plyfs-cow.lock", std::ios::binary) << "lock";
        }

        int rc = run_cmd_capture(cmd_prefix + " status " + q(local_cow) + " --json", &out);
        if (rc != 0 || out.find("\"mode\":\"local\"") == std::string::npos ||
            out.find("\"files\":2") == std::string::npos ||
            out.find("\"whiteouts\":1") == std::string::npos) {
            std::cerr << "local status failed (rc=" << rc << "): " << out << "\n";
            return 1;
        }

        rc = run_cmd_capture(cmd_prefix + " diff " + q(local_cow) + " --json", &out);
        if (rc != 0 || out.find("readme.txt") == std::string::npos ||
            out.find("removed.txt") == std::string::npos) {
            std::cerr << "local diff failed (rc=" << rc << "): " << out << "\n";
            return 1;
        }

        rc = run_cmd_capture(cmd_prefix + " salvage " + q(local_cow) + " -o " + q(local_out) + " --json", &out);
        if (rc != 0 || out.find("\"ok\":true") == std::string::npos ||
            out.find("\"files_exported\":2") == std::string::npos) {
            std::cerr << "local salvage failed (rc=" << rc << "): " << out << "\n";
            return 1;
        }
        CHECK(read_file_str(local_out / "readme.txt") == "rescue local ok");
        CHECK(read_file_str(local_out / "nested" / "data.bin") == "abcdef1234");
        CHECK(!fs::exists(local_out / ".plyfs-cow.lock"));
        CHECK(fs::is_regular_file(local_out / "SALVAGE_MANIFEST.txt"));
        std::cout << "[PASS] local overlay status / diff / salvage\n";
    }

    // 3. PLYSLAB3 (.slab) overlay: status, diff, salvage --repair
    {
        const fs::path slab_file = tmp_root / "rescue_test.slab";
        const fs::path slab_out = tmp_root / "slab_salvage";
        {
            auto sb = plyfs::make_slab_backend(slab_file.wstring());
            CHECK(sb != nullptr);
            CHECK(sb->mkdir(L"app") == 0);

            FileHandle fh = nullptr;
            CHECK(sb->create(L"app\\config.toml", 0x20, &fh) == 0 && fh != nullptr);
            const std::string payload = "mode = \"slab\"\nrescue = true\n";
            size_t written = 0;
            CHECK(sb->write(fh, payload.data(), payload.size(), 0, &written) == 0);
            CHECK(written == payload.size());
            CHECK(sb->close(fh) == 0);

            FileHandle wh = nullptr;
            CHECK(sb->create(L"stale.log.wh", 0x20, &wh) == 0 && wh != nullptr);
            CHECK(sb->close(wh) == 0);

            CHECK(plyfs::slab_backend_sync(sb.get()));
            CHECK(plyfs::slab_backend_write_footer(sb.get()));
        }

        int rc = run_cmd_capture(cmd_prefix + " status " + q(slab_file) + " --json", &out);
        if (rc != 0 || out.find("\"mode\":\"slab\"") == std::string::npos ||
            out.find("\"files\":1") == std::string::npos ||
            out.find("\"whiteouts\":1") == std::string::npos) {
            std::cerr << "slab status failed (rc=" << rc << "): " << out << "\n";
            return 1;
        }

        rc = run_cmd_capture(cmd_prefix + " diff " + q(slab_file) + " --json", &out);
        if (rc != 0 || out.find("app/config.toml") == std::string::npos ||
            out.find("stale.log") == std::string::npos) {
            std::cerr << "slab diff failed (rc=" << rc << "): " << out << "\n";
            return 1;
        }

        rc = run_cmd_capture(cmd_prefix + " salvage " + q(slab_file) + " -o " + q(slab_out) + " --repair --json", &out);
        if (rc != 0 || out.find("\"ok\":true") == std::string::npos ||
            out.find("\"files_exported\":1") == std::string::npos) {
            std::cerr << "slab salvage --repair failed (rc=" << rc << "): " << out << "\n";
            return 1;
        }
        CHECK(read_file_str(slab_out / "app" / "config.toml") == "mode = \"slab\"\nrescue = true\n");
        CHECK(fs::is_regular_file(slab_out / "SALVAGE_MANIFEST.txt"));
        std::string mf = read_file_str(slab_out / "SALVAGE_MANIFEST.txt");
        CHECK(mf.find("PLYSLAB3 ECC Scrub Summary") != std::string::npos);
        CHECK(mf.find("stale.log") != std::string::npos);

        // Also test optional `cow` prefix compatibility.
        rc = run_cmd_capture(cmd_prefix + " cow status " + q(slab_file) + " --json", &out);
        if (rc != 0 || out.find("\"mode\":\"slab\"") == std::string::npos) {
            std::cerr << "cow status alias failed (rc=" << rc << "): " << out << "\n";
            return 1;
        }
        std::cout << "[PASS] PLYSLAB3 overlay status / diff / salvage --repair / cow alias\n";
    }

    fs::remove_all(tmp_root, ec);
    return 0;
}
