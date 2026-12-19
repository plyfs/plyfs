#include "unionfs/cow_cli.h"
#include "unionfs/slab_backend.h"

#include <cassert>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

static std::string read_file_str(const fs::path &p) {
    std::ifstream ifs(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
}

int main() {
    const fs::path tmp_root = fs::temp_directory_path() / "plyfs_test_cow_cli_safety";
    std::error_code ec;
    fs::remove_all(tmp_root, ec);
    fs::create_directories(tmp_root, ec);

    // 1. Test `local` upper directory: inspect + diff + salvage
    {
        const fs::path local_cow = tmp_root / "local_upper";
        const fs::path local_out = tmp_root / "local_salvage";
        fs::create_directories(local_cow / "sub", ec);
        {
            std::ofstream(local_cow / "hello.txt", std::ios::binary) << "hello local cow";
            std::ofstream(local_cow / "sub" / "nested.bin", std::ios::binary) << "1234567890";
            std::ofstream(local_cow / ".wh.deleted_me.txt", std::ios::binary) << "";
            std::ofstream(local_cow / ".plyfs-cow.lock", std::ios::binary) << "lock";
        }

        plyfs::cow_cli::CowOverlaySummary summary;
        std::vector<plyfs::cow_cli::CowEntry> entries;
        std::string err;
        bool ok = plyfs::cow_cli::inspect_cow_overlay(local_cow.wstring(), &summary, &entries, &err);
        if (!ok) {
            std::cerr << "local inspect failed: " << err << "\n";
            return 1;
        }
        assert(summary.mode == "local");
        assert(summary.files == 2);
        assert(summary.dirs == 1);
        assert(summary.whiteouts == 1);
        assert(summary.total_bytes == 15 + 10);

        plyfs::cow_cli::CowSalvageReport rep;
        ok = plyfs::cow_cli::salvage_cow_overlay(local_cow.wstring(), local_out.wstring(), false, &rep, &err);
        if (!ok) {
            std::cerr << "local salvage failed: " << err << "\n";
            return 1;
        }
        assert(rep.mode == "local");
        assert(rep.files_exported == 2);
        assert(rep.whiteouts_recorded == 1);
        assert(rep.failed_files.empty());
        assert(read_file_str(local_out / "hello.txt") == "hello local cow");
        assert(read_file_str(local_out / "sub" / "nested.bin") == "1234567890");
        assert(!fs::exists(local_out / ".plyfs-cow.lock"));
        assert(fs::is_regular_file(local_out / "SALVAGE_MANIFEST.txt"));
        std::string mf = read_file_str(local_out / "SALVAGE_MANIFEST.txt");
        assert(mf.find("deleted_me.txt") != std::string::npos);
        assert(mf.find("hello.txt") != std::string::npos);
        std::cout << "[PASS] local upper inspect + salvage\n";
    }

    // 2. Test `slab` (PLYSLAB3) upper file: inspect + diff + salvage + ECC scrub
    {
        const fs::path slab_file = tmp_root / "test_upper.slab";
        const fs::path slab_out = tmp_root / "slab_salvage";
        {
            auto sb = plyfs::make_slab_backend(slab_file.wstring());
            assert(sb != nullptr);
            assert(sb->mkdir(L"docs") == 0);

            FileHandle fh = nullptr;
            assert(sb->create(L"docs\\readme.md", 0x20, &fh) == 0 && fh != nullptr);
            const std::string data = "PLYSLAB3 salvage payload test!";
            size_t written = 0;
            assert(sb->write(fh, data.data(), data.size(), 0, &written) == 0);
            assert(written == data.size());
            assert(sb->close(fh) == 0);

            FileHandle wh = nullptr;
            assert(sb->create(L"old.txt.wh", 0x20, &wh) == 0 && wh != nullptr);
            assert(sb->close(wh) == 0);

            assert(plyfs::slab_backend_sync(sb.get()));
            assert(plyfs::slab_backend_write_footer(sb.get()));
        }

        plyfs::cow_cli::CowOverlaySummary summary;
        std::vector<plyfs::cow_cli::CowEntry> entries;
        std::string err;
        bool ok = plyfs::cow_cli::inspect_cow_overlay(slab_file.wstring(), &summary, &entries, &err);
        if (!ok) {
            std::cerr << "slab inspect failed: " << err << "\n";
            return 1;
        }
        assert(summary.mode == "slab");
        assert(summary.files == 1);
        assert(summary.dirs == 1);
        assert(summary.whiteouts == 1);
        assert(summary.has_slab_stats);

        plyfs::cow_cli::CowSalvageReport rep;
        ok = plyfs::cow_cli::salvage_cow_overlay(slab_file.wstring(), slab_out.wstring(), true, &rep, &err);
        if (!ok) {
            std::cerr << "slab salvage failed: " << err << "\n";
            return 1;
        }
        assert(rep.mode == "slab");
        assert(rep.files_exported == 1);
        assert(rep.whiteouts_recorded == 1);
        assert(rep.failed_files.empty());
        assert(rep.has_scrub && rep.scrub.healthy);
        assert(read_file_str(slab_out / "docs" / "readme.md") == "PLYSLAB3 salvage payload test!");
        assert(fs::is_regular_file(slab_out / "SALVAGE_MANIFEST.txt"));
        std::string mf = read_file_str(slab_out / "SALVAGE_MANIFEST.txt");
        assert(mf.find("PLYSLAB3 ECC Scrub Summary") != std::string::npos);
        assert(mf.find("old.txt") != std::string::npos);
        std::cout << "[PASS] PLYSLAB3 upper inspect + salvage + ECC scrub\n";
    }

    fs::remove_all(tmp_root, ec);
    return 0;
}
