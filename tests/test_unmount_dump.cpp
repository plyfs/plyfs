/**
 * @file test_unmount_dump.cpp
 * @brief Unit tests for RAM-disk unmount confirmation and `--dump-to <dir>` export helpers.
 */

#include "cli/unmount_dump.h"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::cerr << "CHECK failed at line " << __LINE__ << ": " #cond << "\n";                \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

namespace fs = std::filesystem;
using plyfs::unmount_dump::RamdiskUnmountAction;
using plyfs::unmount_dump::decide_ramdisk_unmount_action;
using plyfs::unmount_dump::dump_mount_directory;
using plyfs::unmount_dump::is_ram_backed_hint;

static std::string read_file_str(const fs::path &p) {
    std::ifstream ifs(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
}

int main() {
    // 1. RAM-backed mount detection
    CHECK(is_ram_backed_hint("mem://scratch"));
    CHECK(is_ram_backed_hint("ram://work"));
    CHECK(is_ram_backed_hint("tmpfs://cache"));
    CHECK(is_ram_backed_hint("D:\\data.tar#backend=memfs"));
    CHECK(is_ram_backed_hint("D:\\normal_dir", "ram"));
    CHECK(is_ram_backed_hint("D:\\normal_dir", "tmpfs"));
    CHECK(!is_ram_backed_hint("D:\\data\\repo.git"));
    CHECK(!is_ram_backed_hint("D:\\data\\upper.slab", "slab"));
    CHECK(!is_ram_backed_hint("D:\\data\\upper_dir", "local"));
    std::cout << "[PASS] is_ram_backed_hint detection\n";

    // 2. Decision matrix for non-RAM, --dump-to, -f, non-interactive, and interactive prompt
    {
        std::istringstream empty_in("");
        std::ostringstream out;
        std::string prompted;

        CHECK(decide_ramdisk_unmount_action(false, false, false, false, empty_in, out, &prompted, false) ==
              RamdiskUnmountAction::Proceed);
        CHECK(decide_ramdisk_unmount_action(true, false, true, false, empty_in, out, &prompted, false) ==
              RamdiskUnmountAction::DumpAndProceed);
        CHECK(decide_ramdisk_unmount_action(true, true, false, false, empty_in, out, &prompted, false) ==
              RamdiskUnmountAction::Proceed);
        CHECK(decide_ramdisk_unmount_action(true, false, false, false, empty_in, out, &prompted, false) ==
              RamdiskUnmountAction::Cancel);
        CHECK(out.str().find("--dump-to") != std::string::npos);

        // Interactive 'y'
        std::istringstream yes_in("y\n");
        out.str("");
        CHECK(decide_ramdisk_unmount_action(true, false, false, true, yes_in, out, &prompted, false) ==
              RamdiskUnmountAction::Proceed);

        // Interactive 'n'
        std::istringstream no_in("n\n");
        out.str("");
        CHECK(decide_ramdisk_unmount_action(true, false, false, true, no_in, out, &prompted, true) ==
              RamdiskUnmountAction::Cancel);

        // Interactive 'd <dir>'
        std::istringstream dump_in("d /tmp/my_ram_dump\n");
        out.str("");
        CHECK(decide_ramdisk_unmount_action(true, false, false, true, dump_in, out, &prompted, false) ==
              RamdiskUnmountAction::DumpAndProceed);
        CHECK(prompted == "/tmp/my_ram_dump");

        // Interactive EOF -> Cancel
        std::istringstream eof_in("");
        out.str("");
        CHECK(decide_ramdisk_unmount_action(true, false, false, true, eof_in, out, &prompted, false) ==
              RamdiskUnmountAction::Cancel);
        std::cout << "[PASS] decide_ramdisk_unmount_action matrix\n";
    }

    // 3. dump_mount_directory copy + anti-recursion guard
    {
        const fs::path tmp_root = fs::temp_directory_path() / "plyfs_test_unmount_dump";
        std::error_code ec;
        fs::remove_all(tmp_root, ec);
        const fs::path mnt = tmp_root / "ram_mount";
        const fs::path dst = tmp_root / "saved_dump";
        fs::create_directories(mnt / "sub", ec);
        std::ofstream(mnt / "notes.txt", std::ios::binary) << "volatile ram data";
        std::ofstream(mnt / "sub" / "blob.bin", std::ios::binary) << "0123456789";

        // Dumping inside mount dir must fail safely.
        auto bad = dump_mount_directory(mnt, mnt / "inside");
        CHECK(!bad.ok);
        CHECK(bad.error.find("inside") != std::string::npos);

        // Dumping to external dir succeeds and preserves contents.
        auto ok = dump_mount_directory(mnt, dst);
        CHECK(ok.ok);
        CHECK(ok.files_copied == 2);
        CHECK(ok.dirs_created == 1);
        CHECK(ok.bytes_copied == 17 + 10);
        CHECK(read_file_str(dst / "notes.txt") == "volatile ram data");
        CHECK(read_file_str(dst / "sub" / "blob.bin") == "0123456789");

        fs::remove_all(tmp_root, ec);
        std::cout << "[PASS] dump_mount_directory copy & recursion guard\n";
    }

    return 0;
}
