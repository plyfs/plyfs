#include "cli/edition_guidance.h"

#include <cstdio>
#include <string>

namespace {

int g_failures = 0;

void check(bool cond, const char *expr, int line)
{
    if (!cond) {
        std::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
        ++g_failures;
    }
}

#define CHECK(expr) check((expr), #expr, __LINE__)

} // namespace

int main()
{
    // 1. Identify optional GPL/LGPL plugins (case-insensitive, with or without path)
    CHECK(fastfs::cli::is_gpl_optional_plugin_utf8("dwarfs-backend.dll"));
    CHECK(fastfs::cli::is_gpl_optional_plugin_utf8("C:\\PlyFS\\bin\\plugins\\DWARFS-BACKEND.DLL"));
    CHECK(fastfs::cli::is_gpl_optional_plugin_utf8("fuse2fs-backend.dll"));
    CHECK(fastfs::cli::is_gpl_optional_plugin_utf8("ntfs-backend.dll"));
    CHECK(fastfs::cli::is_gpl_optional_plugin_utf8("winfsp-frontend.dll"));
    CHECK(fastfs::cli::is_gpl_optional_plugin_utf8("dokany-frontend.dll"));

    // 2. MIT plugins return false and empty hint
    CHECK(!fastfs::cli::is_gpl_optional_plugin_utf8("squashfs-backend.dll"));
    CHECK(!fastfs::cli::is_gpl_optional_plugin_utf8("ext2-backend.dll"));
    CHECK(!fastfs::cli::is_gpl_optional_plugin_utf8("projfs-frontend.dll"));
    CHECK(fastfs::cli::format_gpl_plugin_hint("squashfs-backend.dll", false).empty());
    CHECK(fastfs::cli::format_gpl_plugin_hint("ext2-backend.dll", true).empty());

    // 3. Tailored hints include install-full.ps1 and MIT alternatives where applicable
    const std::string dwarfs_en = fastfs::cli::format_gpl_plugin_hint("dwarfs-backend.dll", false);
    CHECK(dwarfs_en.find("install-full.ps1") != std::string::npos);
    CHECK(dwarfs_en.find("SquashFS") != std::string::npos);

    const std::string dwarfs_zh = fastfs::cli::format_gpl_plugin_hint("dwarfs-backend.dll", true);
    CHECK(dwarfs_zh.find("install-full.ps1") != std::string::npos);
    CHECK(dwarfs_zh.find("EROFS") != std::string::npos);

    const std::string ext4_en = fastfs::cli::format_gpl_plugin_hint("fuse2fs-backend.dll", false);
    CHECK(ext4_en.find("install-full.ps1") != std::string::npos);
    CHECK(ext4_en.find("omit --rw") != std::string::npos);

    const std::string ntfs_zh = fastfs::cli::format_gpl_plugin_hint("ntfs-backend.dll", true);
    CHECK(ntfs_zh.find("install-full.ps1") != std::string::npos);

    const std::string winfsp_en = fastfs::cli::format_gpl_plugin_hint("winfsp-frontend.dll", false);
    CHECK(winfsp_en.find("install-full.ps1") != std::string::npos);
    CHECK(winfsp_en.find("ProjFS") != std::string::npos);

    // 4. Writable frontend missing guidance (MIT-only vs Full build)
    const std::string cow_mit_zh =
        fastfs::cli::format_writable_frontend_missing_hint(true, true, true);
    CHECK(cow_mit_zh.find("纯 MIT") != std::string::npos);
    CHECK(cow_mit_zh.find("install-full.ps1") != std::string::npos);

    const std::string rw_full_en =
        fastfs::cli::format_writable_frontend_missing_hint(false, false, false);
    CHECK(rw_full_en.find("plyfs doctor") != std::string::npos);
    CHECK(rw_full_en.find("install-full.ps1") != std::string::npos);

    if (g_failures == 0) {
        std::printf("test_edition_guidance: all checks passed\n");
    }
    return g_failures == 0 ? 0 : 1;
}
