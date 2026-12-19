#include "shell/unmount_history_model.h"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>

namespace {

int g_failures = 0;

void expect(bool cond, const char *msg) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", msg);
        ++g_failures;
    }
}

void test_parse_valid_and_ordering() {
    const std::string jsonl =
        "{\"ts\":\"2026-12-18T10:00:00Z\",\"kind\":\"plyfs-cow\",\"source\":\"D:\\\\Data\\\\a\",\"mount_point\":\"M:\\\\a\",\"cow_path\":\"D:\\\\Cow\\\\a\",\"upper_mode\":\"local\",\"remount_cmd\":\"plyfs mount --upper local \\\"D:\\\\Data\\\\a\\\" \\\"M:\\\\a\\\"\"}\n"
        "{\"ts\":\"2026-12-18T12:00:00Z\",\"kind\":\"cowgit-worktree\",\"source\":\"D:\\\\Repo\",\"mount_point\":\"D:\\\\Wt\",\"cow_path\":\"D:\\\\Trash\\\\wt\",\"upper_mode\":\"slab\",\"remount_cmd\":\"cowgit worktree add D:\\\\Wt\"}\n"
        "{\"ts\":\"2026-12-18T12:00:00Z\",\"kind\":\"plyfs-ramdisk\",\"source\":\"mem://scratch\",\"mount_point\":\"M:\\\\ram\",\"dump_dir\":\"D:\\\\Dump\\\\ram\",\"upper_mode\":\"ram\",\"remount_cmd\":\"plyfs mount \\\"D:\\\\Dump\\\\ram\\\" \\\"M:\\\\ram\\\"\"}\n";

    const auto entries = fastfs::shell::parse_unmount_history_jsonl(jsonl);
    expect(entries.size() == 3, "expected 3 valid entries");

    // Newest timestamp first, tie broken by later line index.
    expect(entries[0].type_label == "ramdisk", "entries[0] should be ramdisk");
    expect(entries[0].cow_path == "D:\\Dump\\ram", "dump_dir fallback mapped to cow_path");
    expect(entries[1].type_label == "cowgit", "entries[1] should be cowgit");
    expect(entries[1].upper_mode == "slab", "upper_mode slab preserved");
    expect(entries[2].type_label == "cow", "entries[2] should be cow");
    expect(entries[2].source == "D:\\Data\\a", "Windows backslash unescaped");
    expect(entries[2].remount_cmd.find("--upper local") != std::string::npos,
           "remount_cmd preserved");
}

void test_malformed_and_empty() {
    const std::string jsonl =
        "\n"
        "   \n"
        "not json at all\n"
        "{\"ts\":\"2026-12-18T11:00:00Z\",\"kind\":\"plyfs-cow\"\n"  // truncated
        "{}\n"
        "{\"ts\":\"2026-12-18T11:30:00Z\",\"kind\":\"plyfs-cow\",\"source\":\"/src\",\"cow_path\":\"/cow\"}\n";

    const auto entries = fastfs::shell::parse_unmount_history_jsonl(jsonl);
    expect(entries.size() == 1, "only 1 valid entry should survive");
    expect(entries[0].source == "/src", "valid entry source preserved");
    expect(entries[0].cow_path == "/cow", "valid entry cow_path preserved");

    const auto empty = fastfs::shell::parse_unmount_history_jsonl("");
    expect(empty.empty(), "empty content returns empty vector");
}

void test_limit_and_missing_file() {
    const std::string jsonl =
        "{\"ts\":\"2026-12-18T01:00:00Z\",\"kind\":\"plyfs-cow\",\"source\":\"s1\"}\n"
        "{\"ts\":\"2026-12-18T02:00:00Z\",\"kind\":\"plyfs-cow\",\"source\":\"s2\"}\n"
        "{\"ts\":\"2026-12-18T03:00:00Z\",\"kind\":\"plyfs-cow\",\"source\":\"s3\"}\n";
    const auto capped = fastfs::shell::parse_unmount_history_jsonl(jsonl, 2);
    expect(capped.size() == 2, "limit cap should return 2 entries");
    expect(capped[0].source == "s3", "newest entry first");
    expect(capped[1].source == "s2", "second newest entry second");

    const auto missing = fastfs::shell::load_unmount_history_file(
        std::filesystem::temp_directory_path() / "plyfs_missing_unmount_hist_xyz.jsonl");
    expect(missing.empty(), "missing file returns empty vector gracefully");
}

void test_commands_and_summary() {
    fastfs::shell::UnmountHistoryEntry e;
    e.ts = "2026-12-18T22:00:00Z";
    e.kind = "plyfs-cow";
    e.type_label = "cow";
    e.source = "D:\\Src";
    e.mount_point = "D:\\Mnt";
    e.cow_path = "D:\\Cow";
    e.upper_mode = "slab";

    const std::string remount = fastfs::shell::build_remount_command(e);
    expect(remount == "plyfs mount --upper slab --cow \"D:\\Cow\" \"D:\\Src\" \"D:\\Mnt\"",
           "fallback remount command matches expected format");

    const std::string salvage = fastfs::shell::build_salvage_command(e, "D:\\Out", false);
    expect(salvage == "plyfs cow salvage \"D:\\Cow\" -o \"D:\\Out\"",
           "plyfs cow salvage command format");

    const std::string rescue = fastfs::shell::build_salvage_command(e, "D:\\Out", true);
    expect(rescue == "plyfs-rescue salvage \"D:\\Cow\" -o \"D:\\Out\"",
           "plyfs-rescue salvage fallback format");

    const std::string row = fastfs::shell::format_history_row_summary(e);
    expect(row.find("[2026-12-18T22:00:00Z]") != std::string::npos, "summary includes ts");
    expect(row.find("[cow]") != std::string::npos, "summary includes type");
    expect(row.find("D:\\Src") != std::string::npos, "summary includes source");
    expect(row.find("D:\\Cow") != std::string::npos, "summary includes cow_path");

    e.cow_path.clear();
    expect(fastfs::shell::build_salvage_command(e, "D:\\Out").empty(),
           "empty cow_path yields empty salvage command");
}

}  // namespace

int main() {
    test_parse_valid_and_ordering();
    test_malformed_and_empty();
    test_limit_and_missing_file();
    test_commands_and_summary();
    if (g_failures != 0) {
        std::fprintf(stderr, "test_unmount_history_model: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_unmount_history_model: all tests passed\n");
    return 0;
}
