#include "frontends/fskit/plyfs_fskit_bridge.h"

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

namespace fs = std::filesystem;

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

struct EntryInfo {
    std::string name;
    uint64_t item_id = 0;
    uint64_t next_cookie = 0;
    uint64_t size = 0;
    uint32_t is_dir = 0;
};

int collect_all_cb(const plyfs_fskit_dir_entry_t *e, void *ud)
{
    auto *out = static_cast<std::vector<EntryInfo> *>(ud);
    EntryInfo info;
    info.name = e->name ? e->name : "";
    info.item_id = e->item_id;
    info.next_cookie = e->next_cookie;
    info.size = e->size;
    info.is_dir = e->is_dir;
    out->push_back(std::move(info));
    return 0;
}

int collect_one_cb(const plyfs_fskit_dir_entry_t *e, void *ud)
{
    collect_all_cb(e, ud);
    return 1; /* stop after 1 entry to exercise cookie pagination */
}

} // namespace

int main(int argc, char **argv)
{
    if (argc < 2) {
        std::fprintf(stderr, "Usage: %s <demo-qcow2-iso.qcow2>\n", argv[0]);
        return 2;
    }
    const char *image_path = argv[1];

    CHECK(plyfs_fskit_bridge_abi_version() == PLYFS_FSKIT_BRIDGE_ABI_VERSION);

    // 1. Probe compound image (QCOW2 -> GPT -> ISO9660)
    char fmt_buf[64]{};
    CHECK(plyfs_fskit_probe(image_path, fmt_buf, sizeof(fmt_buf)) == PLYFS_OK);
    CHECK(std::strlen(fmt_buf) > 0);
    std::printf("probed format: %s\n", fmt_buf);

    // 2. Open read-only volume
    plyfs_fskit_volume_t *vol = nullptr;
    CHECK(plyfs_fskit_open(image_path, nullptr, &vol) == PLYFS_OK);
    CHECK(vol != nullptr);
    if (!vol) return 1;

    CHECK(std::strlen(plyfs_fskit_detected_format(vol)) > 0);
    CHECK(plyfs_fskit_is_writable(vol) == 0);
    CHECK(plyfs_fskit_active_inode_count(vol) == 1u);

    // RO volume rejects writes with PLYFS_ERR_ACCESS_DENIED
    plyfs_fskit_item_attr_t ro_new{};
    CHECK(plyfs_fskit_create(vol, PLYFS_FSKIT_ROOT_ID, "blocked.txt", 0644, &ro_new) ==
          PLYFS_ERR_ACCESS_DENIED);

    // 3. getattr on pinned root (id=2)
    plyfs_fskit_item_attr_t root_attr{};
    CHECK(plyfs_fskit_getattr(vol, PLYFS_FSKIT_ROOT_ID, &root_attr) == PLYFS_OK);
    CHECK(root_attr.item_id == PLYFS_FSKIT_ROOT_ID);
    CHECK(root_attr.is_dir == 1u);

    // 4. Enumerate root directory (full + 1-entry cookie pagination)
    std::vector<EntryInfo> all_entries;
    int eof = 0;
    CHECK(plyfs_fskit_readdir(vol, PLYFS_FSKIT_ROOT_ID, 0u, collect_all_cb, &all_entries, &eof) == PLYFS_OK);
    CHECK(eof == 1);
    CHECK(!all_entries.empty());

    std::vector<EntryInfo> paged_entries;
    uint64_t cookie = 0;
    int page_eof = 0;
    while (!page_eof) {
        const size_t before = paged_entries.size();
        CHECK(plyfs_fskit_readdir(vol, PLYFS_FSKIT_ROOT_ID, cookie, collect_one_cb, &paged_entries, &page_eof) == PLYFS_OK);
        if (paged_entries.size() > before) {
            cookie = paged_entries.back().next_cookie;
        } else {
            break;
        }
    }
    CHECK(paged_entries.size() == all_entries.size());
    for (size_t i = 0; i < all_entries.size() && i < paged_entries.size(); ++i) {
        CHECK(all_entries[i].name == paged_entries[i].name);
        CHECK(all_entries[i].item_id == paged_entries[i].item_id);
    }

    // 5. Lookup + read + reclaim eviction
    std::string lower_file_name;
    uint64_t file_id = 0;
    uint64_t file_size = 0;
    for (const auto &e : all_entries) {
        plyfs_fskit_item_attr_t a1{}, a2{};
        CHECK(plyfs_fskit_lookup(vol, PLYFS_FSKIT_ROOT_ID, e.name.c_str(), &a1) == PLYFS_OK);
        CHECK(plyfs_fskit_lookup(vol, PLYFS_FSKIT_ROOT_ID, e.name.c_str(), &a2) == PLYFS_OK);
        CHECK(a1.item_id == a2.item_id);
        CHECK(a1.parent_id == PLYFS_FSKIT_ROOT_ID);
        if (!a1.is_dir && file_id == 0) {
            file_id = a1.item_id;
            file_size = a1.size;
            lower_file_name = e.name;
        }
        CHECK(plyfs_fskit_reclaim(vol, a2.item_id) == PLYFS_OK);
    }

    if (file_id != 0 && file_size > 0) {
        std::vector<char> buf(static_cast<size_t>(file_size));
        size_t nread = 0;
        CHECK(plyfs_fskit_read(vol, file_id, 0u, buf.data(), buf.size(), &nread) == PLYFS_OK);
        CHECK(nread == buf.size());
    }

    for (const auto &e : all_entries) {
        CHECK(plyfs_fskit_reclaim(vol, e.item_id) == PLYFS_OK);
    }
    CHECK(plyfs_fskit_active_inode_count(vol) == 1u);

    // Path traversal & whiteout-name guard
    plyfs_fskit_item_attr_t bad{};
    CHECK(plyfs_fskit_lookup(vol, PLYFS_FSKIT_ROOT_ID, "../etc/passwd", &bad) ==
          PLYFS_ERR_INVALID_ARGUMENT);
    CHECK(plyfs_fskit_lookup(vol, PLYFS_FSKIT_ROOT_ID, ".wh.secret", &bad) ==
          PLYFS_ERR_INVALID_ARGUMENT);
    CHECK(plyfs_fskit_close(vol) == PLYFS_OK);

    // 6. M3 Writable COW overlay verification
    const fs::path upper_dir = fs::temp_directory_path() / "plyfs_fskit_m3_cow_test";
    std::error_code ec;
    fs::remove_all(upper_dir, ec);

    plyfs_fskit_volume_t *cow = nullptr;
    CHECK(plyfs_fskit_open_cow(image_path, nullptr, upper_dir.string().c_str(), &cow) == PLYFS_OK);
    CHECK(cow != nullptr);
    if (cow) {
        CHECK(plyfs_fskit_is_writable(cow) == 1);

        // 6a. Create + write + truncate + read new file
        plyfs_fskit_item_attr_t new_file{};
        CHECK(plyfs_fskit_create(cow, PLYFS_FSKIT_ROOT_ID, "hello_cow.txt", 0644, &new_file) == PLYFS_OK);
        const char *msg = "plyfs-fskit-cow-payload!";
        size_t nw = 0;
        CHECK(plyfs_fskit_write(cow, new_file.item_id, 0u, msg, std::strlen(msg), &nw) == PLYFS_OK);
        CHECK(nw == std::strlen(msg));
        CHECK(plyfs_fskit_truncate(cow, new_file.item_id, 15u) == PLYFS_OK);

        char rbuf[32]{};
        size_t nr = 0;
        CHECK(plyfs_fskit_read(cow, new_file.item_id, 0u, rbuf, sizeof(rbuf), &nr) == PLYFS_OK);
        CHECK(nr == 15u);
        CHECK(std::strncmp(rbuf, "plyfs-fskit-cow", 15u) == 0);

        // 6b. Mkdir + rename into subdir
        plyfs_fskit_item_attr_t sub_dir{};
        CHECK(plyfs_fskit_mkdir(cow, PLYFS_FSKIT_ROOT_ID, "cow_sub", 0755, &sub_dir) == PLYFS_OK);
        CHECK(sub_dir.is_dir == 1u);
        CHECK(plyfs_fskit_rename(cow, PLYFS_FSKIT_ROOT_ID, "hello_cow.txt",
                                 sub_dir.item_id, "moved.txt") == PLYFS_OK);
        plyfs_fskit_item_attr_t missing{};
        CHECK(plyfs_fskit_lookup(cow, PLYFS_FSKIT_ROOT_ID, "hello_cow.txt", &missing) ==
              PLYFS_ERR_NOT_FOUND);
        plyfs_fskit_item_attr_t moved{};
        CHECK(plyfs_fskit_lookup(cow, sub_dir.item_id, "moved.txt", &moved) == PLYFS_OK);
        CHECK(moved.item_id == new_file.item_id);

        // 6c. Copy-up overwrite & whiteout unlink of lower file
        if (!lower_file_name.empty()) {
            plyfs_fskit_item_attr_t lf{};
            CHECK(plyfs_fskit_lookup(cow, PLYFS_FSKIT_ROOT_ID, lower_file_name.c_str(), &lf) == PLYFS_OK);
            const char *patch = "PATCH";
            size_t pw = 0;
            CHECK(plyfs_fskit_write(cow, lf.item_id, 0u, patch, 5u, &pw) == PLYFS_OK);
            CHECK(pw == 5u);
            char verify_p[8]{};
            size_t vr = 0;
            CHECK(plyfs_fskit_read(cow, lf.item_id, 0u, verify_p, 5u, &vr) == PLYFS_OK);
            CHECK(vr == 5u && std::memcmp(verify_p, "PATCH", 5u) == 0);

            // Unlink lower file -> whiteout hides it from lookup & readdir
            CHECK(plyfs_fskit_unlink(cow, PLYFS_FSKIT_ROOT_ID, lower_file_name.c_str()) == PLYFS_OK);
            CHECK(plyfs_fskit_lookup(cow, PLYFS_FSKIT_ROOT_ID, lower_file_name.c_str(), &missing) ==
                  PLYFS_ERR_NOT_FOUND);

            std::vector<EntryInfo> after_unlink;
            int ueof = 0;
            CHECK(plyfs_fskit_readdir(cow, PLYFS_FSKIT_ROOT_ID, 0u, collect_all_cb, &after_unlink, &ueof) == PLYFS_OK);
            for (const auto &e : after_unlink) {
                CHECK(e.name != lower_file_name);
                CHECK(e.name.rfind(".wh.", 0) != 0);
            }
        }

        CHECK(plyfs_fskit_close(cow) == PLYFS_OK);
    }
    fs::remove_all(upper_dir, ec);

    if (g_failures == 0) {
        std::printf("test_fskit_bridge: all RO + M3 COW checks passed\n");
    }
    return g_failures == 0 ? 0 : 1;
}
