#include "frontends/fskit/plyfs_fskit_bridge.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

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

    // 2. Open volume
    plyfs_fskit_volume_t *vol = nullptr;
    CHECK(plyfs_fskit_open(image_path, nullptr, &vol) == PLYFS_OK);
    CHECK(vol != nullptr);
    if (!vol) return 1;

    CHECK(std::strlen(plyfs_fskit_detected_format(vol)) > 0);
    CHECK(plyfs_fskit_active_inode_count(vol) == 1u); /* root pinned at id=2 */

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

    // 5. Lookup first regular file (either at root or inside first subdir), verify stable ID & read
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
        }
        // Release the second ref immediately
        CHECK(plyfs_fskit_reclaim(vol, a2.item_id) == PLYFS_OK);
    }

    if (file_id != 0 && file_size > 0) {
        std::vector<char> buf(static_cast<size_t>(file_size));
        size_t nread = 0;
        CHECK(plyfs_fskit_read(vol, file_id, 0u, buf.data(), buf.size(), &nread) == PLYFS_OK);
        CHECK(nread == buf.size());
        if (buf.size() > 4) {
            char tail[4]{};
            size_t tail_read = 0;
            CHECK(plyfs_fskit_read(vol, file_id, 2u, tail, sizeof(tail), &tail_read) == PLYFS_OK);
            CHECK(tail_read > 0);
            CHECK(std::memcmp(tail, buf.data() + 2, tail_read) == 0);
        }
    }

    // 6. Reclaim all non-root items and verify InodeTable evicts back to 1 (root only)
    for (const auto &e : all_entries) {
        CHECK(plyfs_fskit_reclaim(vol, e.item_id) == PLYFS_OK);
    }
    CHECK(plyfs_fskit_active_inode_count(vol) == 1u);
    CHECK(plyfs_fskit_reclaim(vol, PLYFS_FSKIT_ROOT_ID) == PLYFS_OK);
    CHECK(plyfs_fskit_active_inode_count(vol) == 1u);

    // 7. Path traversal guard
    plyfs_fskit_item_attr_t bad{};
    CHECK(plyfs_fskit_lookup(vol, PLYFS_FSKIT_ROOT_ID, "../etc/passwd", &bad) == PLYFS_ERR_INVALID_ARGUMENT);

    CHECK(plyfs_fskit_close(vol) == PLYFS_OK);

    if (g_failures == 0) {
        std::printf("test_fskit_bridge: all checks passed\n");
    }
    return g_failures == 0 ? 0 : 1;
}
