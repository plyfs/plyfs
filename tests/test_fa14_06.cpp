/**
 * @file test_fa14_06.cpp
 *
 * FA14.06 回归测试：
 *   1. MBR 双分区整盘镜像（#part=1 exFAT + #part=2 ext2），验证切片读写与越界拦截；
 *   2. Fixed VHD + GPT 双分区镜像（#part=1 exFAT + #part=2 ext2），
 *      经 ext2-backend.dll 与 exfat-backend.dll 动态加载按 `#part=N` 挂载读写，
 *      并验证 VHD Footer Checksum 在写入后保持完好；
 *   3. 负向用例：#part=0 / #part=99 明确拒绝。
 */

#include "../src/backends/common/block_image_port.h"
#include "../src/backends/common/partition_container.h"
#include "../src/backends/exfat/exfat_fs.h"
#include "../src/backends/ext2/ext2_fs.h"
#include "../src/vfsbridge/vfsbridge.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace {

struct TestState {
    int checks = 0;
    int failures = 0;

    void check(const char *name, bool ok) {
        ++checks;
        if (!ok) {
            ++failures;
            std::printf("[FAIL] %s\n", name);
        } else {
            std::printf("[PASS] %s\n", name);
        }
        std::fflush(stdout);
    }
};

void wr32_le(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void wr64_le(uint8_t *p, uint64_t v) noexcept {
    wr32_le(p, static_cast<uint32_t>(v & 0xFFFFFFFFu));
    wr32_le(p + 4, static_cast<uint32_t>(v >> 32));
}

void wr32_be(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

void wr64_be(uint8_t *p, uint64_t v) noexcept {
    wr32_be(p, static_cast<uint32_t>(v >> 32));
    wr32_be(p + 4, static_cast<uint32_t>(v & 0xFFFFFFFFu));
}

std::wstring executable_dir() {
    wchar_t buf[MAX_PATH] = {};
    DWORD len = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return L".";
    std::wstring p(buf, len);
    const size_t slash = p.find_last_of(L"\\/");
    return slash == std::wstring::npos ? L"." : p.substr(0, slash);
}

bool load_plugin_dll(const std::wstring &dll_path, HMODULE *out_mod) {
    HMODULE m = LoadLibraryW(dll_path.c_str());
    if (!m) return false;
    using InitFn = void (*)();
    auto fn = reinterpret_cast<InitFn>(GetProcAddress(m, "vfsbridge_plugin_init"));
    if (!fn) {
        FreeLibrary(m);
        return false;
    }
    fn();
    if (out_mod) *out_mod = m;
    return true;
}

bool copy_file_into_port(unionfs_backends::BlockImagePort *dst,
                         uint64_t dst_offset,
                         const std::wstring &src_path) {
    unionfs_backends::FileBlockImagePort src(src_path, true);
    if (!src.is_open()) return false;
    std::vector<uint8_t> buf(65536);
    uint64_t off = 0;
    while (off < src.size()) {
        const size_t chunk = static_cast<size_t>(std::min<uint64_t>(buf.size(), src.size() - off));
        if (!src.pread(buf.data(), chunk, off)) return false;
        if (!dst->pwrite(buf.data(), chunk, dst_offset + off)) return false;
        off += chunk;
    }
    return true;
}

bool create_zero_file(const std::wstring &path, uint64_t size_bytes) {
    FILE *fp = _wfopen(path.c_str(), L"wb");
    if (!fp) return false;
    std::vector<uint8_t> zeros(65536, 0);
    uint64_t rem = size_bytes;
    while (rem > 0) {
        const size_t chunk = static_cast<size_t>(std::min<uint64_t>(zeros.size(), rem));
        if (fwrite(zeros.data(), 1, chunk, fp) != chunk) {
            fclose(fp);
            return false;
        }
        rem -= chunk;
    }
    fclose(fp);
    return true;
}

} // namespace

int main() {
    TestState st;
    wchar_t tmp_dir[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp_dir);
    const std::wstring work_dir = std::wstring(tmp_dir) + L"fastfs_fa14_06_" +
                                  std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(work_dir.c_str(), nullptr);

    const std::wstring p1_img = work_dir + L"\\part1.exfat.img";
    const std::wstring p2_img = work_dir + L"\\part2.ext2.img";
    const std::wstring mbr_disk = work_dir + L"\\mbr_disk.img";
    const std::wstring vhd_disk = work_dir + L"\\gpt_disk.vhd";

    const uint64_t p1_bytes = 4ull * 1024ull * 1024ull; // 8192 sectors
    const uint64_t p2_bytes = 4ull * 1024ull * 1024ull; // 8192 sectors
    st.check("格式化分区1 (4 MiB exFAT) 与分区2 (4 MiB ext2)",
             exfat_backend::ExfatFs::format_image(p1_img, p1_bytes, "P1_EXFAT") &&
                 ext2_backend::Ext2Fs::format_image(p2_img, p2_bytes, "P2_EXT2"));

    // 1. 构造 MBR 双分区整盘镜像（LBA 2048 起放 part1，LBA 10240 起放 part2）
    {
        const uint32_t p1_lba = 2048u;
        const uint32_t p1_secs = static_cast<uint32_t>(p1_bytes / 512ull);
        const uint32_t p2_lba = p1_lba + p1_secs;
        const uint32_t p2_secs = static_cast<uint32_t>(p2_bytes / 512ull);
        const uint64_t total_bytes = static_cast<uint64_t>(p2_lba + p2_secs) * 512ull;

        st.check("创建 MBR 整盘镜像", create_zero_file(mbr_disk, total_bytes));
        {
            unionfs_backends::FileBlockImagePort disk(mbr_disk, false);
            uint8_t mbr[512] = {};
            // Entry 0: exFAT (0x07)
            mbr[446 + 4] = 0x07;
            wr32_le(mbr + 446 + 8, p1_lba);
            wr32_le(mbr + 446 + 12, p1_secs);
            // Entry 1: Linux (0x83)
            mbr[446 + 16 + 4] = 0x83;
            wr32_le(mbr + 446 + 16 + 8, p2_lba);
            wr32_le(mbr + 446 + 16 + 12, p2_secs);
            mbr[510] = 0x55; mbr[511] = 0xAA;

            st.check("写入 MBR 与双分区内容",
                     disk.pwrite(mbr, 512, 0) &&
                         copy_file_into_port(&disk, static_cast<uint64_t>(p1_lba) * 512ull, p1_img) &&
                         copy_file_into_port(&disk, static_cast<uint64_t>(p2_lba) * 512ull, p2_img) &&
                         disk.flush());
        }

        // 校验越界拦截 & 负向用例
        auto slice1 = unionfs_backends::open_block_container(mbr_disk + L"#part=1", false);
        st.check("open_block_container(mbr#part=1) 成功",
                 slice1 != nullptr && slice1->size() == p1_bytes);
        uint8_t dummy[16] = {};
        st.check("MBR 分区切片越界 pread/pwrite 拦截",
                 !slice1->pread(dummy, 16, p1_bytes - 8) &&
                     !slice1->pwrite(dummy, 16, p1_bytes - 8));
        slice1.reset();

        st.check("无效 #part=0 与越界 #part=99 明确拒绝",
                 unionfs_backends::open_block_container(mbr_disk + L"#part=0", true) == nullptr &&
                     unionfs_backends::open_block_container(mbr_disk + L"#part=99", true) == nullptr);
    }

    // 2. 构造 Fixed VHD + GPT 双分区镜像（LBA 34 起放 part1，LBA 8226 起放 part2，末尾 512B VHD Footer）
    uint8_t expected_vhd_footer[512] = {};
    {
        const uint32_t p1_lba = 34u;
        const uint32_t p1_secs = static_cast<uint32_t>(p1_bytes / 512ull);
        const uint32_t p2_lba = p1_lba + p1_secs;
        const uint32_t p2_secs = static_cast<uint32_t>(p2_bytes / 512ull);
        const uint64_t virtual_bytes = static_cast<uint64_t>(p2_lba + p2_secs + 34u) * 512ull;

        st.check("创建 Fixed VHD 镜像", create_zero_file(vhd_disk, virtual_bytes + 512ull));
        unionfs_backends::FileBlockImagePort raw(vhd_disk, false);

        // Protective MBR (0xEE)
        uint8_t pmbr[512] = {};
        pmbr[446 + 4] = 0xEE;
        wr32_le(pmbr + 446 + 8, 1u);
        wr32_le(pmbr + 446 + 12, static_cast<uint32_t>(virtual_bytes / 512ull - 1ull));
        pmbr[510] = 0x55; pmbr[511] = 0xAA;

        // GPT Header at LBA 1
        uint8_t gpt_hdr[512] = {};
        std::memcpy(gpt_hdr, "EFI PART", 8);
        wr32_le(gpt_hdr + 8, 0x00010000u);
        wr32_le(gpt_hdr + 12, 92u);
        wr64_le(gpt_hdr + 72, 2ull);   // PartitionEntryLBA = 2
        wr32_le(gpt_hdr + 80, 4u);     // NumberOfPartitionEntries
        wr32_le(gpt_hdr + 84, 128u);   // SizeOfPartitionEntry

        // GPT Entries at LBA 2 (4 * 128 = 512B)
        uint8_t gpt_ent[512] = {};
        gpt_ent[0] = 0xEB; // non-zero type GUID
        wr64_le(gpt_ent + 32, p1_lba);
        wr64_le(gpt_ent + 40, p1_lba + p1_secs - 1u);

        gpt_ent[128 + 0] = 0x0F; // non-zero type GUID
        wr64_le(gpt_ent + 128 + 32, p2_lba);
        wr64_le(gpt_ent + 128 + 40, p2_lba + p2_secs - 1u);

        // Fixed VHD Footer at virtual_bytes
        std::memcpy(expected_vhd_footer, "conectix", 8);
        wr32_be(expected_vhd_footer + 8, 0x00000002u);
        wr32_be(expected_vhd_footer + 12, 0x00010000u);
        wr64_be(expected_vhd_footer + 16, 0xFFFFFFFFFFFFFFFFull);
        wr64_be(expected_vhd_footer + 40, virtual_bytes);
        wr64_be(expected_vhd_footer + 48, virtual_bytes);
        wr32_be(expected_vhd_footer + 60, 2u); // Fixed Hard Disk
        const uint32_t csum =
            unionfs_backends::FixedVhdBlockImagePort::compute_footer_checksum(expected_vhd_footer);
        wr32_be(expected_vhd_footer + 64, csum);

        st.check("写入 GPT + 双分区 + Fixed VHD Footer",
                 raw.pwrite(pmbr, 512, 0) &&
                     raw.pwrite(gpt_hdr, 512, 512) &&
                     raw.pwrite(gpt_ent, 512, 1024) &&
                     copy_file_into_port(&raw, static_cast<uint64_t>(p1_lba) * 512ull, p1_img) &&
                     copy_file_into_port(&raw, static_cast<uint64_t>(p2_lba) * 512ull, p2_img) &&
                     raw.pwrite(expected_vhd_footer, 512, virtual_bytes) &&
                     raw.flush());
    }

    // 3. 通过插件 DLL（exfat-backend.dll & ext2-backend.dll）直接挂载 Fixed VHD + GPT 分区
    const std::wstring plugins_dir = executable_dir() + L"\\plugins";
    HMODULE exfat_mod = nullptr;
    HMODULE ext2_mod = nullptr;
    st.check("加载 exfat-backend.dll 与 ext2-backend.dll",
             load_plugin_dll(plugins_dir + L"\\exfat-backend.dll", &exfat_mod) &&
                 load_plugin_dll(plugins_dir + L"\\ext2-backend.dll", &ext2_mod));

    if (exfat_mod && ext2_mod) {
        auto bk1 = vfsbridge_create_backend_by_name("exfat", vhd_disk + L"#part=1");
        auto bk2 = vfsbridge_create_backend_by_name("ext2", vhd_disk + L"#part=2");
        st.check("VHD+GPT #part=1 (exfat) 与 #part=2 (ext2) 插件创建成功",
                 bk1 != nullptr && bk2 != nullptr);

        if (bk1 && bk2) {
            FileHandle fh1 = nullptr, fh2 = nullptr;
            size_t bw = 0, br = 0;
            const char msg1[] = "written-to-vhd-gpt-part1-exfat";
            const char msg2[] = "written-to-vhd-gpt-part2-ext2";
            st.check("在 VHD+GPT 分区1 写入并读回",
                     bk1->create(L"vhd_p1.txt", FILE_ATTRIBUTE_ARCHIVE, &fh1) == 0 &&
                         bk1->write(fh1, msg1, sizeof(msg1) - 1, 0, &bw) == 0 &&
                         bk1->close(fh1) == 0);
            st.check("在 VHD+GPT 分区2 写入并读回",
                     bk2->create(L"vhd_p2.txt", FILE_ATTRIBUTE_ARCHIVE, &fh2) == 0 &&
                         bk2->write(fh2, msg2, sizeof(msg2) - 1, 0, &bw) == 0 &&
                         bk2->close(fh2) == 0);

            bk1.reset();
            bk2.reset();

            auto r1 = vfsbridge_create_backend_by_name("exfat", vhd_disk + L"#part=1");
            auto r2 = vfsbridge_create_backend_by_name("ext2", vhd_disk + L"#part=2");
            char buf1[64] = {}, buf2[64] = {};
            st.check("重打开 VHD+GPT 双分区持久化一致且互不串扰",
                     r1 && r2 &&
                         r1->open(L"vhd_p1.txt", &fh1, false) == 0 &&
                         r1->read(fh1, buf1, sizeof(buf1), 0, &br) == 0 &&
                         std::string(buf1, br) == msg1 && r1->close(fh1) == 0 &&
                         r2->open(L"vhd_p2.txt", &fh2, false) == 0 &&
                         r2->read(fh2, buf2, sizeof(buf2), 0, &br) == 0 &&
                         std::string(buf2, br) == msg2 && r2->close(fh2) == 0 &&
                         !r1->exists(L"vhd_p2.txt") && !r2->exists(L"vhd_p1.txt"));
        }
    }

    // 4. 校验写入后 VHD Footer 未被篡改
    {
        unionfs_backends::FileBlockImagePort raw(vhd_disk, true);
        uint8_t actual_footer[512] = {};
        st.check("写入双分区后 Fixed VHD Footer Checksum 完好无损",
                 raw.pread(actual_footer, 512, raw.size() - 512ull) &&
                     std::memcmp(actual_footer, expected_vhd_footer, 512) == 0);
    }

    if (ext2_mod) FreeLibrary(ext2_mod);
    if (exfat_mod) FreeLibrary(exfat_mod);

    DeleteFileW(p1_img.c_str());
    DeleteFileW(p2_img.c_str());
    DeleteFileW(mbr_disk.c_str());
    DeleteFileW(vhd_disk.c_str());
    RemoveDirectoryW(work_dir.c_str());

    std::printf("test_fa14_06: %d checks, %d failures\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
