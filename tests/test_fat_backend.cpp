#include "../src/backends/fat/fat_backend.h"
#include "../src/backends/fat/fat32_image.h"
#include "../src/unionfs/overlayfs.h"
#include "../src/vfsbridge/vfsbridge.h"

#include <windows.h>
#include <cerrno>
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
        }
    }
};

std::wstring make_temp_image_path() {
    wchar_t tmp_dir[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp_dir);
    return std::wstring(tmp_dir) + L"fastfs_fa14_test_" +
           std::to_wstring(GetCurrentProcessId()) + L".fat32.img";
}

} // namespace

int main() {
    TestState st;
    const std::wstring img_path = make_temp_image_path();
    DeleteFileW(img_path.c_str());

    std::string fmt_err;
    const bool formatted = fat_backend::Fat32Image::format_image(
        img_path, 35ull * 1024ull * 1024ull, "FA14_FAT32", &fmt_err);
    st.check("FAT32 format_image (35 MiB) 成功", formatted);

    // 1. 直接通过 FatBackend 测试完整读写、LFN、多级目录、重命名与一致性
    {
        FatBackend bk(img_path, false);
        st.check("FatBackend 加载格式化后的 FAT32 镜像", bk.is_loaded() && !bk.is_readonly());

        FileStat root_st{};
        st.check("根目录 stat 成功", bk.stat(L"", &root_st) == 0 && root_st.is_directory);

        // 创建长文件名文件并写入跨簇数据（> 512B 簇）
        FileHandle fh = nullptr;
        st.check("create 长文件名文件",
                 bk.create(L"hello_long_filename_fa14.txt", FILE_ATTRIBUTE_ARCHIVE, &fh) == 0 &&
                     fh != nullptr);

        std::string payload(2500, 'A');
        for (size_t i = 0; i < payload.size(); ++i)
            payload[i] = static_cast<char>('A' + (i % 26));
        size_t bw = 0;
        st.check("write 2500 字节跨簇数据",
                 bk.write(fh, payload.data(), payload.size(), 0, &bw) == 0 && bw == payload.size());

        // 随机偏移覆盖写
        const char patch[] = "PATCHED!";
        st.check("write 随机偏移覆盖写 (offset=600)",
                 bk.write(fh, patch, sizeof(patch) - 1, 600, &bw) == 0 &&
                     bw == sizeof(patch) - 1);
        st.check("close 文件", bk.close(fh) == 0);

        // 大小写不敏感查找 + 读回校验
        FileStat fst{};
        st.check("大小写不敏感 stat",
                 bk.stat(L"HELLO_LONG_FILENAME_FA14.TXT", &fst) == 0 &&
                     !fst.is_directory && fst.file_size == payload.size());

        FileHandle rfh = nullptr;
        st.check("open 只读打开", bk.open(L"hello_long_filename_fa14.txt", &rfh, false) == 0);
        std::string readback(payload.size(), '\0');
        size_t br = 0;
        st.check("read 全部字节", bk.read(rfh, readback.data(), readback.size(), 0, &br) == 0 &&
                                      br == payload.size());
        std::string expected = payload;
        std::memcpy(&expected[600], patch, sizeof(patch) - 1);
        st.check("读回内容与覆盖写期望完全一致", readback == expected);
        bk.close(rfh);

        // 目录创建、嵌套文件、非空 rmdir 拒绝、跨目录 rename 覆盖
        st.check("mkdir 子目录", bk.mkdir(L"sub_dir_long") == 0);
        st.check("重复 mkdir 返回 EEXIST", bk.mkdir(L"SUB_DIR_LONG") == EEXIST);

        FileHandle fh2 = nullptr;
        st.check("在子目录创建文件",
                 bk.create(L"sub_dir_long\\inner.bin", FILE_ATTRIBUTE_ARCHIVE, &fh2) == 0);
        const char old_data[] = "old";
        bk.write(fh2, old_data, 3, 0, &bw);
        bk.close(fh2);

        st.check("rmdir 非空目录返回 ENOTEMPTY", bk.rmdir(L"sub_dir_long") == ENOTEMPTY);

        // 将根目录文件跨目录 rename 覆盖 sub_dir_long\inner.bin
        st.check("rename 跨目录并覆盖已有文件",
                 bk.rename(L"hello_long_filename_fa14.txt", L"sub_dir_long\\inner.bin") == 0);
        st.check("原路径不再存在", bk.stat(L"hello_long_filename_fa14.txt", &fst) == ENOENT);
        st.check("目标路径大小正确",
                 bk.stat(L"sub_dir_long\\inner.bin", &fst) == 0 && fst.file_size == payload.size());

        // 目录枚举验证
        std::vector<DirEntry> entries;
        st.check("readdir 子目录", bk.readdir(L"sub_dir_long", &entries) == 0 &&
                                       entries.size() == 1 && entries[0].name == L"inner.bin");

        // 删除文件与目录
        st.check("unlink 文件", bk.unlink(L"sub_dir_long\\inner.bin") == 0);
        st.check("rmdir 已清空目录", bk.rmdir(L"sub_dir_long") == 0);
    }

    // 2. 重挂载验证持久落盘 + OverlayFs 单层可写模式 + FAT1/FAT2 一致性
    {
        auto fat_upper = std::make_unique<FatBackend>(img_path, false);
        st.check("重挂载 FatBackend 成功", fat_upper->is_loaded());

        OverlayFs ovl(std::move(fat_upper), std::vector<std::unique_ptr<Backend>>{});
        FileHandle ovl_fh = nullptr;
        st.check("OverlayFs 单层可写 create",
                 ovl.create(L"ovl_direct.txt", FILE_ATTRIBUTE_ARCHIVE, &ovl_fh) == 0);
        const char msg[] = "single-layer-writable-fat32";
        size_t bw = 0;
        st.check("OverlayFs 单层可写 write",
                 ovl.write(ovl_fh, msg, sizeof(msg) - 1, 0, &bw) == 0 && bw == sizeof(msg) - 1);
        ovl.close(ovl_fh, Layer::Upper);

        auto lu = ovl.lookup(L"ovl_direct.txt");
        st.check("OverlayFs lookup 命中 Upper",
                 lu.layer == Layer::Upper && lu.stat.file_size == sizeof(msg) - 1);
    }

    // 3. 结构一致性校验（FAT1 == FAT2）
    {
        fat_backend::Fat32Image checker(img_path, true);
        std::string verr;
        st.check("FAT1/FAT2 结构一致性校验通过", checker.verify_consistency(&verr));
    }

    // 4. 动态加载 fat-backend.dll 插件并按名称 "fat" 创建与读回
    {
        wchar_t exe_dir[MAX_PATH] = {};
        GetModuleFileNameW(nullptr, exe_dir, MAX_PATH);
        std::wstring dir(exe_dir);
        const size_t slash = dir.find_last_of(L"\\/");
        dir = (slash == std::wstring::npos) ? L"." : dir.substr(0, slash);
        const std::wstring dll_path = dir + L"\\plugins\\fat-backend.dll";
        HMODULE mod = LoadLibraryW(dll_path.c_str());
        st.check("LoadLibraryW(plugins/fat-backend.dll) 成功", mod != nullptr);
        if (mod) {
            using InitFn = void (*)();
            auto init_fn = reinterpret_cast<InitFn>(GetProcAddress(mod, "vfsbridge_plugin_init"));
            st.check("导出 vfsbridge_plugin_init", init_fn != nullptr);
            if (init_fn) {
                init_fn();
                BackendDescriptor desc;
                st.check("按名称 'fat' 查到描述符且具备 WRITABLE 能力",
                         vfsbridge_find_backend_desc("fat", &desc) &&
                             (desc.capabilities & BACKEND_CAP_WRITABLE) != 0);
                auto bk = vfsbridge_create_backend_by_name("fat", img_path);
                st.check("按名称 'fat' 创建实例并读回 OverlayFs 写入的文件",
                         bk != nullptr && bk->exists(L"ovl_direct.txt"));
            }
            FreeLibrary(mod);
        }
    }

    DeleteFileW(img_path.c_str());
    std::printf("test_fat_backend: %d checks, %d failures\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
