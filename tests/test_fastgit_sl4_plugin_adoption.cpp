// SL-4.4：真实七插件ABI3 / 公开factory能力查询；不挂载或打开backend数据。
#include "vfsbridge/vfsbridge.h"
#include "runtime/plugin/plugin_loader.h"
#include <array>
#include <cstdio>
#include <filesystem>
#include <stdexcept>

namespace {
unsigned total = 0, failed = 0;
void check(bool ok, const char *label) {
    ++total;
    if (!ok) ++failed;
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", label);
}
} // namespace

int main(int argc, char **argv) {
    try {
        if (argc != 2) throw std::runtime_error("expected full ABI3 plugins directory");
        const auto directory = std::filesystem::absolute(std::filesystem::u8path(argv[1]));
        fastfs::runtime::PluginLoader loader(directory.wstring());
        const std::array<const wchar_t *, 7> names = {
            L"projfs-frontend.dll", L"archive-backend.dll", L"squashfs-backend.dll",
            L"git-backend.dll", L"winfsp-frontend.dll", L"dokany-frontend.dll",
            L"dwarfs-backend.dll"};
        for (const auto *name : names) {
            fastfs::runtime::PluginLoadResult result = fastfs::runtime::PluginLoadResult::Missing;
            std::string error;
            const bool loaded = loader.load_fixed(name, false, &result, &error);
            std::printf("plugin=%ls loaded=%d result=%d error=%s\n",
                        name, loaded, static_cast<int>(result), error.c_str());
            check(loaded && result == fastfs::runtime::PluginLoadResult::Loaded,
                  "生产loader严格加载真实必需插件");
            if (!loaded) throw std::runtime_error(error);
            auto abi = reinterpret_cast<VfsbridgePluginAbiVersionFn>(
                loader.loaded_export(name, "vfsbridge_plugin_abi_version"));
            const uint32_t version = abi ? abi() : 0;
            std::printf("plugin=%ls abi=%u\n", name, version);
            check(version == 3 && version == VFSBRIDGE_PLUGIN_ABI_VERSION,
                  "已校验真实插件的可信导出为ABI3");
        }
        {
            FrontendConfig config;
            std::string error;
            // 显式类型不经Auto可用性探测；仅构造一个未挂载对象。
            auto frontend = create_vfsbridge(FrontendType::ProjFs, config, &error);
            check(frontend != nullptr && error.empty(), "真实ProjFS公开factory创建未挂载对象");
            if (!frontend) throw std::runtime_error(error);
            check(std::string(frontend->name()) == "ProjFS", "factory对象来自真实ProjFS插件");
            auto source = frontend->mutation_source();
            check(!source, "真实ProjFS未准备时完成事件能力缺席");
            // source与frontend先销毁；loader在外层继续持有全部插件。
        }
        check(loader.loaded_export(L"projfs-frontend.dll", "vfsbridge_plugin_abi_version") != nullptr,
              "对象释放后loader仍持有插件，随后才卸载");
    } catch (const std::exception &error) {
        std::fprintf(stderr, "FATAL: %s\n", error.what());
        return 1;
    }
    std::printf("SL-4.4 plugin adoption: %u/%u PASS\n", total - failed, total);
    return failed == 0 ? 0 : 1;
}
