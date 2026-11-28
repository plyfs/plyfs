/**
 * @file plugin_loader.h
 *
 * FastFS 受控插件加载器。
 *
 * 只接受固定 allowlist 中的文件名，并在 LoadLibraryW 前完成目录、最终路径、
 * 文件身份、manifest SHA-256 和 PE machine 校验。插件的 HMODULE 与锁定句柄
 * 持有到 Loader 销毁；调用方必须先销毁由插件创建的 Backend/Frontend 对象。
 */

#ifndef FASTFS_PLUGIN_LOADER_H
#define FASTFS_PLUGIN_LOADER_H

#include <windows.h>

#include <string>
#include <vector>

namespace fastfs::runtime {

enum class PluginLoadResult {
    Loaded,
    AlreadyLoaded,
    Missing,
};

class PluginLoader final {
public:
    explicit PluginLoader(std::wstring plugins_dir);
    ~PluginLoader();

    PluginLoader(const PluginLoader &) = delete;
    PluginLoader &operator=(const PluginLoader &) = delete;

    /*
     * 加载一个固定名称插件。
     * allow_missing=true 只把“文件不存在”转换为 Missing；manifest、身份、
     * hash、PE、ABI 或 LoadLibrary 失败仍然是硬错误。
     */
    bool load_fixed(const std::wstring &name,
                    bool allow_missing,
                    PluginLoadResult *result,
                    std::string *error);

    /* 仅从本实例已通过 manifest/身份/ABI 校验且保持 keeper 的模块解析。
     * 返回值不得在 Loader/插件 Backend 销毁之后调用；旧 DLL 缺导出返回空。 */
    FARPROC loaded_export(const std::wstring &name,
                          const char *symbol) const noexcept;

    static bool is_known_name(const std::wstring &name) noexcept;
    static bool is_allowed_name(const std::wstring &name) noexcept;
    static bool is_safe_plugin_filename(const std::wstring &name) noexcept;
    bool is_manifest_allowed_name(const std::wstring &name) const;
    static void append_allowed_name(std::vector<std::wstring> *names,
                                    const wchar_t *name);
    static std::wstring executable_plugin_directory();

private:
    struct ModuleEntry {
        HMODULE module = nullptr;
        HANDLE keeper = INVALID_HANDLE_VALUE;
        std::wstring name;
    };

    std::wstring plugins_dir_;
    std::vector<ModuleEntry> modules_;
};

} // namespace fastfs::runtime

#endif /* FASTFS_PLUGIN_LOADER_H */
