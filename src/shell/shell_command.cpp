#include "shell_runtime.h"
#include <atomic>
#include <cstring>
#include <new>
#include <vector>

namespace {
HMODULE g_module = nullptr;
std::atomic<long> g_objects{0}, g_locks{0};
#ifdef FASTFS_SHELL_TEST_HOOKS
fastfs::shell::SubmitHook g_submit = nullptr;
fastfs::shell::LaunchHook g_launch = nullptr;
#endif

inline constexpr GUID kSubOpenClsid =
    {0x3a64c801, 0x2f18, 0x4b77, {0x9c, 0x11, 0x52, 0x8d, 0x10, 0x3b, 0x71, 0x01}};
inline constexpr GUID kSubPinClsid =
    {0x3a64c802, 0x2f18, 0x4b77, {0x9c, 0x11, 0x52, 0x8d, 0x10, 0x3b, 0x71, 0x02}};
inline constexpr GUID kSubUnmountClsid =
    {0x3a64c803, 0x2f18, 0x4b77, {0x9c, 0x11, 0x52, 0x8d, 0x10, 0x3b, 0x71, 0x03}};
inline constexpr GUID kSubMountAdjacentClsid =
    {0x3a64c804, 0x2f18, 0x4b77, {0x9c, 0x11, 0x52, 0x8d, 0x10, 0x3b, 0x71, 0x04}};
inline constexpr GUID kSubSettingsClsid =
    {0x3a64c805, 0x2f18, 0x4b77, {0x9c, 0x11, 0x52, 0x8d, 0x10, 0x3b, 0x71, 0x05}};

HRESULT text(const wchar_t *value, PWSTR *out) {
    if (!out) return E_POINTER;
    *out = nullptr;
    size_t n = (wcslen(value) + 1) * sizeof(wchar_t);
    auto *copy = static_cast<PWSTR>(CoTaskMemAlloc(n));
    if (!copy) return E_OUTOFMEMORY;
    std::memcpy(copy, value, n);
    *out = copy;
    return S_OK;
}

HRESULT invoke_open_as_folder(IShellItemArray *items) {
    const ULONGLONG start = GetTickCount64();
    try {
        std::wstring path;
        if (!fastfs::shell::selection_path(items, &path)) return E_INVALIDARG;
        path = fastfs::shell::canonicalize_local_path(path);
        ULONGLONG elapsed = GetTickCount64() - start;
        if (elapsed >= 1000) return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
        fastfs::shell::ClientOptions options;
        options.product_directory = fastfs::shell::module_directory(g_module);
        options.timeout_ms = static_cast<uint32_t>(1000 - elapsed);
        fastfs::shell::AcceptedMount mount;
        std::string error;
        auto submit = fastfs::shell::submit_open;
        auto launch = fastfs::shell::launch_open_helper;
#ifdef FASTFS_SHELL_TEST_HOOKS
        // 仅专用 test DLL 允许宿主注入纯受理/交接函数；产品没有该导出。
        if (!g_submit || !g_launch) return E_UNEXPECTED;
        submit = g_submit; launch = g_launch;
#endif
        if (!submit(path, options, &mount, &error)) {
#ifndef FASTFS_SHELL_TEST_HOOKS
            // 已弹出友好引导对话框时返回 S_OK，避免资源管理器再弹晦涩的“设备未就绪”系统错误框。
            const wchar_t *reason = L"not-ready";
            if (error.find("超时") != std::string::npos) {
                reason = L"timeout";
            } else if (error.find("被拒绝") != std::string::npos) {
                reason = L"failed";
            }
            if (fastfs::shell::launch_notify_error_helper(options.product_directory, reason)) {
                return S_OK;
            }
#endif
            return HRESULT_FROM_WIN32(ERROR_NOT_READY);
        }
        if (GetTickCount64() - start >= 1000) return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
        return launch(mount, options, 300000, nullptr) ? S_OK : HRESULT_FROM_WIN32(ERROR_OPEN_FAILED);
    } catch (...) { return E_OUTOFMEMORY; }
}

enum class SubAction { OpenAsFolder, MountAdjacent, PinMount, UnmountSource, Settings };

class SubCommand final : public IExplorerCommand {
    std::atomic<ULONG> refs_{1};
    SubAction action_;
public:
    explicit SubCommand(SubAction action) : action_(action) { ++g_objects; }
    ~SubCommand() { --g_objects; }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void **out) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (iid != IID_IUnknown && iid != IID_IExplorerCommand) return E_NOINTERFACE;
        *out = static_cast<IExplorerCommand *>(this); AddRef(); return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG n = --refs_; if (!n) delete this; return n;
    }
    HRESULT STDMETHODCALLTYPE GetTitle(IShellItemArray *, PWSTR *out) override {
        const bool zh = fastfs::shell::is_zh_ui();
        switch (action_) {
        case SubAction::OpenAsFolder:
            return text(zh ? L"\u6253\u5f00\u4e3a\u6587\u4ef6\u5939" : L"Open as Folder", out);
        case SubAction::MountAdjacent:
            return text(zh ? L"\u6302\u8f7d\u5230\u65c1\u8fb9" : L"Mount Next to File", out);
        case SubAction::PinMount:
            return text(zh ? L"\u56fa\u5b9a\u6302\u8f7d\u5230..." : L"Pin Mount to...", out);
        case SubAction::UnmountSource:
            return text(zh ? L"\u5378\u8f7d\u6302\u8f7d" : L"Unmount", out);
        case SubAction::Settings:
            return text(zh ? L"\u8bbe\u7f6e..." : L"Settings...", out);
        }
        return E_UNEXPECTED;
    }
    HRESULT STDMETHODCALLTYPE GetIcon(IShellItemArray *, PWSTR *out) override {
        if (!out) return E_POINTER; *out = nullptr; return E_NOTIMPL;
    }
    HRESULT STDMETHODCALLTYPE GetToolTip(IShellItemArray *, PWSTR *out) override {
        const bool zh = fastfs::shell::is_zh_ui();
        switch (action_) {
        case SubAction::OpenAsFolder:
            return text(zh ? L"\u4ee5\u53ea\u8bfb\u4e34\u65f6\u6302\u8f7d\u65b9\u5f0f\u6253\u5f00\u4e3a\u6587\u4ef6\u5939"
                           : L"Open as a temporary read-only folder", out);
        case SubAction::MountAdjacent:
            return text(zh ? L"\u5728\u540c\u76ee\u5f55\u81ea\u52a8\u521b\u5efa\u540c\u540d\u6587\u4ef6\u5939\u5e76\u4e34\u65f6\u6302\u8f7d\uff08\u5378\u8f7d\u540e\u4e0d\u4fdd\u7559\u81ea\u6302\u8bb0\u5f55\uff09"
                           : L"Create a sibling folder next to the file and temporarily mount it", out);
        case SubAction::PinMount:
            return text(zh ? L"\u9009\u62e9\u76ee\u6807\u6587\u4ef6\u5939\u5e76\u6301\u4e45\u6302\u8f7d\uff08\u91cd\u542f\u81ea\u52a8\u6062\u590d\uff09"
                           : L"Choose a folder for a persistent mount (auto-restored on logon)", out);
        case SubAction::UnmountSource:
            return text(zh ? L"\u5378\u8f7d\u6b64\u6587\u4ef6\u7684\u5f53\u524d PlyFS \u6302\u8f7d"
                           : L"Unmount the active PlyFS mount for this file", out);
        case SubAction::Settings:
            return text(zh ? L"\u6253\u5f00 PlyFS \u8bbe\u7f6e\uff08\u9a71\u52a8\u72b6\u6001\u3001\u9ed8\u8ba4\u5f15\u64ce\u3001\u5185\u5b58\u4e0e\u7f13\u5b58\uff09"
                           : L"Open PlyFS Settings (drivers, default engine, memory & cache)", out);
        }
        return E_UNEXPECTED;
    }
    HRESULT STDMETHODCALLTYPE GetCanonicalName(GUID *out) override {
        if (!out) return E_POINTER;
        switch (action_) {
        case SubAction::OpenAsFolder: *out = kSubOpenClsid; return S_OK;
        case SubAction::MountAdjacent: *out = kSubMountAdjacentClsid; return S_OK;
        case SubAction::PinMount: *out = kSubPinClsid; return S_OK;
        case SubAction::UnmountSource: *out = kSubUnmountClsid; return S_OK;
        case SubAction::Settings: *out = kSubSettingsClsid; return S_OK;
        }
        return E_UNEXPECTED;
    }
    HRESULT STDMETHODCALLTYPE GetState(IShellItemArray *items, BOOL, EXPCMDSTATE *out) override {
        if (!out) return E_POINTER;
        *out = ECS_HIDDEN;
        const ULONGLONG start = GetTickCount64();
        try {
            if (action_ == SubAction::Settings) {
                *out = ECS_ENABLED;
                return S_OK;
            }
            std::wstring path;
            if (!fastfs::shell::selection_path(items, &path)) return S_OK;
            if (action_ == SubAction::UnmountSource) {
                if (fastfs::shell::is_source_currently_mounted(path) && GetTickCount64() - start < 50)
                    *out = ECS_ENABLED;
                return S_OK;
            }
            if (GetTickCount64() - start < 50) *out = ECS_ENABLED;
            return S_OK;
        } catch (...) { return E_OUTOFMEMORY; }
    }
    HRESULT STDMETHODCALLTYPE Invoke(IShellItemArray *items, IBindCtx *) override {
        if (action_ == SubAction::OpenAsFolder) {
            return invoke_open_as_folder(items);
        }
        try {
            const std::wstring prod = fastfs::shell::module_directory(g_module);
            if (action_ == SubAction::Settings) {
                return fastfs::shell::launch_settings_helper(prod)
                    ? S_OK : HRESULT_FROM_WIN32(ERROR_OPEN_FAILED);
            }
            std::wstring path;
            if (!fastfs::shell::selection_path(items, &path)) return E_INVALIDARG;
            path = fastfs::shell::canonicalize_local_path(path);
            const wchar_t *flag =
                (action_ == SubAction::MountAdjacent) ? L"--mount-adjacent" :
                (action_ == SubAction::PinMount) ? L"--pin" : L"--unmount-source";
            return fastfs::shell::launch_action_helper(prod, flag, path)
                ? S_OK : HRESULT_FROM_WIN32(ERROR_OPEN_FAILED);
        } catch (...) { return E_OUTOFMEMORY; }
    }
    HRESULT STDMETHODCALLTYPE GetFlags(EXPCMDFLAGS *out) override {
        if (!out) return E_POINTER; *out = ECF_DEFAULT; return S_OK;
    }
    HRESULT STDMETHODCALLTYPE EnumSubCommands(IEnumExplorerCommand **out) override {
        if (!out) return E_POINTER; *out = nullptr; return E_NOTIMPL;
    }
};

class SubCommandEnum final : public IEnumExplorerCommand {
    std::atomic<ULONG> refs_{1};
    std::vector<IExplorerCommand *> items_;
    size_t index_ = 0;
public:
    SubCommandEnum() {
        ++g_objects;
        if (auto *a = new (std::nothrow) SubCommand(SubAction::OpenAsFolder)) items_.push_back(a);
        if (auto *m = new (std::nothrow) SubCommand(SubAction::MountAdjacent)) items_.push_back(m);
        if (auto *b = new (std::nothrow) SubCommand(SubAction::PinMount)) items_.push_back(b);
        if (auto *c = new (std::nothrow) SubCommand(SubAction::UnmountSource)) items_.push_back(c);
        if (auto *s = new (std::nothrow) SubCommand(SubAction::Settings)) items_.push_back(s);
    }
    SubCommandEnum(const std::vector<IExplorerCommand *> &src, size_t idx) : items_(src), index_(idx) {
        ++g_objects;
        for (auto *item : items_) {
            if (item) item->AddRef();
        }
    }
    ~SubCommandEnum() {
        for (auto *item : items_) {
            if (item) item->Release();
        }
        --g_objects;
    }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void **out) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (iid != IID_IUnknown && iid != IID_IEnumExplorerCommand) return E_NOINTERFACE;
        *out = static_cast<IEnumExplorerCommand *>(this); AddRef(); return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG n = --refs_; if (!n) delete this; return n;
    }
    HRESULT STDMETHODCALLTYPE Next(ULONG celt, IExplorerCommand **pUICommand, ULONG *pceltFetched) override {
        if (!pUICommand) return E_POINTER;
        if (celt > 1 && !pceltFetched) return E_INVALIDARG;
        ULONG fetched = 0;
        while (fetched < celt && index_ < items_.size()) {
            IExplorerCommand *cmd = items_[index_++];
            cmd->AddRef();
            pUICommand[fetched++] = cmd;
        }
        if (pceltFetched) *pceltFetched = fetched;
        return fetched == celt ? S_OK : S_FALSE;
    }
    HRESULT STDMETHODCALLTYPE Skip(ULONG celt) override {
        const size_t remaining = items_.size() - index_;
        if (celt <= remaining) {
            index_ += celt;
            return S_OK;
        }
        index_ = items_.size();
        return S_FALSE;
    }
    HRESULT STDMETHODCALLTYPE Reset() override {
        index_ = 0;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Clone(IEnumExplorerCommand **ppenum) override {
        if (!ppenum) return E_POINTER;
        *ppenum = nullptr;
        auto *copy = new (std::nothrow) SubCommandEnum(items_, index_);
        if (!copy) return E_OUTOFMEMORY;
        *ppenum = copy;
        return S_OK;
    }
};

class Command final : public IExplorerCommand {
    std::atomic<ULONG> refs_{1};
public:
    Command() { ++g_objects; }
    ~Command() { --g_objects; }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void **out) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (iid != IID_IUnknown && iid != IID_IExplorerCommand) return E_NOINTERFACE;
        *out = static_cast<IExplorerCommand *>(this); AddRef(); return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG n = --refs_; if (!n) delete this; return n;
    }
    HRESULT STDMETHODCALLTYPE GetTitle(IShellItemArray *, PWSTR *out) override {
        return text(L"PlyFS", out);
    }
    HRESULT STDMETHODCALLTYPE GetIcon(IShellItemArray *, PWSTR *out) override {
        if (!out) return E_POINTER; *out = nullptr; return E_NOTIMPL;
    }
    HRESULT STDMETHODCALLTYPE GetToolTip(IShellItemArray *, PWSTR *out) override {
        return text(fastfs::shell::is_zh_ui()
                        ? L"\u4f7f\u7528 PlyFS \u6302\u8f7d\u6216\u7ba1\u7406\u538b\u7f29\u5305\u4e0e\u955c\u50cf"
                        : L"Mount or manage archives and images with PlyFS",
                    out);
    }
    HRESULT STDMETHODCALLTYPE GetCanonicalName(GUID *out) override {
        if (!out) return E_POINTER; *out = fastfs::shell::kCommandClsid; return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetState(IShellItemArray *items, BOOL, EXPCMDSTATE *out) override {
        if (!out) return E_POINTER;
        *out = ECS_HIDDEN;
        const ULONGLONG start = GetTickCount64();
        try {
            std::wstring path;
            if (fastfs::shell::selection_path(items, &path) && GetTickCount64() - start < 50)
                *out = ECS_ENABLED;
            return S_OK;
        } catch (...) { return E_OUTOFMEMORY; }
    }
    HRESULT STDMETHODCALLTYPE Invoke(IShellItemArray *items, IBindCtx *) override {
        return invoke_open_as_folder(items);
    }
    HRESULT STDMETHODCALLTYPE GetFlags(EXPCMDFLAGS *out) override {
        if (!out) return E_POINTER; *out = ECF_HASSUBCOMMANDS; return S_OK;
    }
    HRESULT STDMETHODCALLTYPE EnumSubCommands(IEnumExplorerCommand **out) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        auto *enumerator = new (std::nothrow) SubCommandEnum;
        if (!enumerator) return E_OUTOFMEMORY;
        *out = enumerator;
        return S_OK;
    }
};

class DirUnmountCommand final : public IExplorerCommand {
    std::atomic<ULONG> refs_{1};
public:
    DirUnmountCommand() { ++g_objects; }
    ~DirUnmountCommand() { --g_objects; }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void **out) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (iid != IID_IUnknown && iid != IID_IExplorerCommand) return E_NOINTERFACE;
        *out = static_cast<IExplorerCommand *>(this); AddRef(); return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG n = --refs_; if (!n) delete this; return n;
    }
    HRESULT STDMETHODCALLTYPE GetTitle(IShellItemArray *, PWSTR *out) override {
        return text(fastfs::shell::is_zh_ui()
                        ? L"\u5378\u8f7d PlyFS \u6302\u8f7d"
                        : L"Unmount PlyFS Mount",
                    out);
    }
    HRESULT STDMETHODCALLTYPE GetIcon(IShellItemArray *, PWSTR *out) override {
        if (!out) return E_POINTER; *out = nullptr; return E_NOTIMPL;
    }
    HRESULT STDMETHODCALLTYPE GetToolTip(IShellItemArray *, PWSTR *out) override {
        return text(fastfs::shell::is_zh_ui()
                        ? L"\u5378\u8f7d\u6b64 PlyFS \u865a\u62df\u6302\u8f7d\u76ee\u5f55"
                        : L"Unmount this PlyFS virtual mount folder",
                    out);
    }
    HRESULT STDMETHODCALLTYPE GetCanonicalName(GUID *out) override {
        if (!out) return E_POINTER; *out = fastfs::shell::kDirUnmountClsid; return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetState(IShellItemArray *items, BOOL, EXPCMDSTATE *out) override {
        if (!out) return E_POINTER;
        *out = ECS_HIDDEN;
        const ULONGLONG start = GetTickCount64();
        try {
            std::wstring dir;
            if (fastfs::shell::selection_directory_path(items, &dir) &&
                fastfs::shell::is_mount_point_currently_mounted(dir) &&
                GetTickCount64() - start < 50) {
                *out = ECS_ENABLED;
            }
            return S_OK;
        } catch (...) { return E_OUTOFMEMORY; }
    }
    HRESULT STDMETHODCALLTYPE Invoke(IShellItemArray *items, IBindCtx *) override {
        try {
            std::wstring dir;
            if (!fastfs::shell::selection_directory_path(items, &dir)) return E_INVALIDARG;
            const std::wstring prod = fastfs::shell::module_directory(g_module);
            return fastfs::shell::launch_action_helper(prod, L"--unmount-dir", dir)
                ? S_OK : HRESULT_FROM_WIN32(ERROR_OPEN_FAILED);
        } catch (...) { return E_OUTOFMEMORY; }
    }
    HRESULT STDMETHODCALLTYPE GetFlags(EXPCMDFLAGS *out) override {
        if (!out) return E_POINTER; *out = ECF_DEFAULT; return S_OK;
    }
    HRESULT STDMETHODCALLTYPE EnumSubCommands(IEnumExplorerCommand **out) override {
        if (!out) return E_POINTER; *out = nullptr; return E_NOTIMPL;
    }
};

class Factory final : public IClassFactory {
    std::atomic<ULONG> refs_{1};
    bool dir_unmount_ = false;
public:
    explicit Factory(bool dir_unmount) : dir_unmount_(dir_unmount) { ++g_objects; }
    ~Factory() { --g_objects; }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void **out) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (iid != IID_IUnknown && iid != IID_IClassFactory) return E_NOINTERFACE;
        *out = static_cast<IClassFactory *>(this); AddRef(); return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override { ULONG n = --refs_; if (!n) delete this; return n; }
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown *outer, REFIID iid, void **out) override {
        if (!out) return E_POINTER; *out = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        IExplorerCommand *command = dir_unmount_
            ? static_cast<IExplorerCommand *>(new (std::nothrow) DirUnmountCommand)
            : static_cast<IExplorerCommand *>(new (std::nothrow) Command);
        if (!command) return E_OUTOFMEMORY;
        HRESULT status = command->QueryInterface(iid, out);
        command->Release();
        return status;
    }
    HRESULT STDMETHODCALLTYPE LockServer(BOOL lock) override {
        if (lock) ++g_locks;
        else {
            long n = g_locks.load();
            do { if (!n) return E_UNEXPECTED; } while (!g_locks.compare_exchange_weak(n, n - 1));
        }
        return S_OK;
    }
};
} // namespace

extern "C" HRESULT WINAPI DllGetClassObject(REFCLSID clsid, REFIID iid, void **out) {
    if (!out) return E_POINTER; *out = nullptr;
    bool dir_unmount = false;
    if (clsid == fastfs::shell::kCommandClsid) {
        dir_unmount = false;
    } else if (clsid == fastfs::shell::kDirUnmountClsid) {
        dir_unmount = true;
    } else {
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    auto *factory = new (std::nothrow) Factory(dir_unmount);
    if (!factory) return E_OUTOFMEMORY;
    HRESULT status = factory->QueryInterface(iid, out); factory->Release(); return status;
}
extern "C" HRESULT WINAPI DllCanUnloadNow() { return g_objects == 0 && g_locks == 0 ? S_OK : S_FALSE; }
#ifdef FASTFS_SHELL_TEST_HOOKS
extern "C" __declspec(dllexport) void WINAPI FastFsShellTestSetHooks(
    fastfs::shell::SubmitHook submit, fastfs::shell::LaunchHook launch) {
    g_submit = submit; g_launch = launch;
}
#endif
BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_module = module;
        fastfs::shell::set_shell_module(module);
        DisableThreadLibraryCalls(module);
    }
    return TRUE;
}
