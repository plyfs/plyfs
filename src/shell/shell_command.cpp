#include "shell_runtime.h"
#include <atomic>
#include <cstring>
#include <new>

namespace {
HMODULE g_module = nullptr;
std::atomic<long> g_objects{0}, g_locks{0};
#ifdef FASTFS_SHELL_TEST_HOOKS
fastfs::shell::SubmitHook g_submit = nullptr;
fastfs::shell::LaunchHook g_launch = nullptr;
#endif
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
        return text(L"\u4f7f\u7528 PlyFS \u6253\u5f00\u4e3a\u6587\u4ef6\u5939", out);
    }
    HRESULT STDMETHODCALLTYPE GetIcon(IShellItemArray *, PWSTR *out) override {
        if (!out) return E_POINTER; *out = nullptr; return E_NOTIMPL;
    }
    HRESULT STDMETHODCALLTYPE GetToolTip(IShellItemArray *, PWSTR *out) override {
        return text(L"\u4ee5\u53ea\u8bfb\u65b9\u5f0f\u6253\u5f00", out);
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
        const ULONGLONG start = GetTickCount64();
        try {
            std::wstring path;
            if (!fastfs::shell::selection_path(items, &path)) return E_INVALIDARG;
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
                if (fastfs::shell::launch_notify_error_helper(options.product_directory, L"not-ready")) {
                    return S_OK;
                }
#endif
                return HRESULT_FROM_WIN32(ERROR_NOT_READY);
            }
            if (GetTickCount64() - start >= 1000) return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
            return launch(mount, options, 300000, nullptr) ? S_OK : HRESULT_FROM_WIN32(ERROR_OPEN_FAILED);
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
public:
    Factory() { ++g_objects; }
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
        auto *command = new (std::nothrow) Command;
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
    if (clsid != fastfs::shell::kCommandClsid) return CLASS_E_CLASSNOTAVAILABLE;
    auto *factory = new (std::nothrow) Factory;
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
