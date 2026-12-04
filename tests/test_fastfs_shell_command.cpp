#include "shell/shell_runtime.h"

#include <windows.h>
#include <shobjidl.h>
#include <shellapi.h>

#include <atomic>
#include <cstring>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>

using namespace fastfs::shell;

namespace {
int tests = 0;
int failures = 0;
#define CHECK(name, expression) do { ++tests; if (expression) std::printf("PASS: %s\n", name); else { ++failures; std::printf("FAIL: %s\n", name); } } while (0)

std::atomic<unsigned> submits{0};
std::atomic<unsigned> launches{0};

bool fake_submit(const std::wstring &source, const ClientOptions &, AcceptedMount *out, std::string *error)
{
    if (out == nullptr || source.empty()) return false;
    ++submits;
    fastfs_runtime_id_init(&out->key.client_id);
    fastfs_runtime_id_init(&out->key.request_id);
    fastfs_runtime_id_init(&out->mount_id);
    out->key.struct_size = sizeof(out->key);
    out->key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    out->mount_id.struct_size = sizeof(out->mount_id);
    out->mount_id.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    out->key.client_id.bytes[0] = static_cast<uint8_t>(submits.load());
    out->key.request_id.bytes[0] = 0x42;
    out->mount_id.bytes[0] = static_cast<uint8_t>(submits.load());
    out->mount_point = "C:/FastFsShellTestMount";
    if (error) error->clear();
    return true;
}

bool fake_launch(const AcceptedMount &, const ClientOptions &, uint32_t, HANDLE *child)
{
    ++launches;
    if (child) *child = nullptr;
    return true;
}

class FakeItem final : public IShellItem {
public:
    FakeItem(std::wstring path, bool virtual_item = false, SFGAOF extra = 0)
        : path_(std::move(path)), virtual_(virtual_item), extra_(extra) {}
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override { ULONG n = --refs_; if (!n) delete this; return n; }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void **out) override {
        if (!out) return E_POINTER; *out = nullptr;
        if (iid == IID_IUnknown || iid == IID_IShellItem) { *out = static_cast<IShellItem *>(this); AddRef(); return S_OK; }
        return E_NOINTERFACE;
    }
    HRESULT STDMETHODCALLTYPE BindToHandler(IBindCtx *, REFGUID, REFIID, void **) override { return E_NOINTERFACE; }
    HRESULT STDMETHODCALLTYPE GetParent(IShellItem **) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE GetDisplayName(SIGDN sigdn, LPWSTR *out) override {
        if (!out) return E_POINTER; *out = nullptr;
        if (virtual_ || sigdn != SIGDN_FILESYSPATH) return E_FAIL;
        const size_t bytes = (path_.size() + 1) * sizeof(wchar_t);
        *out = static_cast<LPWSTR>(CoTaskMemAlloc(bytes));
        if (!*out) return E_OUTOFMEMORY;
        std::memcpy(*out, path_.c_str(), bytes); return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetAttributes(SFGAOF mask, SFGAOF *out) override {
        if (!out) return E_POINTER;
        *out = 0;
        if (!virtual_) {
            *out = SFGAO_FILESYSTEM | extra_;
            DWORD attributes = GetFileAttributesW(path_.c_str());
            if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY)) *out |= SFGAO_FOLDER;
        }
        *out &= mask;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Compare(IShellItem *, SICHINTF, int *) override { return E_NOTIMPL; }
private:
    ~FakeItem() = default;
    std::atomic<ULONG> refs_{1};
    std::wstring path_;
    bool virtual_;
    SFGAOF extra_;
};

class FakeArray final : public IShellItemArray {
public:
    explicit FakeArray(std::vector<IShellItem *> items) : items_(std::move(items)) { for (auto *i : items_) if (i) i->AddRef(); }
    ~FakeArray() { for (auto *i : items_) if (i) i->Release(); }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override { ULONG n = --refs_; if (!n) delete this; return n; }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void **out) override {
        if (!out) return E_POINTER; *out = nullptr;
        if (iid == IID_IUnknown || iid == IID_IShellItemArray) { *out = static_cast<IShellItemArray *>(this); AddRef(); return S_OK; }
        return E_NOINTERFACE;
    }
    HRESULT STDMETHODCALLTYPE BindToHandler(IBindCtx *, REFGUID, REFIID, void **) override { return E_NOINTERFACE; }
    HRESULT STDMETHODCALLTYPE GetPropertyStore(GETPROPERTYSTOREFLAGS, REFIID, void **) override { return E_NOINTERFACE; }
    HRESULT STDMETHODCALLTYPE GetPropertyDescriptionList(REFPROPERTYKEY, REFIID, void **) override { return E_NOINTERFACE; }
    HRESULT STDMETHODCALLTYPE GetAttributes(SIATTRIBFLAGS, SFGAOF, SFGAOF *out) override { if (!out) return E_POINTER; *out = 0; return S_OK; }
    HRESULT STDMETHODCALLTYPE EnumItems(IEnumShellItems **out) override { if (out) *out = nullptr; return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE GetCount(DWORD *out) override { if (!out) return E_POINTER; *out = static_cast<DWORD>(items_.size()); return S_OK; }
    HRESULT STDMETHODCALLTYPE GetItemAt(DWORD index, IShellItem **out) override { if (!out) return E_POINTER; *out = nullptr; if (index >= items_.size()) return E_BOUNDS; *out = items_[index]; (*out)->AddRef(); return S_OK; }
private:
    std::atomic<ULONG> refs_{1};
    std::vector<IShellItem *> items_;
};

std::wstring test_root()
{
    wchar_t current[32768] = {};
    DWORD n = GetCurrentDirectoryW(32768, current);
    std::wstring root(current, n);
    root += L"\\shell-command-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    CreateDirectoryW(root.c_str(), nullptr);
    return root;
}

bool make_file(const std::wstring &path)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    CloseHandle(h); return true;
}

using GetFactory = HRESULT (WINAPI *)(REFCLSID, REFIID, void **);
using CanUnload = HRESULT (WINAPI *)();
using SetHooks = void (WINAPI *)(SubmitHook, LaunchHook);

} // namespace

int main()
{
    CHECK("COM 初始化", SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)));
    wchar_t executable[32768] = {};
    GetModuleFileNameW(nullptr, executable, 32768);
    std::wstring dll_path(executable);
    dll_path.resize(dll_path.find_last_of(L"\\/") + 1);
    dll_path += L"fastfs-shell-command-test.dll";
    HMODULE dll = LoadLibraryW(dll_path.c_str());
    CHECK("COM DLL 加载", dll != nullptr);
    if (!dll) return 1;
    auto get_factory = reinterpret_cast<GetFactory>(GetProcAddress(dll, "DllGetClassObject"));
    auto can_unload = reinterpret_cast<CanUnload>(GetProcAddress(dll, "DllCanUnloadNow"));
    auto set_hooks = reinterpret_cast<SetHooks>(GetProcAddress(dll, "FastFsShellTestSetHooks"));
    CHECK("导出入口完整", get_factory && can_unload && set_hooks);
    if (!get_factory || !can_unload || !set_hooks) return 1;
    CHECK("初始可卸载", can_unload() == S_OK);
    set_hooks(fake_submit, fake_launch);

    IClassFactory *factory = nullptr;
    CHECK("CLSID factory", SUCCEEDED(get_factory(kCommandClsid, IID_IClassFactory, reinterpret_cast<void **>(&factory))) && factory);
    IExplorerCommand *aggregate_probe = nullptr;
    CHECK("聚合创建拒绝", factory && factory->CreateInstance(reinterpret_cast<IUnknown *>(factory), IID_IExplorerCommand, reinterpret_cast<void **>(&aggregate_probe)) == CLASS_E_NOAGGREGATION && aggregate_probe == nullptr);
    IExplorerCommand *command = nullptr;
    CHECK("创建 command", factory && SUCCEEDED(factory->CreateInstance(nullptr, IID_IExplorerCommand, reinterpret_cast<void **>(&command))) && command);
    CHECK("活动对象阻止卸载", can_unload() == S_FALSE);
    CHECK("LockServer 成功", factory && SUCCEEDED(factory->LockServer(TRUE)));
    if (factory) factory->Release();
    if (!command) return 1;
    IUnknown *identity = nullptr;
    CHECK("QueryInterface IUnknown", SUCCEEDED(command->QueryInterface(IID_IUnknown, reinterpret_cast<void **>(&identity))) && identity);
    if (identity) identity->Release();
    void *unsupported = reinterpret_cast<void *>(1);
    CHECK("QueryInterface 不支持接口清空输出", command->QueryInterface(IID_IClassFactory, &unsupported) == E_NOINTERFACE && unsupported == nullptr);

    LPWSTR title = nullptr; EXPCMDFLAGS flags{}; GUID canonical{};
    CHECK("GetTitle/GetFlags/GetCanonicalName", SUCCEEDED(command->GetTitle(nullptr, &title)) && title && SUCCEEDED(command->GetFlags(&flags)) && flags == ECF_HASSUBCOMMANDS && SUCCEEDED(command->GetCanonicalName(&canonical)) && canonical == kCommandClsid);
    CoTaskMemFree(title);
    IEnumExplorerCommand *sub_enum = nullptr;
    CHECK("EnumSubCommands 返回级联子菜单枚举器", SUCCEEDED(command->EnumSubCommands(&sub_enum)) && sub_enum);
    IExplorerCommand *subs[4]{};
    ULONG fetched = 0;
    CHECK("子菜单包含 3 项 (Open/Pin/Unmount)", sub_enum && SUCCEEDED(sub_enum->Next(3, subs, &fetched)) && fetched == 3 && subs[0] && subs[1] && subs[2]);
    for (ULONG i = 0; i < fetched; ++i) {
        LPWSTR sub_title = nullptr; EXPCMDFLAGS sub_flags{};
        CHECK("子命令 Title/Flags 有效", SUCCEEDED(subs[i]->GetTitle(nullptr, &sub_title)) && sub_title && *sub_title && SUCCEEDED(subs[i]->GetFlags(&sub_flags)) && sub_flags == ECF_DEFAULT);
        CoTaskMemFree(sub_title);
        subs[i]->Release();
    }
    if (sub_enum) sub_enum->Release();
    IClassFactory *dir_factory = nullptr;
    IExplorerCommand *dir_cmd = nullptr;
    CHECK("DirUnmount CLSID factory & command", SUCCEEDED(get_factory(kDirUnmountClsid, IID_IClassFactory, reinterpret_cast<void **>(&dir_factory))) && dir_factory && SUCCEEDED(dir_factory->CreateInstance(nullptr, IID_IExplorerCommand, reinterpret_cast<void **>(&dir_cmd))) && dir_cmd);
    if (dir_factory) dir_factory->Release();
    if (dir_cmd) {
        LPWSTR dt = nullptr; EXPCMDFLAGS df{}; GUID dc{};
        CHECK("DirUnmount Title/Flags/CanonicalName", SUCCEEDED(dir_cmd->GetTitle(nullptr, &dt)) && dt && *dt && SUCCEEDED(dir_cmd->GetFlags(&df)) && df == ECF_DEFAULT && SUCCEEDED(dir_cmd->GetCanonicalName(&dc)) && dc == kDirUnmountClsid);
        CoTaskMemFree(dt);
        dir_cmd->Release();
    }
    EXPCMDSTATE state{};
    CHECK("空 selection GetState 隐藏", SUCCEEDED(command->GetState(nullptr, FALSE, &state)) && state == ECS_HIDDEN);
    CHECK("空 selection Invoke 拒绝", FAILED(command->Invoke(nullptr, nullptr)));

    const std::wstring root = test_root();
    const std::wstring zip = root + L"\\source.zip";
    const std::wstring dir = root + L"\\folder";
    const std::wstring unicode_zip = root + L"\\中文-source.zip";
    const std::wstring txt = root + L"\\source.txt";
    CreateDirectoryW(dir.c_str(), nullptr); make_file(zip); make_file(unicode_zip); make_file(txt);
    FakeItem *state_item = new FakeItem(zip);
    FakeArray *state_array = new FakeArray({state_item}); state_item->Release();
    const unsigned state_submits = submits.load();
    const unsigned state_launches = launches.load();
    ULONGLONG state_start = GetTickCount64();
    CHECK("GetState 不调用 hooks",
          SUCCEEDED(command->GetState(state_array, FALSE, &state)) && state == ECS_ENABLED &&
          submits.load() == state_submits && launches.load() == state_launches);
    CHECK("菜单 50ms 预算", GetTickCount64() - state_start < 50);
    state_array->Release();

    FakeItem *container_file = new FakeItem(zip, false, SFGAO_FOLDER | SFGAO_STREAM);
    FakeArray *container_array = new FakeArray({container_file}); container_file->Release();
    CHECK("ZIP 同时具有 folder/stream 属性时显示菜单且不做 IPC",
          SUCCEEDED(command->GetState(container_array, FALSE, &state)) && state == ECS_ENABLED &&
          submits.load() == state_submits && launches.load() == state_launches);
    unsigned container_before = submits.load();
    CHECK("ZIP folder/stream Invoke 与菜单状态一致",
          SUCCEEDED(command->Invoke(container_array, nullptr)) && submits.load() == container_before + 1 &&
          launches.load() == submits.load());
    container_array->Release();
    FakeItem *folder_only = new FakeItem(zip, false, SFGAO_FOLDER);
    FakeArray *folder_array = new FakeArray({folder_only}); folder_only->Release();
    container_before = submits.load();
    CHECK("即使后缀为 zip，无 stream 的目录仍隐藏并拒绝 Invoke",
          SUCCEEDED(command->GetState(folder_array, FALSE, &state)) && state == ECS_HIDDEN &&
          FAILED(command->Invoke(folder_array, nullptr)) && submits.load() == container_before);
    folder_array->Release();

    auto invoke_one = [&](const std::wstring &path, bool expect, const char *label) {
        FakeItem *item = new FakeItem(path);
        FakeArray *array = new FakeArray({item});
        item->Release();
        unsigned before = submits.load();
        EXPCMDSTATE selection_state{};
        CHECK("选择状态与 Invoke 规则一致", SUCCEEDED(command->GetState(array, FALSE, &selection_state)) && selection_state == (expect ? ECS_ENABLED : ECS_HIDDEN));
        ULONGLONG invoke_start = GetTickCount64();
        HRESULT hr = command->Invoke(array, nullptr);
        array->Release();
        CHECK(label, expect ? SUCCEEDED(hr) && submits.load() == before + 1 && launches.load() == submits.load() : FAILED(hr) && submits.load() == before);
        CHECK("Invoke 1000ms 预算", GetTickCount64() - invoke_start < 1000);
    };
    invoke_one(zip, true, "单个本地 zip 受理并调用 submit/launch 各一次");
    invoke_one(zip, true, "重复 Invoke 使用新 fake key 且再次受理");
    invoke_one(dir, false, "目录拒绝");
    invoke_one(txt, false, "未知 extension 拒绝");
    invoke_one(root + L"\\bad?.zip", false, "非法路径拒绝");
    invoke_one(unicode_zip, true, "unicode 路径受理");
    FakeItem *a = new FakeItem(zip), *b = new FakeItem(unicode_zip);
    FakeArray *multi = new FakeArray({a, b}); a->Release(); b->Release();
    unsigned before = submits.load();
    CHECK("多选拒绝", FAILED(command->Invoke(multi, nullptr)) && submits.load() == before); multi->Release();
    FakeItem *virtual_item = new FakeItem(L"virtual.zip", true);
    FakeArray *virtual_array = new FakeArray({virtual_item}); virtual_item->Release();
    before = submits.load();
    CHECK("virtual filesystem item 拒绝", FAILED(command->Invoke(virtual_array, nullptr)) && submits.load() == before); virtual_array->Release();
    std::wstring long_name = root + L"\\" + std::wstring(32768, L'a') + L".zip";
    FakeItem *long_item = new FakeItem(long_name); FakeArray *long_array = new FakeArray({long_item}); long_item->Release();
    before = submits.load(); CHECK("超长路径拒绝", FAILED(command->Invoke(long_array, nullptr)) && submits.load() == before); long_array->Release();

    std::atomic<bool> concurrent_ok{true};
    std::vector<std::thread> workers;
    for (int i = 0; i < 8; ++i) workers.emplace_back([&] { for (int j = 0; j < 1000; ++j) { command->AddRef(); if (command->Release() == 0) concurrent_ok = false; } });
    for (auto &worker : workers) worker.join();
    CHECK("并发 AddRef/Release", concurrent_ok.load());
    command->Release();
    CHECK("LockServer 在对象释放后仍阻止卸载", can_unload() == S_FALSE);
    factory = nullptr;
    CHECK("重新取得 factory", SUCCEEDED(get_factory(kCommandClsid, IID_IClassFactory, reinterpret_cast<void **>(&factory))) && factory);
    CHECK("解除 Server lock", factory && SUCCEEDED(factory->LockServer(FALSE)));
    if (factory) factory->Release();
    CHECK("最后可卸载", can_unload() == S_OK);
    FreeLibrary(dll);
    CoUninitialize();
    std::printf("==== shell command: %d/%d passed ====\n", tests - failures, tests);
    return failures == 0 ? 0 : 1;
}
