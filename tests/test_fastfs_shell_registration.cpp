// FA07.03：独占临时 HKCU 根与版本目录；不注册真实 Explorer，不启动 UI 或挂载。
#include "shell/shell_registration.h"
#include "shell/shell_runtime.h"
#include <objbase.h>
#include <ktmw32.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <filesystem>
#include <map>
#include <stdexcept>
#include <vector>

namespace {
using namespace fastfs::shell;
constexpr wchar_t kTestPrefix[] = L"Software\\FastFS\\ShellRegistrationTests\\";
constexpr wchar_t kInproc[] = L"CLSID\\{15BE20FA-C4C0-458E-8BCF-6C90455AD271}\\InprocServer32";
#define CHECK(condition) do { if (!(condition)) throw std::runtime_error( \
    "line " + std::to_string(__LINE__) + ": " #condition); } while (false)
struct Key {
    HKEY value = nullptr;
    ~Key() { if (value) RegCloseKey(value); }
};
struct Process {
    HANDLE value = nullptr;
    ~Process() { if (value) CloseHandle(value); }
};
std::wstring executable() {
    std::vector<wchar_t> path(32768);
    DWORD size = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    CHECK(size && size < path.size());
    return std::wstring(path.data(), size);
}
bool equal_path(const std::wstring &a, const std::wstring &b) {
    return CompareStringOrdinal(a.c_str(), static_cast<int>(a.size()), b.c_str(),
                                static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}
bool isolated_root(const std::wstring &path) {
    const std::wstring prefix = kTestPrefix;
    if (path.compare(0, prefix.size(), prefix) != 0 || path.size() < prefix.size() + 9 ||
        path.substr(path.size() - 8) != L"\\Classes") return false;
    for (size_t i = prefix.size(); i < path.size() - 8; ++i) {
        wchar_t c = path[i];
        if (!((c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
              (c >= L'0' && c <= L'9') || c == L'-')) return false;
    }
    return true;
}
void write_value(HKEY root, const wchar_t *path, const wchar_t *name,
                 const std::wstring &value, DWORD type = REG_SZ, bool terminated = true) {
    Key key;
    CHECK(RegCreateKeyExW(root, path, 0, nullptr, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY,
                           nullptr, &key.value, nullptr) == ERROR_SUCCESS);
    CHECK(RegSetValueExW(key.value, name, 0, type, reinterpret_cast<const BYTE *>(value.c_str()),
                         static_cast<DWORD>((value.size() + (terminated ? 1 : 0)) * sizeof(wchar_t))) == ERROR_SUCCESS);
}

// 排序后保存子树的名字、类型和原始字节，拒绝路径必须逐字节保持快照。
using Tree = std::map<std::wstring, std::vector<BYTE>>;
void capture(HKEY key, const std::wstring &path, Tree *out) {
    (*out)[path + L"\\"] = {};
    for (DWORD index = 0;; ++index) {
        wchar_t name[512]; DWORD length = 512, type = 0, size = 65536;
        std::vector<BYTE> bytes(size + sizeof(type));
        DWORD code = RegEnumValueW(key, index, name, &length, nullptr, &type,
                                   bytes.data() + sizeof(type), &size);
        if (code == ERROR_NO_MORE_ITEMS) break;
        CHECK(code == ERROR_SUCCESS);
        std::memcpy(bytes.data(), &type, sizeof(type)); bytes.resize(size + sizeof(type));
        (*out)[path + L"\\@" + std::wstring(name, length)] = std::move(bytes);
    }
    for (DWORD index = 0;; ++index) {
        wchar_t name[512]; DWORD length = 512;
        DWORD code = RegEnumKeyExW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr);
        if (code == ERROR_NO_MORE_ITEMS) break;
        CHECK(code == ERROR_SUCCESS);
        Key child;
        CHECK(RegOpenKeyExW(key, name, 0, KEY_READ | KEY_WOW64_64KEY, &child.value) == ERROR_SUCCESS);
        capture(child.value, path + L"\\" + std::wstring(name, length), out);
    }
}
Tree snapshot(HKEY key) { Tree result; capture(key, L"", &result); return result; }

std::vector<BYTE> raw_value(HKEY root, bool transactional, const char *label) {
    struct Transaction {
        HANDLE value = INVALID_HANDLE_VALUE;
        ~Transaction() {
            if (value != INVALID_HANDLE_VALUE) { RollbackTransaction(value); CloseHandle(value); }
        }
    } transaction;
    Key key;
    if (transactional) {
        transaction.value = CreateTransaction(nullptr, nullptr, 0, 0, 0, 0, nullptr);
        CHECK(transaction.value != INVALID_HANDLE_VALUE);
        CHECK(RegOpenKeyTransactedW(root, kRegistrationClassKey, 0, KEY_READ | KEY_WOW64_64KEY,
            &key.value, transaction.value, nullptr) == ERROR_SUCCESS);
    } else {
        CHECK(RegOpenKeyExW(root, kRegistrationClassKey, 0, KEY_READ | KEY_WOW64_64KEY, &key.value) == ERROR_SUCCESS);
    }
    DWORD type = 0, size = 0;
    CHECK(RegQueryValueExW(key.value, L"PlyFSOwner", nullptr, &type, nullptr, &size) == ERROR_SUCCESS);
    CHECK(type == REG_SZ && size && size < 65536);
    // 用 FF 填充，不能把未写入的缓冲区误认为末尾 NUL。
    std::vector<BYTE> result(size, 0xff);
    const auto allocated = size;
    CHECK(RegQueryValueExW(key.value, L"PlyFSOwner", nullptr, &type, result.data(), &size) == ERROR_SUCCESS);
    CHECK(type == REG_SZ && size == allocated);
    std::printf("RAW %s bytes=%lu hex=", label, static_cast<unsigned long>(size));
    for (auto byte : result) std::printf("%02x", static_cast<unsigned>(byte));
    std::printf("\n");
    return result;
}

struct Fixture {
    Key root;
    std::wstring path;
    explicit Fixture(const std::wstring &tag, bool seed_neighbours = true) {
        static unsigned sequence = 0;
        path = std::wstring(kTestPrefix) + std::to_wstring(GetCurrentProcessId()) + L"-" +
            std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(++sequence) + L"-" + tag + L"\\Classes";
        CHECK(isolated_root(path));
        DWORD disposition = 0;
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, nullptr, 0,
            KEY_ALL_ACCESS | KEY_WOW64_64KEY, nullptr, &root.value, &disposition) == ERROR_SUCCESS);
        CHECK(disposition == REG_CREATED_NEW_KEY);
        // 其它产品的父容器/邻居不得被精确卸载触碰。
        if (seed_neighbours) {
            write_value(root.value, L"CLSID\\OtherProduct", L"Keep", L"class-neighbour");
            write_value(root.value, L"*\\shell\\OtherProduct", L"Keep", L"verb-neighbour");
            write_value(root.value, L"Directory\\shell\\OtherProduct", L"Keep", L"dir-verb-neighbour");
        }
        std::wprintf(L"TEST_ROOT HKCU\\%ls\n", path.c_str());
    }
};
RegistrationRequest request(RegistrationAction action, const std::wstring &directory,
                            const std::wstring &previous = {}) {
    RegistrationRequest value; value.action = action;
    value.product_directory = directory; value.expected_previous_directory = previous;
    return value;
}
DWORD apply(HKEY root, const RegistrationRequest &value) {
    std::wstring detail;
    const DWORD code = apply_registration(root, value, &detail);
    CHECK(!detail.empty());
    return code;
}
void throw_before_commit() { throw std::runtime_error("测试要求事务回滚"); }
void exit_before_commit() { ExitProcess(77); }

DWORD child(const std::wstring &arguments) {
    const auto program = executable();
    std::wstring command = L"\"" + program + L"\" " + arguments;
    STARTUPINFOW startup{}; startup.cb = sizeof(startup);
    PROCESS_INFORMATION info{};
    CHECK(CreateProcessW(program.c_str(), command.data(), nullptr, nullptr, FALSE,
                          CREATE_NO_WINDOW, nullptr, nullptr, &startup, &info));
    Process process{info.hProcess}; CloseHandle(info.hThread);
    DWORD waited = WaitForSingleObject(process.value, 8000);
    if (waited != WAIT_OBJECT_0) {
        // 只回收本测试刚创建的隔离宿主。
        TerminateProcess(process.value, 98); WaitForSingleObject(process.value, 1000);
    }
    CHECK(waited == WAIT_OBJECT_0);
    DWORD code = MAXDWORD; CHECK(GetExitCodeProcess(process.value, &code));
    return code;
}
std::wstring quote_argument(const std::wstring &value) {
    CHECK(value.find(L'"') == std::wstring::npos && !value.empty() && value.back() != L'\\');
    return L"\"" + value + L"\"";
}
std::wstring registry_text(HKEY root, const wchar_t *path, const wchar_t *name) {
    Key key;
    CHECK(RegOpenKeyExW(root, path, 0, KEY_READ | KEY_WOW64_64KEY, &key.value) == ERROR_SUCCESS);
    DWORD type = 0, size = 0;
    CHECK(RegQueryValueExW(key.value, name, nullptr, &type, nullptr, &size) == ERROR_SUCCESS);
    CHECK(type == REG_SZ && size >= sizeof(wchar_t) && size < 65536 && size % sizeof(wchar_t) == 0);
    std::vector<wchar_t> bytes(size / sizeof(wchar_t), static_cast<wchar_t>(0xffff));
    CHECK(RegQueryValueExW(key.value, name, nullptr, &type, reinterpret_cast<BYTE *>(bytes.data()), &size) == ERROR_SUCCESS);
    CHECK(type == REG_SZ && size == bytes.size() * sizeof(wchar_t) && bytes.back() == 0);
    return std::wstring(bytes.data(), bytes.size() - 1);
}
std::string utf8(const std::wstring &value) {
    int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                                   static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    CHECK(size > 0);
    std::string result(size, '\0');
    CHECK(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()),
                              result.data(), size, nullptr, nullptr) == size);
    return result;
}
class ActivationContext final {
    HANDLE context_ = INVALID_HANDLE_VALUE;
    ULONG_PTR cookie_ = 0;
    bool active_ = false;
public:
    explicit ActivationContext(const std::wstring &dll) {
        const auto directory = std::filesystem::path(dll).parent_path().wstring();
        const auto identity = "FastFS.IsolatedShell." + std::to_string(GetCurrentProcessId()) +
            "." + std::to_string(GetTickCount64());
        const auto manifest = std::filesystem::path(directory) /
            (L"isolated-shell-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()) + L".manifest");
        std::string clsid;
        for (auto c : std::wstring(kCommandClsidText)) { CHECK(c < 128); clsid += static_cast<char>(c); }
        const std::string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
            "<assemblyIdentity type=\"win32\" name=\"" + identity + "\" version=\"1.0.0.0\" processorArchitecture=\"amd64\"/>\n"
            "<file name=\"plyfs-shell-command.dll\"><comClass clsid=\"" + clsid +
            "\" threadingModel=\"Both\"/></file>\n</assembly>\n";
        {
            Process file{CreateFileW(manifest.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
            CHECK(file.value != INVALID_HANDLE_VALUE);
            DWORD written = 0;
            CHECK(WriteFile(file.value, xml.data(), static_cast<DWORD>(xml.size()), &written, nullptr));
            CHECK(written == xml.size());
        }
        ACTCTXW value{}; value.cbSize = sizeof(value);
        value.dwFlags = ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID;
        value.lpSource = manifest.c_str(); value.lpAssemblyDirectory = directory.c_str();
        context_ = CreateActCtxW(&value);
        if (context_ == INVALID_HANDLE_VALUE) std::fprintf(stderr, "CreateActCtxW error=%lu\n", static_cast<unsigned long>(GetLastError()));
        CHECK(context_ != INVALID_HANDLE_VALUE);
        if (!ActivateActCtx(context_, &cookie_)) { ReleaseActCtx(context_); context_ = INVALID_HANDLE_VALUE; CHECK(false); }
        active_ = true;
    }
    ~ActivationContext() {
        if (active_) DeactivateActCtx(0, cookie_);
        if (context_ != INVALID_HANDLE_VALUE) ReleaseActCtx(context_);
    }
};
int activate(HKEY root, const std::wstring &dll, bool success, IExplorerCommand **keep = nullptr) {
    // 先验证隔离注册绑定；当前 Windows 的 COM resolver 不采纳 HKCR override。
    const auto registered = registry_text(root, kInproc, L"");
    CHECK(equal_path(registered, dll));
    CHECK(registry_text(root, kInproc, L"ThreadingModel") == L"Both");
    CHECK(registry_text(root, kRegistrationClassKey, L"PlyFSOwner") == kRegistrationOwner);
    CHECK(equal_path(registry_text(root, kRegistrationClassKey, L"PlyFSProductDirectory"),
                     std::filesystem::path(registered).parent_path().wstring()));
    CHECK(registry_text(root, kRegistrationVerbKey, L"ExplorerCommandHandler") == kCommandClsidText);
    CHECK(std::filesystem::path(registered).filename().wstring() == L"plyfs-shell-command.dll");
    CHECK(RegOverridePredefKey(HKEY_CLASSES_ROOT, root) == ERROR_SUCCESS);
    CHECK(SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)));
    // 从已验证快照生成 manifest，只证明 reg-free OS COM 激活，不证明真实注册解析器。
    ActivationContext context(registered);
    ACTCTX_SECTION_KEYED_DATA redirection{}; redirection.cbSize = sizeof(redirection);
    CHECK(FindActCtxSectionGuid(0, nullptr, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION,
                               &kCommandClsid, &redirection));
    std::printf("REGFREE_FROM_ISOLATED_REGISTRY binding=%s threading=Both\n", utf8(registered).c_str());
    IExplorerCommand *command = nullptr;
    HRESULT status = CoCreateInstance(kCommandClsid, nullptr, CLSCTX_INPROC_SERVER,
                                      IID_IExplorerCommand, reinterpret_cast<void **>(&command));
    if (!success) {
        std::printf("REGFREE_MISSING_DLL HRESULT=0x%08lx host-alive=1\n", static_cast<unsigned long>(status));
        if (command) command->Release();
        CoUninitialize(); RegOverridePredefKey(HKEY_CLASSES_ROOT, nullptr);
        CHECK(FAILED(status));
        return 0; // 缺 DLL 的失败已被宿主正常处理，进程保持存活。
    }
    if (FAILED(status)) std::fprintf(stderr, "CoCreateInstance HRESULT=0x%08lx\n", static_cast<unsigned long>(status));
    CHECK(SUCCEEDED(status) && command);
    PWSTR title = nullptr;
    CHECK(SUCCEEDED(command->GetTitle(nullptr, &title)) && title && *title);
    CoTaskMemFree(title);
    HMODULE module = GetModuleHandleW(L"plyfs-shell-command.dll");
    CHECK(module);
    wchar_t loaded[32768]; DWORD size = GetModuleFileNameW(module, loaded, 32768);
    CHECK(size && size < 32768 && equal_path(std::wstring(loaded, size), dll));
    if (keep) *keep = command;
    else { command->Release(); CoUninitialize(); CHECK(RegOverridePredefKey(HKEY_CLASSES_ROOT, nullptr) == ERROR_SUCCESS); }
    return 0;
}
void activation_child(const Fixture &fixture, const std::wstring &directory, bool success) {
    CHECK(child(L"--activation " + quote_argument(fixture.path) + L" " +
        quote_argument(directory + L"\\plyfs-shell-command.dll") + (success ? L" yes" : L" no")) == 0);
}
std::wstring version_directories(std::wstring *second, std::wstring *missing) {
    const auto bin = std::filesystem::path(executable()).parent_path();
    const auto parent = bin / L"test-work";
    if (!CreateDirectoryW(parent.c_str(), nullptr)) CHECK(GetLastError() == ERROR_ALREADY_EXISTS);
    const auto work = parent / (L"shell-registration-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    CHECK(CreateDirectoryW(work.c_str(), nullptr));
    const auto v1 = work / L"v1 \u7248\u672c", v2 = work / L"v2 \u7248\u672c", absent = work / L"missing";
    CHECK(CreateDirectoryW(v1.c_str(), nullptr)); CHECK(CreateDirectoryW(v2.c_str(), nullptr));
    CHECK(CreateDirectoryW(absent.c_str(), nullptr));
    // 复制真实产品 DLL 与其 MinGW 运行时；CopyFile 的 fail-if-exists 禁止覆盖旧版本。
    const wchar_t *files[] = {L"plyfs-shell-command.dll", L"libstdc++-6.dll", L"libgcc_s_seh-1.dll", L"libwinpthread-1.dll"};
    for (auto name : files) {
        const auto from = bin / name;
        if (GetFileAttributesW(from.c_str()) == INVALID_FILE_ATTRIBUTES) { CHECK(name != files[0]); continue; }
        CHECK(CopyFileW(from.c_str(), (v1 / name).c_str(), TRUE));
        CHECK(CopyFileW(from.c_str(), (v2 / name).c_str(), TRUE));
    }
    *second = v2.wstring(); *missing = absent.wstring();
    std::wprintf(L"TEST_FILES %ls\n", work.c_str());
    return v1.wstring();
}
} // namespace

int wmain(int argc, wchar_t **argv) {
    try {
        if (argc > 1) {
            CHECK((argc == 4 && wcscmp(argv[1], L"--rollback") == 0) ||
                  (argc == 5 && wcscmp(argv[1], L"--activation") == 0));
            CHECK(isolated_root(argv[2]));
            Key root;
            CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, argv[2], 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &root.value) == ERROR_SUCCESS);
            if (argc == 4) {
                registration_test_before_commit(exit_before_commit);
                apply(root.value, request(RegistrationAction::Register, argv[3]));
                return 99; // hook 必须在提交前结束进程。
            }
            CHECK(wcscmp(argv[4], L"yes") == 0 || wcscmp(argv[4], L"no") == 0);
            return activate(root.value, argv[3], wcscmp(argv[4], L"yes") == 0);
        }
        unsigned passed = 0;
        auto run = [&passed](const char *name, auto test) {
            try { test(); ++passed; std::printf("PASS %s\n", name); }
            catch (...) { std::fprintf(stderr, "FAIL %s\n", name); throw; }
        };
        std::wstring v2, missing;
        const auto v1 = version_directories(&v2, &missing);
        run("CLSID registration and runtime identifiers agree", [] {
            wchar_t text[64]; CHECK(StringFromGUID2(kCommandClsid, text, 64));
            CHECK(_wcsicmp(text, kCommandClsidText) == 0);
            CHECK(StringFromGUID2(kDirUnmountClsid, text, 64));
            CHECK(_wcsicmp(text, kDirUnmountClsidText) == 0);
        });
        run("empty Classes ancestors roll back / exact uninstall preserves containers", [&] {
            Fixture fixture(L"empty", false);
            const auto empty = snapshot(fixture.root.value);
            registration_test_before_commit(throw_before_commit);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v1)) == ERROR_OPERATION_ABORTED);
            registration_test_before_commit(nullptr);
            CHECK(snapshot(fixture.root.value) == empty);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v1)) == 0);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Unregister, v1)) == 0);
            Tree containers;
            containers[L"\\"] = {}; containers[L"\\CLSID\\"] = {};
            containers[L"\\*\\"] = {}; containers[L"\\*\\shell\\"] = {};
            containers[L"\\Directory\\"] = {}; containers[L"\\Directory\\shell\\"] = {};
            CHECK(snapshot(fixture.root.value) == containers);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Unregister, v1)) == 0);
            CHECK(snapshot(fixture.root.value) == containers);
        });
        run("register / idempotent / exact unregister / reinstall", [&] {
            Fixture fixture(L"lifecycle"); auto before = snapshot(fixture.root.value);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Unregister, v1)) == 0);
            CHECK(snapshot(fixture.root.value) == before);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v1)) == 0);
            auto registered = snapshot(fixture.root.value);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v1)) == 0);
            CHECK(snapshot(fixture.root.value) == registered);
            auto upper = v1; std::transform(upper.begin(), upper.end(), upper.begin(), towupper);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Unregister, upper)) == 0);
            CHECK(snapshot(fixture.root.value) == before);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v1)) == 0);
            CHECK(snapshot(fixture.root.value) == registered);
        });
        run("version switch requires explicit matching old snapshot / rollback", [&] {
            Fixture fixture(L"upgrade");
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v1)) == 0);
            auto first = snapshot(fixture.root.value);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v2)) != 0);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v2, missing)) != 0);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Unregister, v2)) != 0);
            CHECK(snapshot(fixture.root.value) == first);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v2, v1)) == 0);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v1, v2)) == 0);
            CHECK(snapshot(fixture.root.value) == first);
        });
        const auto reject_mutation = [&](const std::wstring &tag, auto mutation) {
            Fixture fixture(tag); CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v1)) == 0);
            mutation(fixture.root.value); auto before = snapshot(fixture.root.value);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v1)) != 0);
            CHECK(snapshot(fixture.root.value) == before);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Unregister, v1)) != 0);
            CHECK(snapshot(fixture.root.value) == before);
        };
        run("unknown owner preserved", [&] { reject_mutation(L"owner", [](HKEY root) { write_value(root, kRegistrationClassKey, L"PlyFSOwner", L"OtherProduct"); }); });
        run("unknown value preserved", [&] { reject_mutation(L"value", [](HKEY root) { write_value(root, kInproc, L"Unknown", L"keep"); }); });
        run("unknown child preserved", [&] { reject_mutation(L"child", [](HKEY root) { write_value(root, (std::wstring(kRegistrationVerbKey) + L"\\Unknown").c_str(), L"Keep", L"keep"); }); });
        run("wrong fixed value preserved", [&] { reject_mutation(L"fixed", [](HKEY root) { write_value(root, kInproc, L"ThreadingModel", L"Apartment"); }); });
        run("cross-key directory mismatch preserved", [&] { reject_mutation(L"directory", [&](HKEY root) { write_value(root, kRegistrationVerbKey, L"PlyFSProductDirectory", v2); }); });
        run("wrong registry type preserved", [&] { reject_mutation(L"type", [](HKEY root) { write_value(root, kRegistrationClassKey, L"PlyFSOwner", kRegistrationOwner, REG_EXPAND_SZ); }); });
        run("unterminated write raw normal / transaction probe", [&] {
            Fixture fixture(L"termination");
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v1)) == 0);
            write_value(fixture.root.value, kRegistrationClassKey, L"PlyFSOwner", kRegistrationOwner, REG_SZ, false);
            auto normal = raw_value(fixture.root.value, false, "unterminated-normal");
            auto transacted = raw_value(fixture.root.value, true, "unterminated-transaction");
            CHECK(normal == transacted);
            const auto *bytes = reinterpret_cast<const BYTE *>(kRegistrationOwner);
            std::vector<BYTE> canonical(bytes, bytes + sizeof(kRegistrationOwner));
            std::vector<BYTE> unterminated(bytes, bytes + sizeof(kRegistrationOwner) - sizeof(wchar_t));
            CHECK(normal == canonical || normal == unterminated);
            auto before = snapshot(fixture.root.value);
            if (normal == canonical) {
                std::printf("OS_NORMALIZED RegSetValueExW cbData=40 to canonical 42-byte REG_SZ\n");
                CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v1)) == 0);
            } else {
                CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v1)) != 0);
            }
            CHECK(snapshot(fixture.root.value) == before);
        });
        run("embedded NUL and retained tail rejected without writes", [&] {
            reject_mutation(L"embedded", [](HKEY root) {
                std::wstring malformed = kRegistrationOwner;
                malformed.insert(5, 1, L'\0'); malformed += L"tail";
                write_value(root, kRegistrationClassKey, L"PlyFSOwner", malformed);
                const auto actual = raw_value(root, false, "embedded-NUL");
                const auto *bytes = reinterpret_cast<const BYTE *>(malformed.c_str());
                const std::vector<BYTE> expected(bytes, bytes + (malformed.size() + 1) * sizeof(wchar_t));
                CHECK(actual == expected); // 确认向量确实含中间 NUL 及其后的非零文本。
            });
        });
        run("incomplete old registration rejected without writes", [&] {
            Fixture fixture(L"incomplete"); write_value(fixture.root.value, kRegistrationClassKey, L"PlyFSOwner", kRegistrationOwner);
            auto before = snapshot(fixture.root.value);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v1)) != 0);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Unregister, v1)) != 0);
            CHECK(snapshot(fixture.root.value) == before);
        });
        run("invalid directory syntax rejected without writes", [&] {
            Fixture fixture(L"syntax"); auto before = snapshot(fixture.root.value);
            const wchar_t *bad[] = {L"relative", L"C:relative", L"\\\\host\\share", L"D:\\bin\\", L"D:\\a\\..\\bin", L"D:\\a\\.\\bin", L"D:\\a\\NUL", L"D:\\a:stream", L"D:/bin"};
            for (auto path : bad) CHECK(apply(fixture.root.value, request(RegistrationAction::Register, path)) != 0);
            CHECK(snapshot(fixture.root.value) == before);
        });
        run("explicit transaction failure rolls back register / upgrade / uninstall", [&] {
            Fixture fixture(L"exception"); auto before = snapshot(fixture.root.value);
            registration_test_before_commit(throw_before_commit);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v1)) == ERROR_OPERATION_ABORTED);
            registration_test_before_commit(nullptr); CHECK(snapshot(fixture.root.value) == before);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v1)) == 0);
            before = snapshot(fixture.root.value);
            registration_test_before_commit(throw_before_commit);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v2, v1)) == ERROR_OPERATION_ABORTED);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Unregister, v1)) == ERROR_OPERATION_ABORTED);
            registration_test_before_commit(nullptr); CHECK(snapshot(fixture.root.value) == before);
        });
        run("process exit before commit is rolled back by KTM", [&] {
            Fixture fixture(L"exit"); auto before = snapshot(fixture.root.value);
            CHECK(child(L"--rollback " + quote_argument(fixture.path) + L" " + quote_argument(v1)) == 77);
            CHECK(snapshot(fixture.root.value) == before);
        });
        run("registry binding + reg-free OS COM / uninstall live host / reinstall / upgrade and rollback", [&] {
            Fixture fixture(L"activation");
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v1)) == 0);
            IExplorerCommand *live = nullptr;
            activate(fixture.root.value, v1 + L"\\plyfs-shell-command.dll", true, &live);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Unregister, v1)) == 0);
            PWSTR title = nullptr; CHECK(SUCCEEDED(live->GetTitle(nullptr, &title)) && title); CoTaskMemFree(title);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v1)) == 0);
            activation_child(fixture, v1, true);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v2, v1)) == 0);
            activation_child(fixture, v2, true);
            CHECK(apply(fixture.root.value, request(RegistrationAction::Register, v1, v2)) == 0);
            activation_child(fixture, v1, true);
            live->Release(); CoUninitialize(); CHECK(RegOverridePredefKey(HKEY_CLASSES_ROOT, nullptr) == ERROR_SUCCESS);
        });
        run("missing DLL fails activation while isolated host survives", [&] {
            Fixture fixture(L"missing"); CHECK(apply(fixture.root.value, request(RegistrationAction::Register, missing)) == 0);
            activation_child(fixture, missing, false);
        });
        std::printf("%u/%u PASS\n", passed, passed);
        return 0;
    } catch (const std::exception &error) {
        registration_test_before_commit(nullptr);
        RegOverridePredefKey(HKEY_CLASSES_ROOT, nullptr);
        std::fprintf(stderr, "FAIL %s\n", error.what());
        return 1;
    }
}
