#include "shell_registration.h"
#include "runtime/manifest/plugin_manifest.h"
#include <winver.h>
#include <shlobj.h>
#include <clocale>
#include <cstdio>
#include <cwchar>
#include <vector>

namespace {
struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    ~Handle() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};

void usage() {
    std::puts("plyfs-shell-register check|register|unregister --product-dir <absolute-bin>\n"
              "  register [--upgrade-from <previous-absolute-bin>] [--migrate-or-replace]\n"
              "check: read-only package validation; register/unregister: explicit HKCU x64 changes\n"
              "Use a new version directory for upgrades; files and Explorer are never changed.");
}

bool local_absolute(const std::wstring &path) {
    return path.size() > 3 && path.size() < 32700 &&
        ((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) &&
        path[1] == L':' && (path[2] == L'\\' || path[2] == L'/') &&
        path.find_first_of(L"\"*?<>|", 3) == std::wstring::npos &&
        path.find(L':', 2) == std::wstring::npos;
}

// 卸载/回退旧目录仅规范化文本，不要求旧文件仍在；安装目录则固定到物理目录。
bool normalize(const std::wstring &input, bool existing, std::wstring *result) {
    if (!local_absolute(input)) return false;
    std::vector<wchar_t> buffer(32768);
    DWORD size = GetFullPathNameW(input.c_str(), static_cast<DWORD>(buffer.size()), buffer.data(), nullptr);
    if (!size || size >= buffer.size()) return false;
    std::wstring path(buffer.data(), size);
    while (path.size() > 3 && (path.back() == L'\\' || path.back() == L'/')) path.pop_back();
    if (!local_absolute(path)) return false;
    if (existing) {
        if (GetDriveTypeW(path.substr(0, 3).c_str()) != DRIVE_FIXED) return false;
        Handle dir;
        dir.value = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE |
            FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        BY_HANDLE_FILE_INFORMATION info{};
        if (dir.value == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(dir.value, &info) ||
            !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
        size = GetFinalPathNameByHandleW(dir.value, buffer.data(), static_cast<DWORD>(buffer.size()), FILE_NAME_NORMALIZED);
        if (!size || size >= buffer.size()) return false;
        path.assign(buffer.data(), size);
        if (path.compare(0, 4, L"\\\\?\\") == 0) path.erase(0, 4);
        if (!local_absolute(path)) return false;
    }
    *result = path;
    return true;
}

bool read_at(HANDLE file, LONGLONG offset, void *data, DWORD bytes) {
    LARGE_INTEGER position{};
    position.QuadPart = offset;
    DWORD got = 0;
    return SetFilePointerEx(file, position, nullptr, FILE_BEGIN) &&
        ReadFile(file, data, bytes, &got, nullptr) && got == bytes;
}

bool package_file(const std::wstring &path, bool dll, DWORD *version_high, DWORD *version_low) {
    Handle file;
    // 验证期间不允许替换/写入，拒绝 reparse 文件，不执行待注册代码。
    file.value = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                             FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    BY_HANDLE_FILE_INFORMATION info{};
    LARGE_INTEGER length{};
    if (file.value == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(file.value, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        !GetFileSizeEx(file.value, &length)) return false;
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 pe{};
    if (!read_at(file.value, 0, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
        dos.e_lfanew < static_cast<LONG>(sizeof(dos)) ||
        static_cast<LONGLONG>(dos.e_lfanew) + sizeof(pe) > length.QuadPart ||
        !read_at(file.value, dos.e_lfanew, &pe, sizeof(pe)) || pe.Signature != IMAGE_NT_SIGNATURE ||
        pe.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        pe.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        !!(pe.FileHeader.Characteristics & IMAGE_FILE_DLL) != dll) return false;

    DWORD ignored = 0;
    DWORD bytes = GetFileVersionInfoSizeW(path.c_str(), &ignored);
    if (!bytes || bytes > 1024 * 1024) return false;
    std::vector<unsigned char> data(bytes);
    VS_FIXEDFILEINFO *version = nullptr;
    UINT version_bytes = 0;
    if (!GetFileVersionInfoW(path.c_str(), 0, bytes, data.data()) ||
        !VerQueryValueW(data.data(), L"\\", reinterpret_cast<void **>(&version), &version_bytes) ||
        version_bytes < sizeof(*version) || version->dwSignature != 0xfeef04bd) return false;
    *version_high = version->dwFileVersionMS;
    *version_low = version->dwFileVersionLS;
    return true;
}

bool validate_package(const std::wstring &directory, std::wstring *detail) {
    DWORD expected_high = 0, expected_low = 0;
    const wchar_t *files[] = {L"plyfs-shell-register.exe", L"plyfs-shell-command.dll",
                              L"plyfs-shell-open.exe", L"plyfs-manager.exe"};
    for (const auto name : files) {
        DWORD high = 0, low = 0;
        if (!package_file(directory + L"\\" + name, std::wcscmp(name, L"plyfs-shell-command.dll") == 0, &high, &low)) {
            *detail = L"缺少普通 x64 PE/版本信息，或文件不安全：" + std::wstring(name);
            return false;
        }
        if (!expected_high && !expected_low) { expected_high = high; expected_low = low; }
        else if (high != expected_high || low != expected_low) {
            *detail = L"Shell/Manager 文件版本不一致：" + std::wstring(name);
            return false;
        }
    }
    return true;
}
} // namespace

int wmain(int argc, wchar_t **argv) {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    std::setlocale(LC_ALL, ".UTF8");
    static_assert(sizeof(void *) == 8, "FA07.03 currently supports x64 only");
    if (argc == 2 && (!std::wcscmp(argv[1], L"--help") || !std::wcscmp(argv[1], L"-h") || !std::wcscmp(argv[1], L"-?"))) {
        usage();
        return 0;
    }
    if (argc < 4) { usage(); return 2; }
    const std::wstring action = argv[1];
    if (action != L"check" && action != L"register" && action != L"unregister") { usage(); return 2; }
    std::wstring product, previous;
    bool migrate_or_replace = false;
    for (int i = 2; i < argc;) {
        if (!std::wcscmp(argv[i], L"--migrate-or-replace")) {
            migrate_or_replace = true;
            ++i;
            continue;
        }
        if (i + 1 >= argc) { usage(); return 2; }
        if (!std::wcscmp(argv[i], L"--product-dir") && product.empty()) { product = argv[i + 1]; i += 2; }
        else if (!std::wcscmp(argv[i], L"--upgrade-from") && previous.empty()) { previous = argv[i + 1]; i += 2; }
        else { usage(); return 2; }
    }
    if (product.empty() || ((!previous.empty() || migrate_or_replace) && action != L"register")) { usage(); return 2; }
    SYSTEM_INFO system{};
    GetNativeSystemInfo(&system);
    if (system.wProcessorArchitecture != PROCESSOR_ARCHITECTURE_AMD64) {
        std::fputs("FA07.03 requires native x64 Windows.\n", stderr); return 3;
    }
    fastfs::shell::RegistrationRequest request;
    request.migrate_legacy_or_relocate = migrate_or_replace;
    if (!normalize(product, action != L"unregister", &request.product_directory) ||
        (!previous.empty() && !normalize(previous, false, &request.expected_previous_directory))) {
        std::fputs("Invalid product directory: use an absolute local versioned bin path.\n", stderr); return 3;
    }
    std::wstring detail;
    if (action != L"unregister" && !validate_package(request.product_directory, &detail)) {
        std::fwprintf(stderr, L"%ls\n", detail.c_str()); return 3;
    }
    if (action == L"check") {
        size_t ext_count = 0;
        const std::wstring plugins_dir = request.product_directory + L"\\plugins";
        const std::wstring manifest_path = plugins_dir + L"\\plugins.manifest";
        if (GetFileAttributesW(manifest_path.c_str()) != INVALID_FILE_ATTRIBUTES) {
            fastfs::manifest::PluginManifest pm;
            std::string merr;
            if (!fastfs::manifest::load_plugin_manifest(plugins_dir, &pm, &merr)) {
                std::fprintf(stderr, "Invalid plugins.manifest in product-dir: %s\n",
                             merr.empty() ? "parse failed" : merr.c_str());
                return 3;
            }
            ext_count = fastfs::manifest::list_shell_visible_extensions(pm).size();
        }
        std::wprintf(L"PASS: x64 Shell/Manager package versions match.\nProduct: %ls\nCLSID: %ls\nVerb: %ls\nDirUnmountCLSID: %ls\nDirUnmountVerb: %ls\nShellExtensions: %zu\n",
                     request.product_directory.c_str(), fastfs::shell::kCommandClsidText,
                     fastfs::shell::kRegistrationVerbKey, fastfs::shell::kDirUnmountClsidText,
                     fastfs::shell::kDirUnmountVerbKey, ext_count);
        return 0;
    }
    request.action = action == L"register" ? fastfs::shell::RegistrationAction::Register :
                                           fastfs::shell::RegistrationAction::Unregister;
    HKEY classes = nullptr;
    // 显式命令才打开当前用户 Classes；不接收任意根，也不触碰 HKLM/SCM。
    DWORD error = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes", 0, nullptr, 0,
                                  KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, nullptr, &classes, nullptr);
    if (error == ERROR_SUCCESS) {
        error = fastfs::shell::apply_registration(classes, request, &detail);
        RegCloseKey(classes);
    }
    if (error != ERROR_SUCCESS) {
        std::fwprintf(stderr, L"Registration refused/rolled back: %lu %ls\n", error, detail.c_str()); return 4;
    }
    // 只在显式注册/卸载已提交后通知关联变更，不重启或终止 Explorer。
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);
    std::wprintf(L"PASS: %ls (%ls)\n", action.c_str(), request.product_directory.c_str());
    return 0;
}
