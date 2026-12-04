#include "plugin_loader.h"

#include "../../vfsbridge/vfsbridge.h"

#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <limits>
#include <vector>

namespace fastfs::runtime {
namespace {

struct PluginIdentity {
    std::wstring final_path;
    DWORD volume_serial = 0;
    uint64_t file_index = 0;
    uint64_t file_size = 0;
};

struct PluginManifestEntry {
    uint64_t file_size = 0;
    std::array<uint8_t, 32> sha256{};
    bool has_metadata = false;
    std::string license;
};

std::wstring join_path(const std::wstring &parent,
                       const std::wstring &name)
{
    if (parent.empty() || parent.back() == L'\\') return parent + name;
    return parent + L"\\" + name;
}

std::wstring parent_path(const std::wstring &path)
{
    const size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

bool path_equal_ci(const std::wstring &left, const std::wstring &right)
{
    return _wcsicmp(left.c_str(), right.c_str()) == 0;
}

bool final_path_from_handle(HANDLE file, std::wstring *path)
{
    if (file == nullptr || file == INVALID_HANDLE_VALUE || path == nullptr) {
        return false;
    }
    std::vector<wchar_t> buffer(512);
    for (;;) {
        const DWORD length = GetFinalPathNameByHandleW(
            file, buffer.data(), static_cast<DWORD>(buffer.size()),
            FILE_NAME_NORMALIZED);
        if (length == 0) return false;
        if (length < buffer.size()) {
            path->assign(buffer.data(), length);
            return true;
        }
        if (length >= 32768) return false;
        buffer.resize(static_cast<size_t>(length) + 1);
    }
}

bool query_identity(HANDLE file, PluginIdentity *identity)
{
    if (file == nullptr || file == INVALID_HANDLE_VALUE || identity == nullptr) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    LARGE_INTEGER size{};
    if (!GetFileInformationByHandle(file, &info) ||
        !GetFileSizeEx(file, &size) || size.QuadPart < 0 ||
        !final_path_from_handle(file, &identity->final_path)) {
        return false;
    }
    identity->volume_serial = info.dwVolumeSerialNumber;
    identity->file_index = (static_cast<uint64_t>(info.nFileIndexHigh) << 32) |
                           info.nFileIndexLow;
    identity->file_size = static_cast<uint64_t>(size.QuadPart);
    return true;
}

bool same_identity(const PluginIdentity &left, const PluginIdentity &right)
{
    return left.volume_serial == right.volume_serial &&
           left.file_index == right.file_index &&
           left.file_size == right.file_size &&
           path_equal_ci(left.final_path, right.final_path);
}

bool read_file_bytes(const std::wstring &path, std::vector<uint8_t> *bytes)
{
    if (bytes == nullptr) return false;
    bytes->clear();
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                               nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    bool ok = GetFileSizeEx(file, &size) != FALSE && size.QuadPart >= 0 &&
              size.QuadPart <= 16 * 1024 * 1024;
    if (ok) bytes->resize(static_cast<size_t>(size.QuadPart));
    if (ok && !bytes->empty()) {
        DWORD read = 0;
        ok = ReadFile(file, bytes->data(), static_cast<DWORD>(bytes->size()),
                      &read, nullptr) != FALSE &&
             read == bytes->size();
    }
    CloseHandle(file);
    return ok;
}

int hex_digit(char value)
{
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}

bool parse_sha256(const std::string &text,
                  std::array<uint8_t, 32> *digest)
{
    if (digest == nullptr || text.size() != digest->size() * 2) return false;
    for (size_t index = 0; index != digest->size(); ++index) {
        const int high = hex_digit(text[index * 2]);
        const int low = hex_digit(text[index * 2 + 1]);
        if (high < 0 || low < 0) return false;
        (*digest)[index] = static_cast<uint8_t>((high << 4) | low);
    }
    return true;
}

std::string to_lower_ascii(std::string value)
{
    for (char &ch : value) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return value;
}

bool extract_json_string_field(const std::string &json,
                               const char *key,
                               std::string *out)
{
    if (out == nullptr || key == nullptr) return false;
    out->clear();
    const std::string needle = std::string("\"") + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return false;
    pos += needle.size();
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t')) ++pos;
    if (pos >= json.size() || json[pos] != ':') return false;
    ++pos;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t')) ++pos;
    if (pos >= json.size() || json[pos] != '"') return false;
    ++pos;
    while (pos < json.size() && json[pos] != '"') {
        if (json[pos] == '\\') return false;
        out->push_back(json[pos++]);
    }
    return pos < json.size() && json[pos] == '"';
}

bool license_allowed_for_loader(const std::string &license) noexcept
{
    const std::string lower = to_lower_ascii(license);
#if defined(UNIONFS_PACKAGE_MIT_ONLY)
    return lower == "mit" || lower == "bsd" || lower == "bsd-2-clause" ||
           lower == "bsd-3-clause" || lower == "0bsd" || lower == "zlib" ||
           lower == "isc" || lower == "apache-2.0";
#else
    return !lower.empty();
#endif
}

bool read_manifest(const std::wstring &plugins_dir,
                   const std::wstring &name,
                   PluginManifestEntry *entry)
{
    if (entry == nullptr) return false;
    *entry = {};
    std::vector<uint8_t> bytes;
    if (!read_file_bytes(join_path(plugins_dir, L"plugins.manifest"), &bytes)) {
        return false;
    }
    std::string text(bytes.begin(), bytes.end());
    text.erase(std::remove(text.begin(), text.end(), '\r'), text.end());
    const std::string header = "unionfs-plugin-manifest-v1\n";
    if (text.rfind(header, 0) != 0) return false;
    const std::string expected_name(name.begin(), name.end());
    size_t cursor = header.size();
    while (cursor < text.size()) {
        size_t end = text.find('\n', cursor);
        if (end == std::string::npos) end = text.size();
        const std::string line = text.substr(cursor, end - cursor);
        cursor = end == text.size() ? text.size() : end + 1;
        const size_t first = line.find('\t');
        const size_t second = first == std::string::npos
            ? std::string::npos : line.find('\t', first + 1);
        const size_t third = second == std::string::npos
            ? std::string::npos : line.find('\t', second + 1);
        if (first == std::string::npos || second == std::string::npos ||
            _stricmp(line.substr(0, first).c_str(), expected_name.c_str()) != 0) {
            continue;
        }
        try {
            const unsigned long long parsed = std::stoull(
                line.substr(first + 1, second - first - 1));
            if (parsed > (std::numeric_limits<uint64_t>::max)()) return false;
            entry->file_size = static_cast<uint64_t>(parsed);
        } catch (...) {
            return false;
        }
        const std::string sha_text = third == std::string::npos
            ? line.substr(second + 1)
            : line.substr(second + 1, third - second - 1);
        if (!parse_sha256(sha_text, &entry->sha256)) return false;
        if (third != std::string::npos && third + 1 < line.size()) {
            const std::string meta = line.substr(third + 1);
            if (!meta.empty() && meta.front() == '{' && meta.back() == '}') {
                std::string lic;
                if (extract_json_string_field(meta, "license", &lic) && !lic.empty()) {
                    entry->has_metadata = true;
                    entry->license = to_lower_ascii(std::move(lic));
                }
            }
        }
        return true;
    }
    return false;
}

bool sha256_file(HANDLE file, std::array<uint8_t, 32> *digest)
{
    if (file == nullptr || file == INVALID_HANDLE_VALUE || digest == nullptr) {
        return false;
    }
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD object_size = 0;
    DWORD returned = 0;
    bool ok = BCryptOpenAlgorithmProvider(
                  &algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
              BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
                                reinterpret_cast<PUCHAR>(&object_size),
                                sizeof(object_size), &returned, 0) == 0;
    std::vector<uint8_t> object(object_size);
    if (ok) {
        ok = BCryptCreateHash(algorithm, &hash, object.data(), object_size,
                              nullptr, 0, 0) == 0;
    }
    LARGE_INTEGER zero{};
    if (ok) ok = SetFilePointerEx(file, zero, nullptr, FILE_BEGIN) != FALSE;
    std::vector<uint8_t> buffer(1u << 20);
    while (ok) {
        DWORD read = 0;
        if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()),
                      &read, nullptr)) {
            ok = false;
            break;
        }
        if (read == 0) break;
        ok = BCryptHashData(hash, buffer.data(), read, 0) == 0;
    }
    if (ok) {
        ok = BCryptFinishHash(hash, digest->data(),
                              static_cast<ULONG>(digest->size()), 0) == 0;
    }
    if (hash != nullptr) BCryptDestroyHash(hash);
    if (algorithm != nullptr) BCryptCloseAlgorithmProvider(algorithm, 0);
    return ok;
}

bool open_fixed_plugin(const std::wstring &plugins_dir,
                       const std::wstring &name,
                       HANDLE *keeper,
                       PluginIdentity *identity)
{
    if (keeper == nullptr || identity == nullptr) return false;
    *keeper = INVALID_HANDLE_VALUE;
    const std::wstring path = join_path(plugins_dir, name);

    HANDLE directory = CreateFileW(
        plugins_dir.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (directory == INVALID_HANDLE_VALUE) return false;
    const DWORD directory_attributes = GetFileAttributesW(plugins_dir.c_str());
    PluginIdentity directory_identity;
    const bool directory_ok =
        directory_attributes != INVALID_FILE_ATTRIBUTES &&
        (directory_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
        (directory_attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
        query_identity(directory, &directory_identity);
    CloseHandle(directory);
    if (!directory_ok) return false;

    HANDLE file = CreateFileW(
        path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    const DWORD attributes = GetFileAttributesW(path.c_str());
    const bool ok = attributes != INVALID_FILE_ATTRIBUTES &&
        (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0 &&
        query_identity(file, identity) &&
        path_equal_ci(parent_path(identity->final_path),
                      directory_identity.final_path);
    if (!ok) {
        CloseHandle(file);
        return false;
    }
    *keeper = file;
    return true;
}

bool plugin_machine_matches(HANDLE file)
{
    if (file == nullptr || file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER zero{};
    if (!SetFilePointerEx(file, zero, nullptr, FILE_BEGIN)) return false;
    IMAGE_DOS_HEADER dos{};
    DWORD read = 0;
    if (!ReadFile(file, &dos, sizeof(dos), &read, nullptr) ||
        read != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
        dos.e_lfanew < 0) return false;
    LARGE_INTEGER offset{};
    offset.QuadPart = dos.e_lfanew;
    if (!SetFilePointerEx(file, offset, nullptr, FILE_BEGIN)) return false;
    DWORD signature = 0;
    IMAGE_FILE_HEADER header{};
    if (!ReadFile(file, &signature, sizeof(signature), &read, nullptr) ||
        read != sizeof(signature) || signature != IMAGE_NT_SIGNATURE ||
        !ReadFile(file, &header, sizeof(header), &read, nullptr) ||
        read != sizeof(header)) return false;
#if defined(_WIN64)
    return header.Machine == IMAGE_FILE_MACHINE_AMD64;
#else
    return header.Machine == IMAGE_FILE_MACHINE_I386;
#endif
}

bool file_exists(const std::wstring &path)
{
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

} // namespace

PluginLoader::PluginLoader(std::wstring plugins_dir)
    : plugins_dir_(std::move(plugins_dir)) {}

PluginLoader::~PluginLoader()
{
    for (auto it = modules_.rbegin(); it != modules_.rend(); ++it) {
        if (it->module != nullptr) FreeLibrary(it->module);
        if (it->keeper != INVALID_HANDLE_VALUE) CloseHandle(it->keeper);
    }
}

bool PluginLoader::is_known_name(const std::wstring &name) noexcept
{
    static const wchar_t *const names[] = {
        L"archive-backend.dll", L"dwarfs-backend.dll",
        L"git-backend.dll", L"squashfs-backend.dll",
        L"fat-backend.dll", L"ext2-backend.dll", L"exfat-backend.dll",
        L"iso-backend.dll", L"erofs-backend.dll",
        L"udf-backend.dll", L"asar-backend.dll",
        L"f2fs-backend.dll", L"wim-backend.dll",
        L"apfs-backend.dll",
        L"btrfs-backend.dll", L"xfs-backend.dll",
        L"sftp-backend.dll",
        L"ntfs-backend.dll", L"fuse2fs-backend.dll",
        L"winfsp-frontend.dll", L"projfs-frontend.dll",
        L"dokany-frontend.dll",
    };
    for (const wchar_t *known : names) {
        if (path_equal_ci(name, known)) return true;
    }
    return false;
}

bool PluginLoader::is_allowed_name(const std::wstring &name) noexcept
{
    if (!is_known_name(name)) return false;
#if defined(UNIONFS_PACKAGE_MIT_ONLY)
    return !path_equal_ci(name, L"dwarfs-backend.dll") &&
           !path_equal_ci(name, L"ntfs-backend.dll") &&
           !path_equal_ci(name, L"fuse2fs-backend.dll") &&
           !path_equal_ci(name, L"winfsp-frontend.dll") &&
           !path_equal_ci(name, L"dokany-frontend.dll");
#else
    return true;
#endif
}

bool PluginLoader::is_safe_plugin_filename(const std::wstring &name) noexcept
{
    if (name.empty() || name.size() > 64) return false;
    std::string ascii;
    ascii.reserve(name.size());
    for (wchar_t ch : name) {
        if (ch <= 0x20 || ch >= 0x7f) return false;
        const char c = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_' || c == '.')) {
            return false;
        }
        ascii.push_back(c);
    }
    auto ends_with = [&](const char *suffix) -> bool {
        const size_t n = std::strlen(suffix);
        return ascii.size() > n &&
               ascii.compare(ascii.size() - n, n, suffix) == 0;
    };
    const bool is_backend = ends_with("-backend.dll");
    const bool is_frontend = ends_with("-frontend.dll");
    if (!is_backend && !is_frontend) return false;
    const size_t stem_len = ascii.size() - (is_backend ? 12 : 13);
    if (stem_len == 0) return false;
    for (size_t i = 0; i < stem_len; ++i) {
        if (ascii[i] == '.') return false;
    }
    return true;
}

bool PluginLoader::is_manifest_allowed_name(const std::wstring &name) const
{
    if (is_allowed_name(name)) return true;
    if (!is_safe_plugin_filename(name) || is_known_name(name)) return false;
    PluginManifestEntry manifest;
    return read_manifest(plugins_dir_, name, &manifest) &&
           manifest.has_metadata &&
           license_allowed_for_loader(manifest.license);
}

void PluginLoader::append_allowed_name(std::vector<std::wstring> *names,
                                       const wchar_t *name)
{
    if (names == nullptr || name == nullptr) return;
    const std::wstring value(name);
    if (!is_allowed_name(value) && !is_safe_plugin_filename(value)) return;
    if (is_known_name(value) && !is_allowed_name(value)) return;
    const auto found = std::find_if(
        names->begin(), names->end(), [&](const std::wstring &item) {
            return path_equal_ci(item, value);
        });
    if (found == names->end()) names->push_back(value);
}

std::wstring PluginLoader::executable_plugin_directory()
{
    std::vector<wchar_t> buffer(1024);
    for (;;) {
        const DWORD length = GetModuleFileNameW(
            nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (length == 0) return std::wstring();
        if (length < buffer.size() - 1) {
            return join_path(parent_path(std::wstring(buffer.data(), length)),
                             L"plugins");
        }
        if (buffer.size() >= 32768) return std::wstring();
        buffer.resize(buffer.size() * 2);
    }
}

bool PluginLoader::load_fixed(const std::wstring &name,
                              bool allow_missing,
                              PluginLoadResult *result,
                              std::string *error)
{
    if (result != nullptr) *result = PluginLoadResult::Missing;
    if (error != nullptr) error->clear();
    auto fail = [&](const char *message) {
        if (error != nullptr) *error = message == nullptr ? "插件加载失败" : message;
        return false;
    };

    const bool fixed_allowed = is_allowed_name(name);
    if (!fixed_allowed) {
        if (is_known_name(name)) {
            return fail("插件名称不在当前包型 allowlist 中");
        }
        if (!is_safe_plugin_filename(name)) {
            return fail("插件名称不在固定 allowlist 中");
        }
    }
    for (const auto &entry : modules_) {
        if (path_equal_ci(entry.name, name)) {
            if (result != nullptr) *result = PluginLoadResult::AlreadyLoaded;
            return true;
        }
    }

    const std::wstring plugin_path = join_path(plugins_dir_, name);
    if (!file_exists(plugin_path)) {
        if (allow_missing) {
            if (result != nullptr) *result = PluginLoadResult::Missing;
            return true;
        }
        return fail("必需插件文件不存在");
    }

    HANDLE keeper = INVALID_HANDLE_VALUE;
    PluginIdentity before;
    if (!open_fixed_plugin(plugins_dir_, name, &keeper, &before)) {
        return fail("插件目录或文件身份校验失败");
    }
    PluginManifestEntry manifest;
    if (!read_manifest(plugins_dir_, name, &manifest)) {
        CloseHandle(keeper);
        return fail("插件 artifact manifest 不可读");
    }
    if (!fixed_allowed) {
        if (!manifest.has_metadata || !license_allowed_for_loader(manifest.license)) {
            CloseHandle(keeper);
            return fail("声明式插件缺少合法元数据或许可证不满足包型策略");
        }
    } else if (manifest.has_metadata && !license_allowed_for_loader(manifest.license)) {
        CloseHandle(keeper);
        return fail("插件许可证被当前包型策略拒绝");
    }
    if (manifest.file_size != before.file_size) {
        CloseHandle(keeper);
        return fail("插件 manifest 文件大小不匹配");
    }
    std::array<uint8_t, 32> actual_sha256{};
    if (!sha256_file(keeper, &actual_sha256) || actual_sha256 != manifest.sha256) {
        CloseHandle(keeper);
        return fail("插件 artifact hash 校验失败");
    }
    if (!plugin_machine_matches(keeper)) {
        CloseHandle(keeper);
        return fail("插件 PE machine 与 Worker 不匹配");
    }

    HMODULE module = LoadLibraryW(plugin_path.c_str());
    if (module == nullptr) {
        CloseHandle(keeper);
        return fail("LoadLibraryW 加载插件失败");
    }

    wchar_t loaded_path_buffer[32768]{};
    const DWORD loaded_path_length = GetModuleFileNameW(
        module, loaded_path_buffer,
        static_cast<DWORD>(std::size(loaded_path_buffer)));
    PluginIdentity after;
    HANDLE after_handle = INVALID_HANDLE_VALUE;
    bool identity_ok = loaded_path_length != 0 &&
                       loaded_path_length < std::size(loaded_path_buffer);
    if (identity_ok) {
        after_handle = CreateFileW(
            loaded_path_buffer, GENERIC_READ, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        identity_ok = after_handle != INVALID_HANDLE_VALUE &&
                      query_identity(after_handle, &after) &&
                      same_identity(before, after);
    }
    if (after_handle != INVALID_HANDLE_VALUE) CloseHandle(after_handle);
    if (!identity_ok) {
        FreeLibrary(module);
        CloseHandle(keeper);
        return fail("插件在加载期间身份发生变化");
    }

    auto abi_version = reinterpret_cast<VfsbridgePluginAbiVersionFn>(
        GetProcAddress(module, "vfsbridge_plugin_abi_version"));
    const uint32_t actual_abi = abi_version == nullptr ? 0 : abi_version();
    if (abi_version == nullptr || actual_abi != VFSBRIDGE_PLUGIN_ABI_VERSION) {
        FreeLibrary(module);
        CloseHandle(keeper);
        return fail("插件 ABI 版本不匹配");
    }
    auto init = reinterpret_cast<void (*)()>(
        GetProcAddress(module, "vfsbridge_plugin_init"));
    if (init == nullptr) {
        FreeLibrary(module);
        CloseHandle(keeper);
        return fail("插件缺少 vfsbridge_plugin_init");
    }
    try {
        init();
    } catch (...) {
        FreeLibrary(module);
        CloseHandle(keeper);
        return fail("插件初始化抛出异常");
    }

    modules_.push_back({module, keeper, name});
    if (result != nullptr) *result = PluginLoadResult::Loaded;
    return true;
}

FARPROC PluginLoader::loaded_export(const std::wstring &name,
                                   const char *symbol) const noexcept
{
    if ((!is_allowed_name(name) && !is_safe_plugin_filename(name)) ||
        symbol == nullptr || symbol[0] == '\0')
        return nullptr;
    for (const auto &entry : modules_) {
        if (entry.module != nullptr && path_equal_ci(entry.name, name))
            return GetProcAddress(entry.module, symbol);
    }
    return nullptr;
}

} // namespace fastfs::runtime
