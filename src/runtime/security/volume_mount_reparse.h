#pragma once

#ifdef _WIN32
#include <windows.h>
#include <winioctl.h>
#include <cstdint>
#include <cwctype>
#include <string>
#include <vector>

namespace fastfs::security {

inline constexpr DWORD kProjfsReparseTag = 0x9000001Cu;    // IO_REPARSE_TAG_PROJFS
inline constexpr DWORD kProjfsTombstoneTag = 0xA0000022u;  // IO_REPARSE_TAG_PROJFS_TOMBSTONE

inline bool starts_with_ci_w(const std::wstring &text, const wchar_t *prefix) noexcept
{
    if (prefix == nullptr) return false;
    size_t i = 0;
    while (prefix[i] != L'\0') {
        if (i >= text.size()) return false;
        if (std::towlower(text[i]) != std::towlower(prefix[i])) return false;
        ++i;
    }
    return true;
}

/*
 * 校验已以 FILE_FLAG_OPEN_REPARSE_POINT 打开的目录句柄是否为 Dokany/MountManager
 * 挂载的卷挂载点。仅接受 IO_REPARSE_TAG_MOUNT_POINT 且 SubstituteName 指向内核卷
 * 设备（\??\Volume{ / \Device\Volume{ / \??\Dokan）；严格拒绝指向盘符路径的普通
 * 用户目录联接（如 \??\C:\...）及所有符号链接。
 */
inline bool is_dokan_volume_mount_point_handle(HANDLE handle)
{
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE) return false;
    FILE_ATTRIBUTE_TAG_INFO tag_info{};
    if (GetFileInformationByHandleEx(
            handle, FileAttributeTagInfo, &tag_info, sizeof(tag_info)) == FALSE) {
        return false;
    }
    if ((tag_info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 ||
        tag_info.ReparseTag != IO_REPARSE_TAG_MOUNT_POINT) {
        return false;
    }
    std::vector<BYTE> buffer(MAXIMUM_REPARSE_DATA_BUFFER_SIZE);
    DWORD bytes = 0;
    if (DeviceIoControl(handle, FSCTL_GET_REPARSE_POINT, nullptr, 0,
                        buffer.data(), static_cast<DWORD>(buffer.size()),
                        &bytes, nullptr) == FALSE) {
        return false;
    }
    if (bytes < 16) return false;
    const DWORD tag = *reinterpret_cast<const DWORD *>(buffer.data());
    if (tag != IO_REPARSE_TAG_MOUNT_POINT) return false;
    const USHORT sub_offset = *reinterpret_cast<const USHORT *>(buffer.data() + 8);
    const USHORT sub_len = *reinterpret_cast<const USHORT *>(buffer.data() + 10);
    constexpr size_t kPathBufferOffset = 16;
    if (sub_len == 0 || (sub_len % sizeof(wchar_t)) != 0 ||
        kPathBufferOffset + sub_offset + sub_len > bytes) {
        return false;
    }
    std::wstring target(
        reinterpret_cast<const wchar_t *>(buffer.data() + kPathBufferOffset + sub_offset),
        sub_len / sizeof(wchar_t));
    return starts_with_ci_w(target, L"\\??\\Volume{") ||
           starts_with_ci_w(target, L"\\Device\\Volume{") ||
           starts_with_ci_w(target, L"\\??\\Dokan");
}

/*
 * 校验叶子挂载根句柄是否为受管的虚拟文件系统重解析点：
 * - ProjFS 虚拟化根（0x9000001Cu）
 * - Dokany 卷挂载点（IO_REPARSE_TAG_MOUNT_POINT 且目标为卷设备）
 * 仅允许用于挂载点叶子目录，绝不用于中间祖先目录或子节点遍历。
 */
inline bool is_managed_mount_root_reparse_handle(HANDLE handle)
{
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE) return false;
    FILE_ATTRIBUTE_TAG_INFO tag_info{};
    if (GetFileInformationByHandleEx(
            handle, FileAttributeTagInfo, &tag_info, sizeof(tag_info)) == FALSE) {
        return false;
    }
    if ((tag_info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return false;
    }
    if ((tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        if (tag_info.ReparseTag == kProjfsReparseTag) return true;
        if (tag_info.ReparseTag == IO_REPARSE_TAG_MOUNT_POINT) {
            return is_dokan_volume_mount_point_handle(handle);
        }
        return false;
    }
    // Windows prjflt.sys 在活动 ProjFS 虚拟化根上会隐藏 FileAttributeTagInfo 中的
    // FILE_ATTRIBUTE_REPARSE_POINT 与 ReparseTag（返回 0x0），因此需回退到
    // FSCTL_GET_REPARSE_POINT 核验真实 tag。
    alignas(DWORD) BYTE buf[1024]{};
    DWORD bytes = 0;
    if (DeviceIoControl(handle, FSCTL_GET_REPARSE_POINT, nullptr, 0,
                        buf, sizeof(buf), &bytes, nullptr) != FALSE) {
        if (bytes < sizeof(DWORD)) return false;
        const DWORD tag = *reinterpret_cast<const DWORD *>(buf);
        return tag == kProjfsReparseTag;
    }
    const DWORD err = GetLastError();
    if (err != ERROR_MORE_DATA && err != ERROR_INSUFFICIENT_BUFFER) {
        return false;
    }
    std::vector<BYTE> large(MAXIMUM_REPARSE_DATA_BUFFER_SIZE);
    if (DeviceIoControl(handle, FSCTL_GET_REPARSE_POINT, nullptr, 0,
                        large.data(), static_cast<DWORD>(large.size()),
                        &bytes, nullptr) == FALSE ||
        bytes < sizeof(DWORD)) {
        return false;
    }
    const DWORD tag = *reinterpret_cast<const DWORD *>(large.data());
    return tag == kProjfsReparseTag;
}

struct DokanyRuntimeProbe final {
    bool dll_present = false;
    bool driver_running = false;
    uint32_t driver_version = 0;

    bool ready() const noexcept { return dll_present && driver_running; }
};

/*
 * 探测宿主 Dokany 2 运行时是否就绪（System32 存在 dokan2.dll 且内核驱动 dokan2 处于运行态）。
 * 仅从 System32 加载（LOAD_LIBRARY_SEARCH_SYSTEM32），满足 SHARE-42 信任边界。
 * 在 Auto 模式加载 dokany-frontend.dll 前调用，避免未安装 Dokany 的机器触发 LoadLibrary 硬错误。
 */
inline DokanyRuntimeProbe probe_dokany_runtime()
{
    DokanyRuntimeProbe out{};
    wchar_t sys_dir[MAX_PATH + 1]{};
    const UINT sys_len = GetSystemDirectoryW(sys_dir, MAX_PATH);
    if (sys_len > 0 && sys_len < MAX_PATH) {
        const std::wstring dll_path = std::wstring(sys_dir) + L"\\dokan2.dll";
        const DWORD attr = GetFileAttributesW(dll_path.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            out.dll_present = true;
        }
    }
    if (!out.dll_present) return out;

    bool loaded_here = false;
    HMODULE mod = GetModuleHandleW(L"dokan2.dll");
    if (mod == nullptr) {
        mod = LoadLibraryExW(L"dokan2.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        loaded_here = (mod != nullptr);
    }
    if (mod != nullptr) {
        using DokanDriverVersionFn = ULONG(WINAPI *)();
        auto fn = reinterpret_cast<DokanDriverVersionFn>(
            GetProcAddress(mod, "DokanDriverVersion"));
        if (fn != nullptr) {
            const ULONG ver = fn();
            out.driver_version = static_cast<uint32_t>(ver);
            out.driver_running = (ver != 0);
        }
        if (loaded_here) {
            FreeLibrary(mod);
        }
    }
    return out;
}

} // namespace fastfs::security
#endif
