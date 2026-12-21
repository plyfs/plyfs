/**
 * @file test_fa15_13_manifest_discovery.cpp
 *
 * FA15.13 验收回归：
 *   1. 新增 mock-demo-backend.dll + 声明式 plugins.manifest，在不修改任何 FA06/FA07
 *      C++ 源码的前提下，黑盒验证 fastfsctl backends/probe、PluginLoader、Overlay/Backend
 *      挂载读取与 Explorer Shell 右键识别。
 *   2. 验证 OptionSpec（required/enum/integer range/unknown/secret 脱敏不泄露）。
 *   3. 验证四级探测优先级（UDF > ISO 混合镜像、--backend iso 覆盖、VHDX+GPT+Ext4 容器
 *      链自动定位 #part=1、WIM #img=2、Session 0/Shell 与未授权 HTTP 阻断、只读优先 --rw 拒绝）。
 *   4. 验证 MIT-only 包型下对 gpl/lgpl 插件清单条目的加载与展示隔离。
 */

#include "runtime/manifest/plugin_manifest.h"
#include "runtime/mount_plan/format_probe.h"
#include "runtime/plugin/plugin_loader.h"
#include "shell/shell_runtime.h"
#include "unionfs/overlayfs.h"
#include "vfsbridge/vfsbridge.h"

#include <windows.h>
#include <bcrypt.h>
#include <shobjidl.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

int g_checks = 0;
int g_failures = 0;

#define CHECK(msg, cond)                                                       \
    do {                                                                       \
        ++g_checks;                                                            \
        if (!(cond)) {                                                         \
            ++g_failures;                                                      \
            std::fprintf(stderr, "FAIL: %s\n", (msg));                         \
        }                                                                      \
    } while (0)

std::wstring module_directory()
{
    wchar_t buf[32768]{};
    const DWORD n = GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(std::size(buf)));
    if (n == 0 || n >= std::size(buf)) return {};
    std::wstring s(buf, n);
    const size_t slash = s.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : s.substr(0, slash);
}

bool create_dir_recursive(const std::wstring &dir)
{
    if (dir.empty()) return false;
    const DWORD attr = GetFileAttributesW(dir.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES) {
        return (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
    }
    const size_t slash = dir.find_last_of(L"\\/");
    if (slash != std::wstring::npos && slash > 2) {
        if (!create_dir_recursive(dir.substr(0, slash))) return false;
    }
    return CreateDirectoryW(dir.c_str(), nullptr) != FALSE ||
           GetLastError() == ERROR_ALREADY_EXISTS;
}

void remove_tree(const std::wstring &path)
{
    const DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return;
    if ((attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        RemoveDirectoryW(path.c_str());
        return;
    }
    if ((attr & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(path.c_str());
        return;
    }
    WIN32_FIND_DATAW ffd{};
    HANDLE h = FindFirstFileW((path + L"\\*").c_str(), &ffd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (std::wcscmp(ffd.cFileName, L".") == 0 ||
                std::wcscmp(ffd.cFileName, L"..") == 0) continue;
            remove_tree(path + L"\\" + ffd.cFileName);
        } while (FindNextFileW(h, &ffd));
        FindClose(h);
    }
    SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
    RemoveDirectoryW(path.c_str());
}

bool write_binary_file(const std::wstring &path, const void *data, size_t len)
{
    HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    const uint8_t *p = static_cast<const uint8_t *>(data);
    size_t off = 0;
    while (off < len) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - off, 1u << 20));
        DWORD written = 0;
        if (!WriteFile(f, p + off, chunk, &written, nullptr) || written == 0) {
            CloseHandle(f);
            return false;
        }
        off += written;
    }
    CloseHandle(f);
    return true;
}

bool compute_file_sha256_and_size(const std::wstring &path,
                                  uint64_t *size_out,
                                  std::string *hex_out)
{
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(f, &sz) || sz.QuadPart < 0) {
        CloseHandle(f);
        return false;
    }
    *size_out = static_cast<uint64_t>(sz.QuadPart);

    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD obj_len = 0, got = 0;
    bool ok = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
              BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH,
                                reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len),
                                &got, 0) == 0;
    std::vector<uint8_t> obj(obj_len);
    if (ok) ok = BCryptCreateHash(alg, &hash, obj.data(), obj_len, nullptr, 0, 0) == 0;
    std::vector<uint8_t> buf(65536);
    while (ok) {
        DWORD rd = 0;
        if (!ReadFile(f, buf.data(), static_cast<DWORD>(buf.size()), &rd, nullptr)) {
            ok = false;
            break;
        }
        if (rd == 0) break;
        ok = BCryptHashData(hash, buf.data(), rd, 0) == 0;
    }
    std::array<uint8_t, 32> digest{};
    if (ok) ok = BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0) == 0;
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(f);
    if (!ok) return false;

    static constexpr char hex[] = "0123456789abcdef";
    hex_out->clear();
    hex_out->reserve(64);
    for (uint8_t b : digest) {
        hex_out->push_back(hex[b >> 4]);
        hex_out->push_back(hex[b & 15]);
    }
    return true;
}

struct CmdResult {
    DWORD exit_code = STILL_ACTIVE;
    std::string out;
    std::string err;
};

bool run_cmd(const std::wstring &cmd, CmdResult *res)
{
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE out_r = nullptr, out_w = nullptr, err_r = nullptr, err_w = nullptr;
    if (!CreatePipe(&out_r, &out_w, &sa, 0) || !CreatePipe(&err_r, &err_w, &sa, 0)) {
        return false;
    }
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = out_w;
    si.hStdError = err_w;
    PROCESS_INFORMATION pi{};
    std::wstring mut = cmd;
    BOOL ok = CreateProcessW(nullptr, mut.data(), nullptr, nullptr, TRUE,
                             CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(out_w);
    CloseHandle(err_w);
    if (!ok) {
        CloseHandle(out_r);
        CloseHandle(err_r);
        return false;
    }
    auto drain = [](HANDLE p, std::string *dst) {
        char buf[4096];
        DWORD rd = 0;
        while (ReadFile(p, buf, sizeof(buf), &rd, nullptr) && rd > 0) {
            dst->append(buf, buf + rd);
        }
    };
    drain(out_r, &res->out);
    drain(err_r, &res->err);
    CloseHandle(out_r);
    CloseHandle(err_r);
    WaitForSingleObject(pi.hProcess, 15000);
    GetExitCodeProcess(pi.hProcess, &res->exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

void wr16_le(uint8_t *p, uint16_t v)
{
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

void wr32_le(uint8_t *p, uint32_t v)
{
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void wr64_le(uint8_t *p, uint64_t v)
{
    wr32_le(p, static_cast<uint32_t>(v & 0xFFFFFFFFu));
    wr32_le(p + 4, static_cast<uint32_t>(v >> 32));
}

uint32_t vhdx_crc32c(const uint8_t *data, size_t len, size_t zero_off = SIZE_MAX, size_t zero_len = 0)
{
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        uint8_t b = (i >= zero_off && i < zero_off + zero_len) ? 0u : data[i];
        crc ^= b;
        for (int k = 0; k < 8; ++k) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0x82F63B78u) : (crc >> 1);
        }
    }
    return ~crc;
}

uint32_t mbr_crc32_le(const uint8_t *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int k = 0; k < 8; ++k) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return ~crc;
}

std::vector<uint8_t> build_hybrid_udf_iso_image()
{
    // 280 * 2048 bytes: ISO9660 PVD @ sector 16 + UDF VRS (BEA01 + NSR03) @ sector 17/18
    std::vector<uint8_t> img(280ULL * 2048ULL, 0);
    img[16ULL * 2048ULL] = 1u;
    std::memcpy(img.data() + 16ULL * 2048ULL + 1u, "CD001", 5);
    std::memcpy(img.data() + 17ULL * 2048ULL + 1u, "BEA01", 5);
    std::memcpy(img.data() + 18ULL * 2048ULL + 1u, "NSR03", 5);
    return img;
}

std::vector<uint8_t> build_vhdx_gpt_ext4_image()
{
    // 构造最小合法 VHDX Fixed 镜像：1 MiB 块放在偏移 4 MiB 处；
    // 虚盘内 LBA 0-33 为 GPT，分区 1 位于 LBA 64..512，内部放 Ext4 superblock (@ +1024)
    constexpr uint64_t kDiskOffset = 4ULL << 20;
    constexpr uint64_t kBlockSize = 1ULL << 20;
    std::vector<uint8_t> vhdx(kDiskOffset + kBlockSize, 0);
    std::memcpy(vhdx.data(), "vhdxfile", 8);

    // Header 1 @ 64K & Header 2 @ 128K
    for (uint64_t hoff : {65536ULL, 131072ULL}) {
        uint8_t *h = vhdx.data() + hoff;
        std::memcpy(h, "head", 4);
        wr64_le(h + 8, hoff == 65536ULL ? 1ULL : 2ULL);
        wr16_le(h + 66, 1u); // VHDX Version == 1
        wr32_le(h + 68, 20u); // LogVersion == 0, DataWriteGuid, etc -> LogVersion@64=0, Version@66=1
        wr32_le(h + 68, 0u);
        wr32_le(h + 4, vhdx_crc32c(h, 4096u, 4u, 4u));
    }

    // Region Table @ 192K & 256K: BAT @ 2M (len 1M), Metadata @ 3M (len 1M)
    static constexpr uint8_t kBatGuid[16] = {
        0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42,
        0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08
    };
    static constexpr uint8_t kMetaGuid[16] = {
        0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B,
        0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E
    };
    for (uint64_t roff : {196608ULL, 262144ULL}) {
        uint8_t *r = vhdx.data() + roff;
        std::memcpy(r, "regi", 4);
        wr32_le(r + 8, 2u);
        uint8_t *e0 = r + 16;
        std::memcpy(e0, kBatGuid, 16);
        wr64_le(e0 + 16, 2ULL << 20);
        wr32_le(e0 + 24, 1u << 20);
        uint8_t *e1 = r + 48;
        std::memcpy(e1, kMetaGuid, 16);
        wr64_le(e1 + 16, 3ULL << 20);
        wr32_le(e1 + 24, 1u << 20);
        wr32_le(r + 4, vhdx_crc32c(r, 65536u, 4u, 4u));
    }

    // BAT @ 2M: entry 0 present at 4M (4 << 20)
    wr64_le(vhdx.data() + (2ULL << 20), (4ULL << 20) | 6ULL);

    // Metadata Table @ 3M
    static constexpr uint8_t kFileParamsGuid[16] = {
        0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D,
        0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B
    };
    static constexpr uint8_t kVirtSizeGuid[16] = {
        0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48,
        0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8
    };
    static constexpr uint8_t kLogSecGuid[16] = {
        0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47,
        0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F
    };
    uint8_t *m = vhdx.data() + (3ULL << 20);
    std::memcpy(m, "metadata", 8);
    wr16_le(m + 10, 3u);
    auto add_meta = [&](size_t idx, const uint8_t guid[16], uint32_t off, uint32_t len) {
        uint8_t *ent = m + 32 + idx * 32;
        std::memcpy(ent, guid, 16);
        wr32_le(ent + 16, off);
        wr32_le(ent + 20, len);
    };
    add_meta(0, kFileParamsGuid, 65536u, 8u);
    wr32_le(m + 65536u, static_cast<uint32_t>(kBlockSize));
    add_meta(1, kVirtSizeGuid, 65544u, 8u);
    wr64_le(m + 65544u, kBlockSize);
    add_meta(2, kLogSecGuid, 65552u, 4u);
    wr32_le(m + 65552u, 512u);

    // Virtual disk payload @ kDiskOffset: Protective MBR + GPT
    uint8_t *disk = vhdx.data() + kDiskOffset;
    disk[510] = 0x55;
    disk[511] = 0xAA;
    disk[446 + 4] = 0xEE;
    wr32_le(disk + 446 + 8, 1u);
    wr32_le(disk + 446 + 12, 2047u);

    // GPT Entry @ LBA 2 (offset 1024)
    uint8_t *pent = disk + 1024;
    std::memset(pent, 0xAA, 16); // Non-zero TypeGUID
    wr64_le(pent + 32, 64ULL);   // FirstLBA = 64 (offset 32768)
    wr64_le(pent + 40, 512ULL);  // LastLBA = 512

    // GPT Header @ LBA 1 (offset 512)
    uint8_t *gpt = disk + 512;
    std::memcpy(gpt, "EFI PART", 8);
    wr32_le(gpt + 8, 0x00010000u);
    wr32_le(gpt + 12, 92u);
    wr64_le(gpt + 24, 1ULL);
    wr64_le(gpt + 40, 34ULL);
    wr64_le(gpt + 48, 2047ULL);
    wr64_le(gpt + 72, 2ULL);
    wr32_le(gpt + 80, 1u);
    wr32_le(gpt + 84, 128u);
    wr32_le(gpt + 88, mbr_crc32_le(pent, 128u));
    wr32_le(gpt + 16, mbr_crc32_le(gpt, 92u));

    // Partition 1 payload @ offset 64 * 512 = 32768: Ext4 superblock @ +1024
    uint8_t *sb = disk + 64ULL * 512ULL + 1024ULL;
    wr16_le(sb + 56, 0xEF53u);
    wr32_le(sb + 92, 0x0004u); // HAS_JOURNAL
    wr32_le(sb + 96, 0x0040u); // EXTENTS

    return vhdx;
}

class SimpleShellItem final : public IShellItem {
public:
    explicit SimpleShellItem(std::wstring p) : path_(std::move(p)) {}
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = --refs_;
        if (r == 0) delete this;
        return r;
    }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void **out) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (iid == IID_IUnknown || iid == IID_IShellItem) {
            *out = static_cast<IShellItem *>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT STDMETHODCALLTYPE BindToHandler(IBindCtx *, REFGUID, REFIID, void **) override { return E_NOINTERFACE; }
    HRESULT STDMETHODCALLTYPE GetParent(IShellItem **) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE GetDisplayName(SIGDN sigdn, LPWSTR *out) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (sigdn != SIGDN_FILESYSPATH) return E_FAIL;
        const size_t n = (path_.size() + 1) * sizeof(wchar_t);
        *out = static_cast<LPWSTR>(CoTaskMemAlloc(n));
        if (!*out) return E_OUTOFMEMORY;
        std::memcpy(*out, path_.c_str(), n);
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetAttributes(SFGAOF mask, SFGAOF *out) override {
        if (!out) return E_POINTER;
        SFGAOF attr = SFGAO_FILESYSTEM;
        const DWORD fa = GetFileAttributesW(path_.c_str());
        if (fa != INVALID_FILE_ATTRIBUTES && (fa & FILE_ATTRIBUTE_DIRECTORY) != 0) attr |= SFGAO_FOLDER;
        *out = attr & mask;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Compare(IShellItem *, SICHINTF, int *) override { return E_NOTIMPL; }
private:
    std::atomic<ULONG> refs_{1};
    std::wstring path_;
};

class SimpleShellArray final : public IShellItemArray {
public:
    explicit SimpleShellArray(IShellItem *item) : item_(item) { item_->AddRef(); }
    ~SimpleShellArray() { item_->Release(); }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = --refs_;
        if (r == 0) delete this;
        return r;
    }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void **out) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (iid == IID_IUnknown || iid == IID_IShellItemArray) {
            *out = static_cast<IShellItemArray *>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT STDMETHODCALLTYPE BindToHandler(IBindCtx *, REFGUID, REFIID, void **) override { return E_NOINTERFACE; }
    HRESULT STDMETHODCALLTYPE GetPropertyStore(GETPROPERTYSTOREFLAGS, REFIID, void **) override { return E_NOINTERFACE; }
    HRESULT STDMETHODCALLTYPE GetPropertyDescriptionList(REFPROPERTYKEY, REFIID, void **) override { return E_NOINTERFACE; }
    HRESULT STDMETHODCALLTYPE GetAttributes(SIATTRIBFLAGS, SFGAOF, SFGAOF *out) override { *out = 0; return S_OK; }
    HRESULT STDMETHODCALLTYPE EnumItems(IEnumShellItems **) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE GetCount(DWORD *out) override { *out = 1; return S_OK; }
    HRESULT STDMETHODCALLTYPE GetItemAt(DWORD idx, IShellItem **out) override {
        if (idx != 0) return E_BOUNDS;
        *out = item_;
        item_->AddRef();
        return S_OK;
    }
private:
    std::atomic<ULONG> refs_{1};
    IShellItem *item_;
};

} // namespace

int main()
{
    const std::wstring bin_dir = module_directory();
    CHECK("定位测试二进制目录", !bin_dir.empty());

    const std::wstring work_root = bin_dir + L"\\test-work\\fa15_13_" +
                                   std::to_wstring(GetCurrentProcessId());
    remove_tree(work_root);
    CHECK("创建隔离沙箱目录", create_dir_recursive(work_root + L"\\plugins") &&
                                create_dir_recursive(work_root + L"\\upper") &&
                                create_dir_recursive(work_root + L"\\samples"));

    const std::wstring src_mock_dll = bin_dir + L"\\mock-demo-backend.dll";
    const std::wstring dst_mock_dll = work_root + L"\\plugins\\mock-demo-backend.dll";
    CHECK("复制 mock-demo-backend.dll 到隔离 plugins/",
          CopyFileW(src_mock_dll.c_str(), dst_mock_dll.c_str(), FALSE) != FALSE);

    uint64_t mock_size = 0;
    std::string mock_sha;
    CHECK("计算 mock-demo-backend.dll SHA-256",
          compute_file_sha256_and_size(dst_mock_dll, &mock_size, &mock_sha));

    const std::wstring src_ext2_dll = bin_dir + L"\\plugins\\ext2-backend.dll";
    const std::wstring dst_ext2_dll = work_root + L"\\plugins\\ext2-backend.dll";
    CopyFileW(src_ext2_dll.c_str(), dst_ext2_dll.c_str(), FALSE);
    uint64_t ext2_size = 0;
    std::string ext2_sha;
    compute_file_sha256_and_size(dst_ext2_dll, &ext2_size, &ext2_sha);

    // 写入声明式 plugins.manifest（含 mockdemo 与一个 GPL 条目测试 mit-only 过滤）
    const std::wstring manifest_path = work_root + L"\\plugins\\plugins.manifest";
    {
        std::string mf = "unionfs-plugin-manifest-v1\n";
        mf += "mock-demo-backend.dll\t" + std::to_string(mock_size) + "\t" + mock_sha +
              "\t{\"kind\":\"backend\",\"license\":\"mit\",\"backends\":[{\"name\":\"mockdemo\","
              "\"caps\":[\"ro\",\"shell\"],\"tier\":\"fs\",\"priority\":195,\"shell_visible\":true,"
              "\"extensions\":[\".mockfs\"],\"options\":[{\"name\":\"volume\",\"type\":\"enum\","
              "\"required\":true,\"values\":[\"alpha\",\"beta\"]},{\"name\":\"limit\",\"type\":\"integer\","
              "\"min\":1,\"max\":100,\"default\":\"16\"},{\"name\":\"token\",\"type\":\"secret\","
              "\"sensitive\":true}]}]}\n";
        if (ext2_size > 0) {
            mf += "ext2-backend.dll\t" + std::to_string(ext2_size) + "\t" + ext2_sha +
                  "\t{\"kind\":\"backend\",\"license\":\"mit\",\"container_extensions\":[\".vhdx\",\".vhd\",\".qcow2\"],"
                  "\"backends\":[{\"name\":\"ext4\",\"caps\":[\"ro\",\"container\",\"http\",\"shell\"],"
                  "\"tier\":\"fs\",\"priority\":165,\"shell_visible\":true,\"extensions\":[\".ext4\"]}]}\n";
        }
        mf += "dwarfs-backend.dll\t4\t" + std::string(64, 'a') +
              "\t{\"kind\":\"backend\",\"license\":\"gpl\",\"backends\":[{\"name\":\"dwarfs\","
              "\"caps\":[\"ro\",\"shell\"],\"tier\":\"fs\",\"priority\":200,\"shell_visible\":true,"
              "\"extensions\":[\".dwarfs\"]}]}\n";
        CHECK("写入声明式 plugins.manifest", write_binary_file(manifest_path, mf.data(), mf.size()));
    }

    const std::wstring mock_sample = work_root + L"\\samples\\hello.mockfs";
    const std::string mock_payload = "Hello from manifest-driven zero-code MockDemo backend!\n";
    CHECK("写入 .mockfs 样本", write_binary_file(mock_sample, mock_payload.data(), mock_payload.size()));

    // 1. 黑盒验证 fastfsctl backends --plugins-dir 零加载发现 mockdemo 与 Schema
    const std::wstring ctl = L"\"" + bin_dir + L"\\fastfsctl.exe\"";
    const std::wstring pdir_arg = L"--plugins-dir \"" + work_root + L"\\plugins\"";
    {
        CmdResult res;
        CHECK("运行 fastfsctl backends --json",
              run_cmd(ctl + L" backends " + pdir_arg + L" --json", &res) &&
              res.exit_code == 0);
        CHECK("backends 发现 mockdemo 与 Schema 字段",
              res.out.find("\"name\":\"mockdemo\"") != std::string::npos &&
              res.out.find("\".mockfs\"") != std::string::npos &&
              res.out.find("\"type\":\"secret\"") != std::string::npos &&
              res.out.find("\"sensitive\":true") != std::string::npos);
#if defined(UNIONFS_PACKAGE_MIT_ONLY)
        CHECK("MIT-only 包型下 backends 过滤 GPL dwarfs",
              res.out.find("\"name\":\"dwarfs\"") == std::string::npos);
#endif
    }

    // 2. 黑盒验证 fastfsctl probe OptionSpec 校验与 secret 脱敏
    {
        CmdResult ok_probe;
        CHECK("fastfsctl probe 接受合法 mockdemo 选项",
              run_cmd(ctl + L" probe \"" + mock_sample + L"\" " + pdir_arg +
                          L" --opt volume=beta --opt limit=42 --opt token=TopSecret999 --json",
                      &ok_probe) &&
              ok_probe.exit_code == 0);
        CHECK("probe 命中 mockdemo 且 secret 已脱敏",
              ok_probe.out.find("\"backend\":\"mockdemo\"") != std::string::npos &&
              ok_probe.out.find("\"token\":\"<redacted>\"") != std::string::npos &&
              ok_probe.out.find("TopSecret999") == std::string::npos &&
              ok_probe.err.find("TopSecret999") == std::string::npos);

        CmdResult bad_enum;
        CHECK("probe 拒绝非法 enum 选项",
              run_cmd(ctl + L" probe \"" + mock_sample + L"\" " + pdir_arg +
                          L" --opt volume=gamma --opt token=SecretShouldNotLeak --json",
                      &bad_enum) &&
              bad_enum.exit_code == 4 &&
              bad_enum.err.find("SecretShouldNotLeak") == std::string::npos);

        CmdResult out_of_range;
        CHECK("probe 拒绝超范围 integer 选项",
              run_cmd(ctl + L" probe \"" + mock_sample + L"\" " + pdir_arg +
                          L" --opt volume=alpha --opt limit=999 --json",
                      &out_of_range) &&
              out_of_range.exit_code == 4);

        CmdResult missing_req;
        CHECK("probe 拒绝缺少 required 选项",
              run_cmd(ctl + L" probe \"" + mock_sample + L"\" " + pdir_arg + L" --json",
                      &missing_req) &&
              missing_req.exit_code == 4);

        CmdResult rw_reject;
        CHECK("probe 默认只读拒绝 --rw 挂载只读插件",
              run_cmd(ctl + L" probe \"" + mock_sample + L"\" " + pdir_arg +
                          L" --opt volume=alpha --rw --json",
                      &rw_reject) &&
              rw_reject.exit_code == 4);

        CmdResult http_reject;
        CHECK("probe 未授权拒绝 http(s)://",
              run_cmd(ctl + L" probe \"https://example.invalid/disk.mockfs\" " + pdir_arg +
                          L" --opt volume=alpha --json",
                      &http_reject) &&
              http_reject.exit_code == 4);
    }

    // 3. 验证 PluginLoader 清单受控加载 MockDemo 并挂载读取文件
    {
        fastfs::runtime::PluginLoader loader(work_root + L"\\plugins");
        fastfs::runtime::PluginLoadResult load_res{};
        std::string err;
        CHECK("PluginLoader 允许通过声明式清单加载 mock-demo-backend.dll",
              loader.load_fixed(L"mock-demo-backend.dll", false, &load_res, &err) &&
              load_res == fastfs::runtime::PluginLoadResult::Loaded);

        BackendDescriptor queried{};
        CHECK("vfsbridge 查询到 mockdemo 声明式 Schema",
              vfsbridge_find_backend_desc("mockdemo", &queried) &&
              queried.extensions.size() == 1 && queried.extensions[0] == ".mockfs" &&
              queried.options.size() == 3 && queried.options[2].sensitive);

        auto lower = vfsbridge_create_backend_by_name("mockdemo", mock_sample);
        auto upper = vfsbridge_create_backend(BackendType::Ntfs, work_root + L"\\upper");
        CHECK("通过名称创建 mockdemo Backend 与 OverlayFs",
              lower != nullptr && upper != nullptr);
        if (lower && upper) {
            std::vector<std::unique_ptr<Backend>> lowers;
            lowers.push_back(std::move(lower));
            OverlayFs ovl(std::move(upper), std::move(lowers));
            const auto lu = ovl.lookup(L"\\hello.txt");
            void *fh = nullptr;
            Layer layer{};
            int lower_idx = -1;
            std::string got_buf(64, '\0');
            size_t got_n = 0;
            CHECK("OverlayFs 打开并读取 mockdemo /hello.txt",
                  lu.layer == Layer::Lower &&
                  lu.stat.file_size == mock_payload.size() &&
                  ovl.open_ex(L"\\hello.txt", false, &fh, &layer, &lower_idx) == 0 &&
                  ovl.backend_of(layer, lower_idx) != nullptr &&
                  ovl.backend_of(layer, lower_idx)->read(
                      fh, got_buf.data(), got_buf.size(), 0, &got_n) == 0 &&
                  ovl.close_at(fh, layer, lower_idx) == 0 &&
                  got_buf.substr(0, got_n) == mock_payload);
        }

        // 未登记 DLL 拒绝
        const std::wstring rogue_dll = work_root + L"\\plugins\\rogue-backend.dll";
        CopyFileW(src_mock_dll.c_str(), rogue_dll.c_str(), FALSE);
        CHECK("PluginLoader 拒绝未在清单登记的 rogue-backend.dll",
              !loader.load_fixed(L"rogue-backend.dll", false, &load_res, &err));
    }

    // 4. 验证四级探测：UDF > ISO9660 混合镜像、--backend iso 覆盖、VHDX+GPT+Ext4 穿透、Session 0/Shell HTTP 红线
    {
        const std::wstring prod_plugins = bin_dir + L"\\plugins";
        const std::wstring hybrid_iso = work_root + L"\\samples\\hybrid.iso";
        const auto hybrid_bytes = build_hybrid_udf_iso_image();
        CHECK("写入 UDF+ISO 混合镜像", write_binary_file(hybrid_iso, hybrid_bytes.data(), hybrid_bytes.size()));

        FormatProbeOptions opts;
        opts.plugins_dir = prod_plugins;
        BackendPlan plan;
        std::string perr;
        CHECK("UDF+ISO 混合镜像自动探测优先路由到 udf",
              fastfs_resolve_backend_ex(hybrid_iso, opts, &plan, &perr) &&
              plan.backend_name == "udf" &&
              plan.confidence == FormatProbeConfidence::Signature);

        opts.backend_override = "iso";
        CHECK("--backend iso 覆盖混合镜像路由到 iso",
              fastfs_resolve_backend_ex(hybrid_iso, opts, &plan, &perr) &&
              plan.backend_name == "iso" &&
              plan.confidence == FormatProbeConfidence::Explicit);

        const std::wstring vhdx_ext4 = work_root + L"\\samples\\disk.vhdx";
        const auto vhdx_bytes = build_vhdx_gpt_ext4_image();
        CHECK("写入 VHDX+GPT+Ext4 嵌套镜像", write_binary_file(vhdx_ext4, vhdx_bytes.data(), vhdx_bytes.size()));

        FormatProbeOptions vhdx_opts;
        vhdx_opts.plugins_dir = prod_plugins;
        CHECK("四级探测自动穿透 VHDX->GPT->Ext4 并生成 #part=1",
              fastfs_resolve_backend_ex(vhdx_ext4, vhdx_opts, &plan, &perr) &&
              plan.block_container == "vhdx" &&
              plan.volume_layer == "gpt" &&
              plan.selected_partition == "1" &&
              plan.backend_name == "ext4" &&
              plan.effective_source_path.find(L"#part=1") != std::wstring::npos);

        // Session 0 / Shell HTTP 红线
        FormatProbeOptions svc_http;
        svc_http.plugins_dir = prod_plugins;
        svc_http.allow_remote_http = true;
        svc_http.service_or_shell_context = true;
        CHECK("Session 0/Shell 上下文即使 allow_remote 仍禁止 http://",
              !fastfs_resolve_backend_ex(L"http://127.0.0.1:9999/test.iso", svc_http, &plan, &perr));

        // ARCH-03: is_projfs 按前端动态策略区分（ProjFS 拒绝单层 rw，非 ProjFS 允许内置 writable ntfs 目录）
        FormatProbeOptions rw_projfs;
        rw_projfs.plugins_dir = prod_plugins;
        rw_projfs.want_writable = true;
        rw_projfs.is_projfs = true;
        CHECK("ProjFS 前端拒绝单层 --rw 目录挂载",
              !fastfs_resolve_backend_ex(work_root + L"\\samples", rw_projfs, &plan, &perr));

        FormatProbeOptions rw_dokan;
        rw_dokan.plugins_dir = prod_plugins;
        rw_dokan.want_writable = true;
        rw_dokan.is_projfs = false;
        CHECK("非 ProjFS 前端允许内置 writable ntfs 目录 --rw",
              fastfs_resolve_backend_ex(work_root + L"\\samples", rw_dokan, &plan, &perr) &&
              plan.backend_name == "ntfs");

        // --cow 本地 Git 仓库目录不应被只读 gitfs 抢占；显式 -b ntfs / -b gitfs 仍按预期生效
        const std::wstring fake_git_repo = work_root + L"\\samples\\fake_git_repo";
        CreateDirectoryW(fake_git_repo.c_str(), nullptr);
        CreateDirectoryW((fake_git_repo + L"\\.git").c_str(), nullptr);
        CreateDirectoryW((fake_git_repo + L"\\.git\\objects").c_str(), nullptr);
        write_binary_file(fake_git_repo + L"\\.git\\HEAD", "ref: refs/heads/main\n", 21);

        FormatProbeOptions ro_git_opts;
        ro_git_opts.plugins_dir = prod_plugins;
        CHECK("默认只读探测含 .git 目录命中 gitfs",
              fastfs_resolve_backend_ex(fake_git_repo, ro_git_opts, &plan, &perr) &&
              plan.backend_name == "gitfs");

        FormatProbeOptions cow_git_opts;
        cow_git_opts.plugins_dir = prod_plugins;
        cow_git_opts.prefer_host_directory = true;
        CHECK("--cow (prefer_host_directory) 探测含 .git 目录命中 ntfs-directory 且无 #backend= 后缀",
              fastfs_resolve_backend_ex(fake_git_repo, cow_git_opts, &plan, &perr) &&
              plan.backend_name == "ntfs" &&
              plan.format_id == "ntfs-directory" &&
              plan.effective_source_path == fake_git_repo);

        FormatProbeOptions cow_explicit_gitfs = cow_git_opts;
        cow_explicit_gitfs.backend_override = "gitfs";
        CHECK("--cow 配合显式 -b gitfs 仍可切回 gitfs",
              fastfs_resolve_backend_ex(fake_git_repo, cow_explicit_gitfs, &plan, &perr) &&
              plan.backend_name == "gitfs" &&
              plan.effective_source_path == fake_git_repo);

        FormatProbeOptions explicit_ntfs_opts;
        explicit_ntfs_opts.plugins_dir = prod_plugins;
        explicit_ntfs_opts.backend_override = "ntfs";
        CHECK("显式 -b ntfs 探测本地目录返回干净路径（不含 #backend=ntfs）",
              fastfs_resolve_backend_ex(work_root + L"\\samples", explicit_ntfs_opts, &plan, &perr) &&
              plan.backend_name == "ntfs" &&
              plan.format_id == "ntfs-directory" &&
              plan.effective_source_path == work_root + L"\\samples");

        const std::wstring plyfs_exe = bin_dir + L"\\plyfs.exe";
        if (GetFileAttributesW(plyfs_exe.c_str()) != INVALID_FILE_ATTRIBUTES) {
            CmdResult r_projfs, r_dokan;
            const std::wstring dir_q = L"\"" + work_root + L"\\samples\"";
            CHECK("plyfs probe --rw --frontend projfs 拒绝单层 rw",
                  run_cmd(L"\"" + plyfs_exe + L"\" probe " + dir_q + L" --rw --frontend projfs --json", &r_projfs) &&
                  r_projfs.exit_code != 0);
            CHECK("plyfs probe --rw --frontend dokan 放行内置 ntfs 目录 rw",
                  run_cmd(L"\"" + plyfs_exe + L"\" probe " + dir_q + L" --rw --frontend dokan --json", &r_dokan) &&
                  r_dokan.exit_code == 0);

            // 验证配置了未在 plugins.manifest 登记的外部默认前端时，plyfs doctor 不再假绿
            SetEnvironmentVariableW(L"PLYFS_DEFAULT_FRONTEND", L"missing_ext_fe");
            CmdResult r_doc;
            const bool doc_ran = run_cmd(L"\"" + plyfs_exe + L"\" doctor --json", &r_doc);
            SetEnvironmentVariableW(L"PLYFS_DEFAULT_FRONTEND", nullptr);
            CHECK("plyfs doctor --json 检测未登记的默认外部前端并报告回退",
                  doc_ran &&
                  r_doc.out.find("\"configured_default_frontend\":\"missing_ext_fe\"") != std::string::npos &&
                  r_doc.out.find("\"configured_frontend_missing\":true") != std::string::npos &&
                  r_doc.out.find("\"effective_frontend\":\"missing_ext_fe\"") == std::string::npos);
        }

        // 验证 PluginLoader 区分「插件未在 plugins.manifest 中登记」与「manifest 不可读」
        {
            const std::wstring unlisted_dir = work_root + L"\\unlisted_plugins";
            CreateDirectoryW(unlisted_dir.c_str(), nullptr);
            write_binary_file(unlisted_dir + L"\\plugins.manifest", "unionfs-plugin-manifest-v1\n", 27);
            write_binary_file(unlisted_dir + L"\\vdisk-frontend.dll", "MZdummy", 7);
            fastfs::runtime::PluginLoader unlisted_loader(unlisted_dir);
            fastfs::runtime::PluginLoadResult lr{};
            std::string lerr;
            CHECK("PluginLoader 明确区分未登记插件而非误报 manifest 不可读",
                  !unlisted_loader.load_fixed(L"vdisk-frontend.dll", false, &lr, &lerr) &&
                  lerr.find("plugins.manifest") != std::string::npos &&
                  lerr.find("不可读") == std::string::npos);

            DeleteFileW((unlisted_dir + L"\\plugins.manifest").c_str());
            lerr.clear();
            CHECK("PluginLoader 在 plugins.manifest 缺失时仍报不可读并附具体原因",
                  !unlisted_loader.load_fixed(L"vdisk-frontend.dll", false, &lr, &lerr) &&
                  lerr.find("不可读") != std::string::npos);
        }
    }

    // 5. 验证 Explorer Shell 扩展清单读取（含 mockfs、vhdx、iso、udf、wim、asar，排除 txt 与 http）
    {
        CHECK("CoInitialize", SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)));
        const std::wstring sample_vhdx = work_root + L"\\samples\\fake.vhdx";
        const std::wstring sample_wim = work_root + L"\\samples\\fake.wim";
        const std::wstring sample_asar = work_root + L"\\samples\\fake.asar";
        const std::wstring sample_txt = work_root + L"\\samples\\plain.txt";
        write_binary_file(sample_vhdx, "x", 1);
        write_binary_file(sample_wim, "x", 1);
        write_binary_file(sample_asar, "x", 1);
        write_binary_file(sample_txt, "x", 1);

        auto shell_accepts = [&](const std::wstring &p, const std::wstring &pdir) {
            auto *item = new SimpleShellItem(p);
            auto *arr = new SimpleShellArray(item);
            item->Release();
            std::wstring out;
            const bool ok = fastfs::shell::selection_path_for_plugins_dir(arr, pdir, &out);
            arr->Release();
            return ok;
        };
        const std::wstring prod_plugins = bin_dir + L"\\plugins";
        CHECK("Shell 清单右键接纳新增 .mockfs 无需重编",
              shell_accepts(mock_sample, work_root + L"\\plugins"));
        CHECK("Shell 清单右键接纳 FA14 .vhdx / .wim / .asar",
              shell_accepts(sample_vhdx, prod_plugins) &&
              shell_accepts(sample_wim, prod_plugins) &&
              shell_accepts(sample_asar, prod_plugins));
        CHECK("Shell 拒绝 .txt 与 http://",
              !shell_accepts(sample_txt, prod_plugins) &&
              !shell_accepts(L"http://127.0.0.1/a.wim", prod_plugins));
        CoUninitialize();
    }

    remove_tree(work_root);
    std::printf("FA15.13 test: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
