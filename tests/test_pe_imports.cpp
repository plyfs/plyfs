/**
 * @file test_pe_imports.cpp
 *
 * PE 导入表解析器单元测试。
 *
 * 测试方式：用真实的 Windows 系统 DLL（kernel32.dll/user32.dll 等）
 * 与自构造的最小 PE 结构验证解析正确性。
 */
#include "../src/frontends/projfs/pe_imports.h"
#include <windows.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

static int g_tests = 0;
static int g_fail = 0;

#define TEST(name, cond) do { \
    g_tests++; \
    printf("  Test %d: %s ... ", g_tests, name); \
    if (cond) { printf("OK\n"); } \
    else { printf("FAIL\n"); g_fail++; } \
} while (0)

// 构造最小 PE：DOS 头 + PE 头 + 一个节（数据）+ 导入表（1 个 DLL）
// 布局：节 .data 覆盖 RVA 0x1000-0x2000（文件 0x800-0x1800）
//       导入表位于 RVA 0x1800（文件 0x1000）
static std::vector<char> make_min_pe(const std::string &dll_name) {
    std::vector<char> buf(0x2000, 0);
    // DOS 头
    buf[0] = 'M'; buf[1] = 'Z';
    *(uint32_t *)&buf[0x3c] = 0x40;      // e_lfanew = 0x40
    // PE 签名 + COFF 头
    *(uint32_t *)&buf[0x40] = 0x00004550;
    *(uint16_t *)&buf[0x44] = 0x8664;    // Machine: AMD64
    *(uint16_t *)&buf[0x46] = 1;         // NumberOfSections（COFF 偏移 2）
    *(uint16_t *)&buf[0x54] = 0xF0;      // SizeOfOptionalHeader（COFF 偏移 16 = 0x40+4+16）
    // Optional 头（PE32+）
    *(uint16_t *)&buf[0x58] = 0x20b;     // Magic: PE32+
    // DataDirectory[1] = Import Table，RVA 0x1800（文件 0x1000）
    *(uint32_t *)&buf[0x58 + 112 + 8] = 0x1800;
    *(uint32_t *)&buf[0x58 + 112 + 12] = 0x40;
    // 节表：.data 覆盖 RVA 0x1000-0x2000 → 文件 0x800-0x1800
    char *sh = &buf[0x58 + 0xF0];        // 节表起始
    memcpy(sh, ".data", 5);
    *(uint32_t *)(sh + 8) = 0x1000;      // VirtualSize
    *(uint32_t *)(sh + 12) = 0x1000;     // VirtualAddress
    *(uint32_t *)(sh + 16) = 0x1000;     // SizeOfRawData
    *(uint32_t *)(sh + 20) = 0x800;      // PointerToRawData
    // 导入表（文件 0x1000 = RVA 0x1800）：IMAGE_IMPORT_DESCRIPTOR { Name = 0x1840 }
    *(uint32_t *)&buf[0x1000 + 12] = 0x1840;
    // DLL 名（文件 0x1040 = RVA 0x1840）
    memcpy(&buf[0x1040], dll_name.c_str(), dll_name.size() + 1);
    return buf;
}

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    printf("===== PE 导入表解析器测试 =====\n\n");

    // ---- 1. 自构造最小 PE ----
    {
        auto pe = make_min_pe("mydep.dll");
        auto deps = parse_pe_imports(pe.data(), pe.size());
        TEST("自构造 PE：解析出 1 个依赖", deps.size() == 1);
        if (!deps.empty())
            TEST("依赖名正确", deps[0] == "mydep.dll");
    }

    // ---- 2. 非 PE / 垃圾数据 ----
    {
        const char junk[] = "hello world this is not a pe file";
        auto deps = parse_pe_imports(junk, sizeof(junk));
        TEST("非 PE：返回空", deps.empty());
        TEST("空指针：返回空", parse_pe_imports(nullptr, 0).empty());
    }

    // ---- 3. 真实系统 DLL（kernel32.dll） ----
    {
        wchar_t sys32[MAX_PATH];
        GetSystemDirectoryW(sys32, MAX_PATH);
        std::wstring path = std::wstring(sys32) + L"\\kernel32.dll";
        HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                               nullptr, OPEN_EXISTING, 0, nullptr);
        TEST("打开 kernel32.dll", h != INVALID_HANDLE_VALUE);
        if (h != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER sz;
            GetFileSizeEx(h, &sz);
            size_t cap = (size_t)std::min<LONGLONG>(sz.QuadPart, 8 * 1024 * 1024);
            std::vector<char> data(cap);
            DWORD rd = 0;
            ReadFile(h, data.data(), (DWORD)cap, &rd, nullptr);
            CloseHandle(h);
            auto deps = parse_pe_imports(data.data(), rd);
            TEST("kernel32.dll 有导入", !deps.empty());
            if (!deps.empty()) {
                printf("          kernel32 依赖: ");
                for (size_t i = 0; i < deps.size() && i < 4; i++)
                    printf("%s ", deps[i].c_str());
                printf("\n");
            }
        }
    }

    // ---- 4. RVA 转换 ----
    {
        auto pe = make_min_pe("x.dll");
        size_t off = rva_to_offset(pe.data(), pe.size(), 0x1000);
        TEST("RVA 0x1000 → 文件 0x800", off == 0x800);
        size_t bad = rva_to_offset(pe.data(), pe.size(), 0xffff);
        TEST("越界 RVA → 哨兵", bad == pe.size());
    }

    printf("\n==== PE 导入表测试: %d/%d 通过 ====\n", g_tests - g_fail, g_tests);
    return g_fail ? 1 : 0;
}
