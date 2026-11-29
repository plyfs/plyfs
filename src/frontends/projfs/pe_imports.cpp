/**
 * @file pe_imports.cpp
 *
 * PE 导入表解析实现。
 *
 * 布局（64 位 PE）：
 *   DOS 头  → e_lfanew → "PE\0\0" → COFF 头(20B) → Optional 头(240B)
 *   Optional 头 DataDirectory[1] = Import Table {RVA, Size}
 *   Import Table 指向 IMAGE_IMPORT_DESCRIPTOR 数组（20B/项，全 0 结束）
 *   每项 Name 字段（RVA）→ 依赖 DLL 名（ASCII）
 *
 * 仅读取（不做任何系统调用），供 prefetch 线程使用。
 */

#include "pe_imports.h"
#include <cstdint>
#include <cstring>

namespace {

// PE 常量
constexpr size_t kDosMagic = 0x5a4d;              // "MZ"
constexpr uint32_t kPeSignature = 0x00004550;     // "PE\0\0"
constexpr size_t kImportDirIndex = 1;             // DataDirectory[1]
constexpr size_t kSectionHeaderSize = 40;

inline uint16_t rd16(const char *p) { uint16_t v; memcpy(&v, p, 2); return v; }
inline uint32_t rd32(const char *p) { uint32_t v; memcpy(&v, p, 4); return v; }

} // namespace

size_t rva_to_offset(const char *data, size_t size, size_t rva) {
    if (!data || size < 0x40) return size;
    const size_t pe_off = rd32(data + 0x3c);      // e_lfanew
    if (pe_off > size || size - pe_off < 0x18) return size;
    if (rd32(data + pe_off) != kPeSignature) return size;

    uint16_t num_sections = rd16(data + pe_off + 6);
    // COFF 头从 pe_off+4 开始（跳过 PE 签名 4 字节）；
    // SizeOfOptionalHeader 在 COFF 偏移 16 → pe_off + 4 + 16 = pe_off + 20
    uint16_t opt_size = rd16(data + pe_off + 20);
    if (size - pe_off < 24u + static_cast<size_t>(opt_size)) return size;
    const size_t sect_start = pe_off + 24u + static_cast<size_t>(opt_size);
    const size_t sect_bytes = static_cast<size_t>(num_sections) * kSectionHeaderSize;
    if (sect_bytes > size - sect_start)
        return size;

    for (uint16_t i = 0; i < num_sections; i++) {
        const char *sh = data + sect_start + (size_t)i * kSectionHeaderSize;
        uint32_t vsize = rd32(sh + 8);            // VirtualSize
        uint32_t vaddr = rd32(sh + 12);           // VirtualAddress
        uint32_t raw_size = rd32(sh + 16);        // SizeOfRawData
        uint32_t raw_ptr = rd32(sh + 20);         // PointerToRawData
        const size_t span = vsize ? vsize : raw_size;
        if (rva >= vaddr && rva - vaddr < span) {
            const size_t delta = rva - vaddr;
            if (delta > size || raw_ptr > size - delta) return size;
            const size_t off = static_cast<size_t>(raw_ptr) + delta;
            return off < size ? off : size;
        }
    }
    return size;
}

std::vector<std::string> parse_pe_imports(const char *data, size_t size) {
    std::vector<std::string> deps;
    if (!data || size < 0x40) return deps;

    // DOS 头校验
    if (rd16(data) != kDosMagic) return deps;

    const size_t pe_off = rd32(data + 0x3c);
    if (pe_off > size || size - pe_off < 26u) return deps;
    if (rd32(data + pe_off) != kPeSignature) return deps;

    // Optional 头：Magic(2) + ... + DataDirectory 起始
    uint16_t opt_magic = rd16(data + pe_off + 24);
    bool is_pe32p = (opt_magic == 0x20b);         // PE32+ (64 位)
    // DataDirectory 偏移：PE32+ = 112，PE32 = 96
    const size_t dd_rel = 24u + (is_pe32p ? 112u : 96u);
    if (size - pe_off < dd_rel + kImportDirIndex * 8u + 8u) return deps;
    const size_t dd_off = pe_off + dd_rel;

    uint32_t import_rva = rd32(data + dd_off + kImportDirIndex * 8);
    if (import_rva == 0) return deps;             // 无导入表

    // IMAGE_IMPORT_DESCRIPTOR 数组（20B/项）
    size_t off = rva_to_offset(data, size, import_rva);
    for (;;) {
        if (off + 20 > size) break;
        uint32_t name_rva = rd32(data + off + 12);
        if (name_rva == 0) break;                 // 数组结束
        size_t name_off = rva_to_offset(data, size, name_rva);
        // DLL 名：ASCII 字符串（≤ 256）
        char name[256];
        size_t n = 0;
        while (name_off + n < size && n < sizeof(name) - 1 &&
               data[name_off + n] != '\0') {
            name[n] = data[name_off + n];
            n++;
        }
        name[n] = '\0';
        if (n > 0) deps.emplace_back(name);
        off += 20;
    }
    return deps;
}
