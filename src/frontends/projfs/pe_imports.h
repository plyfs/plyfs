/**
 * @file pe_imports.h
 *
 * PE 导入表解析 — 分析 exe/dll 的依赖链（Phase 3 启动 prefetch 用）。
 *
 * 纯函数实现（无 GPL/WinFsp 依赖），从内存中的 PE 文件内容解析
 * IMAGE_IMPORT_DESCRIPTOR 数组，返回依赖的 DLL 文件名列表。
 */

#pragma once
#include <string>
#include <vector>

/// 解析 PE 文件内容的导入表，返回依赖 DLL 文件名（含扩展名）。
/// 非 PE 文件或无导入表返回空列表。
std::vector<std::string> parse_pe_imports(const char *data, size_t size);

/// 将 RVA 转换为文件偏移（解析节表）；失败返回 size（越界哨兵）。
size_t rva_to_offset(const char *data, size_t size, size_t rva);
