/**
 * @file normal_process_command.h
 *
 * FA05-I02B-6D Normal Mount runner 的纯文本/命令行边界。
 *
 * 本模块不创建 Token、Job 或目标进程；它只把已校验的 UTF-8 文本和参数转换为
 * Windows CreateProcessW 所需的 bounded command line，供后续真实 runner 复用。
 */

#ifndef FASTFS_NORMAL_PROCESS_COMMAND_H
#define FASTFS_NORMAL_PROCESS_COMMAND_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace fastfs::worker {

/* CreateProcessW 的 lpCommandLine 上限为 32767 个字符（含尾部 NUL）。 */
constexpr size_t kNormalProcessMaxCommandLineChars = 32767u;

/** 将无 NUL、bounded UTF-8 字节转换为 UTF-16。 */
bool normal_process_utf8_to_wide(const uint8_t *data,
                                 size_t size,
                                 size_t max_bytes,
                                 std::wstring *out,
                                 std::string *error);

/** 按 Windows argv quoting 规则转义一个参数。 */
std::wstring normal_process_quote_argument(const std::wstring &argument);

/**
 * 构造以 executable 为 argv[0] 的 CreateProcessW command line。
 * 输出始终带一个尾部 NUL；失败时不保留部分结果。
 */
bool normal_process_build_command_line(
    const std::wstring &executable,
    const std::vector<std::wstring> &arguments,
    std::vector<wchar_t> *out,
    std::string *error);

} // namespace fastfs::worker

#endif /* FASTFS_NORMAL_PROCESS_COMMAND_H */
