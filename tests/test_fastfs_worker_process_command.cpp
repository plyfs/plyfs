/** FA05-I02B-6D：Normal Mount runner 纯命令行边界专项。 */

#include "runtime/worker/normal_process_command.h"

#include <cstdio>
#include <string>
#include <vector>

namespace {
int g_tests = 0;
int g_failures = 0;

#define CHECK(label, condition) do { \
    ++g_tests; \
    if (!(condition)) { \
        ++g_failures; \
        std::printf("FAIL: %s\n", label); \
    } \
} while (0)
}

int main()
{
    using fastfs::worker::normal_process_build_command_line;
    using fastfs::worker::normal_process_quote_argument;
    using fastfs::worker::normal_process_utf8_to_wide;

    std::vector<wchar_t> command;
    std::string error;
    CHECK("带空格 executable 使用 Windows quoting",
          normal_process_build_command_line(
              L"C:\\Program Files\\FastFS\\app.exe",
              {L"--name", L"two words", L"slash\\"}, &command, &error) &&
          std::wstring(command.data()) ==
              L"\"C:\\Program Files\\FastFS\\app.exe\" --name \"two words\" slash\\");
    CHECK("空参数保留为空 quoted argv",
          normal_process_quote_argument(L"") == L"\"\"");
    CHECK("引号和反斜杠按 Windows 规则转义",
          normal_process_quote_argument(L"a\\\"b") == L"\"a\\\\\\\"b\"");
    CHECK("executable NUL 被拒绝",
          (command = {L's', L't', L'a', L'l', L'e', L'd', L'\0'},
           !normal_process_build_command_line(
              std::wstring(L"app\0bad", 7), {}, &command, &error) &&
           command.empty() &&
           !error.empty()));

    const std::string utf8 = u8"C:/程序/app.exe";
    std::wstring wide;
    CHECK("合法 UTF-8 可转换为宽字符",
          normal_process_utf8_to_wide(
              reinterpret_cast<const uint8_t *>(utf8.data()), utf8.size(),
              32768, &wide, &error) && wide == L"C:/程序/app.exe");
    const uint8_t invalid[] = {0xC3, 0x28};
    CHECK("非法 UTF-8 被拒绝",
          (wide = L"staled", !normal_process_utf8_to_wide(
              invalid, sizeof(invalid), 32768, &wide, &error) &&
           wide.empty()));
    const uint8_t nul[] = {'a', 0, 'b'};
    CHECK("UTF-8 NUL 被拒绝",
          !normal_process_utf8_to_wide(nul, sizeof(nul), 32768, &wide, &error));
    CHECK("空 UTF-8 被拒绝",
          !normal_process_utf8_to_wide(
              reinterpret_cast<const uint8_t *>(""), 0, 32768,
              &wide, &error));

    std::vector<std::wstring> huge(1, std::wstring(
        fastfs::worker::kNormalProcessMaxCommandLineChars, L'x'));
    CHECK("超长 command line 被拒绝",
          !normal_process_build_command_line(L"app.exe", huge,
                                             &command, &error));

    std::printf("==== Worker Process Command: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
