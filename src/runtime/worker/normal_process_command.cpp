#include "normal_process_command.h"

#include <windows.h>

#include <limits>
#include <utility>

namespace fastfs::worker {
namespace {

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? std::string() : message;
}

bool has_nul(const std::wstring &value)
{
    return value.find(L'\0') != std::wstring::npos;
}

} // namespace

bool normal_process_utf8_to_wide(const uint8_t *data,
                                 size_t size,
                                 size_t max_bytes,
                                 std::wstring *out,
                                 std::string *error)
{
    if (out == nullptr) {
        set_error(error, "output is null");
        return false;
    }
    out->clear();
    if ((data == nullptr && size != 0) ||
        size == 0 || size > max_bytes ||
        size > static_cast<size_t>(std::numeric_limits<int>::max())) {
        set_error(error, "invalid bounded UTF-8 text");
        return false;
    }
    for (size_t i = 0; i != size; ++i) {
        if (data[i] == 0) {
            set_error(error, "UTF-8 text contains NUL");
            return false;
        }
    }
    const int required = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS,
        reinterpret_cast<const char *>(data), static_cast<int>(size),
        nullptr, 0);
    if (required <= 0) {
        set_error(error, "invalid UTF-8 text");
        return false;
    }
    std::wstring converted(static_cast<size_t>(required), L'\0');
    if (MultiByteToWideChar(
            CP_UTF8, MB_ERR_INVALID_CHARS,
            reinterpret_cast<const char *>(data), static_cast<int>(size),
            converted.data(), required) != required || has_nul(converted)) {
        set_error(error, "UTF-8 conversion produced invalid text");
        return false;
    }
    *out = std::move(converted);
    if (error != nullptr) error->clear();
    return true;
}

std::wstring normal_process_quote_argument(const std::wstring &argument)
{
    if (argument.empty()) return L"\"\"";
    if (argument.find_first_of(L" \t\n\v\"") == std::wstring::npos)
        return argument;

    std::wstring quoted = L"\"";
    size_t backslashes = 0;
    for (wchar_t ch : argument) {
        if (ch == L'\\') {
            ++backslashes;
        } else if (ch == L'\"') {
            quoted.append(backslashes * 2 + 1, L'\\');
            quoted.push_back(L'\"');
            backslashes = 0;
        } else {
            quoted.append(backslashes, L'\\');
            backslashes = 0;
            quoted.push_back(ch);
        }
    }
    quoted.append(backslashes * 2, L'\\');
    quoted.push_back(L'\"');
    return quoted;
}

bool normal_process_build_command_line(
    const std::wstring &executable,
    const std::vector<std::wstring> &arguments,
    std::vector<wchar_t> *out,
    std::string *error)
{
    if (out == nullptr) {
        set_error(error, "output is null");
        return false;
    }
    out->clear();
    if (executable.empty() || has_nul(executable)) {
        set_error(error, "executable path is empty or contains NUL");
        return false;
    }
    std::wstring command = normal_process_quote_argument(executable);
    for (const auto &argument : arguments) {
        if (has_nul(argument)) {
            set_error(error, "argument contains NUL");
            return false;
        }
        command.push_back(L' ');
        command += normal_process_quote_argument(argument);
        if (command.size() >= kNormalProcessMaxCommandLineChars) {
            set_error(error, "command line exceeds bounded limit");
            return false;
        }
    }
    if (command.size() + 1 > kNormalProcessMaxCommandLineChars) {
        set_error(error, "command line exceeds bounded limit");
        return false;
    }
    std::vector<wchar_t> result(command.begin(), command.end());
    result.push_back(L'\0');
    *out = std::move(result);
    if (error != nullptr) error->clear();
    return true;
}

} // namespace fastfs::worker
