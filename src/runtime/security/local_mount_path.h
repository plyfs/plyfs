#pragma once
#include <string>

namespace fastfs::security {
// 原 Manager mount-path 纯文本规则；无 Known Folder/目录/权限 I/O。
bool normalize_local_mount_path(const std::wstring &input, std::wstring *out, bool allow_volume = false);
}
