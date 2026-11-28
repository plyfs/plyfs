#pragma once

#include "projfs_min.h"

namespace fastfs::projfs {
// READ_ONLY 是视图写策略，不改变用户可见性或原有 Windows DACL。
inline DWORD readonly_attributes(DWORD attributes, bool directory, bool readonly)
{
    if (!readonly || directory) return attributes;
    return (attributes & ~FILE_ATTRIBUTE_NORMAL) | FILE_ATTRIBUTE_READONLY;
}

inline bool readonly_notification_denied(bool readonly, PRJ_NOTIFICATION notification)
{
    if (!readonly) return false;
    switch (notification) {
    case PRJ_NOTIFICATION_PRE_DELETE:
    case PRJ_NOTIFICATION_PRE_RENAME:
    case PRJ_NOTIFICATION_PRE_SET_HARDLINK:
    case PRJ_NOTIFICATION_FILE_PRE_CONVERT_TO_FULL:
        return true;
    default:
        return false;
    }
}
} // namespace fastfs::projfs
