#include "frontends/projfs/projfs_readonly_policy.h"
#include <cstdio>

int main()
{
    unsigned failed = 0, total = 0;
    const auto check = [&](const char *name, bool ok) {
        ++total;
        if (!ok) ++failed;
        std::printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    };
    check("只读文件属性不混入 NORMAL", fastfs::projfs::readonly_attributes(
        FILE_ATTRIBUTE_NORMAL, false, true) == FILE_ATTRIBUTE_READONLY);
    check("只读文件保留其它元数据属性", fastfs::projfs::readonly_attributes(
        FILE_ATTRIBUTE_HIDDEN, false, true) == (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_READONLY));
    check("目录属性保持 Windows 原义", fastfs::projfs::readonly_attributes(
        FILE_ATTRIBUTE_DIRECTORY, true, true) == FILE_ATTRIBUTE_DIRECTORY);
    check("可写视图属性不变", fastfs::projfs::readonly_attributes(
        FILE_ATTRIBUTE_NORMAL, false, false) == FILE_ATTRIBUTE_NORMAL);
    const PRJ_NOTIFICATION vetoes[] = {PRJ_NOTIFICATION_PRE_DELETE,
        PRJ_NOTIFICATION_PRE_RENAME, PRJ_NOTIFICATION_PRE_SET_HARDLINK,
        PRJ_NOTIFICATION_FILE_PRE_CONVERT_TO_FULL};
    for (auto notification : vetoes) {
        check("只读视图否决修改前置通知", fastfs::projfs::readonly_notification_denied(true, notification));
        check("可写/COW 视图不新增拒绝", !fastfs::projfs::readonly_notification_denied(false, notification));
    }
    check("正常读取不拒绝", !fastfs::projfs::readonly_notification_denied(true, PRJ_NOTIFICATION_FILE_OPENED));
    check("事后通知不伪装成可撤销操作", !fastfs::projfs::readonly_notification_denied(true, PRJ_NOTIFICATION_NEW_FILE_CREATED));
    std::printf("==== ProjFS readonly policy: %u/%u PASS ====\n", total - failed, total);
    return failed == 0 ? 0 : 1;
}
