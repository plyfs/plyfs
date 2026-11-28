/**
 * @file test_fa15_14_c_header_compile.c
 *
 * 验证 fastfs_control_sdk.h 在纯 C11 (-std=c11) 编译单元下零警告零报错，
 * 不依赖 C++ 或 <windows.h>。
 */

#include "control_sdk/fastfs_control_sdk.h"

int fa15_14_c11_header_smoke(void)
{
    fastfs_ctrl_client_config cfg;
    fastfs_ctrl_inspect_options iopts;
    fastfs_ctrl_mount_request mreq;

    fastfs_ctrl_client_config_init(&cfg);
    fastfs_ctrl_inspect_options_init(&iopts);
    fastfs_ctrl_mount_request_init(&mreq);

    if (cfg.struct_size != sizeof(cfg) || cfg.abi_version != FASTFS_CONTROL_SDK_ABI_VERSION) {
        return 0;
    }
    if (iopts.struct_size != sizeof(iopts) || mreq.struct_size != sizeof(mreq)) {
        return 0;
    }
    if (mreq.domain != FASTFS_CTRL_DOMAIN_MOUNT ||
        (mreq.flags & FASTFS_CTRL_MOUNT_FLAG_READONLY) == 0u) {
        return 0;
    }
    return fastfs_ctrl_abi_version() == FASTFS_CONTROL_SDK_ABI_VERSION ? 1 : 0;
}
