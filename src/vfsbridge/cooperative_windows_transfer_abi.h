/**
 * P38.10.a Windows section transfer 的 C-compatible layout。
 *
 * 这是 cooperative_windows_transfer.h 使用的唯一 record 定义；本文件不
 * 复制第二套 wire layout，方便 transport-neutral adapter public C header
 * 在不引入 Windows/C++ validator 的情况下声明完整类型。
 */

#pragma once

#include "cooperative_object_abi.h"

#pragma pack(push, 1)
typedef struct P38WindowsSectionTransferV1 {
    uint32_t struct_size;
    uint16_t version;
    uint16_t target_architecture;
    uint64_t target_handle_value;
    uint32_t granted_access;
    uint32_t reserved0;
} P38WindowsSectionTransferV1;
#pragma pack(pop)

#ifdef __cplusplus
static_assert(sizeof(P38WindowsSectionTransferV1) == 24,
              "P38 Windows section transfer wire layout changed");
#endif
