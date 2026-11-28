#pragma once

#include "runtime/resources/shared_content_store/shared_content_store.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

namespace fastfs::shared_content_store {

/**
 * SHARE-06 隔离原型：受信 broker 传入其从认证连接取得的调用者 impersonation
 * Token；在该 Token 下打开用户自己的源文件，仅把已打开的只读源句柄复制进
 * broker-owned Store。没有用户可调用的 digest 查询/对象句柄交付入口。
 * 调用方必须先以 Service 身份创建只供 broker 访问的 Store/root。
 */
fastfs_status_t import_raw_file_as_caller(
    Store &machine_store,
    HANDLE caller_impersonation_token,
    const std::wstring &source_path,
    ObjectDescriptor *output,
    std::string *error = nullptr,
    BuildKey *build_key_output = nullptr);

} // namespace fastfs::shared_content_store
