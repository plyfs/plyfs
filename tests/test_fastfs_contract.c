/**
 * FA02A portable C contract layout/ownership smoke test。
 *
 * 本测试必须保持纯 C，不链接 vfsbridge C++ ABI，也不包含 Windows 头文件。
 */

#include "contracts/fastfs_contract.h"

#include <stdio.h>
#include <string.h>

_Static_assert(sizeof(fastfs_struct_header) == 8,
               "version header must use two uint32 fields");
_Static_assert(sizeof(fastfs_timestamp) == 24,
               "timestamp layout must remain fixed-width");
_Static_assert(offsetof(fastfs_utf8_span, data) == 8,
               "UTF-8 span data follows the version header");
_Static_assert(offsetof(fastfs_backend_api_v1, instance) == 8,
               "backend instance follows the version header");
_Static_assert(sizeof(fastfs_handle_t) == 8,
               "opaque handles must remain uint64");

static int g_tests = 0;
static int g_failures = 0;

#define CHECK(name, expression) do {                                      \
    ++g_tests;                                                            \
    if (expression) {                                                     \
        printf("  PASS: %s\n", name);                                    \
    } else {                                                              \
        printf("  FAIL: %s\n", name);                                    \
        ++g_failures;                                                     \
    }                                                                     \
} while (0)

int main(void)
{
    const uint8_t text[] = {'h', 'i'};
    fastfs_utf8_span span;
    uint8_t message[8];
    fastfs_error error;
    fastfs_file_info info;
    fastfs_buffer buffer;
    uint8_t bytes[4];
    fastfs_backend_api_v1 api;

    printf("==== FA02A portable C contract ====\n");

    fastfs_utf8_span_init(&span, text, sizeof(text));
    CHECK("UTF-8 span 使用固定版本头", span.struct_size == sizeof(span) &&
          span.abi_version == FASTFS_CONTRACT_ABI_VERSION);
    CHECK("UTF-8 span 借用数据有效", fastfs_utf8_span_is_valid(&span));

    fastfs_error_init(&error, message, sizeof(message));
    CHECK("错误结构及嵌套 message buffer 可验证",
          fastfs_error_is_valid(&error));
    fastfs_error_set(&error,
                     FASTFS_STATUS_INVALID_DATA,
                     123,
                     "0123456789");
    CHECK("错误码和 platform code 保留", error.code == FASTFS_STATUS_INVALID_DATA &&
          error.platform_code == 123);
    CHECK("错误消息按调用方容量截断并 NUL 结尾",
          error.message.size == sizeof(message) - 1 &&
          message[sizeof(message) - 1] == 0 &&
          (error.flags & FASTFS_ERROR_FLAG_MESSAGE_TRUNCATED) != 0);

    fastfs_error malformed_error = error;
    malformed_error.message.struct_size =
        (uint32_t)offsetof(fastfs_utf8_buffer, size);
    CHECK("损坏的嵌套 message buffer 被拒绝",
          !fastfs_error_is_valid(&malformed_error));

    fastfs_error truncated_error = error;
    truncated_error.struct_size =
        (uint32_t)offsetof(fastfs_error, message);
    CHECK("损坏的 error 外层版本头被拒绝",
          !fastfs_error_is_valid(&truncated_error));

    fastfs_file_info_init(&info);
    CHECK("FileInfo 及嵌套时间结构可初始化",
          info.struct_size == sizeof(info) &&
          info.creation_time.struct_size == sizeof(info.creation_time) &&
          info.last_write_time.abi_version == FASTFS_CONTRACT_ABI_VERSION);
    CHECK("FileInfo 能识别未知尾字段兼容",
          fastfs_struct_is_compatible(
              (const fastfs_struct_header *)&info,
              (uint32_t)sizeof(info)));
    info.struct_size = (uint32_t)offsetof(fastfs_file_info, file_id);
    CHECK("FileInfo 缺少必需尾字段时拒绝",
          !fastfs_struct_is_compatible(
              (const fastfs_struct_header *)&info,
              (uint32_t)sizeof(info)));

    fastfs_buffer_init(&buffer, bytes, sizeof(bytes));
    CHECK("数据 buffer 不拥有调用方内存", buffer.data == bytes &&
          buffer.capacity == sizeof(bytes) && buffer.size == 0);

    fastfs_backend_api_v1_init(&api);
    CHECK("Backend API 未填操作表前无效",
          !fastfs_backend_api_v1_is_valid(&api));
    CHECK("状态名称稳定", strcmp(fastfs_status_name(FASTFS_STATUS_OK), "ok") == 0 &&
          strcmp(fastfs_status_name(FASTFS_STATUS_PROTOCOL), "protocol") == 0);

    printf("==== FA02A contract: %d/%d passed ====\n",
           g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
