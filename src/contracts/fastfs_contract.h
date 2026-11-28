/**
 * @file fastfs_contract.h
 *
 * FastFS FA02A portable C contract v1。
 *
 * 这是跨模块/跨平台契约的最小公共层，不是当前 Windows vfsbridge C++ ABI 的别名。
 * 约束：
 *   - 只使用 C 标准整数、长度和回调类型；
 *   - 所有公共结构体前两个字段固定为 struct_size/abi_version；
 *   - 字符串使用带长度的 UTF-8 span，不传 std::wstring 或隐式 NUL 字符串；
 *   - 文件句柄使用逻辑 opaque id，不暴露 Windows HANDLE、指针或映射地址；
 *   - 所有指针均为调用期间借用指针，除非字段文档明确说明由 host allocator 管理；
 *   - 未知尾字段必须忽略，缺少必需字段必须拒绝。
 *
 * 本头文件必须能被 C11、C++17 和非 Windows 编译单元直接包含。
 */

#ifndef FASTFS_CONTRACT_H
#define FASTFS_CONTRACT_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(_WIN32) && defined(_MSC_VER)
#  define FASTFS_CONTRACT_CALL __cdecl
#else
#  define FASTFS_CONTRACT_CALL
#endif

#define FASTFS_CONTRACT_ABI_VERSION UINT32_C(1)
#define FASTFS_CONTRACT_SCHEMA_VERSION UINT32_C(1)

#ifdef __cplusplus
extern "C" {
#endif

typedef uint32_t fastfs_status_t;
typedef uint64_t fastfs_handle_t;
typedef uint64_t fastfs_user_data_t;

#define FASTFS_INVALID_HANDLE UINT64_C(0)

/* ------------------------------------------------------------------ */
/*  版本、状态和错误                                                  */
/* ------------------------------------------------------------------ */

typedef struct fastfs_struct_header {
    uint32_t struct_size;
    uint32_t abi_version;
} fastfs_struct_header;

/* 0 成功；其余值是稳定的 FastFS 语义错误，不是 errno/HRESULT。 */
enum {
    FASTFS_STATUS_OK = 0,
    FASTFS_STATUS_INVALID_ARGUMENT = 1,
    FASTFS_STATUS_INVALID_DATA = 2,
    FASTFS_STATUS_NOT_FOUND = 3,
    FASTFS_STATUS_ALREADY_EXISTS = 4,
    FASTFS_STATUS_ACCESS_DENIED = 5,
    FASTFS_STATUS_READ_ONLY = 6,
    FASTFS_STATUS_IO = 7,
    FASTFS_STATUS_UNSUPPORTED = 8,
    FASTFS_STATUS_BUSY = 9,
    FASTFS_STATUS_OUT_OF_MEMORY = 10,
    FASTFS_STATUS_CANCELLED = 11,
    FASTFS_STATUS_INTERNAL = 12,
    FASTFS_STATUS_PROTOCOL = 13
};

/*
 * 检查 struct_size/abi_version。required_size 必须是当前调用方真正要访问的尾部之后尺寸。
 * value->struct_size 可以大于当前版本，以允许向后兼容扩展。
 */
static inline int fastfs_struct_is_compatible(
    const void *value,
    uint32_t required_size)
{
    fastfs_struct_header header;
    if (value == NULL) return 0;
    /*
     * value 可以是任意以同样前缀开头的结构体。不能把它强转成
     * fastfs_struct_header* 后直接解引用，否则高优化 C 编译器可能因
     * strict-aliasing 假设而产生未定义行为；memcpy 也兼容未对齐 wire 数据。
     */
    memcpy(&header, value, sizeof(header));
    return header.abi_version == FASTFS_CONTRACT_ABI_VERSION &&
           header.struct_size >= required_size;
}

typedef struct fastfs_utf8_span {
    uint32_t struct_size;
    uint32_t abi_version;
    const uint8_t *data; /* 借用；调用返回后失效 */
    uint64_t size;       /* 不包含 NUL；允许 data=NULL 且 size=0 */
} fastfs_utf8_span;

typedef struct fastfs_utf8_buffer {
    uint32_t struct_size;
    uint32_t abi_version;
    uint8_t *data; /* 借用；由调用方分配 */
    uint64_t capacity;
    uint64_t size; /* 输出字节数，不包含 NUL */
} fastfs_utf8_buffer;

static inline int fastfs_utf8_buffer_is_valid(
    const fastfs_utf8_buffer *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           (value->capacity == 0 || value->data != NULL);
}

typedef struct fastfs_error {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_status_t code;
    int32_t platform_code; /* 可选的 errno/Win32 等数字；0 表示没有 */
    uint32_t flags;
    fastfs_utf8_buffer message; /* 借用调用方 buffer；截断必须保持 NUL 结尾 */
} fastfs_error;

static inline int fastfs_error_is_valid(const fastfs_error *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           fastfs_utf8_buffer_is_valid(&value->message);
}

enum {
    FASTFS_ERROR_FLAG_MESSAGE_TRUNCATED = UINT32_C(1) << 0,
    FASTFS_ERROR_FLAG_RETRYABLE = UINT32_C(1) << 1
};

static inline void fastfs_utf8_span_init(fastfs_utf8_span *value,
                                         const uint8_t *data,
                                         uint64_t size)
{
    if (value == NULL) return;
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->data = data;
    value->size = size;
}

static inline void fastfs_utf8_buffer_init(fastfs_utf8_buffer *value,
                                           uint8_t *data,
                                           uint64_t capacity)
{
    if (value == NULL) return;
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->data = data;
    value->capacity = capacity;
    value->size = 0;
    if (data != NULL && capacity != 0) data[0] = 0;
}

static inline int fastfs_utf8_span_is_valid(const fastfs_utf8_span *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           (value->size == 0 || value->data != NULL);
}

static inline void fastfs_error_init(fastfs_error *value,
                                     uint8_t *message_data,
                                     uint64_t message_capacity)
{
    if (value == NULL) return;
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->code = FASTFS_STATUS_OK;
    value->platform_code = 0;
    value->flags = 0;
    fastfs_utf8_buffer_init(&value->message,
                            message_data,
                            message_capacity);
}

static inline void fastfs_error_reset(fastfs_error *value)
{
    if (value == NULL ||
        !fastfs_struct_is_compatible((const fastfs_struct_header *)value,
                                     (uint32_t)sizeof(*value))) {
        return;
    }
    value->code = FASTFS_STATUS_OK;
    value->platform_code = 0;
    value->flags = 0;
    if (!fastfs_utf8_buffer_is_valid(&value->message)) return;
    value->message.size = 0;
    if (value->message.data != NULL && value->message.capacity != 0) {
        value->message.data[0] = 0;
    }
}

static inline void fastfs_error_set(fastfs_error *value,
                                    fastfs_status_t code,
                                    int32_t platform_code,
                                    const char *message)
{
    uint64_t length = 0;
    uint64_t copy_size = 0;

    if (value == NULL ||
        !fastfs_struct_is_compatible((const fastfs_struct_header *)value,
                                      (uint32_t)sizeof(*value))) {
        return;
    }

    value->code = code;
    value->platform_code = platform_code;
    value->flags = 0;
    if (message == NULL) message = "";
    while (message[length] != '\0') ++length;

    if (!fastfs_utf8_buffer_is_valid(&value->message)) return;

    if (value->message.data == NULL || value->message.capacity == 0) {
        value->message.size = 0;
        if (length != 0) value->flags |= FASTFS_ERROR_FLAG_MESSAGE_TRUNCATED;
        return;
    }

    copy_size = length;
    if (copy_size >= value->message.capacity) {
        copy_size = value->message.capacity - 1;
        value->flags |= FASTFS_ERROR_FLAG_MESSAGE_TRUNCATED;
    }
    if (copy_size != 0) {
        memcpy(value->message.data, message, (size_t)copy_size);
    }
    value->message.data[copy_size] = 0;
    value->message.size = copy_size;
}

static inline const char *fastfs_status_name(fastfs_status_t status)
{
    switch (status) {
    case FASTFS_STATUS_OK: return "ok";
    case FASTFS_STATUS_INVALID_ARGUMENT: return "invalid_argument";
    case FASTFS_STATUS_INVALID_DATA: return "invalid_data";
    case FASTFS_STATUS_NOT_FOUND: return "not_found";
    case FASTFS_STATUS_ALREADY_EXISTS: return "already_exists";
    case FASTFS_STATUS_ACCESS_DENIED: return "access_denied";
    case FASTFS_STATUS_READ_ONLY: return "read_only";
    case FASTFS_STATUS_IO: return "io";
    case FASTFS_STATUS_UNSUPPORTED: return "unsupported";
    case FASTFS_STATUS_BUSY: return "busy";
    case FASTFS_STATUS_OUT_OF_MEMORY: return "out_of_memory";
    case FASTFS_STATUS_CANCELLED: return "cancelled";
    case FASTFS_STATUS_INTERNAL: return "internal";
    case FASTFS_STATUS_PROTOCOL: return "protocol";
    default: return "unknown";
    }
}

/* ------------------------------------------------------------------ */
/*  文件类型、时间、能力和数据缓冲                                     */
/* ------------------------------------------------------------------ */

typedef struct fastfs_timestamp {
    uint32_t struct_size;
    uint32_t abi_version;
    int64_t unix_seconds;
    uint32_t nanoseconds;
    uint32_t flags;
} fastfs_timestamp;

enum {
    FASTFS_TIMESTAMP_FLAG_UNKNOWN = UINT32_C(1) << 0
};

enum {
    FASTFS_FILE_TYPE_UNKNOWN = 0,
    FASTFS_FILE_TYPE_REGULAR = 1,
    FASTFS_FILE_TYPE_DIRECTORY = 2,
    FASTFS_FILE_TYPE_SYMLINK = 3,
    FASTFS_FILE_TYPE_OTHER = 4
};

enum {
    FASTFS_FILE_FLAG_READONLY = UINT64_C(1) << 0,
    FASTFS_FILE_FLAG_HIDDEN = UINT64_C(1) << 1,
    FASTFS_FILE_FLAG_SYSTEM = UINT64_C(1) << 2,
    FASTFS_FILE_FLAG_ARCHIVE = UINT64_C(1) << 3,
    FASTFS_FILE_FLAG_REPARSE = UINT64_C(1) << 4
};

enum {
    FASTFS_CAP_STAT = UINT64_C(1) << 0,
    FASTFS_CAP_OPEN_READ = UINT64_C(1) << 1,
    FASTFS_CAP_READ = UINT64_C(1) << 2,
    FASTFS_CAP_READDIR = UINT64_C(1) << 3,
    FASTFS_CAP_CREATE = UINT64_C(1) << 4,
    FASTFS_CAP_WRITE = UINT64_C(1) << 5,
    FASTFS_CAP_CLOSE = UINT64_C(1) << 6,
    FASTFS_CAP_SNAPSHOT = UINT64_C(1) << 7
};

typedef struct fastfs_file_info {
    uint32_t struct_size;
    uint32_t abi_version;
    uint64_t file_size;
    uint64_t allocation_size;
    fastfs_timestamp creation_time;
    fastfs_timestamp last_access_time;
    fastfs_timestamp last_write_time;
    uint64_t file_id;
    uint64_t file_flags;
    uint64_t capabilities;
    uint32_t file_type;
    uint32_t reserved;
} fastfs_file_info;

typedef struct fastfs_buffer {
    uint32_t struct_size;
    uint32_t abi_version;
    uint8_t *data; /* 借用；由调用方分配 */
    uint64_t capacity;
    uint64_t size; /* 实际读写字节数 */
} fastfs_buffer;

static inline void fastfs_file_info_init(fastfs_file_info *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->creation_time.struct_size = (uint32_t)sizeof(value->creation_time);
    value->creation_time.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->last_access_time.struct_size = (uint32_t)sizeof(value->last_access_time);
    value->last_access_time.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->last_write_time.struct_size = (uint32_t)sizeof(value->last_write_time);
    value->last_write_time.abi_version = FASTFS_CONTRACT_ABI_VERSION;
}

static inline void fastfs_buffer_init(fastfs_buffer *value,
                                      uint8_t *data,
                                      uint64_t capacity)
{
    if (value == NULL) return;
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value->data = data;
    value->capacity = capacity;
    value->size = 0;
}

/* ------------------------------------------------------------------ */
/*  Backend v1 操作表                                                  */
/* ------------------------------------------------------------------ */

typedef struct fastfs_dir_entry {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_utf8_span name; /* 回调期间借用 */
    fastfs_file_info info;
} fastfs_dir_entry;

typedef fastfs_status_t (FASTFS_CONTRACT_CALL *fastfs_dir_entry_callback)(
    fastfs_user_data_t user_data,
    const fastfs_dir_entry *entry,
    fastfs_error *error);

typedef fastfs_status_t (FASTFS_CONTRACT_CALL *fastfs_backend_stat_fn)(
    fastfs_handle_t instance,
    fastfs_utf8_span path,
    fastfs_file_info *out_info,
    fastfs_error *error);

typedef fastfs_status_t (FASTFS_CONTRACT_CALL *fastfs_backend_open_fn)(
    fastfs_handle_t instance,
    fastfs_utf8_span path,
    uint64_t open_flags,
    fastfs_handle_t *out_file,
    fastfs_error *error);

typedef fastfs_status_t (FASTFS_CONTRACT_CALL *fastfs_backend_create_fn)(
    fastfs_handle_t instance,
    fastfs_utf8_span path,
    uint64_t create_flags,
    fastfs_handle_t *out_file,
    fastfs_error *error);

typedef fastfs_status_t (FASTFS_CONTRACT_CALL *fastfs_backend_read_fn)(
    fastfs_handle_t instance,
    fastfs_handle_t file,
    uint64_t offset,
    fastfs_buffer *buffer,
    fastfs_error *error);

typedef fastfs_status_t (FASTFS_CONTRACT_CALL *fastfs_backend_write_fn)(
    fastfs_handle_t instance,
    fastfs_handle_t file,
    uint64_t offset,
    const uint8_t *data,
    uint64_t size,
    uint64_t *bytes_written,
    fastfs_error *error);

typedef fastfs_status_t (FASTFS_CONTRACT_CALL *fastfs_backend_readdir_fn)(
    fastfs_handle_t instance,
    fastfs_utf8_span path,
    fastfs_dir_entry_callback callback,
    fastfs_user_data_t callback_data,
    fastfs_error *error);

typedef fastfs_status_t (FASTFS_CONTRACT_CALL *fastfs_backend_close_fn)(
    fastfs_handle_t instance,
    fastfs_handle_t file,
    fastfs_error *error);

typedef fastfs_status_t (FASTFS_CONTRACT_CALL *fastfs_backend_release_fn)(
    fastfs_handle_t instance,
    fastfs_error *error);

enum {
    FASTFS_OPEN_FLAG_READ = UINT64_C(1) << 0,
    FASTFS_OPEN_FLAG_WRITE = UINT64_C(1) << 1,
    FASTFS_OPEN_FLAG_DIRECTORY = UINT64_C(1) << 2
};

enum {
    FASTFS_CREATE_FLAG_EXCLUSIVE = UINT64_C(1) << 0
};

typedef struct fastfs_backend_api_v1 {
    uint32_t struct_size;
    uint32_t abi_version;
    fastfs_handle_t instance;
    uint64_t capabilities;
    fastfs_backend_stat_fn stat;
    fastfs_backend_open_fn open;
    fastfs_backend_create_fn create;
    fastfs_backend_read_fn read;
    fastfs_backend_write_fn write;
    fastfs_backend_readdir_fn readdir;
    fastfs_backend_close_fn close;
    fastfs_backend_release_fn release;
    uint64_t reserved[4];
} fastfs_backend_api_v1;

static inline void fastfs_backend_api_v1_init(fastfs_backend_api_v1 *value)
{
    if (value == NULL) return;
    memset(value, 0, sizeof(*value));
    value->struct_size = (uint32_t)sizeof(*value);
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
}

static inline int fastfs_backend_api_v1_is_valid(
    const fastfs_backend_api_v1 *value)
{
    return fastfs_struct_is_compatible(
               (const fastfs_struct_header *)value,
               (uint32_t)sizeof(*value)) &&
           value->instance != FASTFS_INVALID_HANDLE &&
           value->stat != NULL && value->open != NULL &&
           value->create != NULL && value->read != NULL &&
           value->write != NULL && value->readdir != NULL &&
           value->close != NULL && value->release != NULL;
}

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* FASTFS_CONTRACT_H */
