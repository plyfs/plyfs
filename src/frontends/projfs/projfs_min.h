/**
 * @file projfs_min.h
 *
 * 最小 ProjFS (Projected File System) 头文件 — POC 用。
 *
 * 布局与微软官方 projectedfslib.h（win32metadata 生成的 SDK 版本）字节级一致。
 * 仅包含 POC 需要的部分。
 *
 * MinGW 编译：
 *   - 定义 _WIN32_WINNT=0x0A00
 *   - 链接 -lprojectedfslib（导入库从 ProjectedFSLib.dll 用 dlltool 生成）
 */

#pragma once

#define _WIN32_WINNT 0x0A00

#include <windows.h>
#include <winnt.h>

// ------------------------------------------------------------------
// 枚举
// ------------------------------------------------------------------

typedef enum PRJ_CALLBACK_DATA_FLAGS {
    PRJ_CB_DATA_FLAG_ENUM_RESTART_SCAN        = 0x00000001,
    PRJ_CB_DATA_FLAG_ENUM_RETURN_SINGLE_ENTRY = 0x00000002
} PRJ_CALLBACK_DATA_FLAGS;

typedef enum PRJ_PLACEHOLDER_ID {
    PRJ_PLACEHOLDER_ID_LENGTH = 128
} PRJ_PLACEHOLDER_ID;

typedef enum PRJ_STARTVIRTUALIZING_FLAGS {
    PRJ_FLAG_NONE                    = 0x00000000,
    PRJ_FLAG_USE_NEGATIVE_PATH_CACHE = 0x00000001
} PRJ_STARTVIRTUALIZING_FLAGS;

typedef enum PRJ_NOTIFY_TYPES {
    PRJ_NOTIFY_NONE                               = 0x00000000,
    PRJ_NOTIFY_SUPPRESS_NOTIFICATIONS             = 0x00000001,
    PRJ_NOTIFY_FILE_OPENED                        = 0x00000002,
    PRJ_NOTIFY_NEW_FILE_CREATED                   = 0x00000004,
    PRJ_NOTIFY_FILE_OVERWRITTEN                   = 0x00000008,
    PRJ_NOTIFY_PRE_DELETE                         = 0x00000010,
    PRJ_NOTIFY_PRE_RENAME                         = 0x00000020,
    PRJ_NOTIFY_PRE_SET_HARDLINK                   = 0x00000040,
    PRJ_NOTIFY_FILE_RENAMED                       = 0x00000080,
    PRJ_NOTIFY_HARDLINK_CREATED                   = 0x00000100,
    PRJ_NOTIFY_FILE_HANDLE_CLOSED_NO_MODIFICATION = 0x00000200,
    PRJ_NOTIFY_FILE_HANDLE_CLOSED_FILE_MODIFIED   = 0x00000400,
    PRJ_NOTIFY_FILE_HANDLE_CLOSED_FILE_DELETED    = 0x00000800,
    PRJ_NOTIFY_FILE_PRE_CONVERT_TO_FULL           = 0x00001000,
    PRJ_NOTIFY_USE_EXISTING_MASK                  = 0xFFFFFFFF
} PRJ_NOTIFY_TYPES;

typedef enum PRJ_NOTIFICATION {
    PRJ_NOTIFICATION_FILE_OPENED                        = 0x00000002,
    PRJ_NOTIFICATION_NEW_FILE_CREATED                   = 0x00000004,
    PRJ_NOTIFICATION_FILE_OVERWRITTEN                   = 0x00000008,
    PRJ_NOTIFICATION_PRE_DELETE                         = 0x00000010,
    PRJ_NOTIFICATION_PRE_RENAME                         = 0x00000020,
    PRJ_NOTIFICATION_PRE_SET_HARDLINK                   = 0x00000040,
    PRJ_NOTIFICATION_FILE_RENAMED                       = 0x00000080,
    PRJ_NOTIFICATION_HARDLINK_CREATED                   = 0x00000100,
    PRJ_NOTIFICATION_FILE_HANDLE_CLOSED_NO_MODIFICATION = 0x00000200,
    PRJ_NOTIFICATION_FILE_HANDLE_CLOSED_FILE_MODIFIED   = 0x00000400,
    PRJ_NOTIFICATION_FILE_HANDLE_CLOSED_FILE_DELETED    = 0x00000800,
    PRJ_NOTIFICATION_FILE_PRE_CONVERT_TO_FULL           = 0x00001000,
    PRJ_NOTIFICATION_FILE_CONVERTED_TO_FULL             = 0x00002000
} PRJ_NOTIFICATION;

typedef enum PRJ_COMPLETE_COMMAND_TYPE {
    PRJ_COMPLETE_COMMAND_TYPE_NOTIFICATION = 1,
    PRJ_COMPLETE_COMMAND_TYPE_ENUMERATION  = 2
} PRJ_COMPLETE_COMMAND_TYPE;

typedef enum PRJ_UPDATE_FAILURE_CAUSES {
    PRJ_UPDATE_FAILURE_CAUSE_NONE        = 0x00000000,
    PRJ_UPDATE_FAILURE_CAUSE_DIRTY_METADATA = 0x00000001,
    PRJ_UPDATE_FAILURE_CAUSE_DIRTY_DATA  = 0x00000002,
    PRJ_UPDATE_FAILURE_CAUSE_TOMBSTONE   = 0x00000004,
    PRJ_UPDATE_FAILURE_CAUSE_READ_ONLY   = 0x00000008,
    PRJ_UPDATE_FAILURE_CAUSE_EMPTY       = 0x00000010,
} PRJ_UPDATE_FAILURE_CAUSES;

typedef enum PRJ_UPDATE_TYPES {
    PRJ_UPDATE_ALLOW_TOMBSTONE     = 0x00000001,
    PRJ_UPDATE_ALLOW_DIRTY_METADATA = 0x00000002,
    PRJ_UPDATE_ALLOW_DIRTY_DATA    = 0x00000004,
    PRJ_UPDATE_ALLOW_READ_ONLY     = 0x00000008,
    PRJ_UPDATE_ALLOW_EMPTY         = 0x00000010,
} PRJ_UPDATE_TYPES;

typedef enum PRJ_FILE_STATE {
    PRJ_FILE_STATE_PLACEHOLDER = 0x00000001,
    PRJ_FILE_STATE_HYDRATED_PLACEHOLDER = 0x00000002,
    PRJ_FILE_STATE_DIRTY_PLACEHOLDER = 0x00000004,
    PRJ_FILE_STATE_FULL = 0x00000008,
    PRJ_FILE_STATE_TOMBSTONE = 0x00000010,
    PRJ_FILE_STATE_INVALID = 0xFFFFFFFF
} PRJ_FILE_STATE;

// ------------------------------------------------------------------
// 句柄
// ------------------------------------------------------------------

typedef struct PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT__ *PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT;
typedef struct PRJ_DIR_ENTRY_BUFFER_HANDLE__ *PRJ_DIR_ENTRY_BUFFER_HANDLE;

// ------------------------------------------------------------------
// 结构体
// ------------------------------------------------------------------

typedef struct PRJ_PLACEHOLDER_VERSION_INFO {
    UINT8 ProviderID[PRJ_PLACEHOLDER_ID_LENGTH];
    UINT8 ContentID[PRJ_PLACEHOLDER_ID_LENGTH];
} PRJ_PLACEHOLDER_VERSION_INFO;  // sizeof = 256

typedef struct PRJ_FILE_BASIC_INFO {
    BOOLEAN IsDirectory;      // 1
    // 7 padding
    INT64 FileSize;           // 8
    LARGE_INTEGER CreationTime;      // 8
    LARGE_INTEGER LastAccessTime;    // 8
    LARGE_INTEGER LastWriteTime;     // 8
    LARGE_INTEGER ChangeTime;        // 8
    UINT32 FileAttributes;           // 4
} PRJ_FILE_BASIC_INFO;  // sizeof = 48

typedef struct PRJ_CALLBACK_DATA {
    UINT32 Size;                                    // 0
    PRJ_CALLBACK_DATA_FLAGS Flags;                  // 4
    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT NamespaceVirtualizationContext;  // 8
    INT32 CommandId;                                // 16
    GUID FileId;                                    // 24
    GUID DataStreamId;                              // 40
    PCWSTR FilePathName;                            // 56
    PRJ_PLACEHOLDER_VERSION_INFO *VersionInfo;      // 64
    UINT32 TriggeringProcessId;                     // 72
    PCWSTR TriggeringProcessImageFileName;          // 80
    void *InstanceContext;                          // 88
} PRJ_CALLBACK_DATA;  // sizeof = 96

typedef struct PRJ_PLACEHOLDER_INFO {
    PRJ_FILE_BASIC_INFO FileBasicInfo;              // 0  (48)
    struct {
        UINT32 EaBufferSize;                        // 48
        UINT32 OffsetToFirstEa;                     // 52
    } EaInformation;                                // 8
    struct {
        UINT32 SecurityBufferSize;                  // 56
        UINT32 OffsetToSecurityDescriptor;          // 60
    } SecurityInformation;                          // 8
    struct {
        UINT32 StreamsInfoBufferSize;               // 64
        UINT32 OffsetToFirstStreamInfo;             // 68
    } StreamsInformation;                           // 8
    PRJ_PLACEHOLDER_VERSION_INFO VersionInfo;       // 72 (256)
    UINT8 VariableData[1];                          // 328
} PRJ_PLACEHOLDER_INFO;  // sizeof = 336

typedef struct PRJ_NOTIFICATION_MAPPING {
    PRJ_NOTIFY_TYPES NotificationBitMask;
    PCWSTR NotificationRoot;
} PRJ_NOTIFICATION_MAPPING;

typedef struct PRJ_STARTVIRTUALIZING_OPTIONS {
    PRJ_STARTVIRTUALIZING_FLAGS Flags;      // 0
    UINT32 PoolThreadCount;                 // 4
    UINT32 ConcurrentThreadCount;           // 8
    PRJ_NOTIFICATION_MAPPING *NotificationMappings;  // 16
    UINT32 NotificationMappingsCount;       // 24
} PRJ_STARTVIRTUALIZING_OPTIONS;  // sizeof = 32

typedef struct PRJ_VIRTUALIZATION_INSTANCE_INFO {
    GUID InstanceID;        // 0
    UINT32 WriteAlignment;  // 16
} PRJ_VIRTUALIZATION_INSTANCE_INFO;  // sizeof = 20

typedef union PRJ_NOTIFICATION_PARAMETERS {
    struct { PRJ_NOTIFY_TYPES NotificationMask; } PostCreate;
    struct { PRJ_NOTIFY_TYPES NotificationMask; } FileRenamed;
    struct { BOOLEAN IsFileModified; } FileDeletedOnHandleClose;
} PRJ_NOTIFICATION_PARAMETERS;

typedef struct PRJ_COMPLETE_COMMAND_EXTENDED_PARAMETERS {
    PRJ_COMPLETE_COMMAND_TYPE CommandType;
    union {
        struct { PRJ_NOTIFY_TYPES NotificationMask; } Notification;
        struct { PRJ_DIR_ENTRY_BUFFER_HANDLE DirEntryBufferHandle; } Enumeration;
    } u;
} PRJ_COMPLETE_COMMAND_EXTENDED_PARAMETERS;

// ------------------------------------------------------------------
// 回调类型
// ------------------------------------------------------------------

typedef HRESULT (CALLBACK *PRJ_START_DIRECTORY_ENUMERATION_CB)(
    const PRJ_CALLBACK_DATA *callbackData,
    const GUID *enumerationId);

typedef HRESULT (CALLBACK *PRJ_END_DIRECTORY_ENUMERATION_CB)(
    const PRJ_CALLBACK_DATA *callbackData,
    const GUID *enumerationId);

typedef HRESULT (CALLBACK *PRJ_GET_DIRECTORY_ENUMERATION_CB)(
    const PRJ_CALLBACK_DATA *callbackData,
    const GUID *enumerationId,
    PCWSTR searchExpression,
    PRJ_DIR_ENTRY_BUFFER_HANDLE dirEntryBufferHandle);

typedef HRESULT (CALLBACK *PRJ_GET_PLACEHOLDER_INFO_CB)(
    const PRJ_CALLBACK_DATA *callbackData);

typedef HRESULT (CALLBACK *PRJ_GET_FILE_DATA_CB)(
    const PRJ_CALLBACK_DATA *callbackData,
    UINT64 byteOffset,
    UINT32 length);

typedef HRESULT (CALLBACK *PRJ_QUERY_FILE_NAME_CB)(
    const PRJ_CALLBACK_DATA *callbackData);

typedef HRESULT (CALLBACK *PRJ_NOTIFICATION_CB)(
    const PRJ_CALLBACK_DATA *callbackData,
    BOOLEAN isDirectory,
    PRJ_NOTIFICATION notification,
    PCWSTR destinationFileName,
    PRJ_NOTIFICATION_PARAMETERS *operationParameters);

typedef VOID (CALLBACK *PRJ_CANCEL_COMMAND_CB)(
    const PRJ_CALLBACK_DATA *callbackData);

typedef struct PRJ_CALLBACKS {
    PRJ_START_DIRECTORY_ENUMERATION_CB StartDirectoryEnumerationCallback;  // 1
    PRJ_END_DIRECTORY_ENUMERATION_CB   EndDirectoryEnumerationCallback;    // 2
    PRJ_GET_DIRECTORY_ENUMERATION_CB   GetDirectoryEnumerationCallback;    // 3
    PRJ_GET_PLACEHOLDER_INFO_CB        GetPlaceholderInfoCallback;         // 4
    PRJ_GET_FILE_DATA_CB               GetFileDataCallback;                // 5
    PRJ_QUERY_FILE_NAME_CB             QueryFileNameCallback;              // 6
    PRJ_NOTIFICATION_CB                NotificationCallback;               // 7
    PRJ_CANCEL_COMMAND_CB              CancelCommandCallback;              // 8
} PRJ_CALLBACKS;  // sizeof = 64

// ------------------------------------------------------------------
// API 函数
// ------------------------------------------------------------------

extern "C" {

HRESULT PrjMarkDirectoryAsPlaceholder(
    PCWSTR rootPathName,
    PCWSTR targetPathName,
    const PRJ_PLACEHOLDER_VERSION_INFO *versionInfo,
    const GUID *virtualizationInstanceID);

HRESULT PrjStartVirtualizing(
    PCWSTR virtualizationRootPath,
    const PRJ_CALLBACKS *callbacks,
    const void *instanceContext,
    const PRJ_STARTVIRTUALIZING_OPTIONS *options,
    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT *namespaceVirtualizationContext);

HRESULT PrjStopVirtualizing(
    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT namespaceVirtualizationContext);

HRESULT PrjWritePlaceholderInfo(
    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT namespaceVirtualizationContext,
    PCWSTR destinationFileName,
    const PRJ_PLACEHOLDER_INFO *placeholderInfo,
    UINT32 placeholderInfoSize);

HRESULT PrjWriteFileData(
    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT namespaceVirtualizationContext,
    const GUID *dataStreamId,
    void *buffer,
    UINT64 byteOffset,
    UINT32 length);

HRESULT PrjStartDirectoryEnumeration(
    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT namespaceVirtualizationContext,
    const PRJ_CALLBACK_DATA *callbackData,
    const GUID *enumerationId);

HRESULT PrjGetNextSibling(
    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT namespaceVirtualizationContext,
    const PRJ_CALLBACK_DATA *callbackData,
    const GUID *enumerationId,
    PCWSTR searchExpression,
    PRJ_DIR_ENTRY_BUFFER_HANDLE dirEntryBufferHandle);

HRESULT PrjEndDirectoryEnumeration(
    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT namespaceVirtualizationContext,
    const PRJ_CALLBACK_DATA *callbackData,
    const GUID *enumerationId);

HRESULT PrjFillDirEntryBuffer(
    PCWSTR fileName,
    PRJ_FILE_BASIC_INFO *fileBasicInfo,
    PRJ_DIR_ENTRY_BUFFER_HANDLE dirEntryBufferHandle);

HRESULT PrjGetVirtualizationInstanceInfo(
    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT namespaceVirtualizationContext,
    PRJ_VIRTUALIZATION_INSTANCE_INFO *virtualizationInstanceInfo);

HRESULT PrjGetOnDiskFileState(
    PCWSTR destinationFileName,
    PRJ_FILE_STATE *fileState);

HRESULT PrjClearNegativePathCache(
    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT namespaceVirtualizationContext,
    UINT32 *negativePathCacheSize);

HRESULT PrjDeleteFile(
    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT namespaceVirtualizationContext,
    PCWSTR destinationFileName,
    PRJ_UPDATE_TYPES updateFlags,
    const PRJ_UPDATE_FAILURE_CAUSES *failureReason);

HRESULT PrjUpdateFileIfNeeded(
    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT namespaceVirtualizationContext,
    PCWSTR destinationFileName,
    PRJ_UPDATE_TYPES updateFlags,
    const PRJ_PLACEHOLDER_INFO *placeholderInfo,
    UINT32 placeholderInfoSize,
    const PRJ_UPDATE_FAILURE_CAUSES *failureReason,
    PRJ_UPDATE_FAILURE_CAUSES *failureReasonOut);

HRESULT PrjCompleteCommand(
    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT namespaceVirtualizationContext,
    INT32 commandId,
    HRESULT completionResult,
    PRJ_COMPLETE_COMMAND_EXTENDED_PARAMETERS *extendedParameters);

BOOLEAN PrjFileNameMatch(
    PCWSTR fileNameToCheck,
    PCWSTR pattern);

int PrjFileNameCompare(
    PCWSTR fileName1,
    PCWSTR fileName2);

PVOID PrjAllocateAlignedBuffer(
    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT namespaceVirtualizationContext,
    UINT32 size);

void PrjFreeAlignedBuffer(
    PVOID buffer);

}  // extern "C"
