/**
 * @file fastfs_control_sdk.h
 *
 * FA15.14 跨平台公共控制中间层 C ABI（纯 MIT）。
 *
 * 设计约束：
 *   1. 仅依赖标准 C99/C11 <stddef.h> / <stdint.h>，严禁引入 <windows.h> 或 C++ STL，
 *      以便 MSVC / MinGW / Clang / Rust bindgen / C# P/Invoke / Qt / Tauri 直接接入。
 *   2. 严格落实 FastGit「一核两域」架构边界：
 *      - 静态卷/镜像挂载域（FASTFS_CTRL_DOMAIN_MOUNT）：承载只读镜像/目录挂载与检视；
 *      - FastGit 工作区域（FASTFS_CTRL_DOMAIN_FASTGIT）：强制经由 FastGit 专属监督控制面，
 *        严禁经由普通挂载域接管工作区写入或事务。
 */

#ifndef FASTFS_CONTROL_SDK_H
#define FASTFS_CONTROL_SDK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(FASTFS_CONTROL_SDK_STATIC)
#  define FASTFS_CONTROL_SDK_API
#elif defined(_WIN32)
#  if defined(FASTFS_CONTROL_SDK_EXPORTS)
#    define FASTFS_CONTROL_SDK_API __declspec(dllexport)
#  else
#    define FASTFS_CONTROL_SDK_API __declspec(dllimport)
#  endif
#else
#  if defined(FASTFS_CONTROL_SDK_EXPORTS)
#    define FASTFS_CONTROL_SDK_API __attribute__((visibility("default")))
#  else
#    define FASTFS_CONTROL_SDK_API
#  endif
#endif

#define FASTFS_CONTROL_SDK_ABI_VERSION UINT32_C(1)

typedef enum fastfs_ctrl_status_t {
    FASTFS_CTRL_OK = 0,
    FASTFS_CTRL_ERR_INVALID_ARG = 1,
    FASTFS_CTRL_ERR_POLICY_REJECTED = 2,
    FASTFS_CTRL_ERR_DOMAIN_BOUNDARY = 3,
    FASTFS_CTRL_ERR_NOT_FOUND = 4,
    FASTFS_CTRL_ERR_UNSUPPORTED = 5,
    FASTFS_CTRL_ERR_BACKEND_REJECTED = 6,
    FASTFS_CTRL_ERR_INTERNAL = 7
} fastfs_ctrl_status_t;

typedef enum fastfs_ctrl_transport_t {
    FASTFS_CTRL_TRANSPORT_AUTO = 0,
    FASTFS_CTRL_TRANSPORT_WINDOWS_MANAGER_PIPE = 1,
    FASTFS_CTRL_TRANSPORT_LINUX_UDS = 2,
    FASTFS_CTRL_TRANSPORT_LOCAL_DIRECT = 3
} fastfs_ctrl_transport_t;

typedef enum fastfs_ctrl_domain_t {
    FASTFS_CTRL_DOMAIN_MOUNT = 1,
    FASTFS_CTRL_DOMAIN_FASTGIT = 2
} fastfs_ctrl_domain_t;

typedef enum fastfs_ctrl_mount_state_t {
    FASTFS_CTRL_MOUNT_STATE_NONE = 0,
    FASTFS_CTRL_MOUNT_STATE_STARTING = 1,
    FASTFS_CTRL_MOUNT_STATE_READY = 2,
    FASTFS_CTRL_MOUNT_STATE_DRAINING = 3,
    FASTFS_CTRL_MOUNT_STATE_STOPPED = 4,
    FASTFS_CTRL_MOUNT_STATE_FAILED = 5
} fastfs_ctrl_mount_state_t;

typedef enum fastfs_ctrl_event_type_t {
    FASTFS_CTRL_EVENT_MOUNT_STATE = 1,
    FASTFS_CTRL_EVENT_MOUNT_LIST_CHANGED = 2,
    FASTFS_CTRL_EVENT_PROGRESS = 3,
    FASTFS_CTRL_EVENT_DOMAIN_BOUNDARY_DENIED = 4,
    FASTFS_CTRL_EVENT_FASTGIT_WORKSPACE_STATE = 5
} fastfs_ctrl_event_type_t;

typedef enum fastfs_ctrl_reparse_policy_t {
    FASTFS_CTRL_REPARSE_DEFAULT = 0,
    FASTFS_CTRL_REPARSE_FAIL = 1,
    FASTFS_CTRL_REPARSE_WARN = 2,
    FASTFS_CTRL_REPARSE_IGNORE = 3
} fastfs_ctrl_reparse_policy_t;

enum {
    FASTFS_CTRL_MOUNT_FLAG_READONLY = (UINT32_C(1) << 0),
    FASTFS_CTRL_MOUNT_FLAG_ALLOW_REMOTE = (UINT32_C(1) << 1),
    FASTFS_CTRL_MOUNT_FLAG_PERSISTENT = (UINT32_C(1) << 2),
    FASTFS_CTRL_MOUNT_FLAG_FASTGIT_WORKSPACE = (UINT32_C(1) << 3)
};

typedef struct fastfs_ctrl_client fastfs_ctrl_client;

typedef struct fastfs_ctrl_client_config {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t transport;                    /* fastfs_ctrl_transport_t */
    uint32_t service_or_shell_context;     /* non-zero disables remote HTTP */
    uint32_t timeout_ms;                   /* 0 => default 300000 ms */
    uint32_t reserved;
    const char *plugins_dir_utf8;          /* NULL => exe/plugins */
    const char *manager_namespace_suffix_utf8; /* NULL => product default */
    const char *linux_uds_path_utf8;       /* reserved for fastfsd UDS */
} fastfs_ctrl_client_config;

typedef struct fastfs_ctrl_inspect_options {
    uint32_t struct_size;
    uint32_t abi_version;
    int32_t slot_override;
    uint32_t has_slot_override;
    uint32_t allow_remote_http;
    uint32_t reserved;
} fastfs_ctrl_inspect_options;

typedef struct fastfs_ctrl_mount_request {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t domain;                       /* fastfs_ctrl_domain_t */
    uint32_t flags;                        /* FASTFS_CTRL_MOUNT_FLAG_* */
    uint32_t reparse_policy;               /* fastfs_ctrl_reparse_policy_t */
    uint32_t reserved;
    const char *source_utf8;
    const char *mount_point_utf8;          /* NULL/"" => automatic temporary dir */
    const char *backend_utf8;              /* optional override */
    const char *operation_id_hex;          /* optional 32-hex */
} fastfs_ctrl_mount_request;

typedef struct fastfs_ctrl_event {
    uint32_t struct_size;
    uint32_t abi_version;
    uint64_t sequence;
    uint32_t type;                         /* fastfs_ctrl_event_type_t */
    uint32_t domain;                       /* fastfs_ctrl_domain_t */
    uint32_t mount_state;                  /* fastfs_ctrl_mount_state_t */
    uint32_t progress_percent;             /* 0..100 */
    uint64_t bytes_done;
    uint64_t bytes_total;
    const char *mount_id_hex;
    const char *detail_json;
} fastfs_ctrl_event;

typedef void (*fastfs_ctrl_event_callback)(const fastfs_ctrl_event *event,
                                           void *user_data);

static inline void fastfs_ctrl_client_config_init(fastfs_ctrl_client_config *cfg)
{
    if (!cfg) return;
    cfg->struct_size = (uint32_t)sizeof(*cfg);
    cfg->abi_version = FASTFS_CONTROL_SDK_ABI_VERSION;
    cfg->transport = FASTFS_CTRL_TRANSPORT_AUTO;
    cfg->service_or_shell_context = 0u;
    cfg->timeout_ms = 300000u;
    cfg->reserved = 0u;
    cfg->plugins_dir_utf8 = NULL;
    cfg->manager_namespace_suffix_utf8 = NULL;
    cfg->linux_uds_path_utf8 = NULL;
}

static inline void fastfs_ctrl_inspect_options_init(fastfs_ctrl_inspect_options *opts)
{
    if (!opts) return;
    opts->struct_size = (uint32_t)sizeof(*opts);
    opts->abi_version = FASTFS_CONTROL_SDK_ABI_VERSION;
    opts->slot_override = -1;
    opts->has_slot_override = 0u;
    opts->allow_remote_http = 0u;
    opts->reserved = 0u;
}

static inline void fastfs_ctrl_mount_request_init(fastfs_ctrl_mount_request *req)
{
    if (!req) return;
    req->struct_size = (uint32_t)sizeof(*req);
    req->abi_version = FASTFS_CONTROL_SDK_ABI_VERSION;
    req->domain = FASTFS_CTRL_DOMAIN_MOUNT;
    req->flags = FASTFS_CTRL_MOUNT_FLAG_READONLY;
    req->reparse_policy = FASTFS_CTRL_REPARSE_DEFAULT;
    req->reserved = 0u;
    req->source_utf8 = NULL;
    req->mount_point_utf8 = NULL;
    req->backend_utf8 = NULL;
    req->operation_id_hex = NULL;
}

FASTFS_CONTROL_SDK_API uint32_t fastfs_ctrl_abi_version(void);

FASTFS_CONTROL_SDK_API fastfs_ctrl_client *fastfs_ctrl_client_create(
    const fastfs_ctrl_client_config *config);

FASTFS_CONTROL_SDK_API void fastfs_ctrl_client_destroy(
    fastfs_ctrl_client *client);

FASTFS_CONTROL_SDK_API void fastfs_ctrl_string_free(char *json_str);

FASTFS_CONTROL_SDK_API fastfs_ctrl_status_t fastfs_ctrl_list_backends(
    fastfs_ctrl_client *client,
    char **out_json);

FASTFS_CONTROL_SDK_API fastfs_ctrl_status_t fastfs_ctrl_inspect(
    fastfs_ctrl_client *client,
    const char *uri_utf8,
    const fastfs_ctrl_inspect_options *options,
    char **out_json);

FASTFS_CONTROL_SDK_API fastfs_ctrl_status_t fastfs_ctrl_mount(
    fastfs_ctrl_client *client,
    const fastfs_ctrl_mount_request *request,
    char **out_json);

FASTFS_CONTROL_SDK_API fastfs_ctrl_status_t fastfs_ctrl_open_default(
    fastfs_ctrl_client *client,
    const char *source_utf8,
    uint32_t flags,
    char **out_json);

FASTFS_CONTROL_SDK_API fastfs_ctrl_status_t fastfs_ctrl_unmount(
    fastfs_ctrl_client *client,
    const char *mount_id_hex,
    const char *operation_id_hex,
    char **out_json);

FASTFS_CONTROL_SDK_API fastfs_ctrl_status_t fastfs_ctrl_list_mounts(
    fastfs_ctrl_client *client,
    char **out_json);

FASTFS_CONTROL_SDK_API fastfs_ctrl_status_t fastfs_ctrl_status(
    fastfs_ctrl_client *client,
    const char *mount_id_hex,
    const char *operation_id_hex,
    char **out_json);

FASTFS_CONTROL_SDK_API fastfs_ctrl_status_t fastfs_ctrl_stats(
    fastfs_ctrl_client *client,
    const char *mount_id_hex,
    char **out_json);

FASTFS_CONTROL_SDK_API fastfs_ctrl_status_t fastfs_ctrl_subscribe_events(
    fastfs_ctrl_client *client,
    fastfs_ctrl_event_callback callback,
    void *user_data,
    uint64_t *out_subscription_id);

FASTFS_CONTROL_SDK_API fastfs_ctrl_status_t fastfs_ctrl_unsubscribe_events(
    fastfs_ctrl_client *client,
    uint64_t subscription_id);

FASTFS_CONTROL_SDK_API fastfs_ctrl_status_t fastfs_ctrl_get_domain_contract(
    fastfs_ctrl_client *client,
    char **out_json);

FASTFS_CONTROL_SDK_API fastfs_ctrl_status_t fastfs_ctrl_fastgit_workspace_status(
    fastfs_ctrl_client *client,
    const char *repo_path_utf8,
    char **out_json);

FASTFS_CONTROL_SDK_API fastfs_ctrl_status_t fastfs_ctrl_get_system_directories(
    fastfs_ctrl_client *client,
    char **out_json);

#ifdef __cplusplus
}
#endif

#endif /* FASTFS_CONTROL_SDK_H */
