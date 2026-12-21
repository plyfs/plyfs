# ================================================================
# FA11 路线 C：可移植层（plyfs）与内容访问库（arcfmt）消费入口
#   优先级：本地目录覆盖（UNIONFS_*_DIR） > FetchContent > 仓内默认构建
# ================================================================
set(UNIONFS_PLYFS_DIR "" CACHE PATH
    "Optional local plyfs source/cmake or install prefix override")
set(UNIONFS_PLYFS_FETCH_URL "" CACHE STRING
    "Optional FetchContent Git repository or archive URL for plyfs")
set(UNIONFS_PLYFS_FETCH_TAG "" CACHE STRING
    "Optional FetchContent Git tag/commit for plyfs")
set(UNIONFS_ARCFMT_DIR "" CACHE PATH
    "Optional local arcfmt source/cmake or install prefix override")
set(UNIONFS_ARCFMT_FETCH_URL "" CACHE STRING
    "Optional FetchContent Git repository or archive URL for arcfmt")
set(UNIONFS_ARCFMT_FETCH_TAG "" CACHE STRING
    "Optional FetchContent Git tag/commit for arcfmt")

# M1.1：若完整 arcfmt 源码缺失且未配置外部路径/FetchContent，自动降级为纯 MIT archive-basic。
if(UNIONFS_ENABLE_ARCFMT AND
   UNIONFS_ARCFMT_DIR STREQUAL "" AND
   UNIONFS_ARCFMT_FETCH_URL STREQUAL "" AND
   NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/backends/archive/file_image.h")
    message(WARNING
        "未检测到 src/backends/archive/file_image.h 且未设置 UNIONFS_ARCFMT_DIR/FETCH_URL；"
        "自动降级 UNIONFS_ENABLE_ARCFMT=OFF（启用纯 MIT archive-basic 占位插件）。")
    set(UNIONFS_ENABLE_ARCFMT OFF)
endif()
message(STATUS "Archive 引擎模式: UNIONFS_ENABLE_ARCFMT=${UNIONFS_ENABLE_ARCFMT}")
if(NOT UNIONFS_ENABLE_ARCFMT)
    add_compile_definitions(UNIONFS_DISABLE_ARCFMT=1)
endif()

set(_UNIONFS_EXTERNAL_PLYFS FALSE)
set(_UNIONFS_EXTERNAL_ARCFMT FALSE)

# ================================================================
# 抽象层：vfsbridge.dll / 外部 plyfs::plyfs（MIT 纯净核心，无任何 GPL 接触）
# 导出 vfsbridge / plyfs API，供任意程序（含闭源）链接
# ================================================================
if(UNIONFS_PLYFS_DIR)
    if(UNIONFS_PLYFS_FETCH_URL)
        message(STATUS
            "UNIONFS_PLYFS_DIR=${UNIONFS_PLYFS_DIR} 优先覆盖 FetchContent (${UNIONFS_PLYFS_FETCH_URL})")
    else()
        message(STATUS "使用本地 plyfs 目录覆盖：${UNIONFS_PLYFS_DIR}")
    endif()
    if(EXISTS "${UNIONFS_PLYFS_DIR}/CMakeLists.txt")
        set(PLYFS_BUILD_TESTS OFF CACHE BOOL "" FORCE)
        set(PLYFS_INSTALL OFF CACHE BOOL "" FORCE)
        set(PLYFS_OUTPUT_NAME "plyfs" CACHE STRING "" FORCE)
        add_subdirectory("${UNIONFS_PLYFS_DIR}"
            "${CMAKE_BINARY_DIR}/_deps/plyfs-local" EXCLUDE_FROM_ALL)
        if(TARGET plyfs)
            set_target_properties(plyfs PROPERTIES
                RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
            )
        endif()
    else()
        find_package(plyfs REQUIRED CONFIG
            PATHS "${UNIONFS_PLYFS_DIR}" NO_DEFAULT_PATH)
    endif()
    add_library(vfsbridge INTERFACE)
    target_link_libraries(vfsbridge INTERFACE plyfs::plyfs)
    set(_UNIONFS_EXTERNAL_PLYFS TRUE)
elseif(UNIONFS_PLYFS_FETCH_URL)
    include(FetchContent)
    message(STATUS
        "通过 FetchContent 接入 plyfs：${UNIONFS_PLYFS_FETCH_URL} (tag=${UNIONFS_PLYFS_FETCH_TAG})")
    set(PLYFS_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(PLYFS_INSTALL OFF CACHE BOOL "" FORCE)
    set(PLYFS_OUTPUT_NAME "plyfs" CACHE STRING "" FORCE)
    if(UNIONFS_PLYFS_FETCH_TAG)
        FetchContent_Declare(plyfs
            GIT_REPOSITORY "${UNIONFS_PLYFS_FETCH_URL}"
            GIT_TAG "${UNIONFS_PLYFS_FETCH_TAG}"
        )
    else()
        FetchContent_Declare(plyfs
            URL "${UNIONFS_PLYFS_FETCH_URL}"
        )
    endif()
    FetchContent_MakeAvailable(plyfs)
    if(TARGET plyfs)
        set_target_properties(plyfs PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
        )
    endif()
    add_library(vfsbridge INTERFACE)
    target_link_libraries(vfsbridge INTERFACE plyfs::plyfs)
    set(_UNIONFS_EXTERNAL_PLYFS TRUE)
else()
    add_library(vfsbridge SHARED
        src/vfsbridge/vfsbridge.cpp
        src/vfsbridge/vfsbridge_c.cpp
        src/vfsbridge/posix_backend_adapter.cpp
        src/vfsbridge/fuse_ops_adapter.cpp
        src/vfsbridge/cached_posix_fs_ops.cpp
        src/vfsbridge/frontend_pipeline.cpp
        src/vfsbridge/view_source.cpp
        src/vfsbridge/view_mutation.cpp
        src/vfsbridge/plyfs_path.cpp
        src/vfsbridge/plyfs_loader.cpp
        src/vfsbridge/plyfs_view.cpp
    )
    target_include_directories(vfsbridge PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_link_libraries(vfsbridge PUBLIC ole32)

    target_compile_definitions(vfsbridge PRIVATE VFSBRIDGE_BUILD)

    # --- FA11 C2 / 门禁 R3（层侧）：层目标只允许包含层内源文件 ---
    # vfsbridge 曾把产品侧的 src/runtime/mount_plan/format_probe.cpp 编进层 DLL
    # （并以 VFSBRIDGE_API 导出产品侧符号）。该文件已迁到产品侧静态库
    # fastfs-format-probe；此处用构建期硬约束防止产品代码再次混入可移植层。
    get_target_property(_vfsbridge_sources vfsbridge SOURCES)
    foreach(_s IN LISTS _vfsbridge_sources)
        if(NOT _s MATCHES "^src/vfsbridge/")
            message(FATAL_ERROR
                "vfsbridge（可移植层）不得包含非层源文件：${_s}")
        endif()
    endforeach()

    # --- FA11 门禁 R6a（构建期）：可移植层不得链接内容库或产品侧目标 ---
    set(_vfsbridge_forbidden_link_regexes
        "^arcfmt$"
        "^unionfs_shared(-|$)"
        "^fastfs-"
        "^archive-backend$"
        "^git-backend$"
        "^dwarfs-backend$"
        "^ntfs-backend$"
        "^squashfs-backend$"
        "^test_")
    get_target_property(_vfsbridge_link_libs vfsbridge LINK_LIBRARIES)
    if(_vfsbridge_link_libs)
        foreach(_d IN LISTS _vfsbridge_link_libs)
            foreach(_re IN LISTS _vfsbridge_forbidden_link_regexes)
                if(_d MATCHES "${_re}")
                    message(FATAL_ERROR
                        "vfsbridge（可移植层）不得链接内容库或产品侧目标：${_d}")
                endif()
            endforeach()
        endforeach()
    endif()
endif()

add_library(fastfs-plugin-manifest STATIC
    src/runtime/manifest/plugin_manifest.cpp
)
target_include_directories(fastfs-plugin-manifest PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
if(UNIONFS_PACKAGE_MODE STREQUAL "mit-only")
    target_compile_definitions(fastfs-plugin-manifest PUBLIC UNIONFS_PACKAGE_MIT_ONLY=1)
endif()

# ================================================================
# 产品侧：lower source 格式探测（FA11 C2 从可移植层迁出）
#   format_probe 是"Windows 过渡期"的宿主侧 resolver（其头文件自述
#   "FA02 再将等价能力收敛为可移植的 UTF-8/C ABI"），属产品侧而非层。
#   它此前被编进层 DLL vfsbridge，并以 VFSBRIDGE_API 导出产品侧符号；
#   现改为产品侧静态库，由 CLI / 前端 / Worker 各自链接。
# ================================================================
add_library(fastfs-format-probe STATIC
    src/runtime/mount_plan/container_probe_stage2.cpp
    src/runtime/mount_plan/format_probe.cpp
    src/runtime/mount_plan/container_inspect.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/sftp/sftp_uri.cpp"
)
target_include_directories(fastfs-format-probe PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
# format_probe 依赖层公共类型定义、声明式插件清单与纯 MIT 块容器探测；
target_link_libraries(fastfs-format-probe PUBLIC
    vfsbridge
    fastfs-plugin-manifest
    fastfs-block-container
)

# ================================================================
# 产品侧：缓存根解析（FA11 C3 / P-07）
#   平台路径约定（Windows Known Folder / 公共目录兜底）属宿主职责；
#   内容库只接收注入结果。宿主侧解析器在此成库，供插件/测试/基准共用。
# ================================================================
add_library(fastfs-cache-root STATIC
    src/runtime/cache_root.cpp
)
target_include_directories(fastfs-cache-root PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)

# PL01：统一运行时配置底座（config.toml 解析与环境变量优先级合并，纯 MIT）
add_library(plyfs-runtime-config STATIC
    src/runtime/config/plyfs_config.cpp
)
target_include_directories(plyfs-runtime-config PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
if(WIN32)
    target_link_libraries(plyfs-runtime-config PUBLIC shell32 ole32)
endif()

# 签名更新清单验签（Ed25519 + SHA-256 + install-meta/update-state + WinHTTP HTTPS 拉取，纯 MIT）
add_library(plyfs-update-core STATIC
    src/runtime/update/ed25519_verify.cpp
    src/runtime/update/update_manifest.cpp
    src/runtime/update/update_http_win.cpp
)
target_include_directories(plyfs-update-core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
if(DEFINED PLYFS_UPDATE_RELEASE_PUBKEY_HEX AND NOT PLYFS_UPDATE_RELEASE_PUBKEY_HEX STREQUAL "")
    target_compile_definitions(plyfs-update-core PRIVATE
        PLYFS_UPDATE_RELEASE_PUBKEY_HEX="${PLYFS_UPDATE_RELEASE_PUBKEY_HEX}"
    )
endif()
if(DEFINED PLYFS_UPDATE_BACKUP_PUBKEY_HEX AND NOT PLYFS_UPDATE_BACKUP_PUBKEY_HEX STREQUAL "")
    target_compile_definitions(plyfs-update-core PRIVATE
        PLYFS_UPDATE_BACKUP_PUBKEY_HEX="${PLYFS_UPDATE_BACKUP_PUBKEY_HEX}"
    )
endif()
if(WIN32)
    target_link_libraries(plyfs-update-core PUBLIC winhttp shell32 ole32)
endif()

if(NOT _UNIONFS_EXTERNAL_PLYFS)
    set_target_properties(vfsbridge PROPERTIES
        OUTPUT_NAME "plyfs"
        PREFIX ""
    )
endif()

# ================================================================
# Overlay 核心：plyfs-overlay.dll（MIT，依赖 plyfs.dll / vfsbridge）
# 不含 dwarfs_backend（GPL，独立插件）；NtfsBackend 内置注册（MIT）
# ================================================================
add_library(unionfs_shared SHARED
    src/api/unionfs.cpp
    src/unionfs/overlayfs.cpp
    src/unionfs/overlay_filters.cpp
    src/unionfs/env_backend.cpp
    src/unionfs/slab_backend.cpp
    src/unionfs/cow_cli.cpp
    src/unionfs/overlay_view_source.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/ntfs_backend.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/ntfs_backend_registry.cpp"
)
target_include_directories(unionfs_shared PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_link_libraries(unionfs_shared PRIVATE vfsbridge)

find_path(PLYFS_LZ4_INCLUDE_DIR lz4.h)
find_library(PLYFS_LZ4_LIBRARY NAMES lz4 liblz4)
if(PLYFS_LZ4_INCLUDE_DIR AND PLYFS_LZ4_LIBRARY)
    target_include_directories(unionfs_shared PRIVATE "${PLYFS_LZ4_INCLUDE_DIR}")
    target_link_libraries(unionfs_shared PRIVATE "${PLYFS_LZ4_LIBRARY}")
    target_compile_definitions(unionfs_shared PRIVATE PLYFS_HAVE_LZ4=1)
endif()

# 导出全部符号（WinFsp 插件需要链接 Overlay Engine 的 C++ 符号）
target_link_options(unionfs_shared PRIVATE -Wl,--export-all-symbols)

set_target_properties(unionfs_shared PROPERTIES
    OUTPUT_NAME "plyfs-overlay"
    PREFIX ""
)

# ================================================================
# FA15.08：只读镜像 + COW 变更差异导出与基线重打包库（纯 MIT）
# ================================================================
add_library(fastfs-overlay-diff STATIC
    src/unionfs/overlay_diff.cpp
)
target_include_directories(fastfs-overlay-diff PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(fastfs-overlay-diff PUBLIC
    unionfs_shared
    vfsbridge
    z
    bcrypt
)

# ================================================================
# FA15.09：FastFS + FastGit 统一 AI Agent / 开发者即时隔离工作区编排层（纯 MIT）
# ================================================================
add_library(fastfs-workspace STATIC
    src/runtime/workspace/agent_workspace.cpp
)
target_include_directories(fastfs-workspace PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_link_libraries(fastfs-workspace PUBLIC
    fastfs-overlay-diff
    fastfs-format-probe
    unionfs_shared
    vfsbridge
    bcrypt
)

