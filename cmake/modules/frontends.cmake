# ================================================================
# Frontend 插件（独立 DLL，许可证各自隔离）
# ================================================================

if(UNIONFS_BUILD_WINFSP)
    # WinFsp 前端插件（GPL 边界：winfsp-frontend.dll 是唯一 GPL frontend）
    add_library(winfsp-frontend SHARED
        "${PLYFS_PLUGINS_GPL_DIR}/src/frontends/winfsp/winfsp_frontend.cpp"
        "${PLYFS_PLUGINS_GPL_DIR}/src/frontends/winfsp/winfsp_adapter.cpp"
    )
    option(FASTFS_WINFSP_CREATE_DIAGNOSTICS "Profile WinFsp create callbacks in a single-mount worker" OFF)
    if(FASTFS_WINFSP_CREATE_DIAGNOSTICS)
        target_compile_definitions(winfsp-frontend PRIVATE FASTFS_WINFSP_CREATE_DIAGNOSTICS)
    endif()
    target_include_directories(winfsp-frontend PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PLYFS_PLUGINS_GPL_DIR}/src
        ${WINFSP_INCLUDE_DIR}
    )
    target_link_libraries(winfsp-frontend PRIVATE
        unionfs_shared
        vfsbridge
        fastfs-format-probe
        "${WINFSP_LIBRARY}"
    )

    set_target_properties(winfsp-frontend PROPERTIES
        OUTPUT_NAME "winfsp-frontend"
        PREFIX ""
    )
endif()

# FA06.11 §6.1：挂载点目录 identity 的捕获与比对（128-bit FileIdInfo 形状）。
# 只读 Win32 调用；不做 ACL 判定，不放宽任何权限。
add_library(fastfs-mount-directory-identity STATIC
    src/runtime/contracts/mount_directory_identity.cpp)
target_include_directories(fastfs-mount-directory-identity PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
# FILE_ID_INFO / FileIdInfo 需要 Windows 8 之后的 SDK 形状。
target_compile_definitions(fastfs-mount-directory-identity PUBLIC
    _WIN32_WINNT=0x0A00
    WINVER=0x0A00
)

# FA07.11：未接产品入口的 namespace 规划、描述符和只读 anchor 核验。
add_library(fastfs-carrier-namespace STATIC
    src/runtime/security/carrier_namespace.cpp)
target_include_directories(fastfs-carrier-namespace PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(fastfs-carrier-namespace PUBLIC advapi32 fastfs-mount-directory-identity)

# FA07.15：独立记录/决策/只读对象事实，无生产创建或 Service 接线。
add_library(fastfs-local-mount-path STATIC src/runtime/security/local_mount_path.cpp)
target_include_directories(fastfs-local-mount-path PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
add_library(fastfs-carrier-binding STATIC src/runtime/manager/manager_carrier_binding.cpp)
target_include_directories(fastfs-carrier-binding PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(fastfs-carrier-binding PUBLIC fastfs-local-mount-path advapi32)
add_library(fastfs-carrier-bootstrap STATIC src/runtime/security/carrier_bootstrap.cpp)
target_include_directories(fastfs-carrier-bootstrap PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(fastfs-carrier-bootstrap PUBLIC fastfs-carrier-namespace bcrypt)

# FA07.16：未接产品入口；复用实际固定 Service 身份证明，不引入 test token 替代。
add_library(fastfs-carrier-bootstrap-native STATIC
    src/runtime/security/carrier_bootstrap_native.cpp
    src/runtime/service/service_pipe_security.cpp)
target_link_libraries(fastfs-carrier-bootstrap-native PUBLIC fastfs-carrier-bootstrap shell32 ole32 advapi32)
# 独立测试变体，生产库无 fixture 工厂/用户策略/中断 seam。
add_library(fastfs-carrier-bootstrap-native-fixture STATIC
    src/runtime/security/carrier_bootstrap_native.cpp
    src/runtime/service/service_pipe_security.cpp)
target_compile_definitions(fastfs-carrier-bootstrap-native-fixture PUBLIC FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1)
target_link_libraries(fastfs-carrier-bootstrap-native-fixture PUBLIC fastfs-carrier-bootstrap shell32 ole32 advapi32)

add_library(fastfs-carrier-broker-codec STATIC src/runtime/service/carrier_broker_codec.cpp)
target_link_libraries(fastfs-carrier-broker-codec PUBLIC fastfs-carrier-bootstrap)
add_library(fastfs-carrier-broker-codec-fixture STATIC src/runtime/service/carrier_broker_codec.cpp)
target_compile_definitions(fastfs-carrier-broker-codec-fixture PRIVATE FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1)
target_link_libraries(fastfs-carrier-broker-codec-fixture PUBLIC fastfs-carrier-bootstrap)

add_library(fastfs-manager-carrier-broker STATIC src/runtime/manager/manager_carrier_broker.cpp)
target_link_libraries(fastfs-manager-carrier-broker PUBLIC fastfs-carrier-bootstrap-native fastfs-carrier-broker-codec)
add_library(fastfs-manager-carrier-broker-fixture STATIC src/runtime/manager/manager_carrier_broker.cpp)
target_compile_definitions(fastfs-manager-carrier-broker-fixture PRIVATE FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1)
target_link_libraries(fastfs-manager-carrier-broker-fixture PUBLIC fastfs-carrier-bootstrap-native-fixture fastfs-carrier-broker-codec-fixture)

# ProjFS 环境前检与异常残影清理（纯 MIT，无 GPL / 无静态 ProjectedFSLib 依赖）
add_library(fastfs-projfs-preflight STATIC
    src/runtime/security/projfs_preflight.cpp)
target_include_directories(fastfs-projfs-preflight PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(fastfs-projfs-preflight PUBLIC advapi32)

# ProjFS 前端插件（Windows 系统组件，无 GPL）
add_library(fastfs-readonly-mount-root STATIC
    src/runtime/security/readonly_mount_root.cpp
    src/runtime/security/mount_policy.cpp)
target_include_directories(fastfs-readonly-mount-root PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(fastfs-readonly-mount-root PUBLIC advapi32 fastfs-mount-directory-identity fastfs-local-mount-path)

# 测试变体：允许以环境变量指定策略文件并在进程内覆盖策略，产品目标不定义该 hook。
add_library(fastfs-readonly-mount-root-test STATIC
    src/runtime/security/readonly_mount_root.cpp
    src/runtime/security/mount_policy.cpp)
target_include_directories(fastfs-readonly-mount-root-test PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(fastfs-readonly-mount-root-test PUBLIC advapi32 fastfs-mount-directory-identity fastfs-local-mount-path)
target_compile_definitions(fastfs-readonly-mount-root-test PRIVATE FASTFS_TEST_POLICY_PATH_HOOK=1)
add_library(projfs-frontend SHARED
    src/frontends/projfs/projfs_frontend.cpp
    src/frontends/projfs/projfs_view_source.cpp
    src/frontends/projfs/projfs_mutation_bridge.cpp
    src/frontends/projfs/pe_imports.cpp
)
target_include_directories(projfs-frontend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(projfs-frontend PRIVATE
    fastfs-readonly-mount-root
    fastfs-projfs-preflight
    unionfs_shared
    vfsbridge
    fastfs-format-probe
    bcrypt
    "${PROJFS_LIBRARY}"
)
if(MINGW)
    # ProjFS 目录 lower 依赖 unionfs-win.dll 内置 NtfsBackend 注册器。
    # 该 DLL 没有被直接调用的符号，MinGW 的 --as-needed 会静默丢弃导入；
    # 强制保留依赖，确保 vfsbridge backend registry 在插件加载时初始化。
    # Note: ld.lld (MinGW/COFF) rejects ELF-only --no-as-needed; -u,unionfs_mount suffices.
    if(NOT CMAKE_SHARED_LINKER_FLAGS MATCHES "fuse-ld=lld")
        target_link_options(projfs-frontend PRIVATE -Wl,--no-as-needed)
    endif()
    target_link_options(projfs-frontend PRIVATE -Wl,-u,unionfs_mount)
endif()

set_target_properties(projfs-frontend PROPERTIES
    OUTPUT_NAME "projfs-frontend"
    PREFIX ""
)

if(UNIONFS_BUILD_DOKAN)
    # Dokan 前端插件（LGPL 边界：dokany-frontend.dll）
    set(_dokan_import_lib "")
    if(EXISTS "${PLYFS_PLUGINS_GPL_DIR}/poc/dokany/bin/dokan2.lib")
        set(_dokan_import_lib "${PLYFS_PLUGINS_GPL_DIR}/poc/dokany/bin/dokan2.lib")
    elseif(DEFINED ENV{DokanLibrary2} AND EXISTS "$ENV{DokanLibrary2}/lib/dokan2.lib")
        set(_dokan_import_lib "$ENV{DokanLibrary2}/lib/dokan2.lib")
    else()
        set(_dokan_dlltool "${CMAKE_DLLTOOL}")
        if(NOT _dokan_dlltool)
            find_program(_dokan_dlltool NAMES dlltool HINTS "${MSYS2_MINGW64_BIN_DIR}")
        endif()
        if(NOT _dokan_dlltool)
            message(FATAL_ERROR "缺少 dokan2.lib 且未找到 dlltool，无法为 dokany-frontend 生成导入库。")
        endif()
        set(_dokan_import_lib "${CMAKE_CURRENT_BINARY_DIR}/libdokan2.dll.a")
        add_custom_command(
            OUTPUT "${_dokan_import_lib}"
            COMMAND "${_dokan_dlltool}"
                -d "${PLYFS_PLUGINS_GPL_DIR}/poc/dokany/dokan2.def"
                -l "${_dokan_import_lib}"
                -D dokan2.dll
            DEPENDS "${PLYFS_PLUGINS_GPL_DIR}/poc/dokany/dokan2.def"
            COMMENT "从 poc/dokany/dokan2.def 生成 MinGW dokan2 导入库"
        )
        add_custom_target(dokan2_import_lib DEPENDS "${_dokan_import_lib}")
    endif()

    add_library(dokany-frontend SHARED
        "${PLYFS_PLUGINS_GPL_DIR}/src/frontends/dokany/dokany_frontend.cpp"
    )
    target_include_directories(dokany-frontend PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PLYFS_PLUGINS_GPL_DIR}/src
        ${PLYFS_PLUGINS_GPL_DIR}/poc/dokany
    )
    target_link_libraries(dokany-frontend PRIVATE
        unionfs_shared
        vfsbridge
        fastfs-format-probe
        "${_dokan_import_lib}"
    )
    if(TARGET dokan2_import_lib)
        add_dependencies(dokany-frontend dokan2_import_lib)
    endif()

    set_target_properties(dokany-frontend PROPERTIES
        OUTPUT_NAME "dokany-frontend"
        PREFIX ""
    )
endif()

if(UNIONFS_BUILD_INJECT)
# P37 注入式前端共享协议、快照索引与内容 broker
add_library(inject-core STATIC
    src/frontends/inject/inject_metrics.cpp
    src/frontends/inject/snapshot_manifest.cpp
    src/frontends/inject/protocol.cpp
    src/frontends/inject/broker_health.cpp
    src/frontends/inject/path_normalizer.cpp
    src/frontends/inject/invalidation_table.cpp
    src/frontends/inject/content_broker.cpp
    src/frontends/inject/hook_snapshot.cpp
    src/frontends/inject/helper_protocol.cpp
    src/frontends/inject/helper_protocol_v2.cpp
    src/frontends/inject/process_security_probe.cpp
    src/frontends/inject/module_identity.cpp
    src/frontends/inject/object_digest.cpp
    src/frontends/inject/persistent_content_store.cpp
    src/frontends/inject/cooperative_profile.cpp
    src/frontends/inject/object_section_broker.cpp
)
target_include_directories(inject-core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(inject-core PUBLIC bcrypt)

# P37 正式 hook 与 P36 PoC 均使用 third_party/detours 下的 Detours v4 MIT vendored 源。
# 宿主仅做远程 bootstrap，不再链接 Detours；两类目标复用同一份源文件清单。
set(DETOURS_INCLUDE_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/third_party")
set(DETOURS_SOURCE_DIR "${DETOURS_INCLUDE_ROOT}/detours")
set(INJECT_DETOURS_SOURCES
    "${DETOURS_SOURCE_DIR}/detours.cpp"
    "${DETOURS_SOURCE_DIR}/creatwth.cpp"
    "${DETOURS_SOURCE_DIR}/modules.cpp"
    "${DETOURS_SOURCE_DIR}/image.cpp"
    "${DETOURS_SOURCE_DIR}/disasm.cpp"
)
add_library(inject-frontend STATIC
    src/frontends/inject/inject_frontend.cpp
    src/frontends/inject/helper_launcher.cpp
    src/frontends/inject/session_token.cpp
    src/frontends/inject/helper_probe.cpp
    src/frontends/inject/artifact_trust.cpp
)
target_include_directories(inject-frontend PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(inject-frontend PUBLIC
    inject-core vfsbridge bcrypt shell32 ole32 advapi32 wintrust crypt32
)

# 同位宽目标进程 hook DLL：只依赖 Win32/ntdll、inject-core 与 Detours。
set(UNIONFS_INJECT_FILE_VERSION
    "${PROJECT_VERSION_MAJOR},${PROJECT_VERSION_MINOR},${PROJECT_VERSION_PATCH},0")
set(UNIONFS_INJECT_FILE_VERSION_STRING
    "${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}.${PROJECT_VERSION_PATCH}.0")
set(UNIONFS_INJECT_VERSION_RC "${CMAKE_CURRENT_BINARY_DIR}/inject-version.rc")
configure_file(cmake/inject-version.rc.in "${UNIONFS_INJECT_VERSION_RC}" @ONLY)
add_library(inject-hook SHARED
    src/frontends/inject/hook/dllmain.cpp
    src/frontends/inject/hook/hook_runtime.cpp
    src/frontends/inject/hook/read_fast_classifier.cpp
    ${INJECT_DETOURS_SOURCES}
    "${UNIONFS_INJECT_VERSION_RC}"
)
# 由工具链实际指针宽度决定发布文件名；不要根据“当前开发机是
# mingw64”猜架构。x86 工具链到位后同一段逻辑会生成 x86 名称。
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(UNIONFS_INJECT_ARCH_SUFFIX "x64")
elseif(CMAKE_SIZEOF_VOID_P EQUAL 4)
    set(UNIONFS_INJECT_ARCH_SUFFIX "x86")
else()
    message(FATAL_ERROR
        "Inject hook 仅支持 32/64 位 Windows，CMAKE_SIZEOF_VOID_P=${CMAKE_SIZEOF_VOID_P}")
endif()
target_include_directories(inject-hook PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${DETOURS_INCLUDE_ROOT}
    ${DETOURS_SOURCE_DIR}
)
target_compile_options(inject-hook PRIVATE
    -Wno-unknown-pragmas -Wno-multichar -Wno-attributes
)
target_link_libraries(inject-hook PRIVATE inject-core advapi32)
if(MINGW)
    # hook 被加载进任意目标进程，不能依赖目标 PATH 中恰好存在 MinGW 运行库。
    target_link_options(inject-hook PRIVATE -static)
endif()
set_target_properties(inject-hook PROPERTIES
    OUTPUT_NAME "inject-hook"
    PREFIX ""
)
add_custom_command(TARGET inject-hook POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "$<TARGET_FILE:inject-hook>"
            "${CMAKE_BINARY_DIR}/inject-hook-${UNIONFS_INJECT_ARCH_SUFFIX}.dll"
    COMMENT "生成架构固定的 inject-hook-${UNIONFS_INJECT_ARCH_SUFFIX}.dll")
add_dependencies(inject-frontend inject-hook)

# T53/T54：跨位宽 helper。helper 是独立的最小 Windows executable，不链接
# vfsbridge/Detours/libarchive，也不从目标进程 PATH 解析 MinGW runtime；它只
# 包含固定宽度 helper v2、bootstrap wire、PE 身份和 artifact trust 校验。
set(UNIONFS_INJECT_HELPER_VERSION_RC
    "${CMAKE_CURRENT_BINARY_DIR}/inject-helper-version.rc")
configure_file(cmake/inject-helper-version.rc.in
    "${UNIONFS_INJECT_HELPER_VERSION_RC}" @ONLY)
add_executable(unionfs-inject-helper
    src/frontends/inject/helper_main.cpp
    src/frontends/inject/helper_protocol_v2.cpp
    src/frontends/inject/protocol.cpp
    src/frontends/inject/module_identity.cpp
    src/frontends/inject/artifact_trust.cpp
    "${UNIONFS_INJECT_HELPER_VERSION_RC}"
)
target_include_directories(unionfs-inject-helper PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(unionfs-inject-helper PRIVATE
    bcrypt advapi32 wintrust crypt32
)
if(MINGW)
    # wmain 入口和静态 MinGW runtime；helper 启动时不依赖目标进程 PATH。
    target_link_options(unionfs-inject-helper PRIVATE -municode -static)
endif()
set_target_properties(unionfs-inject-helper PROPERTIES
    OUTPUT_NAME "unionfs-inject-helper"
)
add_custom_command(TARGET unionfs-inject-helper POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "$<TARGET_FILE:unionfs-inject-helper>"
            "${CMAKE_BINARY_DIR}/unionfs-inject-helper-${UNIONFS_INJECT_ARCH_SUFFIX}.exe"
    COMMENT "生成架构固定的 unionfs-inject-helper-${UNIONFS_INJECT_ARCH_SUFFIX}.exe")
add_dependencies(inject-frontend unionfs-inject-helper)
endif()

