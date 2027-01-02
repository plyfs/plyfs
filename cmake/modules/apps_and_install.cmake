# ================================================================
# 最终产品：dwarfs-union.exe（宿主，负责加载插件）
# ================================================================
add_library(fastfs-manager-client STATIC
    src/runtime/manager/caller_mount_outbox.cpp
    src/runtime/manager/manager_client.cpp
    src/runtime/manager/manager_instance.cpp
    src/runtime/manager/manager_runtime.cpp
)
target_include_directories(fastfs-manager-client PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(fastfs-manager-client PUBLIC
    fastfs-manager-open-mount-codec
    fastfs-mount-plan
    bcrypt
    advapi32
)

set(FASTGIT_PRODUCT_SOURCES
    src/gitfs/git_cli.cpp
    src/gitfs/git_process.cpp
    src/gitfs/skip_worktree.cpp
    src/gitfs/lifecycle.cpp
    src/gitfs/cow_apply.cpp
    src/gitfs/host_exit.cpp
    src/gitfs/mount_cleanup.cpp
    src/gitfs/client_job_registry.cpp
    src/gitfs/view_mutation_plan.cpp
    src/gitfs/view_mutation_git.cpp
    src/gitfs/view_mutation_coordination.cpp
    src/gitfs/view_mutation_consumer.cpp
    src/gitfs/view_mutation_barrier.cpp
    src/gitfs/host_runtime.cpp
    src/gitfs/lifecycle_gate.cpp
    src/gitfs/deployment_init.cpp
    src/gitfs/supervisor_ipc.cpp
    src/gitfs/supervisor_runtime.cpp
    src/gitfs/supervised_lifecycle.cpp
    src/gitfs/mount.cpp
    src/gitfs/cmd.cpp
    src/gitfs/cmd_parse.cpp
    src/gitfs/checkout.cpp
    src/gitfs/clone.cpp
    src/gitfs/merge.cpp
    src/gitfs/lfs.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/git_object_store.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/git_pack.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/git_backend.cpp"
)

add_executable(dwarfs-union
    src/cli/main.cpp
    src/runtime/plugin/plugin_loader.cpp
    ${FASTGIT_PRODUCT_SOURCES}
)

# 迁移内部探针：规划 / 定点失败，不安装、不注册 CTest。
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/probe_fastgit_relocation_plan.cpp")
add_executable(probe_fastgit_relocation_plan EXCLUDE_FROM_ALL
    tests/probe_fastgit_relocation_plan.cpp
    ${FASTGIT_PRODUCT_SOURCES}
)
target_include_directories(probe_fastgit_relocation_plan PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_compile_definitions(probe_fastgit_relocation_plan PRIVATE
    FASTGIT_RELOCATION_TEST=1 _WIN32_WINNT=0x0A00 WINVER=0x0A00)
target_link_libraries(probe_fastgit_relocation_plan PRIVATE
    unionfs_shared vfsbridge ole32 advapi32 shlwapi z shell32 bcrypt)
endif()
target_include_directories(dwarfs-union PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_compile_definitions(dwarfs-union PRIVATE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
target_link_libraries(dwarfs-union PRIVATE
    fastfs-workspace
    fastfs-overlay-diff
    unionfs_shared vfsbridge
    fastfs-format-probe
    fastfs-manager-client
    fastfs-projfs-preflight
    plyfs-runtime-config
    ole32 advapi32 shlwapi z shell32 bcrypt
)
if(UNIONFS_PACKAGE_MODE STREQUAL "mit-only")
    target_compile_definitions(dwarfs-union PRIVATE UNIONFS_PACKAGE_MIT_ONLY=1)
endif()

set_target_properties(dwarfs-union PROPERTIES
    OUTPUT_NAME "dwarfs-union"
)

# ================================================================
# FA15.14：跨平台公共控制中间层 C ABI（fastfs-control-sdk，纯 MIT）
# ================================================================
set(FASTFS_CONTROL_SDK_SOURCES
    src/control_sdk/fastfs_control_sdk.cpp
)
set(FASTFS_CONTROL_SDK_LINK_LIBS
    vfsbridge
    fastfs-format-probe
    fastfs-plugin-manifest
    fastfs-manager-client
    fastfs-cache-root
    fastfs-readonly-mount-root
    bcrypt
    advapi32
    shell32
    ole32
)

add_library(fastfs-control-sdk-static STATIC
    ${FASTFS_CONTROL_SDK_SOURCES}
)
target_include_directories(fastfs-control-sdk-static PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_compile_definitions(fastfs-control-sdk-static PUBLIC
    FASTFS_CONTROL_SDK_STATIC=1
)
target_link_libraries(fastfs-control-sdk-static PUBLIC
    ${FASTFS_CONTROL_SDK_LINK_LIBS}
)

add_library(fastfs-control-sdk SHARED
    ${FASTFS_CONTROL_SDK_SOURCES}
)
target_include_directories(fastfs-control-sdk PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_compile_definitions(fastfs-control-sdk PRIVATE
    FASTFS_CONTROL_SDK_EXPORTS=1
)
target_link_libraries(fastfs-control-sdk PRIVATE
    ${FASTFS_CONTROL_SDK_LINK_LIBS}
)
if(UNIONFS_PACKAGE_MODE STREQUAL "mit-only")
    target_compile_definitions(fastfs-control-sdk-static PUBLIC UNIONFS_PACKAGE_MIT_ONLY=1)
    target_compile_definitions(fastfs-control-sdk PRIVATE UNIONFS_PACKAGE_MIT_ONLY=1)
endif()
set_target_properties(fastfs-control-sdk PROPERTIES
    OUTPUT_NAME "plyfs-control-sdk"
    PREFIX ""
)
unionfs_add_version_resource(fastfs-control-sdk VFT_DLL "plyfs-control-sdk.dll" "plyfs-control-sdk" "PlyFS Control SDK C ABI")
install(TARGETS fastfs-control-sdk
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

# v0.3.5: Cross-platform unified UTF-8 C11 VFS & Mount SDK (pure MIT core + optional plugin loader)
add_library(plyfs-sdk SHARED
    src/sdk/plyfs_sdk.cpp
    src/frontends/fuse_wire/fuse_wire_posix_fs.cpp
    src/frontends/fuse_wire/fuse_lowlevel_bridge.cpp
    src/frontends/fuse_wire/posix_win32_shim.cpp
    src/runtime/plugin/plugin_loader.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/common/posix_image_factory.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/common/deflate_checkpoint.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/iso/iso9660_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/udf/udf_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/asar/asar_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/zip/zip_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/webdav/webdav_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/rclone/rclone_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/torrent/torrent_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/erofs/erofs_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/f2fs/f2fs_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/wim/wim_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/ext2/ext2_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/exfat/exfat_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/apfs/apfs_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/btrfs/btrfs_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/xfs/xfs_fs.cpp"
)
foreach(_opt_backend_src
    "${PLYFS_BACKENDS_DIR}/src/backends/common/posix_plugin_loader.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/fat/fat_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/tar/tar_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/squashfs/squashfs_fs.cpp"
)
    if(EXISTS "${_opt_backend_src}")
        target_sources(plyfs-sdk PRIVATE "${_opt_backend_src}")
        if(WIN32)
            set_source_files_properties("${_opt_backend_src}" PROPERTIES COMPILE_DEFINITIONS "S_IFLNK=0120000")
        endif()
    endif()
endforeach()
if(EXISTS "${PLYFS_BACKENDS_DIR}/src/backends/common/posix_image_extract.cpp")
    target_sources(plyfs-sdk PRIVATE
        "${PLYFS_BACKENDS_DIR}/src/backends/common/posix_image_extract.cpp"
    )
    target_compile_definitions(plyfs-sdk PRIVATE PLYFS_SDK_HAS_EXTRACT=1)
endif()
target_include_directories(plyfs-sdk PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/include/plyfs_fuse3
)
target_include_directories(plyfs-sdk PRIVATE
    ${PLYFS_BACKENDS_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src/backends
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_compile_definitions(plyfs-sdk PRIVATE
    PLYFS_SDK_BUILD=1
    PLYFS_SDK_HAS_BACKENDS=1
    PLYFS_HAVE_ZLIB_HEADER=1
    PLYFS_HAVE_ZSTD_HEADER=1
    FASTFS_HAVE_ZSTD_HEADER=1
    FASTFS_HAVE_LZ4_HEADER=1
    FASTFS_HAVE_LZMA_HEADER=1
)
if(UNIONFS_PACKAGE_MODE STREQUAL "mit-only")
    target_compile_definitions(plyfs-sdk PRIVATE UNIONFS_PACKAGE_MIT_ONLY=1)
endif()
target_link_libraries(plyfs-sdk PUBLIC
    vfsbridge
)
target_link_libraries(plyfs-sdk PRIVATE
    unionfs_shared
    fastfs-block-container
    fastfs-format-probe
    fastfs-plugin-manifest
    z
    zstd
    lz4
    lzma
    bcrypt
    ole32
    winhttp
    ws2_32
)
set_target_properties(plyfs-sdk PROPERTIES
    OUTPUT_NAME "plyfs-sdk"
    PREFIX ""
)
unionfs_add_version_resource(plyfs-sdk VFT_DLL "plyfs-sdk.dll" "plyfs-sdk" "PlyFS Unified C11 VFS & Mount SDK")
install(TARGETS plyfs-sdk
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)
set(PLYFS_PC_CORE_LIBS "-lplyfs")
set(PLYFS_PC_EXTRA_CFLAGS " -I\${includedir}/plyfs_linux_compat")
set(PLYFS_WIN_CORE_IMPLIB "libplyfs.dll.a")
if(_UNIONFS_EXTERNAL_PLYFS)
    install(FILES $<TARGET_LINKER_FILE:plyfs::plyfs>
        DESTINATION ${CMAKE_INSTALL_LIBDIR}
    )
else()
    install(FILES $<TARGET_LINKER_FILE:vfsbridge>
        DESTINATION ${CMAKE_INSTALL_LIBDIR}
    )
endif()
install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/include/plyfs_fuse3/"
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/plyfs_fuse3"
)
install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/include/plyfs_linux_compat/"
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/plyfs_linux_compat"
)
install(FILES
    "${CMAKE_CURRENT_SOURCE_DIR}/src/vfsbridge/plyfs_vfs_c.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/vfsbridge/fuse_compat.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/vfsbridge/plyfs_c.h"
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/vfsbridge"
)
install(FILES
    "${CMAKE_CURRENT_SOURCE_DIR}/src/vfsbridge/plyfs_vfs_c.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/vfsbridge/fuse_compat.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/vfsbridge/plyfs_c.h"
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/plyfs"
)
file(RELATIVE_PATH PLYFS_PC_REL_PREFIX
    "${CMAKE_CURRENT_BINARY_DIR}/${CMAKE_INSTALL_LIBDIR}/pkgconfig"
    "${CMAKE_CURRENT_BINARY_DIR}"
)
string(REGEX REPLACE "/$" "" PLYFS_PC_REL_PREFIX "${PLYFS_PC_REL_PREFIX}")
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/plyfs-sdk-only/fuse3.pc.in"
    "${CMAKE_CURRENT_BINARY_DIR}/fuse3.pc"
    @ONLY
)
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/plyfs-sdk-only/fuse.pc.in"
    "${CMAKE_CURRENT_BINARY_DIR}/fuse.pc"
    @ONLY
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/fuse3.pc"
    "${CMAKE_CURRENT_BINARY_DIR}/fuse.pc"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig"
)
include(CMakePackageConfigHelpers)
configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/plyfs-sdk-only/plyfs-sdk-win32Config.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/plyfs-sdkConfig.cmake"
    INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/plyfs-sdk"
    PATH_VARS CMAKE_INSTALL_INCLUDEDIR CMAKE_INSTALL_LIBDIR CMAKE_INSTALL_BINDIR
)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/plyfs-sdkConfigVersion.cmake"
    VERSION "${PROJECT_VERSION}"
    COMPATIBILITY SameMajorVersion
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/plyfs-sdkConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/plyfs-sdkConfigVersion.cmake"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/plyfs-sdk"
)

# FA06：面向产品的公共 CLI。probe 不触碰 Service/Manager；mount/status/unmount
# 通过不暴露 HANDLE 的 public-client 契约进入 Manager 控制面。
add_executable(fastfsctl
    src/cli/fastfsctl_main.cpp
)
target_include_directories(fastfsctl PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_compile_definitions(fastfsctl PRIVATE
    PLYFS_VERSION_STRING="${PROJECT_VERSION}"
)
target_link_libraries(fastfsctl PRIVATE
    vfsbridge
    fastfs-format-probe
    fastfs-manager-client
    fastfs-readonly-mount-root
    fastfs-projfs-preflight
    fastfs-control-sdk-static
    plyfs-runtime-config
    plyfs-update-core
)
target_link_options(fastfsctl PRIVATE -municode)
set_target_properties(fastfsctl PROPERTIES
    OUTPUT_NAME "fastfsctl"
)

add_executable(plyfs
    src/cli/fastfsctl_main.cpp
    src/runtime/plugin/plugin_loader.cpp
    src/frontends/fuse_wire/fuse_wire_posix_fs.cpp
)
target_include_directories(plyfs PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_compile_definitions(plyfs PRIVATE
    PLYFS_CLI_BRAND=1
    PLYFS_VERSION_STRING="${PROJECT_VERSION}"
)
if(UNIONFS_PACKAGE_MODE STREQUAL "mit-only")
    target_compile_definitions(plyfs PRIVATE UNIONFS_PACKAGE_MIT_ONLY=1)
endif()
target_link_libraries(plyfs PRIVATE
    vfsbridge
    unionfs_shared
    fastfs-format-probe
    fastfs-manager-client
    fastfs-readonly-mount-root
    fastfs-projfs-preflight
    fastfs-control-sdk-static
    plyfs-runtime-config
    plyfs-update-core
    ws2_32
)
target_link_options(plyfs PRIVATE -municode)
set_target_properties(plyfs PROPERTIES
    OUTPUT_NAME "plyfs"
)

add_executable(plyfs-sshfs
    src/cli/plyfs_sshfs_main.cpp
)
target_include_directories(plyfs-sshfs PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_compile_definitions(plyfs-sshfs PRIVATE
    PLYFS_VERSION_STRING="${PROJECT_VERSION}"
)
target_link_libraries(plyfs-sshfs PRIVATE
    fastfs-format-probe
)
target_link_options(plyfs-sshfs PRIVATE -municode)
set_target_properties(plyfs-sshfs PROPERTIES
    OUTPUT_NAME "plyfs-sshfs"
)

add_library(cowgit_core STATIC
    src/cowgit/cowgit_store.cpp
    src/cowgit/cowgit_config.cpp
    src/cowgit/cowgit_profiles.cpp
    src/cowgit/cowgit_git.cpp
    src/cowgit/cowgit_diff.cpp
    src/cowgit/cowgit_mcp.cpp
    src/cowgit/cowgit_plaza.cpp
    src/cowgit/cowgit_shim.cpp
    src/cowgit/cowgit_engine_win.cpp
    src/cowgit/cowgit_index_seed_win.cpp
    src/cowgit/cowgit_fsmonitor_win.cpp
    src/cowgit/cowgit_fsmonitor_config_win.cpp
    src/runtime/plugin/plugin_loader.cpp
)
target_include_directories(cowgit_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src/cowgit
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_compile_definitions(cowgit_core PUBLIC
    COWGIT_VERSION_STRING="${PROJECT_VERSION}"
    PLYFS_VERSION_STRING="${PROJECT_VERSION}"
    PLYFS_HAVE_SLAB_BACKEND=1
)
if(UNIONFS_PACKAGE_MODE STREQUAL "mit-only")
    target_compile_definitions(cowgit_core PRIVATE UNIONFS_PACKAGE_MIT_ONLY=1)
endif()
target_link_libraries(cowgit_core PUBLIC
    vfsbridge
    unionfs_shared
    fastfs-format-probe
    fastfs-plugin-manifest
    plyfs-runtime-config
    rstrtmgr
    advapi32
    crypt32
    shell32
    shlwapi
    ole32
)

add_executable(cowgit
    src/cowgit/cowgit_main.cpp
)
target_link_libraries(cowgit PRIVATE cowgit_core)
set_target_properties(cowgit PROPERTIES
    OUTPUT_NAME "cowgit"
)

add_executable(git-cow
    src/cowgit/cowgit_main.cpp
)
target_link_libraries(git-cow PRIVATE cowgit_core)
set_target_properties(git-cow PROPERTIES
    OUTPUT_NAME "git-cow"
)

# Standalone portable MIT rescue tool (zero driver, zero service, zero unionfs_shared DLL).
add_executable(plyfs-rescue
    src/cli/plyfs_rescue_main.cpp
    src/unionfs/cow_cli.cpp
    src/unionfs/slab_backend.cpp
)
target_include_directories(plyfs-rescue PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(plyfs-rescue PRIVATE
    PLYFS_VERSION_STRING="${PROJECT_VERSION}"
    PLYFS_RESCUE_VERSION_STRING="${PROJECT_VERSION}"
    PLYFS_SLAB_STANDALONE=1
    PLYFS_HAVE_SLAB_BACKEND=1
)
target_link_options(plyfs-rescue PRIVATE -municode)
if(PLYFS_LZ4_INCLUDE_DIR AND PLYFS_LZ4_LIBRARY)
    target_include_directories(plyfs-rescue PRIVATE ${PLYFS_LZ4_INCLUDE_DIR})
    target_compile_definitions(plyfs-rescue PRIVATE PLYFS_HAVE_LZ4=1)
    target_link_libraries(plyfs-rescue PRIVATE ${PLYFS_LZ4_LIBRARY})
endif()
install(TARGETS plyfs-rescue
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

# Standalone native C++17 plyfs-env control-plane CLI (zero third-party runtime deps).
add_executable(plyfs-env
    src/env/env_main.cpp
    src/env/env_common.cpp
    src/env/env_idx02.cpp
    src/env/env_rpc.cpp
    src/env/env_profiles.cpp
    src/env/env_store.cpp
    src/env/env_park.cpp
    src/env/env_dedup.cpp
    src/env/env_container.cpp
    src/env/env_npm_proxy.cpp
    src/env/env_devdrive.cpp
    src/env/env_idx02_c.cpp
    src/env/env_fingerprint.cpp
    src/env/env_cas.cpp
    src/env/env_memo.cpp
)
target_include_directories(plyfs-env PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/env ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(plyfs-env PRIVATE ws2_32)
install(TARGETS plyfs-env
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

# Standalone native C++17 privileged broker Windows Service (pure MIT, opt-in DLL extensions).
if(NOT TARGET plyfs-broker)
add_library(plyfs-broker STATIC
    src/broker/broker_protocol.cpp
    src/broker/broker_core.cpp
    src/broker/broker_extension_policy.cpp
    src/broker/broker_pipe_win.cpp
    src/broker/broker_extension_loader_win.cpp
)
target_include_directories(plyfs-broker PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/src/broker
)
target_link_libraries(plyfs-broker PUBLIC advapi32)
target_compile_options(plyfs-broker PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()

if(NOT TARGET plyfs-svc)
add_executable(plyfs-svc
    src/broker/plyfs_svc_main.cpp
)
target_link_libraries(plyfs-svc PRIVATE plyfs-broker advapi32)
target_compile_options(plyfs-svc PRIVATE -Wall -Wextra -Wpedantic -Werror)
if(MINGW)
    target_link_options(plyfs-svc PRIVATE -static-libgcc -static-libstdc++)
    target_link_libraries(plyfs-svc PRIVATE -Wl,-Bstatic stdc++ winpthread -Wl,-Bdynamic)
endif()
endif()
install(TARGETS plyfs-svc
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

# 固定插件 allowlist 的本地 artifact manifest。它不是签名材料，发布时仍
# 必须结合 T53 的 signer/hash/version 交付链；本地 loader 至少不会接受
# 同名替换或没有构建记录的 DLL。名称显式列出，不能被 plugins/ 中的任意
# 额外 DLL 污染 manifest。
set(UNIONFS_PLUGIN_MANIFEST_TARGETS projfs-frontend smb-frontend archive-backend
    squashfs-backend git-backend fat-backend ext2-backend exfat-backend
    iso-backend erofs-backend udf-backend asar-backend f2fs-backend wim-backend
    apfs-backend)
set(UNIONFS_PLUGIN_MANIFEST_NAMES
    projfs-frontend.dll smb-frontend.dll archive-backend.dll squashfs-backend.dll
    git-backend.dll fat-backend.dll ext2-backend.dll exfat-backend.dll
    iso-backend.dll erofs-backend.dll udf-backend.dll asar-backend.dll
    f2fs-backend.dll wim-backend.dll apfs-backend.dll)
if(UNIONFS_BUILD_WINFSP)
    list(APPEND UNIONFS_PLUGIN_MANIFEST_TARGETS winfsp-frontend)
    list(APPEND UNIONFS_PLUGIN_MANIFEST_NAMES winfsp-frontend.dll)
endif()
if(UNIONFS_BUILD_DOKAN)
    list(APPEND UNIONFS_PLUGIN_MANIFEST_TARGETS dokany-frontend)
    list(APPEND UNIONFS_PLUGIN_MANIFEST_NAMES dokany-frontend.dll)
endif()
if(UNIONFS_BUILD_DWARFS)
    list(APPEND UNIONFS_PLUGIN_MANIFEST_TARGETS dwarfs-backend)
    list(APPEND UNIONFS_PLUGIN_MANIFEST_NAMES dwarfs-backend.dll)
endif()
if(UNIONFS_BUILD_NTFS3G)
    list(APPEND UNIONFS_PLUGIN_MANIFEST_TARGETS ntfs-backend)
    list(APPEND UNIONFS_PLUGIN_MANIFEST_NAMES ntfs-backend.dll)
endif()
if(UNIONFS_BUILD_FUSE2FS)
    list(APPEND UNIONFS_PLUGIN_MANIFEST_TARGETS fuse2fs-backend)
    list(APPEND UNIONFS_PLUGIN_MANIFEST_NAMES fuse2fs-backend.dll)
endif()
if(UNIONFS_BUILD_BTRFS)
    list(APPEND UNIONFS_PLUGIN_MANIFEST_TARGETS btrfs-backend)
    list(APPEND UNIONFS_PLUGIN_MANIFEST_NAMES btrfs-backend.dll)
endif()
if(UNIONFS_BUILD_XFS)
    list(APPEND UNIONFS_PLUGIN_MANIFEST_TARGETS xfs-backend)
    list(APPEND UNIONFS_PLUGIN_MANIFEST_NAMES xfs-backend.dll)
endif()
if(UNIONFS_BUILD_SFTP)
    list(APPEND UNIONFS_PLUGIN_MANIFEST_TARGETS sftp-backend)
    list(APPEND UNIONFS_PLUGIN_MANIFEST_NAMES sftp-backend.dll)
endif()
list(APPEND UNIONFS_PLUGIN_MANIFEST_TARGETS rclone-backend torrent-backend)
list(APPEND UNIONFS_PLUGIN_MANIFEST_NAMES rclone-backend.dll torrent-backend.dll)
string(REPLACE ";" "," UNIONFS_PLUGIN_MANIFEST_NAMES_ARG
    "${UNIONFS_PLUGIN_MANIFEST_NAMES}")
set(UNIONFS_PLUGIN_DIR "${CMAKE_BINARY_DIR}/plugins")
# manifest 生成位于 dwarfs-union 的 POST_BUILD；显式建立依赖，避免干净
# 构建时宿主先链接、插件尚未复制而导致 manifest 失败。
add_dependencies(dwarfs-union ${UNIONFS_PLUGIN_MANIFEST_TARGETS})

add_custom_command(TARGET dwarfs-union POST_BUILD
    COMMAND ${CMAKE_COMMAND}
        -DPLUGIN_DIR="${UNIONFS_PLUGIN_DIR}"
        -DPLUGIN_NAMES="${UNIONFS_PLUGIN_MANIFEST_NAMES_ARG}"
        -DMETADATA_FILE="${CMAKE_CURRENT_SOURCE_DIR}/cmake/plugin-metadata.json"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/write-plugin-manifest.cmake"
    COMMENT "更新 plugins artifact manifest")

# 插件安装到 exe 同目录 plugins/。
# 挂在各插件 target 的 POST_BUILD（而非 dwarfs-union）：单独重链某个插件
# DLL 时拷贝也同步，避免 plugins/ 下残留旧 DLL（曾致 e2e 加载旧版本）。
function(unionfs_install_plugin tgt)
    add_custom_command(TARGET ${tgt} POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E make_directory
                "${UNIONFS_PLUGIN_DIR}"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE:${tgt}>"
                "${UNIONFS_PLUGIN_DIR}/")
    install(TARGETS ${tgt}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}/plugins
    )
endfunction()

if(UNIONFS_BUILD_WINFSP)
    unionfs_install_plugin(winfsp-frontend)
endif()
unionfs_install_plugin(projfs-frontend)
unionfs_install_plugin(smb-frontend)
if(UNIONFS_BUILD_DOKAN)
    unionfs_install_plugin(dokany-frontend)
endif()
if(UNIONFS_BUILD_DWARFS)
    unionfs_install_plugin(dwarfs-backend)
endif()
if(UNIONFS_BUILD_NTFS3G)
    unionfs_install_plugin(ntfs-backend)
endif()
if(UNIONFS_BUILD_FUSE2FS)
    unionfs_install_plugin(fuse2fs-backend)
endif()
if(UNIONFS_BUILD_BTRFS)
    unionfs_install_plugin(btrfs-backend)
endif()
if(UNIONFS_BUILD_XFS)
    unionfs_install_plugin(xfs-backend)
endif()
if(UNIONFS_BUILD_SFTP)
    unionfs_install_plugin(sftp-backend)
endif()
unionfs_install_plugin(archive-backend)
unionfs_install_plugin(squashfs-backend)
unionfs_install_plugin(git-backend)
unionfs_install_plugin(fat-backend)
unionfs_install_plugin(ext2-backend)
unionfs_install_plugin(exfat-backend)
unionfs_install_plugin(iso-backend)
unionfs_install_plugin(erofs-backend)
unionfs_install_plugin(udf-backend)
unionfs_install_plugin(asar-backend)
unionfs_install_plugin(f2fs-backend)
unionfs_install_plugin(wim-backend)
unionfs_install_plugin(apfs-backend)
unionfs_install_plugin(rclone-backend)
unionfs_install_plugin(torrent-backend)

add_custom_target(unionfs-plugin-manifest ALL
    COMMAND ${CMAKE_COMMAND}
        -DPLUGIN_DIR="${UNIONFS_PLUGIN_DIR}"
        -DPLUGIN_NAMES="${UNIONFS_PLUGIN_MANIFEST_NAMES_ARG}"
        -DMETADATA_FILE="${CMAKE_CURRENT_SOURCE_DIR}/cmake/plugin-metadata.json"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/write-plugin-manifest.cmake"
    DEPENDS ${UNIONFS_PLUGIN_MANIFEST_TARGETS}
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/plugin-metadata.json"
    COMMENT "生成 plugins artifact manifest")

install(FILES "${UNIONFS_PLUGIN_DIR}/plugins.manifest"
    DESTINATION ${CMAKE_INSTALL_BINDIR}/plugins
)

# ================================================================
# P36 PoC：memfs 进程内内存虚拟化 demo（Detours MIT，无 GPL）
# 直装模式：memfs-demo gen/bench/ls/cat（注入模式见 launcher.cpp）
# ================================================================
if(UNIONFS_BUILD_INJECT AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/poc/memfs/demo.cpp")
set(MEMFS_DETOURS_SOURCES
    ${INJECT_DETOURS_SOURCES}
)
add_executable(memfs-demo
    poc/memfs/demo.cpp
    poc/memfs/vtree.cpp
    poc/memfs/hooks.cpp
    ${MEMFS_DETOURS_SOURCES}
)
target_include_directories(memfs-demo PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/poc/memfs
    ${DETOURS_INCLUDE_ROOT}
    ${DETOURS_SOURCE_DIR}
)
# detours.cpp 是 MSVC 导向的 vendored 代码：关掉对应警告
target_compile_options(memfs-demo PRIVATE
    -Wno-unknown-pragmas -Wno-multichar -Wno-attributes
)

# 注入模式：memfs-hook.dll（被注入）+ memfs-run.exe（launcher）
add_library(memfs-hook SHARED
    poc/memfs/memfs_dll.cpp
    poc/memfs/vtree.cpp
    poc/memfs/hooks.cpp
    ${MEMFS_DETOURS_SOURCES}
)
target_include_directories(memfs-hook PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/poc/memfs
    ${DETOURS_INCLUDE_ROOT}
    ${DETOURS_SOURCE_DIR}
)
target_compile_options(memfs-hook PRIVATE
    -Wno-unknown-pragmas -Wno-multichar -Wno-attributes
)
set_target_properties(memfs-hook PROPERTIES
    OUTPUT_NAME "memfs-hook"
    PREFIX ""
)

add_executable(memfs-run
    poc/memfs/launcher.cpp
    ${MEMFS_DETOURS_SOURCES}
)
add_dependencies(memfs-run memfs-hook)
target_include_directories(memfs-run PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/poc/memfs
    ${DETOURS_INCLUDE_ROOT}
    ${DETOURS_SOURCE_DIR}
)
target_compile_options(memfs-run PRIVATE
    -Wno-unknown-pragmas -Wno-multichar -Wno-attributes
)
# launcher 需要与 memfs-hook.dll 同目录。两者都是 Windows runtime 目标，
# CMake 会输出到同一配置目录；显式依赖确保单独构建 memfs-run 时 DLL 也是最新的。

# 注入感知微基准：纯 Win32 lstat/readdir/read（A/B 判定 hook 生效 + 性能）
add_executable(memfs-statbench poc/memfs/statbench.cpp)
target_compile_options(memfs-statbench PRIVATE -Wno-unknown-pragmas)

# lstat 路径探针：_wstat64（msvcrt）/ NtQueryFullAttributesFile（ntdll）
add_executable(memfs-statbench-probe poc/memfs/statbench_probe.cpp)
endif()

