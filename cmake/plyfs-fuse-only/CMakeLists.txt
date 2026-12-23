cmake_minimum_required(VERSION 3.16)
project(plyfs_fuse
    VERSION 0.5.7
    LANGUAGES C CXX
)

# FA12 独立工程：Linux FUSE3 前端、控制面、Overlay 与 FastGit 生命周期 CLI。
# 通过 find_package(plyfs) 消费可移植层，动态链接 LGPL libfuse3，
# 可选消费 find_package(arcfmt) 启用 Overlay/归档/Git；不引入 WinFsp / ProjFS / Dokan / Dwarfs。
if(WIN32)
    message(FATAL_ERROR "plyfs-fuse-only 仅支持 Linux/POSIX（FUSE3）")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(
        $<$<CONFIG:Release>:-ffunction-sections>
        $<$<CONFIG:Release>:-fdata-sections>
    )
    if(APPLE)
        add_link_options($<$<CONFIG:Release>:-Wl,-dead_strip>)
    else()
        add_link_options(
            $<$<CONFIG:Release>:-Wl,--gc-sections>
            $<$<CONFIG:Release>:-Wl,-s>
        )
    endif()
endif()

include(GNUInstallDirs)

if(EXISTS "${CMAKE_CURRENT_LIST_DIR}/src/frontends/fuse3/readonly_lower.h")
    set(UNIONFS_ROOT "${CMAKE_CURRENT_LIST_DIR}")
else()
    get_filename_component(UNIONFS_ROOT
        "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
endif()

option(PLYFS_FUSE_BUILD_TESTS "Build plyfs-fuse tests and mount verifier" ON)
option(PLYFS_FUSE_REQUIRE_ARCFMT "Require arcfmt package for overlay archive lower" OFF)
option(PLYFS_FUSE_REQUIRE_BACKENDS "Require plyfs_backends package for FA14/FA15 pure-MIT image lower" OFF)
option(PLYFS_FUSE_INSTALL "Install plyfs-fuse binaries, licenses, and service templates" ON)
option(PLYFS_FUSE_INSTALL_FASTGIT "Install plyfs-fastgit helper binary" ON)
option(PLYFS_FUSE_STATIC "Link Linux FUSE3 binaries statically (for musl static bundles)" OFF)

find_package(plyfs REQUIRED CONFIG)
find_package(Threads REQUIRED)
if(PLYFS_FUSE_STATIC)
    set(ZLIB_USE_STATIC_LIBS ON)
endif()
find_package(ZLIB REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(FUSE3 REQUIRED IMPORTED_TARGET fuse3)
pkg_check_modules(LZ4 QUIET IMPORTED_TARGET liblz4)

# Pure-MIT single-file log-structured SlabUpper backend (used by plyfs-fuse-overlay & cowgit)
add_library(plyfs_slab_backend STATIC
    "${UNIONFS_ROOT}/src/unionfs/slab_backend.cpp"
)
set_target_properties(plyfs_slab_backend PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(plyfs_slab_backend PUBLIC
    $<BUILD_INTERFACE:${UNIONFS_ROOT}/src>
)
target_compile_definitions(plyfs_slab_backend PUBLIC
    PLYFS_SLAB_STANDALONE=1
    PLYFS_HAVE_SLAB_BACKEND=1
)
target_compile_options(plyfs_slab_backend PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(plyfs_slab_backend PUBLIC Threads::Threads)
if(LZ4_FOUND AND NOT PLYFS_FUSE_STATIC)
    target_compile_definitions(plyfs_slab_backend PRIVATE PLYFS_HAVE_LZ4=1)
    target_link_libraries(plyfs_slab_backend PRIVATE PkgConfig::LZ4)
endif()
add_library(plyfs_fuse3_dep INTERFACE)
if(PLYFS_FUSE_STATIC)
    find_library(FUSE3_STATIC_LIB NAMES libfuse3.a PATHS ${FUSE3_LIBRARY_DIRS} /usr/lib /usr/local/lib)
    if(NOT FUSE3_STATIC_LIB)
        message(FATAL_ERROR "PLYFS_FUSE_STATIC=ON requires libfuse3.a (e.g. Alpine fuse3-static)")
    endif()
    target_include_directories(plyfs_fuse3_dep INTERFACE ${FUSE3_INCLUDE_DIRS})
    target_compile_options(plyfs_fuse3_dep INTERFACE ${FUSE3_CFLAGS_OTHER})
    target_link_libraries(plyfs_fuse3_dep INTERFACE "${FUSE3_STATIC_LIB}")
else()
    target_link_libraries(plyfs_fuse3_dep INTERFACE PkgConfig::FUSE3)
endif()
if(PLYFS_FUSE_REQUIRE_ARCFMT)
    find_package(arcfmt REQUIRED CONFIG)
else()
    find_package(arcfmt QUIET CONFIG)
endif()
if(PLYFS_FUSE_REQUIRE_BACKENDS)
    find_package(plyfs_backends REQUIRED CONFIG)
else()
    find_package(plyfs_backends QUIET CONFIG)
endif()

set(PLYFS_FUSE_SOURCES
    "${UNIONFS_ROOT}/src/frontends/fuse3/readonly_lower.cpp"
    "${UNIONFS_ROOT}/src/frontends/fuse3/fuse3_readonly_ops.cpp"
)

set(PLYFS_FUSE_POSIX_SOURCES
    "${UNIONFS_ROOT}/src/frontends/fuse3/fuse3_posix_bridge.cpp"
)

set(PLYFS_FUSE_CONTROL_SOURCES
    "${UNIONFS_ROOT}/src/frontends/fuse3/control/control_protocol.cpp"
    "${UNIONFS_ROOT}/src/frontends/fuse3/control/uds_auth.cpp"
    "${UNIONFS_ROOT}/src/frontends/fuse3/control/mount_state_store.cpp"
    "${UNIONFS_ROOT}/src/frontends/fuse3/control/daemon_server.cpp"
    "${UNIONFS_ROOT}/src/frontends/fuse3/control/daemon_client.cpp"
)

# 构建期硬约束：FUSE3 适配器及控制面源文件必须限定在 src/frontends/fuse3/
foreach(_s IN LISTS PLYFS_FUSE_SOURCES PLYFS_FUSE_POSIX_SOURCES PLYFS_FUSE_CONTROL_SOURCES)
    file(RELATIVE_PATH _rel "${UNIONFS_ROOT}" "${_s}")
    if(NOT _rel MATCHES "^src/frontends/fuse3/")
        message(FATAL_ERROR
            "plyfs-fuse-only 不得包含越界源文件：${_s}")
    endif()
endforeach()

add_library(plyfs_fuse_ro STATIC ${PLYFS_FUSE_SOURCES})
set_target_properties(plyfs_fuse_ro PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(plyfs_fuse_ro PUBLIC
    $<BUILD_INTERFACE:${UNIONFS_ROOT}/src/frontends/fuse3>
)
target_compile_definitions(plyfs_fuse_ro PUBLIC FUSE_USE_VERSION=31)
target_compile_options(plyfs_fuse_ro PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(plyfs_fuse_ro PUBLIC
    plyfs::plyfs
    plyfs_fuse3_dep
    Threads::Threads
)

add_library(plyfs_fuse_posix STATIC ${PLYFS_FUSE_POSIX_SOURCES})
set_target_properties(plyfs_fuse_posix PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(plyfs_fuse_posix PUBLIC
    $<BUILD_INTERFACE:${UNIONFS_ROOT}/src/frontends/fuse3>
)
target_compile_definitions(plyfs_fuse_posix PUBLIC FUSE_USE_VERSION=31)
target_compile_options(plyfs_fuse_posix PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(plyfs_fuse_posix PUBLIC
    plyfs::plyfs
    plyfs_fuse3_dep
    Threads::Threads
)

add_library(plyfs_fuse_control STATIC ${PLYFS_FUSE_CONTROL_SOURCES})
set_target_properties(plyfs_fuse_control PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(plyfs_fuse_control PUBLIC
    $<BUILD_INTERFACE:${UNIONFS_ROOT}/src/frontends/fuse3>
    $<BUILD_INTERFACE:${UNIONFS_ROOT}/src/frontends/fuse3/control>
)
target_compile_options(plyfs_fuse_control PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(plyfs_fuse_control PUBLIC Threads::Threads)

add_executable(plyfs-fuse-ro
    "${UNIONFS_ROOT}/src/frontends/fuse3/plyfs_fuse_main.cpp"
)
target_compile_options(plyfs-fuse-ro PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(plyfs-fuse-ro PRIVATE plyfs_fuse_ro)

add_executable(plyfs-daemon
    "${UNIONFS_ROOT}/src/frontends/fuse3/plyfs_daemon_main.cpp"
)
target_compile_options(plyfs-daemon PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(plyfs-daemon PRIVATE plyfs_fuse_control)

add_executable(plyfs-ctl
    "${UNIONFS_ROOT}/src/frontends/fuse3/plyfs_ctl_main.cpp"
)
target_compile_options(plyfs-ctl PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(plyfs-ctl PRIVATE plyfs_fuse_control)

set(PLYFS_FUSE_INSTALL_BINS plyfs-fuse-ro plyfs-daemon plyfs-ctl)

if(PLYFS_FUSE_BUILD_TESTS)
    enable_testing()

    add_executable(test_plyfs_fuse_lower
        "${UNIONFS_ROOT}/tests/test_plyfs_fuse_lower.cpp"
    )
    target_compile_options(test_plyfs_fuse_lower PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_link_libraries(test_plyfs_fuse_lower PRIVATE plyfs_fuse_ro)
    add_test(NAME test_plyfs_fuse_lower COMMAND test_plyfs_fuse_lower)

    add_executable(test_plyfs_daemon_control
        "${UNIONFS_ROOT}/tests/test_plyfs_daemon_control.cpp"
    )
    target_compile_options(test_plyfs_daemon_control PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_link_libraries(test_plyfs_daemon_control PRIVATE plyfs_fuse_control)
    add_test(NAME test_plyfs_daemon_control COMMAND test_plyfs_daemon_control)

    add_executable(test_fuse3_mount_matrix
        "${UNIONFS_ROOT}/tests/test_fuse3_mount_matrix.cpp"
    )
    target_compile_options(test_fuse3_mount_matrix PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_link_libraries(test_fuse3_mount_matrix PRIVATE Threads::Threads)

    add_executable(test_fuse3_control_plane
        "${UNIONFS_ROOT}/tests/test_fuse3_control_plane.cpp"
    )
    target_compile_options(test_fuse3_control_plane PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_link_libraries(test_fuse3_control_plane PRIVATE plyfs_fuse_control)
endif()

set(PLYFS_FUSE_OVERLAY_SOURCES
    "${UNIONFS_ROOT}/src/frontends/fuse3/git_lower.cpp"
    "${UNIONFS_ROOT}/src/frontends/fuse3/overlay_store.cpp"
    "${UNIONFS_ROOT}/src/frontends/fuse3/plyidx02_index.cpp"
    "${UNIONFS_ROOT}/src/frontends/fuse3/fuse3_overlay_ops.cpp"
)
if(TARGET arcfmt::arcfmt)
    list(APPEND PLYFS_FUSE_OVERLAY_SOURCES
        "${UNIONFS_ROOT}/src/frontends/fuse3/arcfmt_lower.cpp"
    )
endif()
if(TARGET plyfs_backends::plyfs_backends)
    list(APPEND PLYFS_FUSE_OVERLAY_SOURCES
        "${UNIONFS_ROOT}/src/frontends/fuse3/image_lower.cpp"
    )
endif()
set(PLYFS_FUSE_FASTGIT_SOURCES
    "${UNIONFS_ROOT}/src/frontends/fuse3/fastgit/fastgit_linux.cpp"
)
foreach(_s IN LISTS PLYFS_FUSE_OVERLAY_SOURCES PLYFS_FUSE_FASTGIT_SOURCES)
    file(RELATIVE_PATH _rel "${UNIONFS_ROOT}" "${_s}")
    if(NOT _rel MATCHES "^src/frontends/fuse3/")
        message(FATAL_ERROR
            "plyfs-fuse-only Overlay/FastGit 不得包含越界源文件：${_s}")
    endif()
endforeach()

add_library(plyfs_fuse_overlay_core STATIC ${PLYFS_FUSE_OVERLAY_SOURCES})
set_target_properties(plyfs_fuse_overlay_core PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_options(plyfs_fuse_overlay_core PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(plyfs_fuse_overlay_core PUBLIC
    plyfs_fuse_ro
    plyfs_fuse_control
    plyfs_slab_backend
    ZLIB::ZLIB
)
if(TARGET arcfmt::arcfmt)
    target_compile_definitions(plyfs_fuse_overlay_core PUBLIC PLYFS_FUSE_HAS_ARCFMT=1)
    target_link_libraries(plyfs_fuse_overlay_core PUBLIC arcfmt::arcfmt)
endif()
if(TARGET plyfs_backends::plyfs_backends)
    target_compile_definitions(plyfs_fuse_overlay_core PUBLIC PLYFS_FUSE_HAS_FA14_BACKENDS=1)
    target_link_libraries(plyfs_fuse_overlay_core PUBLIC plyfs_backends::plyfs_backends)
endif()

add_executable(plyfs-fuse-overlay
    "${UNIONFS_ROOT}/src/frontends/fuse3/plyfs_fuse_overlay_main.cpp"
)
target_compile_options(plyfs-fuse-overlay PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(plyfs-fuse-overlay PRIVATE plyfs_fuse_overlay_core)

add_library(plyfs_fuse_fastgit STATIC ${PLYFS_FUSE_FASTGIT_SOURCES})
target_include_directories(plyfs_fuse_fastgit PUBLIC
    $<BUILD_INTERFACE:${UNIONFS_ROOT}/src/frontends/fuse3>
    $<BUILD_INTERFACE:${UNIONFS_ROOT}/src/frontends/fuse3/fastgit>
)
target_compile_options(plyfs_fuse_fastgit PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(plyfs_fuse_fastgit PUBLIC
    plyfs_fuse_overlay_core
    plyfs_fuse_control
    plyfs::plyfs
    Threads::Threads
)

add_executable(plyfs-fastgit
    "${UNIONFS_ROOT}/src/frontends/fuse3/plyfs_fastgit_main.cpp"
)
target_compile_options(plyfs-fastgit PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(plyfs-fastgit PRIVATE plyfs_fuse_fastgit)

list(APPEND PLYFS_FUSE_INSTALL_BINS plyfs-fuse-overlay)
if(PLYFS_FUSE_INSTALL_FASTGIT)
    list(APPEND PLYFS_FUSE_INSTALL_BINS plyfs-fastgit)
endif()

set(PLYFS_COWGIT_SOURCES
    "${UNIONFS_ROOT}/src/cowgit/cowgit_store.cpp"
    "${UNIONFS_ROOT}/src/cowgit/cowgit_config.cpp"
    "${UNIONFS_ROOT}/src/cowgit/cowgit_profiles.cpp"
    "${UNIONFS_ROOT}/src/cowgit/cowgit_git.cpp"
    "${UNIONFS_ROOT}/src/cowgit/cowgit_diff.cpp"
    "${UNIONFS_ROOT}/src/cowgit/cowgit_mcp.cpp"
    "${UNIONFS_ROOT}/src/cowgit/cowgit_plaza.cpp"
    "${UNIONFS_ROOT}/src/cowgit/cowgit_shim.cpp"
    "${UNIONFS_ROOT}/src/cowgit/cowgit_engine_linux.cpp"
    "${UNIONFS_ROOT}/src/cowgit/cowgit_main.cpp"
)
foreach(_s IN LISTS PLYFS_COWGIT_SOURCES)
    file(RELATIVE_PATH _rel "${UNIONFS_ROOT}" "${_s}")
    if(NOT _rel MATCHES "^src/cowgit/")
        message(FATAL_ERROR
            "plyfs-fuse-only CowGit 不得包含越界源文件：${_s}")
    endif()
endforeach()

add_executable(cowgit ${PLYFS_COWGIT_SOURCES})
target_compile_definitions(cowgit PRIVATE
    COWGIT_VERSION_STRING="${PROJECT_VERSION}"
)
target_include_directories(cowgit PRIVATE
    "${UNIONFS_ROOT}/src/cowgit"
)
target_compile_options(cowgit PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(cowgit PRIVATE plyfs_slab_backend Threads::Threads)
list(APPEND PLYFS_FUSE_INSTALL_BINS cowgit)

if(PLYFS_FUSE_BUILD_TESTS)
    add_executable(test_plyfs_fuse_overlay
        "${UNIONFS_ROOT}/tests/test_plyfs_fuse_overlay.cpp"
    )
    target_compile_options(test_plyfs_fuse_overlay PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_link_libraries(test_plyfs_fuse_overlay PRIVATE plyfs_fuse_overlay_core)
    add_test(NAME test_plyfs_fuse_overlay COMMAND test_plyfs_fuse_overlay)

    add_executable(test_plyidx02_index
        "${UNIONFS_ROOT}/tests/test_plyidx02_index.cpp"
    )
    target_compile_options(test_plyidx02_index PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_link_libraries(test_plyidx02_index PRIVATE plyfs_fuse_overlay_core)

    add_executable(test_slab_fuzz
        "${UNIONFS_ROOT}/tests/test_slab_fuzz.cpp"
    )
    target_compile_options(test_slab_fuzz PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_link_libraries(test_slab_fuzz PRIVATE plyfs_slab_backend)
    add_test(NAME test_slab_fuzz COMMAND test_slab_fuzz)

    add_executable(test_fuse3_overlay_matrix
        "${UNIONFS_ROOT}/tests/test_fuse3_overlay_matrix.cpp"
    )
    target_compile_options(test_fuse3_overlay_matrix PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_link_libraries(test_fuse3_overlay_matrix PRIVATE plyfs_fuse_control ZLIB::ZLIB)

    add_executable(test_plyfs_fastgit
        "${UNIONFS_ROOT}/tests/test_plyfs_fastgit.cpp"
    )
    target_compile_options(test_plyfs_fastgit PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_link_libraries(test_plyfs_fastgit PRIVATE plyfs_fuse_fastgit)
    add_test(NAME test_plyfs_fastgit COMMAND test_plyfs_fastgit)

    add_executable(test_fuse3_fastgit_matrix
        "${UNIONFS_ROOT}/tests/test_fuse3_fastgit_matrix.cpp"
    )
    target_compile_options(test_fuse3_fastgit_matrix PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_link_libraries(test_fuse3_fastgit_matrix PRIVATE plyfs_fuse_fastgit)

    if(TARGET plyfs_backends::plyfs_backends)
        add_executable(test_plyfs_fuse_fa14_image
            "${UNIONFS_ROOT}/tests/test_plyfs_fuse_fa14_image.cpp"
        )
        target_compile_options(test_plyfs_fuse_fa14_image PRIVATE -Wall -Wextra -Wno-unused-parameter)
        target_link_libraries(test_plyfs_fuse_fa14_image PRIVATE plyfs_fuse_overlay_core ZLIB::ZLIB)
        add_test(NAME test_plyfs_fuse_fa14_image COMMAND test_plyfs_fuse_fa14_image)
    endif()

    add_executable(test_plyfs_fuse_posix_bridge
        "${UNIONFS_ROOT}/tests/test_plyfs_fuse_posix_bridge.cpp"
        "${UNIONFS_ROOT}/examples/fuse-tarfs-port/tarfs_fuse.c"
    )
    target_include_directories(test_plyfs_fuse_posix_bridge PRIVATE
        "${UNIONFS_ROOT}/examples/fuse-tarfs-port"
    )
    target_compile_definitions(test_plyfs_fuse_posix_bridge PRIVATE
        PLYFS_TEST_SOURCE_DIR="${UNIONFS_ROOT}"
    )
    target_compile_options(test_plyfs_fuse_posix_bridge PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_link_libraries(test_plyfs_fuse_posix_bridge PRIVATE plyfs_fuse_posix)
    if(TARGET plyfs_backends::plyfs_backends)
        target_compile_definitions(test_plyfs_fuse_posix_bridge PRIVATE PLYFS_FUSE_HAS_FA14_BACKENDS=1)
        target_link_libraries(test_plyfs_fuse_posix_bridge PRIVATE plyfs_backends::plyfs_backends)
    endif()
    add_test(NAME test_plyfs_fuse_posix_bridge COMMAND test_plyfs_fuse_posix_bridge)
endif()

foreach(_bin IN LISTS PLYFS_FUSE_INSTALL_BINS)
    if(PLYFS_FUSE_STATIC)
        target_link_options(${_bin} PRIVATE -static)
    else()
        set_target_properties(${_bin} PROPERTIES
            INSTALL_RPATH "\$ORIGIN/../${CMAKE_INSTALL_LIBDIR}"
            BUILD_RPATH_USE_ORIGIN ON
        )
    endif()
endforeach()

if(PLYFS_FUSE_INSTALL)
    install(TARGETS ${PLYFS_FUSE_INSTALL_BINS}
        RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
    )
    install(CODE "
        file(CREATE_LINK cowgit \"\${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_BINDIR}/git-cow\" SYMBOLIC)
    ")
    if(EXISTS "${UNIONFS_ROOT}/tools/posix/plyfs")
        install(PROGRAMS "${UNIONFS_ROOT}/tools/posix/plyfs"
            DESTINATION "${CMAKE_INSTALL_BINDIR}"
        )
    endif()
    install(FILES "${UNIONFS_ROOT}/LICENSE"
        DESTINATION "."
    )
    install(FILES "${CMAKE_CURRENT_LIST_DIR}/THIRD_PARTY_NOTICES.linux.txt"
        DESTINATION "."
        RENAME "THIRD_PARTY_NOTICES.txt"
    )
    install(FILES
        "${UNIONFS_ROOT}/LICENSE"
        DESTINATION "${CMAKE_INSTALL_DATADIR}/licenses/plyfs-fuse"
    )
    install(FILES
        "${CMAKE_CURRENT_LIST_DIR}/THIRD_PARTY_NOTICES.linux.txt"
        DESTINATION "${CMAKE_INSTALL_DATADIR}/licenses/plyfs-fuse"
        RENAME "THIRD_PARTY_NOTICES.txt"
    )
    configure_file(
        "${CMAKE_CURRENT_LIST_DIR}/plyfs-daemon.service.in"
        "${CMAKE_CURRENT_BINARY_DIR}/plyfs-daemon.service"
        @ONLY
    )
    install(FILES "${CMAKE_CURRENT_BINARY_DIR}/plyfs-daemon.service"
        DESTINATION "${CMAKE_INSTALL_LIBDIR}/systemd/user"
    )
    install(FILES "${CMAKE_CURRENT_LIST_DIR}/plyfs-daemon.openrc.example"
        DESTINATION "${CMAKE_INSTALL_DATADIR}/plyfs-fuse/init"
    )
    install(FILES
        "${UNIONFS_ROOT}/tools/plyfs-env.py"
        "${UNIONFS_ROOT}/tools/plyfs_env_store.py"
        "${UNIONFS_ROOT}/tools/plyfs_env_idx02.py"
        "${UNIONFS_ROOT}/tools/plyfs_env_dedup.py"
        "${UNIONFS_ROOT}/tools/plyfs_env_npm_proxy.py"
        "${UNIONFS_ROOT}/tools/plyfs_env_container.py"
        "${UNIONFS_ROOT}/tools/plyfs_devdrive.py"
        "${UNIONFS_ROOT}/tools/plyfs_env_cli_ext.py"
        "${UNIONFS_ROOT}/tools/mkfs-tool.py"
        DESTINATION "${CMAKE_INSTALL_DATADIR}/plyfs/tools"
    )
endif()

if(EXISTS "${UNIONFS_ROOT}/tools/posix/plyfs-env")
    install(PROGRAMS "${UNIONFS_ROOT}/tools/posix/plyfs-env"
        DESTINATION "${CMAKE_INSTALL_BINDIR}"
    )
endif()
