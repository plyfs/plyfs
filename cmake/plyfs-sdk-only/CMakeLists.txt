cmake_minimum_required(VERSION 3.16)
project(plyfs_sdk
    VERSION 0.5.2
    LANGUAGES C CXX
)

# Standalone POSIX (Linux & macOS Universal) shared library for PlyFS unified C11 VFS/Mount ABI
# and cross-language bindings (Python / Rust / Go / C).
if(WIN32)
    message(FATAL_ERROR "plyfs-sdk-only is for Linux/macOS POSIX builds; Windows builds plyfs-sdk via CMakeLists.runtime.txt")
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
include(CMakePackageConfigHelpers)

if(EXISTS "${CMAKE_CURRENT_LIST_DIR}/src/sdk/plyfs_sdk.cpp")
    set(UNIONFS_ROOT "${CMAKE_CURRENT_LIST_DIR}")
else()
    get_filename_component(UNIONFS_ROOT
        "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
endif()

option(PLYFS_SDK_BUILD_TESTS "Build plyfs-sdk C11 verification tests" ON)
option(PLYFS_SDK_INSTALL "Install plyfs-sdk shared library and headers" ON)
option(PLYFS_SDK_REQUIRE_BACKENDS "Require plyfs_backends package" OFF)
if(APPLE)
    option(PLYFS_SDK_ENABLE_FUSE3 "Enable Linux FUSE3 mounting inside plyfs-sdk" OFF)
else()
    option(PLYFS_SDK_ENABLE_FUSE3 "Enable Linux FUSE3 mounting inside plyfs-sdk" ON)
endif()

find_package(plyfs REQUIRED CONFIG)
find_package(Threads REQUIRED)

if(PLYFS_SDK_REQUIRE_BACKENDS)
    find_package(plyfs_backends REQUIRED CONFIG)
else()
    find_package(plyfs_backends QUIET CONFIG)
endif()

set(PLYFS_SDK_SOURCES
    "${UNIONFS_ROOT}/src/sdk/plyfs_sdk.cpp"
    "${UNIONFS_ROOT}/src/frontends/fuse_wire/fuse_wire_posix_fs.cpp"
    "${UNIONFS_ROOT}/src/frontends/fuse_wire/fuse_lowlevel_bridge.cpp"
    "${UNIONFS_ROOT}/src/frontends/fskit/plyfs_fskit_bridge.cpp"
)

set(PLYFS_SDK_HAVE_FUSE3 FALSE)
if(PLYFS_SDK_ENABLE_FUSE3 AND NOT APPLE)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(FUSE3 QUIET IMPORTED_TARGET fuse3)
        if(TARGET PkgConfig::FUSE3)
            set(PLYFS_SDK_HAVE_FUSE3 TRUE)
            list(APPEND PLYFS_SDK_SOURCES
                "${UNIONFS_ROOT}/src/frontends/fuse3/fuse3_posix_bridge.cpp"
                "${UNIONFS_ROOT}/src/frontends/fuse3/readonly_lower.cpp"
                "${UNIONFS_ROOT}/src/frontends/fuse3/overlay_store.cpp"
            )
            if(TARGET plyfs_backends::plyfs_backends)
                list(APPEND PLYFS_SDK_SOURCES
                    "${UNIONFS_ROOT}/src/frontends/fuse3/image_lower.cpp"
                )
            endif()
        endif()
    endif()
endif()

set(PLYFS_SDK_HAVE_NFS3 FALSE)
if(APPLE)
    set(PLYFS_SDK_HAVE_NFS3 TRUE)
    list(APPEND PLYFS_SDK_SOURCES
        "${UNIONFS_ROOT}/src/frontends/nfs3/nfs3_loopback_server.cpp"
    )
endif()

add_library(plyfs-sdk SHARED ${PLYFS_SDK_SOURCES})
set_target_properties(plyfs-sdk PROPERTIES
    OUTPUT_NAME "plyfs-sdk"
    POSITION_INDEPENDENT_CODE ON
)
if(APPLE)
    set_target_properties(plyfs-sdk PROPERTIES
        INSTALL_RPATH "@loader_path"
        BUILD_WITH_INSTALL_RPATH OFF
    )
else()
    set_target_properties(plyfs-sdk PROPERTIES
        INSTALL_RPATH "\$ORIGIN"
        BUILD_WITH_INSTALL_RPATH OFF
    )
endif()

target_include_directories(plyfs-sdk
    PUBLIC
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE
        "${UNIONFS_ROOT}/src"
        "${UNIONFS_ROOT}/src/frontends/fuse3"
)
# Scope drop-in include/plyfs_fuse3 strictly to fuse_lowlevel_bridge.cpp so
# fuse3_posix_bridge.cpp always includes system <fuse3/fuse.h> on Linux.
set_source_files_properties("${UNIONFS_ROOT}/src/frontends/fuse_wire/fuse_lowlevel_bridge.cpp"
    PROPERTIES INCLUDE_DIRECTORIES "${UNIONFS_ROOT}/include/plyfs_fuse3"
)
target_compile_definitions(plyfs-sdk PRIVATE PLYFS_SDK_BUILD=1)
target_compile_options(plyfs-sdk PRIVATE -Wall -Wextra -Wno-unused-parameter)

target_link_libraries(plyfs-sdk PUBLIC
    plyfs::plyfs
    Threads::Threads
)
if(TARGET plyfs_backends::plyfs_backends)
    target_compile_definitions(plyfs-sdk PRIVATE PLYFS_SDK_HAS_BACKENDS=1)
    target_link_libraries(plyfs-sdk PRIVATE plyfs_backends::plyfs_backends)
endif()
if(PLYFS_SDK_HAVE_FUSE3)
    target_compile_definitions(plyfs-sdk PRIVATE
        FUSE_USE_VERSION=31
        PLYFS_SDK_HAS_FUSE3=1
    )
    target_link_libraries(plyfs-sdk PRIVATE PkgConfig::FUSE3)
endif()
if(PLYFS_SDK_HAVE_NFS3)
    target_compile_definitions(plyfs-sdk PRIVATE PLYFS_SDK_HAS_NFS3=1)
endif()

# Drop-in Linux FUSE2/FUSE3 interface target for external CMake consumers
add_library(plyfs-fuse3 INTERFACE)
target_include_directories(plyfs-fuse3 INTERFACE
    $<BUILD_INTERFACE:${UNIONFS_ROOT}/include/plyfs_fuse3>
    $<BUILD_INTERFACE:${UNIONFS_ROOT}/src>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/plyfs_fuse3>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
target_link_libraries(plyfs-fuse3 INTERFACE plyfs-sdk plyfs::plyfs)

if(PLYFS_SDK_INSTALL)
    install(TARGETS plyfs-sdk plyfs-fuse3
        EXPORT plyfs-sdkTargets
        LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
        RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
        ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    )
    install(EXPORT plyfs-sdkTargets
        FILE plyfs-sdkTargets.cmake
        NAMESPACE plyfs::
        DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/plyfs-sdk"
    )
    configure_package_config_file(
        "${UNIONFS_ROOT}/cmake/plyfs-sdk-only/plyfs-sdkConfig.cmake.in"
        "${CMAKE_CURRENT_BINARY_DIR}/plyfs-sdkConfig.cmake"
        INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/plyfs-sdk"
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

    file(RELATIVE_PATH PLYFS_PC_REL_PREFIX
        "${CMAKE_CURRENT_BINARY_DIR}/${CMAKE_INSTALL_LIBDIR}/pkgconfig"
        "${CMAKE_CURRENT_BINARY_DIR}"
    )
    string(REGEX REPLACE "/$" "" PLYFS_PC_REL_PREFIX "${PLYFS_PC_REL_PREFIX}")
    set(PLYFS_PC_CORE_LIBS "-lplyfs -lpthread")
    set(PLYFS_PC_EXTRA_CFLAGS "")
    configure_file(
        "${UNIONFS_ROOT}/cmake/plyfs-sdk-only/fuse3.pc.in"
        "${CMAKE_CURRENT_BINARY_DIR}/fuse3.pc"
        @ONLY
    )
    configure_file(
        "${UNIONFS_ROOT}/cmake/plyfs-sdk-only/fuse.pc.in"
        "${CMAKE_CURRENT_BINARY_DIR}/fuse.pc"
        @ONLY
    )
    install(FILES
        "${CMAKE_CURRENT_BINARY_DIR}/fuse3.pc"
        "${CMAKE_CURRENT_BINARY_DIR}/fuse.pc"
        DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig"
    )

    install(FILES
        "${UNIONFS_ROOT}/src/vfsbridge/plyfs_vfs_c.h"
        "${UNIONFS_ROOT}/src/vfsbridge/fuse_compat.h"
        "${UNIONFS_ROOT}/src/vfsbridge/plyfs_c.h"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/plyfs"
    )
    install(FILES
        "${UNIONFS_ROOT}/src/vfsbridge/plyfs_vfs_c.h"
        "${UNIONFS_ROOT}/src/vfsbridge/fuse_compat.h"
        "${UNIONFS_ROOT}/src/vfsbridge/plyfs_c.h"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/vfsbridge"
    )
    install(FILES "${UNIONFS_ROOT}/src/frontends/fskit/plyfs_fskit_bridge.h"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/plyfs"
    )
    install(DIRECTORY "${UNIONFS_ROOT}/include/plyfs_fuse3/"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/plyfs_fuse3"
    )
endif()

if(PLYFS_SDK_BUILD_TESTS)
    enable_testing()
    if(APPLE)
        set(_SDK_TEST_RPATH "@loader_path")
    else()
        set(_SDK_TEST_RPATH "\$ORIGIN")
    endif()
    add_executable(test_plyfs_sdk_c11
        "${UNIONFS_ROOT}/tests/test_plyfs_sdk_c11.c"
    )
    target_include_directories(test_plyfs_sdk_c11 PRIVATE
        "${UNIONFS_ROOT}/src"
    )
    target_link_libraries(test_plyfs_sdk_c11 PRIVATE plyfs-sdk plyfs::plyfs)
    target_compile_options(test_plyfs_sdk_c11 PRIVATE -Wall -Wextra -Werror)
    set_target_properties(test_plyfs_sdk_c11 PROPERTIES
        C_STANDARD 11
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF
        INSTALL_RPATH "${_SDK_TEST_RPATH}"
    )
    if(TARGET plyfs_backends::plyfs_backends)
        target_compile_definitions(test_plyfs_sdk_c11 PRIVATE PLYFS_SDK_TEST_HAS_BACKENDS=1)
    endif()
    add_test(NAME test_plyfs_sdk_c11
        COMMAND test_plyfs_sdk_c11 "${UNIONFS_ROOT}/assets/demo-qcow2-iso.qcow2")

    foreach(_dropin_name hello_fuse3 hello_fuse2 memfs_fuse3 passthrough_fuse3 hello_ll_fuse3 memfs_ll_fuse3)
        add_executable(${_dropin_name}
            "${UNIONFS_ROOT}/examples/fuse3-dropin/${_dropin_name}.c"
        )
        target_include_directories(${_dropin_name} PRIVATE
            "${UNIONFS_ROOT}/include/plyfs_fuse3"
            "${UNIONFS_ROOT}/src"
        )
        target_link_libraries(${_dropin_name} PRIVATE plyfs-sdk plyfs::plyfs)
        target_compile_options(${_dropin_name} PRIVATE -Wall -Wextra -Werror)
        set_target_properties(${_dropin_name} PROPERTIES
            C_STANDARD 99
            C_STANDARD_REQUIRED ON
            C_EXTENSIONS OFF
            INSTALL_RPATH "${_SDK_TEST_RPATH}"
        )
        add_test(NAME test_${_dropin_name}_version COMMAND ${_dropin_name} --version)
    endforeach()

    add_executable(tarfs_fuse3
        "${UNIONFS_ROOT}/examples/fuse3-dropin/tarfs_fuse3_main.c"
        "${UNIONFS_ROOT}/examples/fuse-tarfs-port/tarfs_fuse.c"
    )
    target_include_directories(tarfs_fuse3 PRIVATE
        "${UNIONFS_ROOT}/include/plyfs_fuse3"
        "${UNIONFS_ROOT}/src"
    )
    target_link_libraries(tarfs_fuse3 PRIVATE plyfs-sdk plyfs::plyfs)
    target_compile_options(tarfs_fuse3 PRIVATE -Wall -Wextra -Werror)
    set_target_properties(tarfs_fuse3 PROPERTIES
        C_STANDARD 99
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF
        INSTALL_RPATH "${_SDK_TEST_RPATH}"
    )
    add_test(NAME test_tarfs_fuse3_version COMMAND tarfs_fuse3 --version)

    add_executable(test_nfs3_loopback
        "${UNIONFS_ROOT}/tests/test_nfs3_loopback.cpp"
        "${UNIONFS_ROOT}/src/frontends/nfs3/nfs3_loopback_server.cpp"
    )
    target_include_directories(test_nfs3_loopback PRIVATE "${UNIONFS_ROOT}/src")
    target_link_libraries(test_nfs3_loopback PRIVATE plyfs::plyfs Threads::Threads)
    target_compile_options(test_nfs3_loopback PRIVATE -Wall -Wextra -Wno-unused-parameter)
    add_test(NAME test_nfs3_loopback COMMAND test_nfs3_loopback)

    add_executable(test_fuse_wire_engine
        "${UNIONFS_ROOT}/tests/test_fuse_wire_engine.cpp"
        "${UNIONFS_ROOT}/src/frontends/fuse_wire/fuse_wire_posix_fs.cpp"
    )
    target_include_directories(test_fuse_wire_engine PRIVATE "${UNIONFS_ROOT}/src")
    target_link_libraries(test_fuse_wire_engine PRIVATE plyfs::plyfs Threads::Threads)
    target_compile_options(test_fuse_wire_engine PRIVATE -Wall -Wextra -Wno-unused-parameter)
    add_test(NAME test_fuse_wire_engine COMMAND test_fuse_wire_engine)

    add_executable(test_fuse3_dropin_abi
        "${UNIONFS_ROOT}/tests/test_fuse3_dropin_abi.cpp"
    )
    target_link_libraries(test_fuse3_dropin_abi PRIVATE plyfs-fuse3)
    target_compile_options(test_fuse3_dropin_abi PRIVATE -Wall -Wextra -Wno-unused-parameter)
    set_target_properties(test_fuse3_dropin_abi PROPERTIES INSTALL_RPATH "${_SDK_TEST_RPATH}")
    add_test(NAME test_fuse3_dropin_abi COMMAND test_fuse3_dropin_abi)

    if(TARGET plyfs_backends::plyfs_backends)
        add_executable(test_fskit_bridge
            "${UNIONFS_ROOT}/tests/test_fskit_bridge.cpp"
        )
        target_include_directories(test_fskit_bridge PRIVATE "${UNIONFS_ROOT}/src")
        target_link_libraries(test_fskit_bridge PRIVATE plyfs-sdk plyfs::plyfs)
        target_compile_options(test_fskit_bridge PRIVATE -Wall -Wextra -Werror)
        set_target_properties(test_fskit_bridge PROPERTIES INSTALL_RPATH "${_SDK_TEST_RPATH}")
        add_test(NAME test_fskit_bridge
            COMMAND test_fskit_bridge "${UNIONFS_ROOT}/assets/demo-qcow2-iso.qcow2")
    endif()
endif()
