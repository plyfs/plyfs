cmake_minimum_required(VERSION 3.16)

option(PLYFS_BUILD_RUNTIME
    "Delegate to CMakeLists.runtime.txt for full PlyFS runtime + sibling-repo builds"
    OFF)
if(PLYFS_BUILD_RUNTIME AND EXISTS "${CMAKE_CURRENT_LIST_DIR}/CMakeLists.runtime.txt")
    include("${CMAKE_CURRENT_LIST_DIR}/CMakeLists.runtime.txt")
    return()
endif()

project(plyfs
    VERSION 0.3.5
    LANGUAGES C CXX
)

# FA11 路线 C 独立工程：只构建与导出跨平台层 plyfs（规范头、窄 C ABI、Loader、路径/错误/视图模型），
# 不依赖仓库根 CMakeLists，不引入 WinFsp / ProjFS / Dokan / Dwarfs / arcfmt / 产品侧代码。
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

if(EXISTS "${CMAKE_CURRENT_LIST_DIR}/src/vfsbridge/plyfs_c.h")
    set(UNIONFS_ROOT "${CMAKE_CURRENT_LIST_DIR}")
else()
    get_filename_component(UNIONFS_ROOT
        "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
endif()

option(PLYFS_BUILD_SHARED "Build plyfs as a shared library" ON)
option(PLYFS_BUILD_TESTS "Build plyfs standalone contract tests" ON)
option(PLYFS_INSTALL "Install plyfs artifacts and CMake config" ON)
set(PLYFS_OUTPUT_NAME "plyfs" CACHE STRING "Output base name of plyfs library")

set(PLYFS_SOURCES
    "${UNIONFS_ROOT}/src/vfsbridge/vfsbridge.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/vfsbridge_c.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/posix_backend_adapter.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/cached_posix_fs_ops.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/fuse_ops_adapter.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/frontend_pipeline.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/view_source.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/view_mutation.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/plyfs_path.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/plyfs_loader.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/plyfs_view.cpp"
)

# 构建期硬约束：独立层工程只允许包含 src/vfsbridge/ 源文件
foreach(_s IN LISTS PLYFS_SOURCES)
    file(RELATIVE_PATH _rel "${UNIONFS_ROOT}" "${_s}")
    if(NOT _rel MATCHES "^src/vfsbridge/")
        message(FATAL_ERROR
            "plyfs 独立工程不得包含非层源文件：${_s}")
    endif()
endforeach()

if(PLYFS_BUILD_SHARED)
    add_library(plyfs SHARED ${PLYFS_SOURCES})
    target_compile_definitions(plyfs PRIVATE VFSBRIDGE_BUILD PLYFS_BUILD)
    set_target_properties(plyfs PROPERTIES OUTPUT_NAME "${PLYFS_OUTPUT_NAME}")
    if(WIN32)
        set_target_properties(plyfs PROPERTIES PREFIX "")
    endif()
else()
    add_library(plyfs STATIC ${PLYFS_SOURCES})
    set_target_properties(plyfs PROPERTIES OUTPUT_NAME "${PLYFS_OUTPUT_NAME}")
    target_compile_definitions(plyfs PUBLIC VFSBRIDGE_API= PLYFS_API=)
endif()
add_library(plyfs::plyfs ALIAS plyfs)

include(GNUInstallDirs)
file(GLOB PLYFS_PORT_HEADERS "${UNIONFS_ROOT}/src/vfsbridge/plyfs_*.h")
list(APPEND PLYFS_PORT_HEADERS "${UNIONFS_ROOT}/src/vfsbridge/fuse_compat.h")
set(PLYFS_GENERATED_INCLUDE_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated-include")
foreach(_hdr IN LISTS PLYFS_PORT_HEADERS)
    get_filename_component(_hdr_name "${_hdr}" NAME)
    configure_file("${_hdr}" "${PLYFS_GENERATED_INCLUDE_DIR}/plyfs/${_hdr_name}" COPYONLY)
endforeach()

target_include_directories(plyfs PUBLIC
    $<BUILD_INTERFACE:${UNIONFS_ROOT}/src>
    $<BUILD_INTERFACE:${UNIONFS_ROOT}/src/vfsbridge>
    $<BUILD_INTERFACE:${PLYFS_GENERATED_INCLUDE_DIR}>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/plyfs>
)

if(WIN32)
    target_link_libraries(plyfs PRIVATE ole32)
else()
    find_package(Threads REQUIRED)
    target_link_libraries(plyfs PUBLIC Threads::Threads)
endif()

if(PLYFS_INSTALL)
    include(CMakePackageConfigHelpers)
    file(GLOB PLYFS_VFSBRIDGE_HEADERS CONFIGURE_DEPENDS
        "${UNIONFS_ROOT}/src/vfsbridge/*.h")
    install(FILES ${PLYFS_VFSBRIDGE_HEADERS}
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/vfsbridge")
    install(FILES ${PLYFS_PORT_HEADERS}
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/plyfs")

    install(TARGETS plyfs
        EXPORT plyfsTargets
        RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
        LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
        ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    )
    install(EXPORT plyfsTargets
        FILE plyfsTargets.cmake
        NAMESPACE plyfs::
        DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/plyfs"
    )
    configure_package_config_file(
        "${CMAKE_CURRENT_LIST_DIR}/plyfsConfig.cmake.in"
        "${CMAKE_CURRENT_BINARY_DIR}/plyfsConfig.cmake"
        INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/plyfs"
    )
    write_basic_package_version_file(
        "${CMAKE_CURRENT_BINARY_DIR}/plyfsConfigVersion.cmake"
        VERSION "${PROJECT_VERSION}"
        COMPATIBILITY SameMajorVersion
    )
    install(FILES
        "${CMAKE_CURRENT_BINARY_DIR}/plyfsConfig.cmake"
        "${CMAKE_CURRENT_BINARY_DIR}/plyfsConfigVersion.cmake"
        DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/plyfs"
    )
endif()

if(PLYFS_BUILD_TESTS)
    enable_testing()

    add_executable(test_plyfs
        "${UNIONFS_ROOT}/tests/test_plyfs.cpp"
    )
    target_link_libraries(test_plyfs PRIVATE plyfs::plyfs)
    add_test(NAME test_plyfs COMMAND test_plyfs)

    add_executable(test_fuse_ops_adapter
        "${UNIONFS_ROOT}/tests/test_fuse_ops_adapter.cpp"
        "${UNIONFS_ROOT}/examples/fuse-tarfs-port/tarfs_fuse.c"
    )
    target_include_directories(test_fuse_ops_adapter PRIVATE
        "${UNIONFS_ROOT}/examples/fuse-tarfs-port"
    )
    target_link_libraries(test_fuse_ops_adapter PRIVATE plyfs::plyfs)
    add_test(NAME test_fuse_ops_adapter COMMAND test_fuse_ops_adapter)

    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/plyfs_c11_check.c"
        "#include \"plyfs_c.h\"\n"
        "#include \"plyfs_vfs_c.h\"\n"
        "#include <stdio.h>\n"
        "int main(void) {\n"
        "    uint32_t ver = plyfs_abi_version();\n"
        "    uint64_t caps = plyfs_layer_capabilities();\n"
        "    plyfs_vfs_open_opts_t vopts;\n"
        "    plyfs_mount_opts_t mopts;\n"
        "    plyfs_fuse_mount_opts_t fopts;\n"
        "    plyfs_vfs_open_opts_init(&vopts);\n"
        "    plyfs_mount_opts_init(&mopts);\n"
        "    plyfs_fuse_mount_opts_init(&fopts);\n"
        "    (void)caps;\n"
        "    printf(\"plyfs c11 abi=0x%08x\\n\", (unsigned)ver);\n"
        "    return (ver == PLYFS_ABI_VERSION_CURRENT && vopts.version == PLYFS_VFS_ABI_VERSION) ? 0 : 1;\n"
        "}\n"
    )
    add_executable(test_plyfs_c11
        "${CMAKE_CURRENT_BINARY_DIR}/plyfs_c11_check.c"
    )
    target_link_libraries(test_plyfs_c11 PRIVATE plyfs::plyfs)
    if(MSVC)
        target_compile_options(test_plyfs_c11 PRIVATE /TC /W4 /WX)
    else()
        target_compile_options(test_plyfs_c11 PRIVATE -Wall -Wextra -Werror)
    endif()
    set_target_properties(test_plyfs_c11 PROPERTIES
        C_STANDARD 11
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF
    )
    add_test(NAME test_plyfs_c11 COMMAND test_plyfs_c11)
endif()
