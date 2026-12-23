cmake_minimum_required(VERSION 3.16)

# Standalone pure-MIT CowGit CMake entrypoint (macOS Universal APFS / POSIX).
# Keeps zero dependency on FUSE3 or libplyfs when building macOS native clonefile(2).

get_filename_component(PLYFS_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)

set(_COWGIT_VERSION "0.5.7")
if(EXISTS "${PLYFS_ROOT}/CMakeLists.txt")
    file(STRINGS "${PLYFS_ROOT}/CMakeLists.txt" _ver_lines
        REGEX "^[ \t]*VERSION[ \t]+[0-9]+\\.[0-9]+\\.[0-9]+")
    if(_ver_lines)
        list(GET _ver_lines 0 _v0)
        string(REGEX REPLACE "^[ \t]*VERSION[ \t]+([0-9]+\\.[0-9]+\\.[0-9]+).*" "\\1" _COWGIT_VERSION "${_v0}")
    endif()
endif()

project(cowgit VERSION ${_COWGIT_VERSION} LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(GNUInstallDirs)
find_package(Threads REQUIRED)

if(APPLE)
    set(COWGIT_ENGINE_SOURCE "${PLYFS_ROOT}/src/cowgit/cowgit_engine_macos.cpp")
elseif(UNIX)
    set(COWGIT_ENGINE_SOURCE "${PLYFS_ROOT}/src/cowgit/cowgit_engine_linux.cpp")
else()
    message(FATAL_ERROR "cmake/cowgit-only is for macOS/POSIX builds; use root CMakeLists.txt on Windows.")
endif()

set(COWGIT_SOURCES
    "${PLYFS_ROOT}/src/cowgit/cowgit_store.cpp"
    "${PLYFS_ROOT}/src/cowgit/cowgit_config.cpp"
    "${PLYFS_ROOT}/src/cowgit/cowgit_profiles.cpp"
    "${PLYFS_ROOT}/src/cowgit/cowgit_git.cpp"
    "${PLYFS_ROOT}/src/cowgit/cowgit_diff.cpp"
    "${PLYFS_ROOT}/src/cowgit/cowgit_mcp.cpp"
    "${PLYFS_ROOT}/src/cowgit/cowgit_plaza.cpp"
    "${PLYFS_ROOT}/src/cowgit/cowgit_shim.cpp"
    "${COWGIT_ENGINE_SOURCE}"
    "${PLYFS_ROOT}/src/cowgit/cowgit_main.cpp"
    "${PLYFS_ROOT}/src/unionfs/slab_backend.cpp"
)

add_executable(cowgit ${COWGIT_SOURCES})
target_include_directories(cowgit PRIVATE
    "${PLYFS_ROOT}/src/cowgit"
    "${PLYFS_ROOT}/src"
)
target_compile_definitions(cowgit PRIVATE
    COWGIT_VERSION_STRING="${PROJECT_VERSION}"
    PLYFS_VERSION_STRING="${PROJECT_VERSION}"
    PLYFS_SLAB_STANDALONE=1
    PLYFS_HAVE_SLAB_BACKEND=1
)
target_compile_options(cowgit PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(cowgit PRIVATE Threads::Threads)

set(_COWGIT_LZ4_DEFAULT ON)
if(APPLE)
    list(LENGTH CMAKE_OSX_ARCHITECTURES _cowgit_osx_arch_count)
    if(_cowgit_osx_arch_count GREATER 1)
        set(_COWGIT_LZ4_DEFAULT OFF)
    endif()
endif()
option(COWGIT_ENABLE_LZ4 "Enable optional LZ4 compression in SlabUpper" ${_COWGIT_LZ4_DEFAULT})

if(COWGIT_ENABLE_LZ4)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(LZ4 QUIET IMPORTED_TARGET liblz4)
    endif()
    if(LZ4_FOUND)
        target_compile_definitions(cowgit PRIVATE PLYFS_HAVE_LZ4=1)
        target_link_libraries(cowgit PRIVATE PkgConfig::LZ4)
    endif()
endif()

if(APPLE)
    target_link_options(cowgit PRIVATE -Wl,-dead_strip)
endif()

install(TARGETS cowgit
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)
install(FILES
    "${PLYFS_ROOT}/tools/plyfs-env.py"
    "${PLYFS_ROOT}/tools/plyfs_env_store.py"
    "${PLYFS_ROOT}/tools/plyfs_env_idx02.py"
    "${PLYFS_ROOT}/tools/plyfs_env_dedup.py"
    "${PLYFS_ROOT}/tools/plyfs_env_npm_proxy.py"
    "${PLYFS_ROOT}/tools/plyfs_env_container.py"
    "${PLYFS_ROOT}/tools/plyfs_devdrive.py"
    "${PLYFS_ROOT}/tools/plyfs_env_cli_ext.py"
    "${PLYFS_ROOT}/tools/mkfs-tool.py"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/plyfs/tools"
)
install(CODE "
    file(CREATE_LINK cowgit \"\${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_BINDIR}/git-cow\" SYMBOLIC)
")

if(EXISTS "${PLYFS_ROOT}/tools/posix/plyfs-env")
    install(PROGRAMS "${PLYFS_ROOT}/tools/posix/plyfs-env"
        DESTINATION "${CMAKE_INSTALL_BINDIR}"
    )
endif()
