cmake_minimum_required(VERSION 3.16)

# Standalone pure-MIT plyfs-rescue CMake entrypoint (Linux / macOS / POSIX).
# Builds a zero-driver, zero-service portable rescue CLI reusing cow_cli + PLYSLAB3.

get_filename_component(PLYFS_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)

set(_RESCUE_VERSION "0.5.7")
if(EXISTS "${PLYFS_ROOT}/CMakeLists.txt")
    file(STRINGS "${PLYFS_ROOT}/CMakeLists.txt" _ver_lines
        REGEX "^[ \t]*VERSION[ \t]+[0-9]+\\.[0-9]+\\.[0-9]+")
    if(_ver_lines)
        list(GET _ver_lines 0 _v0)
        string(REGEX REPLACE "^[ \t]*VERSION[ \t]+([0-9]+\\.[0-9]+\\.[0-9]+).*" "\\1" _RESCUE_VERSION "${_v0}")
    endif()
endif()

project(plyfs-rescue VERSION ${_RESCUE_VERSION} LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(GNUInstallDirs)
find_package(Threads REQUIRED)

add_executable(plyfs-rescue
    "${PLYFS_ROOT}/src/cli/plyfs_rescue_main.cpp"
    "${PLYFS_ROOT}/src/unionfs/cow_cli.cpp"
    "${PLYFS_ROOT}/src/unionfs/slab_backend.cpp"
)
target_include_directories(plyfs-rescue PRIVATE
    "${PLYFS_ROOT}/src"
)
target_compile_definitions(plyfs-rescue PRIVATE
    PLYFS_VERSION_STRING="${PROJECT_VERSION}"
    PLYFS_RESCUE_VERSION_STRING="${PROJECT_VERSION}"
    PLYFS_SLAB_STANDALONE=1
    PLYFS_HAVE_SLAB_BACKEND=1
)
target_compile_options(plyfs-rescue PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(plyfs-rescue PRIVATE Threads::Threads)

set(_RESCUE_LZ4_DEFAULT ON)
if(APPLE)
    list(LENGTH CMAKE_OSX_ARCHITECTURES _rescue_osx_arch_count)
    if(_rescue_osx_arch_count GREATER 1)
        set(_RESCUE_LZ4_DEFAULT OFF)
    endif()
endif()
option(PLYFS_RESCUE_ENABLE_LZ4 "Enable optional LZ4 compression in PLYSLAB3" ${_RESCUE_LZ4_DEFAULT})

if(PLYFS_RESCUE_ENABLE_LZ4)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(LZ4 QUIET IMPORTED_TARGET liblz4)
    endif()
    if(LZ4_FOUND)
        target_compile_definitions(plyfs-rescue PRIVATE PLYFS_HAVE_LZ4=1)
        target_link_libraries(plyfs-rescue PRIVATE PkgConfig::LZ4)
    endif()
endif()

if(APPLE)
    target_link_options(plyfs-rescue PRIVATE -Wl,-dead_strip)
endif()

install(TARGETS plyfs-rescue
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)

option(PLYFS_RESCUE_BUILD_TESTS "Build plyfs-rescue standalone smoke test" ON)
if(PLYFS_RESCUE_BUILD_TESTS)
    enable_testing()
    add_executable(test_plyfs_rescue_cli
        "${PLYFS_ROOT}/tests/test_plyfs_rescue_cli.cpp"
        "${PLYFS_ROOT}/src/unionfs/slab_backend.cpp"
    )
    target_include_directories(test_plyfs_rescue_cli PRIVATE "${PLYFS_ROOT}/src")
    target_compile_definitions(test_plyfs_rescue_cli PRIVATE
        PLYFS_SLAB_STANDALONE=1
        PLYFS_HAVE_SLAB_BACKEND=1
    )
    target_compile_options(test_plyfs_rescue_cli PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_link_libraries(test_plyfs_rescue_cli PRIVATE Threads::Threads)
    if(PLYFS_RESCUE_ENABLE_LZ4 AND LZ4_FOUND)
        target_compile_definitions(test_plyfs_rescue_cli PRIVATE PLYFS_HAVE_LZ4=1)
        target_link_libraries(test_plyfs_rescue_cli PRIVATE PkgConfig::LZ4)
    endif()
    add_test(NAME test_plyfs_rescue_cli
        COMMAND test_plyfs_rescue_cli $<TARGET_FILE:plyfs-rescue>)
    set_tests_properties(test_plyfs_rescue_cli PROPERTIES TIMEOUT 60)
endif()
