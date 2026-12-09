cmake_minimum_required(VERSION 3.16)
project(plyfs_fuse3_dropin_examples LANGUAGES C)

# Standalone out-of-tree CMake project demonstrating zero-modification Linux FUSE2/FUSE3
# compilation against an installed PlyFS SDK prefix via `find_package(plyfs-sdk)`.
#
# Usage:
#   cmake -S examples/fuse3-dropin -B build-dropin -DCMAKE_PREFIX_PATH=<plyfs-install-prefix>
#   cmake --build build-dropin --parallel
#   ctest --test-dir build-dropin --output-on-failure

find_package(plyfs-sdk REQUIRED CONFIG)

enable_testing()

foreach(_demo hello_fuse3 hello_fuse2 memfs_fuse3 passthrough_fuse3 hello_ll_fuse3 memfs_ll_fuse3)
    add_executable(${_demo} "${CMAKE_CURRENT_SOURCE_DIR}/${_demo}.c")
    target_link_libraries(${_demo} PRIVATE plyfs::fuse3)
    set_target_properties(${_demo} PROPERTIES
        C_STANDARD 99
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF
    )
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${_demo} PRIVATE -Wall -Wextra -Werror)
    endif()
    add_test(NAME ${_demo}_version COMMAND ${_demo} --version)
endforeach()
