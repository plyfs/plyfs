cmake_minimum_required(VERSION 3.16)
project(minimal_plyfs_plugin_example LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(plyfs REQUIRED CONFIG)

add_executable(minimal_fs_plugin minimal_fs_plugin.cpp)
target_link_libraries(minimal_fs_plugin PRIVATE plyfs::plyfs)

enable_testing()
add_test(NAME minimal_fs_plugin COMMAND minimal_fs_plugin)
