cmake_minimum_required(VERSION 3.16)
project(plyfs-env LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)

option(PLYFS_ENV_STATIC "Link plyfs-env statically (for musl/portable releases)" OFF)
option(PLYFS_ENV_BUILD_TESTS "Build native C++ unit tests for plyfs-env" ON)

set(PLYFS_ROOT "${CMAKE_CURRENT_LIST_DIR}/../..")

add_library(plyfs_env_core STATIC
    "${PLYFS_ROOT}/src/env/env_common.cpp"
    "${PLYFS_ROOT}/src/env/env_idx02.cpp"
    "${PLYFS_ROOT}/src/env/env_rpc.cpp"
    "${PLYFS_ROOT}/src/env/env_profiles.cpp"
    "${PLYFS_ROOT}/src/env/env_store.cpp"
    "${PLYFS_ROOT}/src/env/env_park.cpp"
    "${PLYFS_ROOT}/src/env/env_dedup.cpp"
    "${PLYFS_ROOT}/src/env/env_container.cpp"
    "${PLYFS_ROOT}/src/env/env_npm_proxy.cpp"
    "${PLYFS_ROOT}/src/env/env_devdrive.cpp"
    "${PLYFS_ROOT}/src/env/env_idx02_c.cpp"
    "${PLYFS_ROOT}/src/env/env_fingerprint.cpp"
    "${PLYFS_ROOT}/src/env/env_cas.cpp"
    "${PLYFS_ROOT}/src/env/env_memo.cpp"
)
target_include_directories(plyfs_env_core PUBLIC "${PLYFS_ROOT}/src/env" "${PLYFS_ROOT}/include")
target_link_libraries(plyfs_env_core PUBLIC Threads::Threads)
if(WIN32)
    target_link_libraries(plyfs_env_core PUBLIC ws2_32)
endif()
if(NOT MSVC)
    target_compile_options(plyfs_env_core PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()

add_executable(plyfs-env "${PLYFS_ROOT}/src/env/env_main.cpp")
target_link_libraries(plyfs-env PRIVATE plyfs_env_core)
if(NOT MSVC)
    target_compile_options(plyfs-env PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()
if(PLYFS_ENV_STATIC AND NOT MSVC AND NOT APPLE)
    target_link_options(plyfs-env PRIVATE -static)
endif()

include(GNUInstallDirs)
install(TARGETS plyfs-env RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")

if(PLYFS_ENV_BUILD_TESTS)
    enable_testing()
    add_executable(test_plyfs_env_native "${PLYFS_ROOT}/tests/test_plyfs_env_native.cpp")
    target_link_libraries(test_plyfs_env_native PRIVATE plyfs_env_core)
    if(NOT MSVC)
        target_compile_options(test_plyfs_env_native PRIVATE -Wall -Wextra -Wno-unused-parameter)
    endif()
    add_test(NAME test_plyfs_env_native COMMAND test_plyfs_env_native)
endif()
