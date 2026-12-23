# ================================================================
# 测试
# ================================================================

if(UNIONFS_ENABLE_ARCFMT)
# 单元测试：Overlay 核心（静态链接，不依赖 WinFsp/ProjFS/dwarfs）
add_executable(test_overlay
    tests/test_overlay.cpp
    src/unionfs/overlayfs.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/ntfs_backend.cpp"
    src/backends/archive_backend.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/squashfs_backend.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/git_object_store.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/git_pack.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/git_backend.cpp"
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
    ${ARCHIVE_RANDOM_SOURCES}
    ${SQUASHFS_SOURCES}
)
target_include_directories(test_overlay PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${PLYFS_BACKENDS_DIR}/poc/libsquash
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_overlay PRIVATE vfsbridge fastfs-format-probe fastfs-cache-root ole32 advapi32 shlwapi z lzma lz4 bcrypt zstd_decompress ppmd7 lizard shell32)

# 测试固件目录：编译期注入 tests/fixtures/archive-random（不再依赖 C:\tmp）
# 用正斜杠（Win32 API 接受），避免反斜杠在字符串字面量里的转义问题。
target_compile_definitions(test_overlay PRIVATE
    _WIN32_WINNT=0x0A00
    WINVER=0x0A00
    UNIONFS_TEST_FIXTURES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/archive-random"
    UNIONFS_TEST_DWARFS_FIXTURE="${PLYFS_PLUGINS_GPL_DIR}/tests/fixtures/nested.dwarfs"
    UNIONFS_XZ_TEST_HOOK=1
    UNIONFS_GZIP_TEST_HOOK=1
    UNIONFS_ZIP_TEST_HOOK=1
)
endif()

# 运行时 LoadLibrary 的第三方 DLL：POST_BUILD 拷到 exe 目录，使 test_overlay /
# bench_archive 免 PATH 前缀直接可运行 —— 根治 libarchive-13.dll 等 LoadLibrary
# 失败导致 ArchiveBackend 静默不加载（历史多次复发，见 AGENTS.md「关键操作记忆」）。
# M1.1：基础 permissive 压缩库（bz2/lzma/zstd/zlib/lz4）为通用压缩后端共享依赖；
# libarchive-13.dll 与 LGPL libiconv-2.dll 及其传递闭包仅在 UNIONFS_ENABLE_ARCFMT=ON 时打包。
set(RUNTIME_LOAD_DLLS
    libbz2-1.dll liblzma-5.dll libzstd.dll zlib1.dll liblz4.dll
)
# 新版 MSYS2 mingw-w64-x86_64-zlib 同时提供 libz-1.dll 且 -lz 导入库指向它；
# 若工具链存在 libz-1.dll，必须一并纳入运行时闭包，避免 archive/btrfs/squashfs 插件加载失败。
if(EXISTS "${MSYS2_MINGW64_BIN_DIR}/libz-1.dll")
    list(APPEND RUNTIME_LOAD_DLLS libz-1.dll)
endif()
if(UNIONFS_ENABLE_ARCFMT)
    list(APPEND RUNTIME_LOAD_DLLS
        libarchive-13.dll libb2-1.dll libexpat-1.dll libiconv-2.dll
        libbrotlidec.dll libbrotlicommon.dll
    )
endif()
if(UNIONFS_BUILD_SFTP)
    list(APPEND RUNTIME_LOAD_DLLS libssh2-1.dll)
    # MSYS2 OpenSSL 3.x ships libcrypto-3-x64.dll while OpenSSL 4.x ships libcrypto-4-x64.dll.
    if(EXISTS "${MSYS2_MINGW64_BIN_DIR}/libcrypto-4-x64.dll")
        set(UNIONFS_OPENSSL_CRYPTO_DLL "libcrypto-4-x64.dll")
    else()
        set(UNIONFS_OPENSSL_CRYPTO_DLL "libcrypto-3-x64.dll")
    endif()
    list(APPEND RUNTIME_LOAD_DLLS "${UNIONFS_OPENSSL_CRYPTO_DLL}")
endif()

# 配置阶段验证 MinGW 头文件、import library 与运行时 DLL 闭包。这样 DLL
# copy_if_different 不会把缺依赖伪装成“可运行”产物；错误同时给出变量、
# 精确路径和 MSYS2 包提示。
function(unionfs_require_dependency_file path variable hint)
    if(NOT EXISTS "${path}")
        message(FATAL_ERROR
            "缺少构建依赖文件。\n"
            "变量: ${variable}\n"
            "期望路径: ${path}\n"
            "安装提示: ${hint}")
    endif()
endfunction()

if(NOT EXISTS "${MSYS2_MINGW64_INCLUDE_DIR}")
    message(FATAL_ERROR
        "MSYS2 MinGW64 include 目录不存在。\n"
        "变量: MSYS2_MINGW64_INCLUDE_DIR\n"
        "期望路径: ${MSYS2_MINGW64_INCLUDE_DIR}\n"
        "安装提示: 使用 MSYS2 MinGW64 编译器，或显式设置该 cache 变量。")
endif()
foreach(_header IN ITEMS lzma.h bzlib.h zlib.h zstd.h)
    unionfs_require_dependency_file(
        "${MSYS2_MINGW64_INCLUDE_DIR}/${_header}"
        MSYS2_MINGW64_INCLUDE_DIR
        "安装 mingw-w64-x86_64-xz、mingw-w64-x86_64-bzip2、mingw-w64-x86_64-zlib。")
endforeach()

set(UNIONFS_MINGW_LIB_DIR "${MSYS2_MINGW64_BIN_DIR}/../lib")
foreach(_import_library IN ITEMS
    libbz2.dll.a liblzma.dll.a liblz4.dll.a libzstd.dll.a libz.dll.a
)
    unionfs_require_dependency_file(
        "${UNIONFS_MINGW_LIB_DIR}/${_import_library}"
        MSYS2_MINGW64_BIN_DIR
        "安装对应的 MSYS2 MinGW64 开发包（bzip2/xz/lz4/zstd/zlib）。")
endforeach()
if(NOT EXISTS "${MSYS2_MINGW64_BIN_DIR}")
    message(FATAL_ERROR
        "MSYS2 MinGW64 bin 目录不存在。\n"
        "变量: MSYS2_MINGW64_BIN_DIR\n"
        "期望路径: ${MSYS2_MINGW64_BIN_DIR}\n"
        "安装提示: 使用 MSYS2 MinGW64 编译器，或显式设置该 cache 变量。")
endif()
foreach(_runtime_dll IN LISTS RUNTIME_LOAD_DLLS)
    unionfs_require_dependency_file(
        "${MSYS2_MINGW64_BIN_DIR}/${_runtime_dll}"
        MSYS2_MINGW64_BIN_DIR
        "安装并更新 mingw-w64-x86_64-libarchive 及其压缩格式依赖。")
endforeach()

function(unionfs_copy_runtime_dlls tgt)
    foreach(dll IN LISTS RUNTIME_LOAD_DLLS)
        add_custom_command(TARGET ${tgt} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    "${MSYS2_MINGW64_BIN_DIR}/${dll}"
                    "$<TARGET_FILE_DIR:${tgt}>/"
        )
    endforeach()
endfunction()

# 安装包必须携带进程和插件实际需要的非系统 MinGW/libarchive DLL；否则
# build/ 下可运行不代表 cmake --install 后的独立目录可运行。
set(UNIONFS_PACKAGE_RUNTIME_DLLS
    libgcc_s_seh-1.dll libstdc++-6.dll libwinpthread-1.dll
)
list(APPEND UNIONFS_PACKAGE_RUNTIME_DLLS ${RUNTIME_LOAD_DLLS})
foreach(_package_runtime_dll IN LISTS UNIONFS_PACKAGE_RUNTIME_DLLS)
    install(FILES "${MSYS2_MINGW64_BIN_DIR}/${_package_runtime_dll}"
        DESTINATION ${CMAKE_INSTALL_BINDIR}
    )
endforeach()

# SHARE-36 keeps the Dwarfs section reader opt-in: the repository does not
# build/vendor this GPL-dependent external DLL. When explicitly supplied,
# install it beside fastfs-mount.exe and derive/copy its recursive PE runtime
# dependency closure at install time. The default package remains unchanged.
set(UNIONFS_PACKAGE_DWARFS_READER_FILES "")
if(NOT UNIONFS_DWARFS_SECTION_READER_DLL STREQUAL "")
    if(NOT UNIONFS_PACKAGE_MODE STREQUAL "full" OR NOT UNIONFS_BUILD_DWARFS)
        message(FATAL_ERROR
            "UNIONFS_DWARFS_SECTION_READER_DLL requires a full package with UNIONFS_BUILD_DWARFS=ON")
    endif()
    if(NOT IS_ABSOLUTE "${UNIONFS_DWARFS_SECTION_READER_DLL}" OR
       NOT EXISTS "${UNIONFS_DWARFS_SECTION_READER_DLL}" OR
       IS_DIRECTORY "${UNIONFS_DWARFS_SECTION_READER_DLL}")
        message(FATAL_ERROR
            "UNIONFS_DWARFS_SECTION_READER_DLL must name an existing absolute DLL file: ${UNIONFS_DWARFS_SECTION_READER_DLL}")
    endif()
    get_filename_component(_fastfs_dwarfs_reader_name
        "${UNIONFS_DWARFS_SECTION_READER_DLL}" NAME)
    if(NOT _fastfs_dwarfs_reader_name STREQUAL "dwarfs.dll")
        message(FATAL_ERROR
            "The section reader must be named dwarfs.dll because DwarfsBackend loads that fixed name; got ${_fastfs_dwarfs_reader_name}")
    endif()
    if(NOT CMAKE_OBJDUMP OR NOT EXISTS "${CMAKE_OBJDUMP}")
        message(FATAL_ERROR
            "CMAKE_OBJDUMP is required to verify the optional dwarfs.dll PE architecture and section export")
    endif()

    get_filename_component(_fastfs_dwarfs_reader_dir
        "${UNIONFS_DWARFS_SECTION_READER_DLL}" DIRECTORY)
    set(UNIONFS_DWARFS_READER_RUNTIME_SEARCH_DIRS
        "${_fastfs_dwarfs_reader_dir};${MSYS2_MINGW64_BIN_DIR}")
    if(NOT UNIONFS_DWARFS_SECTION_READER_RUNTIME_DIRS STREQUAL "")
        list(APPEND UNIONFS_DWARFS_READER_RUNTIME_SEARCH_DIRS
            ${UNIONFS_DWARFS_SECTION_READER_RUNTIME_DIRS})
    endif()
    list(REMOVE_DUPLICATES UNIONFS_DWARFS_READER_RUNTIME_SEARCH_DIRS)
    foreach(_fastfs_runtime_dir IN LISTS UNIONFS_DWARFS_READER_RUNTIME_SEARCH_DIRS)
        if(NOT IS_DIRECTORY "${_fastfs_runtime_dir}")
            message(FATAL_ERROR
                "Dwarfs reader runtime search directory does not exist: ${_fastfs_runtime_dir}")
        endif()
    endforeach()

    set(UNIONFS_PACKAGE_DWARFS_READER_FILES dwarfs.dll)
    install(FILES "${UNIONFS_DWARFS_SECTION_READER_DLL}"
        DESTINATION ${CMAKE_INSTALL_BINDIR}
    )
    set(_fastfs_dwarfs_reader_install_script
        "${CMAKE_CURRENT_BINARY_DIR}/install-fastfs-dwarfs-reader-runtime.cmake")
    configure_file(
        "${PLYFS_PLUGINS_GPL_DIR}/cmake/install-fastfs-dwarfs-reader-runtime.cmake.in"
        "${_fastfs_dwarfs_reader_install_script}"
        @ONLY
    )
    install(SCRIPT "${_fastfs_dwarfs_reader_install_script}")
endif()
if(UNIONFS_ENABLE_ARCFMT)
    unionfs_copy_runtime_dlls(test_overlay)

    # ArchiveBackend 随机读性能基准（手工运行，非测试；对比 XZ/BZ2 vs DwarFS/NTFS）
    add_executable(bench_archive
        tests/bench_archive.cpp
        "${PLYFS_BACKENDS_DIR}/src/backends/ntfs_backend.cpp"
        src/backends/archive_backend.cpp
        "${PLYFS_PLUGINS_GPL_DIR}/src/backends/dwarfs_backend.cpp"
        ${ARCHIVE_RANDOM_SOURCES}
    )
    target_include_directories(bench_archive PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src
        ${PLYFS_PLUGINS_GPL_DIR}/src
        ${MSYS2_MINGW64_INCLUDE_DIR}
    )
    target_link_libraries(bench_archive PRIVATE fastfs-cache-root ole32 advapi32 shlwapi psapi bcrypt zstd_decompress ppmd7 lizard shell32 z)
    unionfs_copy_runtime_dlls(bench_archive)
endif()

# FA10-OBS-01：只读、无挂载的跨进程 DwarFS 观测；手工运行，不注册 CTest。
# DwarfsBackend 与动态 dwarfs.dll 属于 GPL-dependent 可选闭包，mit-only 不构建。
if(UNIONFS_BUILD_DWARFS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/bench_fastfs_shared_base.cpp")
    add_executable(bench_fastfs_shared_base
        tests/bench_fastfs_shared_base.cpp
        "${PLYFS_PLUGINS_GPL_DIR}/src/backends/dwarfs_backend.cpp"
    )
    target_include_directories(bench_fastfs_shared_base PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PLYFS_PLUGINS_GPL_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src
    )
    target_link_libraries(bench_fastfs_shared_base PRIVATE psapi bcrypt)
    target_link_options(bench_fastfs_shared_base PRIVATE -municode)
endif()

if(UNIONFS_ENABLE_ARCFMT)
    # AR20：真实经过 ArchiveBackend/.aidx 的随机读状态机（机器可读 JSONL）。
    # 该 target 只建立测量状态，不清理缓存、不尝试伪造 OS-cold。
    execute_process(
        COMMAND git -C "${CMAKE_CURRENT_SOURCE_DIR}" rev-parse --short=12 HEAD
        OUTPUT_VARIABLE UNIONFS_ARCHIVE_BENCH_COMMIT
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET
    )
    if(NOT UNIONFS_ARCHIVE_BENCH_COMMIT)
        set(UNIONFS_ARCHIVE_BENCH_COMMIT "unknown")
    endif()
    add_executable(bench_archive_random
        tools/archive/bench_archive_random.cpp
        src/backends/archive_backend.cpp
        ${ARCHIVE_RANDOM_SOURCES}
    )
    target_include_directories(bench_archive_random PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src
        ${MSYS2_MINGW64_INCLUDE_DIR}
    )
    target_compile_definitions(bench_archive_random PRIVATE
        UNIONFS_ARCHIVE_BENCH_COMMIT="${UNIONFS_ARCHIVE_BENCH_COMMIT}"
    )
    target_link_options(bench_archive_random PRIVATE -municode)
    target_link_libraries(bench_archive_random PRIVATE
        fastfs-cache-root
        ole32 advapi32 shlwapi bcrypt psapi zstd_decompress ppmd7 lizard shell32 z
    )
    unionfs_copy_runtime_dlls(bench_archive_random)

    # 7z 算法矩阵基准（手工运行；LZMA2/LZMA1/COPY/BCJ 随机读性能，变体生成见
    # tools/archive/gen_7z_matrix.py，结果记录 docs/AR/AR-benchmark.md §6）
    add_executable(bench_7z_matrix
        tools/archive/bench_7z_matrix.cpp
        ${ARC_FMT_PLATFORM_SOURCE}
        src/backends/archive/read_file_remote.cpp
        src/backends/archive/sha256.cpp
        src/backends/archive/blob_generation.cpp
        src/backends/archive/utf8.cpp
        src/backends/archive/fs_port.cpp
        src/backends/archive/sevenzip_archive.cpp
        src/backends/archive/unionfs_cache.cpp
        src/backends/archive/sidecar_index.cpp
        src/backends/archive/lz4_api.cpp
        src/backends/archive/bcj_filters.cpp
    )
    target_include_directories(bench_7z_matrix PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${MSYS2_MINGW64_INCLUDE_DIR}
    )
    target_link_libraries(bench_7z_matrix PRIVATE bcrypt psapi zstd_decompress ppmd7 lizard)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/bench_gitfs.cpp")
# gitfs 虚拟 base 性能基准（手工运行；M1 第一任务，见 fast-git-strategy §8.2）：
# GitBackend 解压读（虚拟 base） vs 物理磁盘直读 —— 小文件延迟 + 大文件吞吐，
# 数据定 cache 物化策略。自动构造临时 loose 仓库（gc.auto=0）。
add_executable(bench_gitfs
    tests/bench_gitfs.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/git_object_store.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/git_pack.cpp"
    src/gitfs/git_cli.cpp
    src/gitfs/git_process.cpp
)
target_include_directories(bench_gitfs PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(bench_gitfs PRIVATE ole32 advapi32 shlwapi z)
unionfs_copy_runtime_dlls(bench_gitfs)
endif()

if(UNIONFS_BUILD_WINFSP AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_winfsp_parameter_errors.cpp" AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_mount.cpp")
    # SL-8：只验证无效参数，不调用 run、不启动服务或挂载。
    add_executable(test_winfsp_parameter_errors tests/test_winfsp_parameter_errors.cpp)
    target_link_libraries(test_winfsp_parameter_errors PRIVATE vfsbridge)
    add_dependencies(test_winfsp_parameter_errors winfsp-frontend)

    # 集成测试（spawns dwarfs-union.exe externally）
    add_executable(test_mount
        tests/test_mount.cpp
    )
    target_include_directories(test_mount PRIVATE ${WINFSP_INCLUDE_DIR})
    target_link_libraries(test_mount PRIVATE
        "${WINFSP_LIBRARY}"
        ole32 advapi32 shlwapi
    )
endif()

# vfsbridge C API 测试（纯 C，验证 C 程序可链接 vfsbridge.dll）
add_executable(test_capi
    tests/test_capi.c
)
target_link_libraries(test_capi PRIVATE kernel32)

# FA02A：portable C contract 必须能被纯 C 编译单元包含；旧 C++ Backend
# 通过独立 adapter 过渡，不能把现有 Windows C++ ABI 伪装成 portable ABI。
add_library(fastfs-contract-adapter STATIC
    src/contracts/legacy_backend_adapter.cpp
)
target_include_directories(fastfs-contract-adapter PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

add_executable(test_fastfs_contract
    tests/test_fastfs_contract.c
)
target_include_directories(test_fastfs_contract PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_features(test_fastfs_contract PRIVATE c_std_11)

add_executable(test_legacy_backend_adapter
    tests/test_legacy_backend_adapter.cpp
)
target_include_directories(test_legacy_backend_adapter PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_legacy_backend_adapter PRIVATE
    fastfs-contract-adapter
)

if(UNIONFS_ENABLE_ARCFMT)
    # FA11 C2：内容库（arcfmt）独立契约测试。
    # 只链接 arcfmt——若内容库残留任何产品侧符号，链接期即失败（未定义引用），
    # 因此"可抽出为独立仓"这一主张在构建期就被证明，而不是靠文档承诺。
    add_executable(test_arcfmt
        tests/test_arcfmt.cpp
    )
    if(NOT _UNIONFS_EXTERNAL_ARCFMT)
        target_include_directories(test_arcfmt PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/src/backends/archive
        )
    endif()
    target_include_directories(test_arcfmt PRIVATE
        ${MSYS2_MINGW64_INCLUDE_DIR}
    )
    target_link_libraries(test_arcfmt PRIVATE arcfmt)
endif()

# M1.1：纯 MIT archive-basic 占位归档后端与插件回归测试（不依赖 src/backends/archive 与 libarchive）
add_executable(test_archive_basic
    tests/test_archive_basic.cpp
)
target_include_directories(test_archive_basic PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_archive_basic PRIVATE
    archive-basic-core
    vfsbridge
    z
    zstd
    lzma
    bz2
)
if(NOT UNIONFS_ENABLE_ARCFMT)
    target_compile_definitions(test_archive_basic PRIVATE
        UNIONFS_ARCHIVE_BASIC_IS_ACTIVE_PLUGIN=1
    )
endif()
add_dependencies(test_archive_basic archive-backend)
unionfs_copy_runtime_dlls(test_archive_basic)

# FA11 C2：可移植层（plyfs / vfsbridge）独立契约测试。
# 只链接 vfsbridge——层若残留产品侧依赖，链接期即暴露。
add_executable(test_plyfs
    tests/test_plyfs.cpp
)
if(NOT _UNIONFS_EXTERNAL_PLYFS)
    target_include_directories(test_plyfs PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
endif()
target_include_directories(test_plyfs PRIVATE
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_plyfs PRIVATE vfsbridge)

# FA14.02：FAT32 可写后端与单层直通回归测试
add_executable(test_fat_backend
    tests/test_fat_backend.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/fat/fat32_image.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/fat/fat_backend.cpp"
)
target_include_directories(test_fat_backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_fat_backend PRIVATE
    fastfs-block-container
    unionfs_shared
    vfsbridge
)
add_dependencies(test_fat_backend fat-backend)

# FA14.03：WinFsp / Dokan 真挂载 FAT32 可写单层验证矩阵
add_executable(test_fat_mount_matrix
    tests/test_fat_mount_matrix.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/fat/fat32_image.cpp"
)
target_include_directories(test_fat_mount_matrix PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_fat_mount_matrix PRIVATE
    fastfs-block-container
    vfsbridge
)
add_dependencies(test_fat_mount_matrix fat-backend dwarfs-union)

# FA14.04：PosixBackendAdapter + BlockImagePort + Ext2Fs + WinFsp/Dokan 真挂载回归
add_executable(test_ext2_backend
    tests/test_ext2_backend.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/ext2/ext2_fs.cpp"
)
target_include_directories(test_ext2_backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_ext2_backend PRIVATE
    fastfs-block-container
    vfsbridge
)
add_dependencies(test_ext2_backend ext2-backend dwarfs-union)

# exFAT 全面读写与 WinFsp/Dokan 真挂载回归
add_executable(test_exfat_backend
    tests/test_exfat_backend.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/exfat/exfat_fs.cpp"
)
target_include_directories(test_exfat_backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_exfat_backend PRIVATE
    fastfs-block-container
    vfsbridge
)
add_dependencies(test_exfat_backend exfat-backend dwarfs-union)

# FA14.05：CachedPosixFsOps + SectionBlockImagePort 回归测试
add_executable(test_fa14_05
    tests/test_fa14_05.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/ext2/ext2_fs.cpp"
)
target_include_directories(test_fa14_05 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_fa14_05 PRIVATE
    fastfs-block-container
    vfsbridge
)

# FA14.06：MBR / GPT 分区切片与 Fixed VHD 容器回归测试
add_executable(test_fa14_06
    tests/test_fa14_06.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/ext2/ext2_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/exfat/exfat_fs.cpp"
)
target_include_directories(test_fa14_06 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_fa14_06 PRIVATE
    fastfs-block-container
    vfsbridge
)
add_dependencies(test_fa14_06 ext2-backend exfat-backend)

# FA14.10：Dynamic VHD / VHDX / QCOW2 虚拟磁盘容器 + 分区链式回归测试
add_executable(test_fa14_10
    tests/test_fa14_10.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/ext2/ext2_fs.cpp"
)
target_include_directories(test_fa14_10 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_fa14_10 PRIVATE
    fastfs-block-container
    vfsbridge
    z
    zstd
)

# FA14.07：ISO 9660 & EROFS 只读后端 + OverlayFs COW 回归测试
add_executable(test_fa14_07
    tests/test_fa14_07.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/iso/iso9660_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/erofs/erofs_fs.cpp"
)
target_include_directories(test_fa14_07 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_fa14_07 PRIVATE
    fastfs-block-container
    unionfs_shared
    vfsbridge
    lz4
    lzma
)
unionfs_copy_runtime_dlls(test_fa14_07)
add_dependencies(test_fa14_07 iso-backend erofs-backend)

# FA14.11：UDF & ASAR 只读后端 + OverlayFs COW 回归测试
add_executable(test_fa14_11
    tests/test_fa14_11.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/udf/udf_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/asar/asar_fs.cpp"
)
target_include_directories(test_fa14_11 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_fa14_11 PRIVATE
    fastfs-block-container
    unionfs_shared
    vfsbridge
)
add_dependencies(test_fa14_11 udf-backend asar-backend)

if(UNIONFS_ENABLE_ARCFMT)
    # FA14.12：HTTP Range 远程按需 BlockImagePort + 远程压缩包三级路由回归测试
    add_executable(test_fa14_12
        tests/test_fa14_12.cpp
        src/backends/archive_backend.cpp
        src/backends/archive_remote_bridge.cpp
        "${PLYFS_BACKENDS_DIR}/src/backends/iso/iso9660_fs.cpp"
        "${PLYFS_BACKENDS_DIR}/src/backends/asar/asar_fs.cpp"
        "${PLYFS_BACKENDS_DIR}/src/backends/ext2/ext2_fs.cpp"
    )
    target_include_directories(test_fa14_12 PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src
        ${MSYS2_MINGW64_INCLUDE_DIR}
    )
    target_link_libraries(test_fa14_12 PRIVATE
        fastfs-block-container
        vfsbridge
        arcfmt
        fastfs-cache-root
        ws2_32
        z
        zstd
    )
    unionfs_copy_runtime_dlls(test_fa14_12)
    add_dependencies(test_fa14_12 archive-backend)
endif()

# FA14.13：Android Sparse + super.img 容器 + F2FS 只读后端回归测试
add_executable(test_fa14_13
    tests/test_fa14_13.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/f2fs/f2fs_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/erofs/erofs_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/ext2/ext2_fs.cpp"
)
target_include_directories(test_fa14_13 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_fa14_13 PRIVATE
    fastfs-block-container
    unionfs_shared
    vfsbridge
    lz4
    lzma
    zstd
)
unionfs_copy_runtime_dlls(test_fa14_13)
add_dependencies(test_fa14_13 f2fs-backend)

# FA14.14：Windows WIM 只读后端 + 多镜像 + XPRESS/LZX + HTTP Range 远程挂载测试
add_executable(test_fa14_14
    tests/test_fa14_14.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/wim/wim_fs.cpp"
)
target_include_directories(test_fa14_14 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_fa14_14 PRIVATE
    fastfs-block-container
    unionfs_shared
    vfsbridge
    ws2_32
)
add_dependencies(test_fa14_14 wim-backend)

# FA15.03a：Windows WIM 闭环深化（LZMS + Solid .esd + 分卷 .swm + 真实 DISM 交叉校验）
add_executable(test_fa15_03a_wim
    tests/test_fa15_03a_wim.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/wim/wim_fs.cpp"
)
target_include_directories(test_fa15_03a_wim PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_fa15_03a_wim PRIVATE
    fastfs-block-container
    unionfs_shared
    vfsbridge
    bcrypt
)
add_dependencies(test_fa15_03a_wim wim-backend)

# FA15.03b：Android 真实固件镜像补齐（EROFS LZ4/MicroLZMA + F2FS journal/xattr/压缩 + super.img A/B 双槽 + 真实工具交叉校验）
add_executable(test_fa15_03b_android
    tests/test_fa15_03b_android.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/erofs/erofs_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/f2fs/f2fs_fs.cpp"
)
target_include_directories(test_fa15_03b_android PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_fa15_03b_android PRIVATE
    fastfs-block-container
    unionfs_shared
    vfsbridge
    lz4
    lzma
    zstd
    bcrypt
)
unionfs_copy_runtime_dlls(test_fa15_03b_android)
add_dependencies(test_fa15_03b_android erofs-backend f2fs-backend)

# FA15.03c：Linux 真实块/文件系统补齐（Btrfs 多Chunk+Zlib/Zstd+CRC32C / XFS v5 CRC+nrext64+B+tree+XSLM / Ext4+VHDX）
add_executable(test_fa15_03c_linux
    tests/test_fa15_03c_linux.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/btrfs/btrfs_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/xfs/xfs_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/ext2/ext2_fs.cpp"
)
target_include_directories(test_fa15_03c_linux PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_fa15_03c_linux PRIVATE
    fastfs-block-container
    unionfs_shared
    vfsbridge
    z
    zstd
    bcrypt
)
unionfs_copy_runtime_dlls(test_fa15_03c_linux)
add_dependencies(test_fa15_03c_linux btrfs-backend xfs-backend ext2-backend)

# FA15.04：解析器安全边界与畸形镜像 Fuzz 回归套件（全纯 MIT 容器与文件系统）
add_executable(test_fa15_04_fuzz
    tests/test_fa15_04_fuzz.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/apfs/apfs_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/asar/asar_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/btrfs/btrfs_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/erofs/erofs_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/exfat/exfat_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/ext2/ext2_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/f2fs/f2fs_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/fat/fat32_image.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/iso/iso9660_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/udf/udf_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/wim/wim_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/xfs/xfs_fs.cpp"
)
target_include_directories(test_fa15_04_fuzz PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_compile_definitions(test_fa15_04_fuzz PRIVATE _GLIBCXX_ASSERTIONS)
target_link_libraries(test_fa15_04_fuzz PRIVATE
    archive-basic-core
    fastfs-block-container
    unionfs_shared
    vfsbridge
    lz4
    lzma
    z
    zstd
    bcrypt
)
unionfs_copy_runtime_dlls(test_fa15_04_fuzz)

# FA15.13：plugins.manifest 声明式 Schema 与 FA06/FA07 零代码接入回归测试
add_library(mock-demo-backend SHARED
    tests/mock_demo_backend_plugin.cpp
)
target_include_directories(mock-demo-backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(mock-demo-backend PRIVATE
    fastfs-block-container
    vfsbridge
)
set_target_properties(mock-demo-backend PROPERTIES
    OUTPUT_NAME "mock-demo-backend"
    PREFIX ""
)

add_executable(test_fa15_13_manifest_discovery
    tests/test_fa15_13_manifest_discovery.cpp
    src/runtime/plugin/plugin_loader.cpp
)
target_include_directories(test_fa15_13_manifest_discovery PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
if(UNIONFS_PACKAGE_MODE STREQUAL "mit-only")
    target_compile_definitions(test_fa15_13_manifest_discovery PRIVATE UNIONFS_PACKAGE_MIT_ONLY=1)
endif()
target_link_libraries(test_fa15_13_manifest_discovery PRIVATE
    fastfs-plugin-manifest
    fastfs-format-probe
    fastfs-block-container
    fastfs-shell-runtime-test
    unionfs_shared
    vfsbridge
    bcrypt
    ole32
    shell32
    uuid
)
add_dependencies(test_fa15_13_manifest_discovery
    fastfsctl
    mock-demo-backend
    unionfs-plugin-manifest
)
unionfs_copy_runtime_dlls(test_fa15_13_manifest_discovery)

# v0.2.1：sftp:// URI/OpenSSH config/format_probe/manifest/plugin 与回环 E2E 测试
add_executable(test_sftp_backend
    tests/test_sftp_backend.cpp
    src/runtime/plugin/plugin_loader.cpp
)
target_include_directories(test_sftp_backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
if(UNIONFS_PACKAGE_MODE STREQUAL "mit-only")
    target_compile_definitions(test_sftp_backend PRIVATE UNIONFS_PACKAGE_MIT_ONLY=1)
endif()
target_link_libraries(test_sftp_backend PRIVATE
    fastfs-plugin-manifest
    fastfs-format-probe
    vfsbridge
    bcrypt
    ole32
)
if(UNIONFS_BUILD_SFTP)
    target_compile_definitions(test_sftp_backend PRIVATE UNIONFS_HAS_SFTP=1)
    target_link_libraries(test_sftp_backend PRIVATE sftp-core)
    add_dependencies(test_sftp_backend sftp-backend)
endif()
add_dependencies(test_sftp_backend unionfs-plugin-manifest)
unionfs_copy_runtime_dlls(test_sftp_backend)

# v0.2.1 / v0.2.2：Linux fuse_operations -> PosixFsOps 兼容垫片与纯 C FUSE3 移植测试
add_executable(test_fuse_ops_adapter
    tests/test_fuse_ops_adapter.cpp
    examples/fuse-tarfs-port/tarfs_fuse.c
)
target_include_directories(test_fuse_ops_adapter PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/examples/fuse-tarfs-port
)
target_link_libraries(test_fuse_ops_adapter PRIVATE
    vfsbridge
)
unionfs_copy_runtime_dlls(test_fuse_ops_adapter)

# FA15.05：CLI inspect 统一容器结构检视子命令回归测试
add_executable(test_fa15_05_inspect
    tests/test_fa15_05_inspect.cpp
)
target_include_directories(test_fa15_05_inspect PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fa15_05_inspect PRIVATE
    fastfs-format-probe
    fastfs-plugin-manifest
    fastfs-block-container
    unionfs_shared
    vfsbridge
    ws2_32
)
add_dependencies(test_fa15_05_inspect
    fastfsctl
    dwarfs-union
    unionfs-plugin-manifest
)
unionfs_copy_runtime_dlls(test_fa15_05_inspect)

# FA15.14：跨平台公共控制中间层（C ABI）与 FastGit 一核两域契约回归测试
add_executable(test_fa15_14_control_sdk
    tests/test_fa15_14_control_sdk.cpp
    tests/test_fa15_14_c_header_compile.c
)
target_include_directories(test_fa15_14_control_sdk PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
set_source_files_properties(tests/test_fa15_14_c_header_compile.c PROPERTIES
    COMPILE_OPTIONS "-std=c11;-Wall;-Wextra;-Werror"
)
target_link_libraries(test_fa15_14_control_sdk PRIVATE
    fastfs-control-sdk-static
)
if(UNIONFS_PACKAGE_MODE STREQUAL "mit-only")
    target_compile_definitions(test_fa15_14_control_sdk PRIVATE UNIONFS_PACKAGE_MIT_ONLY=1)
endif()
add_dependencies(test_fa15_14_control_sdk
    fastfs-control-sdk
    fastfsctl
    unionfs-plugin-manifest
)
unionfs_copy_runtime_dlls(test_fa15_14_control_sdk)

# FA15.06：远程 HTTP Range 生产级增强（并发预读/鉴权代理/退避重试/离线降级）测试
add_executable(test_fa15_06_http_range
    tests/test_fa15_06_http_range.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/iso/iso9660_fs.cpp"
)
target_include_directories(test_fa15_06_http_range PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_link_libraries(test_fa15_06_http_range PRIVATE
    fastfs-block-container
    unionfs_shared
    vfsbridge
    ws2_32
)
unionfs_copy_runtime_dlls(test_fa15_06_http_range)

# v0.3.5 Phase 2：Deflate 断点寻址 / ZipFs / HTTP 三档缓存端到端测试
add_executable(test_zip_deflate_checkpoint
    "${PLYFS_BACKENDS_DIR}/tests/test_zip_deflate_checkpoint.cpp"
)
target_include_directories(test_zip_deflate_checkpoint PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_zip_deflate_checkpoint PRIVATE
    archive-basic-core
    fastfs-block-container
    unionfs_shared
    vfsbridge
    z
    zstd
    ws2_32
)
unionfs_copy_runtime_dlls(test_zip_deflate_checkpoint)

# FA15.07：统一 I/O 诊断、缓存命中率/解压耗时统计与三路嵌套容器微基准测试
add_executable(test_fa15_07_io_diagnostics
    tests/test_fa15_07_io_diagnostics.cpp
)
target_include_directories(test_fa15_07_io_diagnostics PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_fa15_07_io_diagnostics PRIVATE
    fastfs-block-container
    fastfs-control-sdk-static
    unionfs_shared
    vfsbridge
    z
    ws2_32
)
add_dependencies(test_fa15_07_io_diagnostics
    fastfsctl
    dwarfs-union
    unionfs-plugin-manifest
)
unionfs_copy_runtime_dlls(test_fa15_07_io_diagnostics)

# FA15.08：只读镜像 + COW 变更差异导出（export-diff/apply-diff）与基线重打包（repack）端到端测试
add_executable(test_fa15_08_overlay_diff
    tests/test_fa15_08_overlay_diff.cpp
)
target_include_directories(test_fa15_08_overlay_diff PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_fa15_08_overlay_diff PRIVATE
    fastfs-overlay-diff
    unionfs_shared
    vfsbridge
    fastfs-format-probe
    z
    bcrypt
)
add_dependencies(test_fa15_08_overlay_diff
    dwarfs-union
    iso-backend
    archive-backend
    unionfs-plugin-manifest
)
unionfs_copy_runtime_dlls(test_fa15_08_overlay_diff)

# FA15.09：FastFS + FastGit 统一 AI Agent / 开发者即时隔离工作区端到端测试
add_executable(test_fa15_09_agent_workspace
    tests/test_fa15_09_agent_workspace.cpp
)
target_include_directories(test_fa15_09_agent_workspace PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_fa15_09_agent_workspace PRIVATE
    fastfs-workspace
    fastfs-overlay-diff
    unionfs_shared
    vfsbridge
    fastfs-format-probe
    z
    bcrypt
)
add_dependencies(test_fa15_09_agent_workspace
    dwarfs-union
    git-backend
    iso-backend
    archive-backend
    unionfs-plugin-manifest
)
unionfs_copy_runtime_dlls(test_fa15_09_agent_workspace)

# Indexed environment backend: parser and reader lifecycle tests.
add_executable(test_env_backend tests/test_env_backend.cpp)
target_include_directories(test_env_backend PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(test_env_backend PRIVATE unionfs_shared vfsbridge)
target_link_options(test_env_backend PRIVATE -municode)
unionfs_copy_runtime_dlls(test_env_backend)

# Single-file log-structured SlabUpper backend unit & crash-recovery tests.
# Driver-free CoW overlay status/diff/salvage safety tests.
add_executable(test_cow_cli_safety tests/test_cow_cli_safety.cpp)
target_include_directories(test_cow_cli_safety PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(test_cow_cli_safety PRIVATE unionfs_shared vfsbridge)
unionfs_copy_runtime_dlls(test_cow_cli_safety)

add_executable(test_unmount_dump tests/test_unmount_dump.cpp)
target_include_directories(test_unmount_dump PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)

add_executable(test_edition_guidance tests/test_edition_guidance.cpp)
target_include_directories(test_edition_guidance PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)

add_executable(test_doctor_smoke tests/test_doctor_smoke.cpp)
target_include_directories(test_doctor_smoke PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)

add_executable(test_unmount_history_model tests/test_unmount_history_model.cpp)
target_include_directories(test_unmount_history_model PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)

add_executable(test_plyfs_rescue_cli tests/test_plyfs_rescue_cli.cpp)
target_include_directories(test_plyfs_rescue_cli PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(test_plyfs_rescue_cli PRIVATE unionfs_shared vfsbridge)
add_dependencies(test_plyfs_rescue_cli plyfs-rescue)
unionfs_copy_runtime_dlls(test_plyfs_rescue_cli)

add_executable(test_slab_backend tests/test_slab_backend.cpp)
target_include_directories(test_slab_backend PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(test_slab_backend PRIVATE unionfs_shared vfsbridge)
unionfs_copy_runtime_dlls(test_slab_backend)

# PLYSLAB3 Reed-Solomon ECC, stateful differential oracle, disk corruption self-heal & concurrency fuzz suite.
add_executable(test_slab_fuzz tests/test_slab_fuzz.cpp)
target_include_directories(test_slab_fuzz PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(test_slab_fuzz PRIVATE unionfs_shared vfsbridge)
unionfs_copy_runtime_dlls(test_slab_fuzz)

# PLYSLAB3 10k-file / >100MiB scale, cold-open benchmark & high-dead-space concurrent compact soak.
add_executable(bench_slab_scale_soak tests/bench_slab_scale_soak.cpp)
target_include_directories(bench_slab_scale_soak PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(bench_slab_scale_soak PRIVATE unionfs_shared vfsbridge psapi)
unionfs_copy_runtime_dlls(bench_slab_scale_soak)

# CowGit env submount isolation across diff, apply, sandbox exclude, and promote.
add_executable(test_cowgit_submount_isolation tests/test_cowgit_submount_isolation.cpp)
target_include_directories(test_cowgit_submount_isolation PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(test_cowgit_submount_isolation PRIVATE cowgit_core)
unionfs_copy_runtime_dlls(test_cowgit_submount_isolation)

# FA15.10：纯 MIT 加密块容器（LUKS2 / VeraCrypt / BitLocker）与 macOS UDIF DMG / APFS 只读端到端测试
add_executable(test_fa15_10_crypto_and_macos
    tests/test_fa15_10_crypto_and_macos.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/apfs/apfs_fs.cpp"
    src/runtime/plugin/plugin_loader.cpp
)
target_include_directories(test_fa15_10_crypto_and_macos PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
if(UNIONFS_PACKAGE_MODE STREQUAL "mit-only")
    target_compile_definitions(test_fa15_10_crypto_and_macos PRIVATE UNIONFS_PACKAGE_MIT_ONLY=1)
endif()
target_link_libraries(test_fa15_10_crypto_and_macos PRIVATE
    fastfs-block-container
    fastfs-format-probe
    fastfs-plugin-manifest
    vfsbridge
    unionfs_shared
    z
    bz2
    bcrypt
)
add_dependencies(test_fa15_10_crypto_and_macos
    apfs-backend
    unionfs-plugin-manifest
)
unionfs_copy_runtime_dlls(test_fa15_10_crypto_and_macos)

# FA14.08：通用 FuseOpsAdapter 开源 FUSE 直通桥回归测试
if(PLYFS_HAS_PLUGINS_GPL AND EXISTS "${PLYFS_PLUGINS_GPL_DIR}/src/backends/fuse_shim/fuse_ops_adapter.cpp")
add_executable(test_fa14_08
    tests/test_fa14_08.cpp
    "${PLYFS_PLUGINS_GPL_DIR}/src/backends/fuse_shim/fuse_ops_adapter.cpp"
)
target_include_directories(test_fa14_08 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_PLUGINS_GPL_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(test_fa14_08 PRIVATE
    vfsbridge
)
endif()

if(UNIONFS_BUILD_NTFS3G AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/ntfs_mkntfs_bridge.c" AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_ntfs_backend.cpp")
    add_executable(test_mkntfs
        ${NTFS3G_LIB_SOURCES}
        "${PLYFS_PLUGINS_GPL_DIR}/src/backends/ntfs/ntfs_block_io.cpp"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/ntfsprogs/attrdef.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/ntfsprogs/boot.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/ntfsprogs/sd.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/ntfsprogs/utils.c"
        tests/ntfs_mkntfs_bridge.c
        tests/ntfs_mkntfs_main.cpp
    )
    target_include_directories(test_mkntfs BEFORE PRIVATE
        ${PLYFS_PLUGINS_GPL_DIR}/src/backends/ntfs/compat
    )
    target_include_directories(test_mkntfs PRIVATE
        ${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/include
        ${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/include/ntfs-3g
        ${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/ntfsprogs
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PLYFS_PLUGINS_GPL_DIR}/src
        ${PLYFS_PLUGINS_GPL_DIR}/src/backends
        ${PLYFS_BACKENDS_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src/backends
    )
    target_compile_definitions(test_mkntfs PRIVATE
        HAVE_CONFIG_H=1
        WINDOWS=1
    )
    target_compile_options(test_mkntfs PRIVATE
        $<$<COMPILE_LANGUAGE:C>:-mno-ms-bitfields>
    )
    target_link_libraries(test_mkntfs PRIVATE fastfs-block-container)

    add_executable(test_ntfs_backend
        tests/test_ntfs_backend.cpp
    )
    target_include_directories(test_ntfs_backend PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PLYFS_PLUGINS_GPL_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src
        ${MSYS2_MINGW64_INCLUDE_DIR}
    )
    target_link_libraries(test_ntfs_backend PRIVATE
        vfsbridge
    )
    add_dependencies(test_ntfs_backend ntfs-backend test_mkntfs)
endif()

if(UNIONFS_BUILD_FUSE2FS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_fuse2fs_backend.cpp")
    add_executable(test_fuse2fs_backend
        tests/test_fuse2fs_backend.cpp
        $<TARGET_OBJECTS:e2fsprogs_port_objs>
    )
    target_include_directories(test_fuse2fs_backend BEFORE PRIVATE
        ${PLYFS_PLUGINS_GPL_DIR}/src/backends/fuse2fs/compat
        ${PLYFS_PLUGINS_GPL_DIR}/src/backends/fuse2fs/generated
    )
    target_include_directories(test_fuse2fs_backend PRIVATE
        ${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib
        ${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PLYFS_PLUGINS_GPL_DIR}/src
        ${PLYFS_PLUGINS_GPL_DIR}/src/backends
        ${PLYFS_BACKENDS_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src/backends
        ${MSYS2_MINGW64_INCLUDE_DIR}
    )
    target_link_libraries(test_fuse2fs_backend PRIVATE
    fastfs-block-container
        vfsbridge
        pthread
        ole32
    )
    add_dependencies(test_fuse2fs_backend fuse2fs-backend)
endif()

if(UNIONFS_BUILD_BTRFS)
    add_executable(test_btrfs_backend
        tests/test_btrfs_backend.cpp
    )
    target_include_directories(test_btrfs_backend PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src
        ${MSYS2_MINGW64_INCLUDE_DIR}
    )
    target_link_libraries(test_btrfs_backend PRIVATE
        vfsbridge
        z
        zstd
    )
    add_dependencies(test_btrfs_backend btrfs-backend)
endif()

if(UNIONFS_BUILD_XFS)
    add_executable(test_xfs_backend
        tests/test_xfs_backend.cpp
    )
    target_include_directories(test_xfs_backend PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src
        ${MSYS2_MINGW64_INCLUDE_DIR}
    )
    target_link_libraries(test_xfs_backend PRIVATE
        vfsbridge
    )
    add_dependencies(test_xfs_backend xfs-backend)
endif()

# FA02B：Runtime/Resource/Process Plane 只冻结 portable header/schema；不启动 Service，
# 不创建 IPC server/client，也不引入共享缓存或 Inject 快速路径。
add_executable(test_fastfs_runtime_contract
    tests/test_fastfs_runtime_contract.c
)
target_include_directories(test_fastfs_runtime_contract PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_features(test_fastfs_runtime_contract PRIVATE c_std_11)

# FA03A：固定 Service Host 的生命周期、协议和 bounded named-pipe skeleton。
# 该目标不依赖 Backend/Frontend/decoder，不启动任意子进程。
# 持久挂载定义的 canonical codec 同时被 Manager public MOUNT bridge 与
# Service catalog/wire 使用；单独成库，避免 Manager 依赖整个 Service core。
add_library(fastfs-persistent-mount-definition STATIC
    src/runtime/service/persistent_mount_definition_codec.cpp
)
target_include_directories(fastfs-persistent-mount-definition PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(fastfs-persistent-mount-definition PUBLIC
    bcrypt
)

# FA07.22：独立显式 v4 codec；产品 Service/Manager/Worker 不链接此候选库。
add_library(fastfs-bound-mount-definition STATIC src/runtime/service/bound_mount_definition_codec.cpp)
target_link_libraries(fastfs-bound-mount-definition PUBLIC
    fastfs-persistent-mount-definition fastfs-carrier-binding)

# FA07.23：既有纯 operation codec 与新候选库隔离；产品仅编译既有 codec。
add_library(fastfs-persistent-mount-operation STATIC src/runtime/service/persistent_mount_operation_codec.cpp)
target_link_libraries(fastfs-persistent-mount-operation PUBLIC fastfs-persistent-mount-definition advapi32)
add_library(fastfs-bound-mount-operation STATIC src/runtime/service/bound_mount_operation_codec.cpp)
target_link_libraries(fastfs-bound-mount-operation PUBLIC fastfs-persistent-mount-operation fastfs-bound-mount-definition)

# FA07.24：独立默认关闭的内存整表 reader；不加入产品 core/Host。
add_library(fastfs-compatible-mount-operation-table STATIC src/runtime/service/compatible_mount_operation_table.cpp)
target_link_libraries(fastfs-compatible-mount-operation-table PUBLIC fastfs-bound-mount-operation)

# FA07.25：仅 Fixture 域的已存在受保护根只读入口，不链接产品 core/Host。
add_library(fastfs-fixture-mount-operation-file-reader STATIC src/runtime/service/fixture_mount_operation_file_reader.cpp)
target_link_libraries(fastfs-fixture-mount-operation-file-reader PUBLIC fastfs-compatible-mount-operation-table)

# FA07.26：同次 peer 捕获候选库；复用既有身份查询 TU，产品 source/link 列表不变。
add_library(fastfs-service-peer-capture STATIC
    src/runtime/service/service_peer_capture.cpp
    src/runtime/service/service_source_read_capture.cpp
    src/runtime/service/service_security.cpp)
target_include_directories(fastfs-service-peer-capture PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(fastfs-service-peer-capture PRIVATE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
target_link_libraries(fastfs-service-peer-capture PUBLIC advapi32 bcrypt)

# FA07.30：具体 source-only 适配与捕获共用私有窗口；只属于候选库，不链接产品。
add_library(fastfs-source-read-capture INTERFACE)
target_link_libraries(fastfs-source-read-capture INTERFACE fastfs-service-peer-capture)
target_compile_definitions(fastfs-source-read-capture INTERFACE _WIN32_WINNT=0x0A00 WINVER=0x0A00)

# FA07.31：source-only 同次注册门禁只属于候选，不接原 binding/owner 或产品。
add_library(fastfs-registered-source-read INTERFACE)
target_link_libraries(fastfs-registered-source-read INTERFACE fastfs-source-read-capture)

# FA07.27：仅候选内存 registration 绑定；不接产品 core/Host/wire。
add_library(fastfs-manager-registration-binding STATIC src/runtime/service/manager_registration_binding.cpp)
target_link_libraries(fastfs-manager-registration-binding PUBLIC fastfs-service-peer-capture)

# FA07.28：独立内存 owner 表；默认关闭，不接 Host/产品 operation 表。
add_library(fastfs-temporary-owner-binding STATIC src/runtime/service/temporary_owner_binding.cpp)
target_link_libraries(fastfs-temporary-owner-binding PUBLIC fastfs-manager-registration-binding)

# FA07.34：独立默认关闭的 source-only 请求/definition 与 owner 组合候选库；不接产品 core/Host/Worker。
add_library(fastfs-source-owner-composition STATIC src/runtime/service/source_owner_composition.cpp)
target_link_libraries(fastfs-source-owner-composition PUBLIC
    fastfs-temporary-owner-binding fastfs-registered-source-read fastfs-bound-mount-definition)
target_compile_definitions(fastfs-source-owner-composition PRIVATE _WIN32_WINNT=0x0A00 WINVER=0x0A00)

# FA07.35：独立默认关闭的完整 BoundAdmissionContext 候选库（生产/Fixture 变体严格隔离，不接产品 core/Host/Worker）。
add_library(fastfs-bound-admission-context STATIC src/runtime/service/bound_admission_context.cpp)
target_link_libraries(fastfs-bound-admission-context PUBLIC
    fastfs-source-owner-composition fastfs-bound-mount-operation fastfs-carrier-binding-audit)
target_compile_definitions(fastfs-bound-admission-context PRIVATE _WIN32_WINNT=0x0A00 WINVER=0x0A00)

add_library(fastfs-bound-admission-context-fixture STATIC src/runtime/service/bound_admission_context.cpp)
target_link_libraries(fastfs-bound-admission-context-fixture PUBLIC
    fastfs-source-owner-composition fastfs-bound-mount-operation fastfs-carrier-binding-audit-fixture)
target_compile_definitions(fastfs-bound-admission-context-fixture PRIVATE
    _WIN32_WINNT=0x0A00 WINVER=0x0A00 FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1)

# FA07.36：独立默认关闭的受绑挂载操作表内协同与 SUBMIT wire 准备（生产/Fixture 变体严格隔离，不接产品 core/Host/Worker）。
add_library(fastfs-bound-mount-operation-coordinator STATIC src/runtime/service/bound_mount_operation_coordinator.cpp)
target_link_libraries(fastfs-bound-mount-operation-coordinator PUBLIC
    fastfs-bound-admission-context fastfs-compatible-mount-operation-table bcrypt)
target_compile_definitions(fastfs-bound-mount-operation-coordinator PRIVATE _WIN32_WINNT=0x0A00 WINVER=0x0A00)

add_library(fastfs-bound-mount-operation-coordinator-fixture STATIC src/runtime/service/bound_mount_operation_coordinator.cpp)
target_link_libraries(fastfs-bound-mount-operation-coordinator-fixture PUBLIC
    fastfs-bound-admission-context-fixture fastfs-compatible-mount-operation-table bcrypt)
target_compile_definitions(fastfs-bound-mount-operation-coordinator-fixture PRIVATE
    _WIN32_WINNT=0x0A00 WINVER=0x0A00 FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1)

# FA07.37：独立默认关闭的在线 carrier-user-facts v1 交换候选库（生产/Fixture 变体严格隔离，不接产品）。
add_library(fastfs-carrier-user-facts-exchange STATIC src/runtime/service/carrier_user_facts_exchange.cpp)
target_link_libraries(fastfs-carrier-user-facts-exchange PUBLIC
    fastfs-bound-mount-operation-coordinator fastfs-bound-mount-plan fastfs-service-peer-capture bcrypt)
target_compile_definitions(fastfs-carrier-user-facts-exchange PRIVATE _WIN32_WINNT=0x0A00 WINVER=0x0A00)

add_library(fastfs-carrier-user-facts-exchange-fixture STATIC src/runtime/service/carrier_user_facts_exchange.cpp)
target_link_libraries(fastfs-carrier-user-facts-exchange-fixture PUBLIC
    fastfs-bound-mount-operation-coordinator-fixture fastfs-bound-mount-plan fastfs-service-peer-capture bcrypt)
target_compile_definitions(fastfs-carrier-user-facts-exchange-fixture PRIVATE
    _WIN32_WINNT=0x0A00 WINVER=0x0A00 FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1)

# FA07.38：独立默认关闭的 Worker 侧 CarrierBindingAudit 与原生只读适配器（不接产品或 MountWorkerHost）。
add_library(fastfs-worker-carrier-binding-audit STATIC
    src/runtime/security/worker_carrier_bootstrap_readonly.cpp
    src/runtime/worker/worker_carrier_binding_audit.cpp)
target_link_libraries(fastfs-worker-carrier-binding-audit PUBLIC fastfs-carrier-user-facts-exchange)
target_compile_definitions(fastfs-worker-carrier-binding-audit PRIVATE _WIN32_WINNT=0x0A00 WINVER=0x0A00)

add_library(fastfs-worker-carrier-binding-audit-fixture STATIC
    src/runtime/security/worker_carrier_bootstrap_readonly.cpp
    src/runtime/worker/worker_carrier_binding_audit.cpp)
target_link_libraries(fastfs-worker-carrier-binding-audit-fixture PUBLIC fastfs-carrier-user-facts-exchange-fixture)
target_compile_definitions(fastfs-worker-carrier-binding-audit-fixture PRIVATE
    _WIN32_WINNT=0x0A00 WINVER=0x0A00 FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1)

# FA07.39：独立默认关闭的 Service→Worker 受绑计划推导、启动会话与激活门禁候选编排（不接产品）。
add_library(fastfs-bound-mount-candidate-pipeline STATIC
    src/runtime/service/bound_mount_worker_plan_builder.cpp
    src/runtime/service/bound_worker_launch_session.cpp
    src/runtime/worker/bound_worker_activation_gate.cpp)
target_link_libraries(fastfs-bound-mount-candidate-pipeline PUBLIC fastfs-worker-carrier-binding-audit)
target_compile_definitions(fastfs-bound-mount-candidate-pipeline PRIVATE _WIN32_WINNT=0x0A00 WINVER=0x0A00)

add_library(fastfs-bound-mount-candidate-pipeline-fixture STATIC
    src/runtime/service/bound_mount_worker_plan_builder.cpp
    src/runtime/service/bound_worker_launch_session.cpp
    src/runtime/worker/bound_worker_activation_gate.cpp)
target_link_libraries(fastfs-bound-mount-candidate-pipeline-fixture PUBLIC fastfs-worker-carrier-binding-audit-fixture)
target_compile_definitions(fastfs-bound-mount-candidate-pipeline-fixture PRIVATE
    _WIN32_WINNT=0x0A00 WINVER=0x0A00 FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1)

# FA07.40：独立默认关闭的受绑操作 STATUS/CANCEL/REMOVE/TERMINAL 协同扩展与五项释放证明（不接产品）。
add_library(fastfs-bound-mount-operation-lifecycle STATIC
    src/runtime/service/bound_mount_operation_lifecycle.cpp)
target_link_libraries(fastfs-bound-mount-operation-lifecycle PUBLIC fastfs-bound-mount-candidate-pipeline)
target_compile_definitions(fastfs-bound-mount-operation-lifecycle PRIVATE _WIN32_WINNT=0x0A00 WINVER=0x0A00)

add_library(fastfs-bound-mount-operation-lifecycle-fixture STATIC
    src/runtime/service/bound_mount_operation_lifecycle.cpp)
target_link_libraries(fastfs-bound-mount-operation-lifecycle-fixture PUBLIC
    fastfs-bound-mount-candidate-pipeline-fixture)
target_compile_definitions(fastfs-bound-mount-operation-lifecycle-fixture PRIVATE
    _WIN32_WINNT=0x0A00 WINVER=0x0A00 FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1)

set(FASTFS_SERVICE_CORE_SOURCES
    src/runtime/service/service_lifecycle.cpp
    src/runtime/service/service_pipe_server.cpp
    src/runtime/service/service_host.cpp
    src/runtime/service/service_security.cpp
    src/runtime/service/service_section_handoff.cpp
    src/runtime/service/service_generation_authority.cpp
    src/runtime/service/service_installation.cpp
    src/runtime/service/service_worker_launch_queue.cpp
    src/runtime/service/persistent_mount_accepted_dispatcher.cpp
    src/runtime/service/persistent_mount_operation_admission.cpp
    src/runtime/service/persistent_mount_removal_coordinator.cpp
    src/runtime/service/persistent_mount_operation_terminal.cpp
    src/runtime/service/persistent_mount_worker_plan.cpp
    src/runtime/service/service_mount_operation_ledger.cpp
    src/runtime/service/service_worker_supervisor.cpp
    src/runtime/service/service_worker_gated_recovery_probe.cpp
    src/runtime/service/service_worker_bundle_trust.cpp
    src/runtime/service/resource_coordinator.cpp
    src/runtime/service/persistent_mount_catalog.cpp
    src/runtime/service/persistent_mount_operation_codec.cpp
    src/runtime/service/machine_shared_grant_preparation.cpp
    src/runtime/service/machine_shared_view_claim.cpp
    src/runtime/service/machine_shared_view_attach.cpp
    src/runtime/resources/shared_content_store/machine_raw_import.cpp
    src/runtime/security/carrier_binding_audit.cpp
    src/runtime/service/bound_mount_operation_codec.cpp
    src/runtime/service/compatible_mount_operation_table.cpp
    src/runtime/service/service_peer_capture.cpp
    src/runtime/service/service_source_read_capture.cpp
    src/runtime/service/manager_registration_binding.cpp
    src/runtime/service/temporary_owner_binding.cpp
    src/runtime/service/source_owner_composition.cpp
    src/runtime/service/bound_admission_context.cpp
    src/runtime/service/bound_mount_operation_coordinator.cpp
    src/runtime/service/carrier_user_facts_exchange.cpp
    src/runtime/service/bound_mount_worker_plan_builder.cpp
    src/runtime/service/bound_worker_launch_session.cpp
    src/runtime/service/bound_mount_operation_lifecycle.cpp
    src/runtime/plugin/plugin_loader.cpp
)
add_library(fastfs-service-core STATIC ${FASTFS_SERVICE_CORE_SOURCES})
target_include_directories(fastfs-service-core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(fastfs-service-core PUBLIC
    _WIN32_WINNT=0x0A00
    WINVER=0x0A00
)
target_link_libraries(fastfs-service-core PUBLIC
    fastfs-carrier-bootstrap-native
    fastfs-carrier-broker-codec
    fastfs-bound-mount-definition
    fastfs-bound-mount-plan
    fastfs-mount-plan
    fastfs-readonly-mount-root
    fastfs-mount-directory-identity
    fastfs-persistent-mount-definition
    fastfs-worker-session
    fastfs-plugin-manifest
    advapi32 shell32 ole32 bcrypt
)

# SHARE S1 的隔离 Service 变体：只接受唯一 test pipe + 显式 machine-parent 注入，
# 并且 section 名限制在 Local namespace。正式 fastfs-service 不链接此库/入口。
add_library(fastfs-shared-content-store-test STATIC
    src/runtime/resources/shared_content_store/shared_content_store.cpp
    src/runtime/resources/shared_content_store/service_pinned_object_view.cpp
    src/runtime/resources/shared_content_store/owner_pin_journal.cpp
    src/runtime/resources/shared_content_store/reservation_index_adapter.cpp
    src/runtime/resources/shared_content_store/service_store_client.cpp
    src/runtime/resources/shared_content_store/service_store_maintenance.cpp
    src/runtime/resources/shared_content_store/machine_store_root.cpp
)
target_include_directories(fastfs-shared-content-store-test PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(fastfs-shared-content-store-test PRIVATE
    FASTFS_TEST_STORE_PATH_HOOK=1
)
target_link_libraries(fastfs-shared-content-store-test PUBLIC bcrypt advapi32)

add_library(fastfs-service-test-core STATIC
    ${FASTFS_SERVICE_CORE_SOURCES}
)
target_include_directories(fastfs-service-test-core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(fastfs-service-test-core PRIVATE
    FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1
    FASTFS_TEST_STORE_PATH_HOOK=1
    _WIN32_WINNT=0x0A00
    WINVER=0x0A00
)
target_link_libraries(fastfs-service-test-core PUBLIC
    fastfs-carrier-bootstrap-native-fixture
    fastfs-carrier-broker-codec-fixture
    fastfs-readonly-mount-root
    fastfs-persistent-mount-definition
    fastfs-bound-mount-definition
    fastfs-bound-mount-plan
    fastfs-mount-plan
    fastfs-shared-content-store-test
    fastfs-worker-session
    fastfs-plugin-manifest
    advapi32 shell32 ole32 bcrypt
)

# FA07.43：隔离 ServiceHost + 受绑 MountWorkerHost E2E 专用静态库；
# 仅向隔离 E2E 测试开放监督器与受绑 Fixture 路由，不污染 fastfs-service-core 或既有 test-core。
add_library(fastfs-service-bound-e2e-test-core STATIC
    ${FASTFS_SERVICE_CORE_SOURCES}
)
target_include_directories(fastfs-service-bound-e2e-test-core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(fastfs-service-bound-e2e-test-core PUBLIC
    FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1
    FASTFS_TEST_STORE_PATH_HOOK=1
    FASTFS_TEST_SERVICE_WORKER_SUPERVISOR=1
    _WIN32_WINNT=0x0A00
    WINVER=0x0A00
)
target_link_libraries(fastfs-service-bound-e2e-test-core PUBLIC
    fastfs-carrier-bootstrap-native-fixture
    fastfs-carrier-broker-codec-fixture
    fastfs-readonly-mount-root
    fastfs-persistent-mount-definition
    fastfs-bound-mount-definition
    fastfs-bound-mount-plan
    fastfs-mount-plan
    fastfs-shared-content-store-test
    fastfs-worker-session
    fastfs-plugin-manifest
    advapi32 shell32 ole32 bcrypt
)

add_executable(fastfs-service
    src/runtime/service/service_main.cpp
)
set_target_properties(fastfs-service PROPERTIES OUTPUT_NAME "plyfs-service")
target_include_directories(fastfs-service PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(fastfs-service PRIVATE
    fastfs-service-core
    advapi32 shell32
)
target_link_options(fastfs-service PRIVATE -municode)

# FA10A ledger/reconcile 专项使用独立输出名，避免测试构建覆盖或锁定正在运行的
# SCM FastFS service.exe；不安装、不注册 SCM，且测试 Host 编译时关闭 install/start/stop/uninstall CLI。
add_executable(fastfs-service-reconcile-test
    src/runtime/service/service_main.cpp
)
# 该目标的 TU 必须与 test-core 的 ServiceHost 构造函数签名一致：
# FASTFS_TEST_STORE_PATH_HOOK 决定 service_host.h 是否暴露带 capabilities
# 的构造函数。test-core 保持 PRIVATE，hook 不向其它消费者传染——
# append_identity_diagnostic 在 hook 下不写 ProgramData 日志，传染会静默
# 改变消费者 TU 的日志行为。
target_compile_definitions(fastfs-service-reconcile-test PRIVATE
    FASTFS_TEST_STORE_PATH_HOOK=1
)
target_include_directories(fastfs-service-reconcile-test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(fastfs-service-reconcile-test PRIVATE
    fastfs-service-test-core
    advapi32 shell32
)
target_compile_definitions(fastfs-service-reconcile-test PRIVATE
    FASTFS_TEST_SERVICE_STORE_HOOK=1
    FASTFS_TEST_DISABLE_SCM_MANAGEMENT=1
    FASTFS_TEST_STORE_PATH_HOOK=1
)
target_link_options(fastfs-service-reconcile-test PRIVATE -municode)

# SHARE-37 的专用 SCM 验收宿主：服务名/Service SID 固定为独立 test identity，
# 只支持唯一 FastFS.Test pipe、注入隔离 Store/state root 与 Global test section。
# SCM 注册仅由显式隔离验收脚本执行；Host 自身关闭 install/start/stop/uninstall CLI，
# 且不进入产品安装目标。
add_library(fastfs-service-share37-test-core STATIC
    ${FASTFS_SERVICE_CORE_SOURCES}
)
target_include_directories(fastfs-service-share37-test-core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(fastfs-service-share37-test-core PRIVATE
    FASTFS_TEST_STORE_PATH_HOOK=1
    FASTFS_TEST_SHARE37_SCM_SERVICE=1
    FASTFS_TEST_SERVICE_WORKER_SUPERVISOR=1
    _WIN32_WINNT=0x0A00
    WINVER=0x0A00
)
target_link_libraries(fastfs-service-share37-test-core PUBLIC
    fastfs-carrier-bootstrap-native
    fastfs-carrier-broker-codec
    fastfs-readonly-mount-root
    fastfs-persistent-mount-definition
    fastfs-bound-mount-definition
    fastfs-bound-mount-plan
    fastfs-carrier-binding
    fastfs-shared-content-store-test
    fastfs-mount-plan
    fastfs-worker-session
    fastfs-plugin-manifest
    advapi32 shell32 ole32 bcrypt
)
add_executable(fastfs-service-share37-test
    src/runtime/service/service_main.cpp
)
target_include_directories(fastfs-service-share37-test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(fastfs-service-share37-test PRIVATE
    FASTFS_TEST_STORE_PATH_HOOK=1
    FASTFS_TEST_SERVICE_STORE_HOOK=1
    FASTFS_TEST_SHARE37_SCM_SERVICE=1
    FASTFS_TEST_SERVICE_WORKER_SUPERVISOR=1
    FASTFS_TEST_DISABLE_SCM_MANAGEMENT=1
)
target_link_libraries(fastfs-service-share37-test PRIVATE
    fastfs-service-share37-test-core
    advapi32 shell32
)
target_link_options(fastfs-service-share37-test PRIVATE -municode)

# FA05-PROD-01：发布包只携带固定 Service Host；SCM 注册由该二进制的显式
# --install 完成，构建/安装阶段不隐式修改本机 SCM。
install(TARGETS fastfs-service
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

add_executable(test_fastfs_service
    tests/test_fastfs_service.cpp
)
# 该目标的 TU 必须与 test-core 的 ServiceHost 构造函数签名一致：
# FASTFS_TEST_STORE_PATH_HOOK 决定 service_host.h 是否暴露带 capabilities
# 的构造函数。test-core 保持 PRIVATE，hook 不向其它消费者传染——
# append_identity_diagnostic 在 hook 下不写 ProgramData 日志，传染会静默
# 改变消费者 TU 的日志行为。
target_compile_definitions(test_fastfs_service PRIVATE
    FASTFS_TEST_STORE_PATH_HOOK=1
)
target_include_directories(test_fastfs_service PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_service PRIVATE
    fastfs-service-test-core
)

# FA10 SHARE-94：只验证唯一 Share37 测试 Service 的 Worker supervisor 接入门禁；
# 不启动 SCM/Worker，也不开放 persistent SUBMIT。
add_executable(test_fastfs_service_worker_test_admission
    tests/test_fastfs_service_worker_test_admission.cpp
)
# 该目标的 TU 必须与 fastfs-service-share37-test-core 的宏集合**完全一致**：
# - FASTFS_TEST_STORE_PATH_HOOK 决定 service_host.h 的 ServiceHost 构造函数形态；
# - FASTFS_TEST_SERVICE_WORKER_SUPERVISOR 在 service_worker_supervisor.h 里
#   **增加一个数据成员**（test_worker_executable_path_），而 ServiceHost 按值持有
#   ServiceWorkerSupervisor —— 宏集合不一致会让消费方看到的 ServiceHost 尺寸小于
#   库里的实际尺寸，栈上对象写越界并踩坏相邻变量（表现为 free() 里 SIGSEGV）。
# - FASTFS_TEST_SHARE37_SCM_SERVICE 决定 service_protocol.h 的 Service 名常量。
# test-core 保持 PRIVATE，hook 不向其它消费者传染——
# append_identity_diagnostic 在 hook 下不写 ProgramData 日志，传染会静默
# 改变消费者 TU 的日志行为。
target_compile_definitions(test_fastfs_service_worker_test_admission PRIVATE
    FASTFS_TEST_STORE_PATH_HOOK=1
    FASTFS_TEST_SHARE37_SCM_SERVICE=1
    FASTFS_TEST_SERVICE_WORKER_SUPERVISOR=1
)
target_include_directories(test_fastfs_service_worker_test_admission PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_service_worker_test_admission PRIVATE
    fastfs-service-share37-test-core
)

# FA10 S2：bounded Service-owned async launch executor; no Worker/SCM side effects.
add_executable(test_fastfs_service_worker_launch_queue
    tests/test_fastfs_service_worker_launch_queue.cpp
)
target_include_directories(test_fastfs_service_worker_launch_queue PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_service_worker_launch_queue PRIVATE
    fastfs-service-core
)

# FA10 SHARE-46：volatile、bounded、Service-epoch scoped MOUNT operation ledger。
add_executable(test_fastfs_service_mount_operation
    tests/test_fastfs_service_mount_operation.cpp
)
target_include_directories(test_fastfs_service_mount_operation PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_service_mount_operation PRIVATE
    fastfs-service-core
)

# FA10 S2：真实子进程、Service-token SID DACL 与 private control-pipe peer 绑定。
# 测试变体只把本测试 EXE 当作 child image，不接受任意 launcher。
add_library(fastfs-service-worker-supervisor-test STATIC
    src/runtime/service/service_worker_supervisor.cpp
)
target_include_directories(fastfs-service-worker-supervisor-test PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(fastfs-service-worker-supervisor-test PRIVATE
    FASTFS_TEST_SERVICE_WORKER_SUPERVISOR=1
    _WIN32_WINNT=0x0A00
    WINVER=0x0A00
)
target_link_libraries(fastfs-service-worker-supervisor-test PUBLIC
    fastfs-service-core
    advapi32
    bcrypt
)

# SHARE-98/99 正向 Host lifecycle E2E：以同一隔离 test image 充当 Service 与
# synthetic Worker，覆盖 Ready reattach 和 Accepted 首启；不接触 SCM。
add_library(fastfs-service-worker-recovery-test-core STATIC
    ${FASTFS_SERVICE_CORE_SOURCES}
)
target_include_directories(fastfs-service-worker-recovery-test-core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(fastfs-service-worker-recovery-test-core PUBLIC
    FASTFS_TEST_STORE_PATH_HOOK=1
    FASTFS_TEST_SERVICE_WORKER_SUPERVISOR=1
    _WIN32_WINNT=0x0A00
    WINVER=0x0A00
)
target_link_libraries(fastfs-service-worker-recovery-test-core PUBLIC
    fastfs-carrier-bootstrap-native
    fastfs-carrier-broker-codec
    fastfs-readonly-mount-root
    fastfs-persistent-mount-definition
    fastfs-bound-mount-definition
    fastfs-bound-mount-plan
    fastfs-carrier-binding
    fastfs-shared-content-store-test
    fastfs-worker-session
    fastfs-mount-plan
    fastfs-plugin-manifest
    advapi32 shell32 ole32 bcrypt
)

add_executable(test_fastfs_service_host_worker_recovery
    tests/test_fastfs_service_host_worker_recovery.cpp
)
target_include_directories(test_fastfs_service_host_worker_recovery PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_service_host_worker_recovery PRIVATE
    fastfs-service-worker-recovery-test-core
    fastfs-manager-core
    advapi32
)
target_link_options(test_fastfs_service_host_worker_recovery PRIVATE -municode)
add_dependencies(test_fastfs_service_host_worker_recovery fastfs-mount)
add_dependencies(test_fastfs_service_host_worker_recovery fastfs-mount-initial-ready-test)
# Supervisor 子进程使用收敛环境，不继承测试 shell 的 MinGW PATH。
# fresh build 必须提供这三个直接 PE 依赖，才能验证 Worker 行为。
foreach(_recovery_runtime IN ITEMS libgcc_s_seh-1.dll libstdc++-6.dll libwinpthread-1.dll)
    add_custom_command(TARGET test_fastfs_service_host_worker_recovery POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${MSYS2_MINGW64_BIN_DIR}/${_recovery_runtime}"
            "$<TARGET_FILE_DIR:test_fastfs_service_host_worker_recovery>/")
endforeach()

# FA10 SHARE-128：隔离 ServiceHost 的 shared-base Accepted dispatch → graceful
# STOP → OwnerPin release → Removed/finalizer；不注册 public SUBMIT/REMOVE route，
# 不连接 SCM/FastFS production pipe。
add_executable(test_fastfs_service_host_shared_remove
    tests/test_fastfs_service_host_shared_remove.cpp
)
target_include_directories(test_fastfs_service_host_shared_remove PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_service_host_shared_remove PRIVATE
    fastfs-service-worker-recovery-test-core
    fastfs-manager-core
    advapi32
)
target_link_options(test_fastfs_service_host_shared_remove PRIVATE -municode)
add_dependencies(test_fastfs_service_host_shared_remove
    test_fastfs_service_host_worker_recovery)

add_executable(test_fastfs_service_worker_supervisor
    tests/test_fastfs_service_worker_supervisor.cpp
)
target_include_directories(test_fastfs_service_worker_supervisor PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(test_fastfs_service_worker_supervisor PRIVATE
    FASTFS_TEST_SERVICE_WORKER_SUPERVISOR=1
)
target_link_libraries(test_fastfs_service_worker_supervisor PRIVATE
    fastfs-service-worker-supervisor-test
)
target_link_options(test_fastfs_service_worker_supervisor PRIVATE -municode)

# SHARE-107：验证受限 Job pin + wait-only start gate 可在父 Host 关闭后由新 Host 重开；
# 不设置 KILL_ON_JOB_CLOSE，也不接入真实 Service/Worker 生命周期。
add_executable(test_fastfs_service_worker_launch_job
    tests/test_fastfs_service_worker_launch_job.cpp
)
target_compile_definitions(test_fastfs_service_worker_launch_job PRIVATE
    _WIN32_WINNT=0x0A00
    WINVER=0x0A00
)
target_link_libraries(test_fastfs_service_worker_launch_job PRIVATE
    kernel32
)
target_link_options(test_fastfs_service_worker_launch_job PRIVATE -municode)

# SHARE-116：只读的跨 epoch Job/gate 重开、唯一成员与未触发 gate 证据；
# 不触碰固定 SCM，不从测试成功外推为 ServiceHost gated recovery 准入。
add_executable(test_fastfs_service_worker_gated_recovery_probe
    tests/test_fastfs_service_worker_gated_recovery_probe.cpp
    src/runtime/service/service_worker_gated_recovery_probe.cpp
)
target_compile_definitions(test_fastfs_service_worker_gated_recovery_probe PRIVATE
    _WIN32_WINNT=0x0A00
    WINVER=0x0A00
)
target_link_libraries(test_fastfs_service_worker_gated_recovery_probe PRIVATE
    kernel32
)
target_link_options(test_fastfs_service_worker_gated_recovery_probe PRIVATE -municode)

# FA10 SHARE-42：安装 bundle 的 owner/DACL/reparse 与句柄 pin 信任门禁。
# 测试库只放宽当前测试用户 owner，不链接 ServiceHost、SCM 或产品 Service。
add_library(fastfs-service-worker-bundle-trust-test STATIC
    src/runtime/service/service_worker_bundle_trust.cpp
)
target_include_directories(fastfs-service-worker-bundle-trust-test PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(fastfs-service-worker-bundle-trust-test PUBLIC
    FASTFS_TEST_WORKER_BUNDLE_TRUST=1
)
target_link_libraries(fastfs-service-worker-bundle-trust-test PUBLIC advapi32)

add_executable(test_fastfs_service_worker_bundle_trust
    tests/test_fastfs_service_worker_bundle_trust.cpp
)
target_include_directories(test_fastfs_service_worker_bundle_trust PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_service_worker_bundle_trust PRIVATE
    fastfs-service-worker-bundle-trust-test
    advapi32
    shell32
    ole32
)

# FA10 SHARE-42：仅由显式隔离 SCM harness 调用的真实 Service 身份探针；
# 不注册到 CTest，也不调用固定 FastFS 服务。
add_executable(test_fastfs_share42_service_identity
    tests/test_fastfs_share42_service_identity.cpp
    src/runtime/service/service_worker_bundle_trust.cpp
)
target_include_directories(test_fastfs_share42_service_identity PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_share42_service_identity PRIVATE
    advapi32
    shell32
    ole32
)
target_link_options(test_fastfs_share42_service_identity PRIVATE -municode)

# FA05-PROD-01：只验证安装配置/路径边界，不触碰本机 SCM。
add_executable(test_fastfs_service_installation
    tests/test_fastfs_service_installation.cpp
)
target_include_directories(test_fastfs_service_installation PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_service_installation PRIVATE
    fastfs-service-core
    advapi32
    shell32
)

# FA10 S2：Service-owned persistent mount declarative catalog，使用独立临时根。
add_executable(test_fastfs_persistent_mount_catalog
    tests/test_fastfs_persistent_mount_catalog.cpp
)
target_include_directories(test_fastfs_persistent_mount_catalog PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_persistent_mount_catalog PRIVATE
    fastfs-service-core
    advapi32
    bcrypt
)

# FA10 SHARE-81：在真实 journal/catalog 上验 Service-owned REMOVE 顺序；
# Worker/registry/Store 的 OS proof 使用显式隔离 runtime double，不接公开 pipe。
add_executable(test_fastfs_persistent_mount_removal_coordinator
    tests/test_fastfs_persistent_mount_removal_coordinator.cpp
)
target_include_directories(test_fastfs_persistent_mount_removal_coordinator PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_persistent_mount_removal_coordinator PRIVATE
    fastfs-service-core
    advapi32
    bcrypt
)

# FA10 S2：在唯一 ServiceHost 的隔离 pipe/ProgramData 下验证 catalog 启动加载。
add_executable(test_fastfs_persistent_mount_service
    tests/test_fastfs_persistent_mount_service.cpp
)
# 该目标的 TU 必须与 test-core 的 ServiceHost 构造函数签名一致：
# FASTFS_TEST_STORE_PATH_HOOK 决定 service_host.h 是否暴露带 capabilities
# 的构造函数。test-core 保持 PRIVATE，hook 不向其它消费者传染——
# append_identity_diagnostic 在 hook 下不写 ProgramData 日志，传染会静默
# 改变消费者 TU 的日志行为。
target_compile_definitions(test_fastfs_persistent_mount_service PRIVATE
    FASTFS_TEST_STORE_PATH_HOOK=1
)
target_include_directories(test_fastfs_persistent_mount_service PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_persistent_mount_service PRIVATE
    fastfs-service-test-core
    fastfs-manager-core
    advapi32
)

# FA10 SHARE-127：在唯一隔离 ServiceHost 上验证 shared OwnerPin 的 PIN/UNPIN
# dispatch cross-bind。只使用 test pipe、隔离 catalog/machine Store 和当前测试
# 进程身份；不开放 public shared PUT，不触碰 SCM/FastFS 生产根。
add_executable(test_fastfs_service_shared_pin_dispatch
    tests/test_fastfs_service_shared_pin_dispatch.cpp
)
# 该目标的 TU 必须与 test-core 的 ServiceHost 构造函数签名一致：
# FASTFS_TEST_STORE_PATH_HOOK 决定 service_host.h 是否暴露带 capabilities
# 的构造函数。test-core 保持 PRIVATE，hook 不向其它消费者传染——
# append_identity_diagnostic 在 hook 下不写 ProgramData 日志，传染会静默
# 改变消费者 TU 的日志行为。
target_compile_definitions(test_fastfs_service_shared_pin_dispatch PRIVATE
    FASTFS_TEST_STORE_PATH_HOOK=1
)
target_include_directories(test_fastfs_service_shared_pin_dispatch PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_service_shared_pin_dispatch PRIVATE
    fastfs-service-test-core
    advapi32
)

# FA10 SHARE-161：隔离 Service pipe 的 Manager prepare/import → Prepared grant
# 窄 E2E；不注册 public shared route，不连接固定 Service，不启动 Worker。
add_executable(test_fastfs_service_machine_shared_prepare
    tests/test_fastfs_service_machine_shared_prepare.cpp
)
target_include_directories(test_fastfs_service_machine_shared_prepare PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(test_fastfs_service_machine_shared_prepare PRIVATE
    FASTFS_TEST_STORE_PATH_HOOK=1
    FASTFS_TEST_SERVICE_WORKER_SUPERVISOR=1
)
target_link_libraries(test_fastfs_service_machine_shared_prepare PRIVATE
    fastfs-service-worker-recovery-test-core
    advapi32
)
target_link_options(test_fastfs_service_machine_shared_prepare PRIVATE -municode)
add_dependencies(test_fastfs_service_machine_shared_prepare fastfs-mount)

# FA10 SHARE-49: pure validation of the capability-gated v5 MOUNT/STATUS schema;
# does not connect a pipe or instantiate a Service.
add_executable(test_fastfs_service_persistent_mount_wire
    tests/test_fastfs_service_persistent_mount_wire.cpp
)
target_include_directories(test_fastfs_service_persistent_mount_wire PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

# FA03A：隔离 test-core 子进程的真实 named-pipe 协议/连接恢复专项；不安装 SCM 服务。
# 生产 fastfs-service 可能同时运行，因此默认测试不得占用固定 pipe；可选
# --production-probe 只连接现有固定 pipe 做 HELLO/HEALTH/能力只读核对。
add_executable(test_fastfs_service_protocol
    tests/test_fastfs_service_protocol.cpp
)
target_include_directories(test_fastfs_service_protocol PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_service_protocol PRIVATE
    fastfs-service-core
)
add_dependencies(test_fastfs_service_protocol fastfs-service-reconcile-test)

# FA03B：Service 身份/challenge 与 Resource Coordinator 状态机专项；不安装 SCM 服务。
add_executable(test_fastfs_service_security
    tests/test_fastfs_service_security.cpp
)
target_include_directories(test_fastfs_service_security PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_service_security PRIVATE
    fastfs-service-core
)

# FA05-I02B-6E-P0.7~P0.10：Service generation authority、持久 current、恢复与 lease wire 契约专项。
add_executable(test_fastfs_service_generation_authority
    tests/test_fastfs_service_generation_authority.cpp
)
target_include_directories(test_fastfs_service_generation_authority PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_service_generation_authority PRIVATE
    fastfs-service-core
)

add_executable(test_fastfs_service_pipe_security
    tests/test_fastfs_service_pipe_security.cpp
)
target_include_directories(test_fastfs_service_pipe_security PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_service_pipe_security PRIVATE
    fastfs-service-core
    advapi32
)

add_executable(test_fastfs_service_registration
    tests/test_fastfs_service_registration.cpp
)
target_include_directories(test_fastfs_service_registration PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_service_registration PRIVATE
    fastfs-service-core
    advapi32
)
# 注册认证专项需要 ProgramData 测试注入，使用禁用 SCM 管理的隔离宿主。
add_dependencies(test_fastfs_service_registration fastfs-service-reconcile-test)

add_executable(test_fastfs_resource_coordinator
    tests/test_fastfs_resource_coordinator.cpp
)
target_include_directories(test_fastfs_resource_coordinator PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_resource_coordinator PRIVATE
    fastfs-service-core
)

add_executable(test_fastfs_service_budget_wire
    tests/test_fastfs_service_budget_wire.cpp
)
target_include_directories(test_fastfs_service_budget_wire PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_service_budget_wire PRIVATE
    fastfs-service-core
)

# FA10 SHARE-109：Removing coordinator 内部 participant/registration bridge；
# 只使用隔离 test pipe 与普通 user-owned registration，不开放 wire capability。
add_executable(test_fastfs_service_removing_bridge
    tests/test_fastfs_service_removing_bridge.cpp
)
target_include_directories(test_fastfs_service_removing_bridge PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_service_removing_bridge PRIVATE
    fastfs-service-core
)

add_executable(test_fastfs_resource_persistence
    tests/test_fastfs_resource_persistence.cpp
)
target_include_directories(test_fastfs_resource_persistence PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_resource_persistence PRIVATE
    fastfs-service-core
)

add_executable(test_fastfs_service_budget_restart
    tests/test_fastfs_service_budget_restart.cpp
)
target_include_directories(test_fastfs_service_budget_restart PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_service_budget_restart PRIVATE
    fastfs-service-core
)
# 默认跨进程预算重启验收使用唯一 test pipe 和可注入 ProgramData 的测试宿主。
add_dependencies(test_fastfs_service_budget_restart fastfs-service-reconcile-test)

add_executable(test_fastfs_service_store_reconcile
    tests/test_fastfs_service_store_reconcile.cpp
)
target_include_directories(test_fastfs_service_store_reconcile PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_service_store_reconcile PRIVATE
    fastfs-service-core
)
add_dependencies(test_fastfs_service_store_reconcile fastfs-service-reconcile-test)

# FA05-I02A：Worker session/worker.json 只记录当前进程可验证事实，不执行恢复或 orphan 清理。
add_library(fastfs-worker-session STATIC
    src/runtime/worker/worker_session.cpp
    src/runtime/worker/worker_session_inspector.cpp
    src/runtime/worker/worker_recovery_policy.cpp
)
target_include_directories(fastfs-worker-session PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(fastfs-worker-session PUBLIC
    advapi32
)

# FA05-I02B-6B：独立的 Mount Worker plan 编解码小库。Manager 与 Worker 共同
# 链接本模块交换 plan 事实；它不包含 Backend/Frontend/plugin/decoder 或
# MountWorkerHost 数据面实现（handoff P0-2 模块边界）。
add_library(fastfs-mount-plan STATIC
    src/runtime/worker/mount_plan_codec.cpp
)
target_include_directories(fastfs-mount-plan PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

# FA07.37：独立默认关闭的 Worker 受绑 plan v11/v12 编解码器；仅 Worker 数据面边界，不接产品。
add_library(fastfs-bound-mount-plan STATIC
    src/runtime/worker/bound_mount_plan_codec.cpp
)
target_link_libraries(fastfs-bound-mount-plan PUBLIC
    fastfs-mount-plan fastfs-carrier-binding bcrypt)
target_link_libraries(fastfs-service-core PUBLIC fastfs-mount-plan)
target_link_libraries(fastfs-service-test-core PUBLIC fastfs-mount-plan)

# FA10 SHARE-87: 从 durable operation target 纯函数派生受限 Worker plan；
# 不创建进程或开放 persistent MOUNT/SUBMIT wire。
add_executable(test_fastfs_persistent_mount_worker_plan
    tests/test_fastfs_persistent_mount_worker_plan.cpp
)
target_include_directories(test_fastfs_persistent_mount_worker_plan PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_persistent_mount_worker_plan PRIVATE
    fastfs-service-core
    fastfs-mount-plan
)

# FA04-I00/I01：Mount Worker 读取版本化 plan、完成 Service registration，并在 Worker
# 内执行 BackendPlan/plugin/Frontend Ready gate；不把文件数据转发到 Service/Manager。
add_library(fastfs-mount-worker STATIC
    src/runtime/plugin/plugin_loader.cpp
    src/runtime/worker/mount_worker.cpp
    src/runtime/worker/bound_worker_activation_gate.cpp
)
target_include_directories(fastfs-mount-worker PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(fastfs-mount-worker PUBLIC
    fastfs-format-probe
    fastfs-mount-plan
    fastfs-mount-directory-identity
    fastfs-worker-session
    fastfs-worker-process-runner
    fastfs-worker-process-admission
    fastfs-readonly-mount-root
    fastfs-bound-mount-plan
    fastfs-carrier-user-facts-exchange
    fastfs-worker-carrier-binding-audit
    fastfs-service-peer-capture
    plyfs-runtime-config
    vfsbridge
    bcrypt
)
if(UNIONFS_PACKAGE_MODE STREQUAL "mit-only")
    target_compile_definitions(fastfs-mount-worker PRIVATE
        UNIONFS_PACKAGE_MIT_ONLY=1)
endif()

add_executable(fastfs-mount
    src/runtime/worker/mount_worker_main.cpp
)
set_target_properties(fastfs-mount PROPERTIES OUTPUT_NAME "plyfs-worker")
target_include_directories(fastfs-mount PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(fastfs-mount PRIVATE
    fastfs-mount-worker
)
target_link_options(fastfs-mount PRIVATE -municode)

# SHARE-122：仅用于隔离 partial initial READY 故障注入。该 Worker 在首个
# PLAN_ACCEPTED STATUS 后等待测试事件，正式 fastfs-mount 不包含此编译 seam。
add_library(fastfs-mount-worker-initial-ready-test STATIC
    src/runtime/plugin/plugin_loader.cpp
    src/runtime/worker/mount_worker.cpp
    src/runtime/worker/bound_worker_activation_gate.cpp
)
target_include_directories(fastfs-mount-worker-initial-ready-test PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(fastfs-mount-worker-initial-ready-test PRIVATE
    FASTFS_TEST_INITIAL_READY_BARRIER=1
)
target_link_libraries(fastfs-mount-worker-initial-ready-test PUBLIC
    fastfs-format-probe
    fastfs-mount-plan
    fastfs-mount-directory-identity
    fastfs-worker-session
    fastfs-worker-process-runner
    fastfs-worker-process-admission
    fastfs-readonly-mount-root
    fastfs-bound-mount-plan
    fastfs-carrier-user-facts-exchange
    fastfs-worker-carrier-binding-audit
    fastfs-service-peer-capture
    plyfs-runtime-config
    vfsbridge
    bcrypt
    fastfs-shared-content-store
)
if(UNIONFS_PACKAGE_MODE STREQUAL "mit-only")
    target_compile_definitions(fastfs-mount-worker-initial-ready-test PRIVATE
        UNIONFS_PACKAGE_MIT_ONLY=1)
endif()

add_executable(fastfs-mount-initial-ready-test
    src/runtime/worker/mount_worker_main.cpp
)
target_include_directories(fastfs-mount-initial-ready-test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(fastfs-mount-initial-ready-test PRIVATE
    FASTFS_TEST_INITIAL_READY_BARRIER=1
)
target_link_libraries(fastfs-mount-initial-ready-test PRIVATE
    fastfs-mount-worker-initial-ready-test
)
target_link_options(fastfs-mount-initial-ready-test PRIVATE -municode)
add_dependencies(fastfs-mount-initial-ready-test ${UNIONFS_PLUGIN_MANIFEST_TARGETS})
add_dependencies(fastfs-mount-initial-ready-test unionfs-plugin-manifest)

# FA07.43：独立受绑测试 Worker 变体（解码 v11/v12、在线 msg 46、BoundWorkerActivationGate）；
# 正式 fastfs-mount-worker 与 fastfs-mount 永不编译此测试宏与候选依赖。
add_library(fastfs-mount-worker-bound-test STATIC
    src/runtime/plugin/plugin_loader.cpp
    src/runtime/worker/mount_worker.cpp
    src/runtime/worker/bound_worker_activation_gate.cpp
)
target_include_directories(fastfs-mount-worker-bound-test PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(fastfs-mount-worker-bound-test PRIVATE
    FASTFS_TEST_BOUND_MOUNT_WORKER=1
    FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1
)
target_link_libraries(fastfs-mount-worker-bound-test PUBLIC
    fastfs-format-probe
    fastfs-mount-plan
    fastfs-mount-directory-identity
    fastfs-worker-session
    fastfs-worker-process-runner
    fastfs-worker-process-admission
    fastfs-readonly-mount-root
    fastfs-bound-mount-plan
    fastfs-carrier-user-facts-exchange-fixture
    fastfs-worker-carrier-binding-audit-fixture
    fastfs-service-peer-capture
    plyfs-runtime-config
    vfsbridge
    bcrypt
    fastfs-shared-content-store
)
if(UNIONFS_PACKAGE_MODE STREQUAL "mit-only")
    target_compile_definitions(fastfs-mount-worker-bound-test PRIVATE
        UNIONFS_PACKAGE_MIT_ONLY=1)
endif()

add_executable(fastfs-mount-bound-test
    src/runtime/worker/mount_worker_main.cpp
)
target_include_directories(fastfs-mount-bound-test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(fastfs-mount-bound-test PRIVATE
    FASTFS_TEST_BOUND_MOUNT_WORKER=1
)
target_link_libraries(fastfs-mount-bound-test PRIVATE
    fastfs-mount-worker-bound-test
)
target_link_options(fastfs-mount-bound-test PRIVATE -municode)
if(MINGW)
    target_compile_definitions(fastfs-mount-bound-test PRIVATE
        FASTFS_TEST_WRAP_BOUND_LOOKUP=1)
    target_link_options(fastfs-mount-bound-test PRIVATE
        "LINKER:--wrap=__imp_LookupAccountNameW")
endif()
add_dependencies(fastfs-mount-bound-test ${UNIONFS_PLUGIN_MANIFEST_TARGETS})
add_dependencies(fastfs-mount-bound-test unionfs-plugin-manifest)
foreach(_bound_worker_runtime IN ITEMS libgcc_s_seh-1.dll libstdc++-6.dll libwinpthread-1.dll)
    add_custom_command(TARGET fastfs-mount-bound-test POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${MSYS2_MINGW64_BIN_DIR}/${_bound_worker_runtime}"
            "$<TARGET_FILE_DIR:fastfs-mount-bound-test>/")
endforeach()

add_executable(test_fastfs_mount_worker
    tests/test_fastfs_mount_worker.cpp
)
target_include_directories(test_fastfs_mount_worker PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_mount_worker PRIVATE
    fastfs-mount-worker
    fastfs-format-probe
)
target_compile_definitions(test_fastfs_mount_worker PRIVATE
    UNIONFS_REAL_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
)
add_dependencies(test_fastfs_mount_worker
    fastfs-service-reconcile-test fastfs-service-share37-test fastfs-mount)

# FA05-PROD-03B：真实 Worker 的 reserve/commit/usage/release 生命周期专项；
# Service 仅在当前用户进程内运行，不安装 SCM、不开放 production capability。
add_executable(test_fastfs_worker_budget_lifecycle
    tests/test_fastfs_worker_budget_lifecycle.cpp
)
target_include_directories(test_fastfs_worker_budget_lifecycle PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_worker_budget_lifecycle PRIVATE
    fastfs-mount-worker
    fastfs-service-core
)
target_compile_definitions(test_fastfs_worker_budget_lifecycle PRIVATE
    UNIONFS_REAL_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
)
add_dependencies(test_fastfs_worker_budget_lifecycle fastfs-mount unionfs-plugin-manifest)

add_executable(test_fastfs_worker_budget_ack
    tests/test_fastfs_worker_budget_ack.cpp
)
target_include_directories(test_fastfs_worker_budget_ack PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

add_executable(test_fastfs_worker_session
    tests/test_fastfs_worker_session.cpp
)
target_include_directories(test_fastfs_worker_session PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_worker_session PRIVATE
    fastfs-worker-session
)

# FA10 S2：纯准入矩阵；不启动/接管 Worker，不触碰 Store 或 SCM。
add_executable(test_fastfs_worker_recovery_policy
    tests/test_fastfs_worker_recovery_policy.cpp
)
target_include_directories(test_fastfs_worker_recovery_policy PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_worker_recovery_policy PRIVATE
    fastfs-worker-session
)

# FA05-I02B-6D：Normal Mount Process Runner 的 Token/Job/句柄继承纯策略专项；
# 不打开 Token、创建 Job 或启动目标进程。
add_executable(test_fastfs_worker_process_policy
    tests/test_fastfs_worker_process_policy.cpp
)
target_include_directories(test_fastfs_worker_process_policy PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

# FA05-I02B-6D：Normal Mount runner 首个私有 slice；只提供 bounded UTF-8/
# Windows command-line 构造，不创建 Token、Job 或目标进程，也不接 Worker RUN。
add_library(fastfs-worker-process-command STATIC
    src/runtime/worker/normal_process_command.cpp
)
target_include_directories(fastfs-worker-process-command PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

add_executable(test_fastfs_worker_process_command
    tests/test_fastfs_worker_process_command.cpp
)
target_include_directories(test_fastfs_worker_process_command PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_worker_process_command PRIVATE
    fastfs-worker-process-command
)

# FA05-I02B-6D：Normal Mount runner 私有 Process/Job lifecycle；由 MountWorkerHost
# 在受控 plan fixture 中接线，Manager production capability 仍不发布。
add_library(fastfs-worker-process-runner STATIC
    src/runtime/worker/normal_process_runner.cpp
    src/runtime/worker/normal_process_owner.cpp
)
target_include_directories(fastfs-worker-process-runner PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(fastfs-worker-process-runner PUBLIC
    fastfs-worker-process-command
    advapi32
)

add_executable(test_fastfs_worker_process_runner
    tests/test_fastfs_worker_process_runner.cpp
)
target_include_directories(test_fastfs_worker_process_runner PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_worker_process_runner PRIVATE
    fastfs-worker-process-runner
)

add_executable(test_fastfs_worker_process_owner
    tests/test_fastfs_worker_process_owner.cpp
)
target_include_directories(test_fastfs_worker_process_owner PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_worker_process_owner PRIVATE
    fastfs-worker-process-runner
)

# FA05-I02B-6D：Normal Mount RUN admission/control-owner 策略；策略库只记录 bounded
# request-key/身份/能力/断线/STOP 事实，真实 Process/Job 与 Worker pipe 由 Host 接线。
add_library(fastfs-worker-process-admission STATIC
    src/runtime/worker/normal_process_admission.cpp
    src/runtime/worker/normal_process_control_owner.cpp
)
target_include_directories(fastfs-worker-process-admission PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

add_executable(test_fastfs_worker_process_admission
    tests/test_fastfs_worker_process_admission.cpp
)
target_include_directories(test_fastfs_worker_process_admission PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_worker_process_admission PRIVATE
    fastfs-worker-process-admission
)

add_executable(test_fastfs_worker_process_control_owner
    tests/test_fastfs_worker_process_control_owner.cpp
)
target_include_directories(test_fastfs_worker_process_control_owner PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_worker_process_control_owner PRIVATE
    fastfs-worker-process-admission
)

# FA10D：独立 readonly ViewGeneration/SnapshotDescriptor。它只消费
# VfsViewSource 并持久化可复核工件，不接 Manager/Worker/wire/capability。
add_library(fastfs-view-generation STATIC
    src/runtime/view_generation/view_generation.cpp
    src/runtime/view_generation/snapshot_codec.cpp
    src/runtime/view_generation/snapshot_store_win.cpp
)
target_include_directories(fastfs-view-generation PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(fastfs-view-generation PUBLIC
    vfsbridge
    bcrypt
)
# Worker session inspector 只在 descriptor reference 验证入口重开 immutable .vgs；
# 保持该依赖显式，避免把跨进程校验降级成 ID-only 检查。
target_link_libraries(fastfs-worker-session PUBLIC
    fastfs-view-generation
)
# FA10D 1B：Worker 在 Frontend Ready 后持有真实 ViewGenerationProvider；
# provider 仍是 Worker 的唯一 owner，不进入 Manager/Service 数据面。
target_link_libraries(fastfs-mount-worker PRIVATE
    fastfs-view-generation
)

add_executable(test_fastfs_view_generation
    tests/test_fastfs_view_generation.cpp
)
target_include_directories(test_fastfs_view_generation PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_view_generation PRIVATE
    fastfs-view-generation
)

# FA10A.1～FA10A.5：独立 per-user SharedContentStore 与 reservation/index/
# lease/pin/maintenance/fault 控制面协议骨架。只负责对象规范编码、staging/streaming digest、不可变
# final/index 发布和内存状态机校验；Service pipe 仅复用 reservation/index 控制面，不接对象字节、
# Archive、Dwarfs 或 Inject 热路径。
add_library(fastfs-shared-content-store STATIC
    src/runtime/resources/shared_content_store/shared_content_store.cpp
    src/runtime/resources/shared_content_store/service_pinned_object_view.cpp
    src/runtime/resources/shared_content_store/owner_pin_journal.cpp
    src/runtime/resources/shared_content_store/reservation_index_adapter.cpp
    src/runtime/resources/shared_content_store/service_store_client.cpp
    src/runtime/resources/shared_content_store/service_store_maintenance.cpp
    src/runtime/resources/shared_content_store/machine_store_root.cpp
)
target_include_directories(fastfs-shared-content-store PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(fastfs-shared-content-store PUBLIC
    bcrypt advapi32
)
target_link_libraries(fastfs-mount-worker PUBLIC
    fastfs-shared-content-store
)

# FA10A Service authority 当前复用同一份 reservation/index 状态机；Service
# 只调用控制面，不读取对象字节，也不把该接线提升为生产 capability。
target_link_libraries(fastfs-service-core PUBLIC
    fastfs-shared-content-store
)

add_executable(test_fastfs_shared_content_store
    tests/test_fastfs_shared_content_store.cpp
)
target_include_directories(test_fastfs_shared_content_store PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_shared_content_store PRIVATE
    fastfs-shared-content-store
)

# SHARE-06：仅测试目标编译的调用者 Token 源文件导入/同内容复用原型。
# 不把机器域导入符号接入正式 Service/Store 静态库或生产 capability。
add_executable(test_fastfs_machine_raw_import
    tests/test_fastfs_machine_raw_import.cpp
    src/runtime/resources/shared_content_store/machine_raw_import.cpp
    src/runtime/resources/shared_content_store/machine_store_root.cpp
)
target_include_directories(test_fastfs_machine_raw_import PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_machine_raw_import PRIVATE
    fastfs-shared-content-store fastfs-service-core advapi32
)
target_link_options(test_fastfs_machine_raw_import PRIVATE -municode)

# FA10-SHARE-01/28/40：隔离验证同 final 多进程读取、显式 DACL 命名 section 与无名称只读句柄定向复制。
# 手动运行；不注册会自动创建全局缓存或接入生产 Service 的 CTest。
add_executable(test_fastfs_shared_content_store_mapping
    tests/test_fastfs_shared_content_store_mapping.cpp
    # 仅这个手动测试目标单独编译 Store，以免注入钩子进入生产静态库。
    src/runtime/resources/shared_content_store/shared_content_store.cpp
    src/runtime/resources/shared_content_store/reservation_index_adapter.cpp
    src/runtime/service/service_security.cpp
    src/runtime/service/service_pipe_security.cpp
    src/runtime/service/service_section_handoff.cpp
)
add_executable(test_fastfs_owner_pin_journal
    tests/test_fastfs_owner_pin_journal.cpp
)
target_include_directories(test_fastfs_owner_pin_journal PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_owner_pin_journal PRIVATE
    fastfs-shared-content-store
)
target_link_options(test_fastfs_owner_pin_journal PRIVATE -municode)
if(UNIONFS_BUILD_DWARFS)
    # GPL-dependent 后端专项不进入 MIT-only 目标闭包。
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_fastfs_dwarfs_section_reader.cpp")
        add_executable(test_fastfs_dwarfs_section_reader
            tests/test_fastfs_dwarfs_section_reader.cpp
            "${PLYFS_PLUGINS_GPL_DIR}/src/backends/dwarfs_backend.cpp"
        )
        target_include_directories(test_fastfs_dwarfs_section_reader PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/src
            ${PLYFS_PLUGINS_GPL_DIR}/src
            ${PLYFS_BACKENDS_DIR}/src
        )
        target_link_libraries(test_fastfs_dwarfs_section_reader PRIVATE
            fastfs-shared-content-store bcrypt
        )
        target_link_options(test_fastfs_dwarfs_section_reader PRIVATE -municode)
        target_compile_definitions(test_fastfs_dwarfs_section_reader PRIVATE
            FASTFS_TEST_DWARFS_BACKEND=1
        )
    endif()
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_fastfs_projfs_acl_probe.cpp")
        add_executable(test_fastfs_projfs_acl_probe
            tests/test_fastfs_projfs_acl_probe.cpp
            src/runtime/plugin/plugin_loader.cpp
            src/runtime/resources/shared_content_store/machine_store_root.cpp
        )
        target_include_directories(test_fastfs_projfs_acl_probe PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/src
        )
        target_link_libraries(test_fastfs_projfs_acl_probe PRIVATE
            vfsbridge fastfs-plugin-manifest fastfs-shared-content-store advapi32 bcrypt)
        target_link_options(test_fastfs_projfs_acl_probe PRIVATE -municode)
    endif()
endif()
target_compile_definitions(test_fastfs_shared_content_store_mapping PRIVATE
    FASTFS_TEST_STORE_PATH_HOOK=1
)
target_include_directories(test_fastfs_shared_content_store_mapping PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_shared_content_store_mapping PRIVATE
    bcrypt advapi32 psapi
)
target_link_options(test_fastfs_shared_content_store_mapping PRIVATE -municode)

add_executable(test_fastfs_shared_content_store_adapter
    tests/test_fastfs_shared_content_store_adapter.cpp
)
target_include_directories(test_fastfs_shared_content_store_adapter PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_shared_content_store_adapter PRIVATE
    fastfs-shared-content-store
)

add_executable(test_fastfs_shared_content_store_lease
    tests/test_fastfs_shared_content_store_lease.cpp
)
target_include_directories(test_fastfs_shared_content_store_lease PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_shared_content_store_lease PRIVATE
    fastfs-shared-content-store
)

add_executable(test_fastfs_shared_content_store_maintenance
    tests/test_fastfs_shared_content_store_maintenance.cpp
)
target_include_directories(test_fastfs_shared_content_store_maintenance PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_shared_content_store_maintenance PRIVATE
    fastfs-shared-content-store
)

add_executable(test_fastfs_shared_content_store_faults
    tests/test_fastfs_shared_content_store_faults.cpp
)
target_include_directories(test_fastfs_shared_content_store_faults PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_shared_content_store_faults PRIVATE
    fastfs-shared-content-store
)
target_link_options(test_fastfs_shared_content_store_faults PRIVATE -municode)

add_executable(test_fastfs_shared_content_store_ledger
    tests/test_fastfs_shared_content_store_ledger.cpp
)
target_include_directories(test_fastfs_shared_content_store_ledger PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_shared_content_store_ledger PRIVATE
    fastfs-service-core
)

add_executable(test_fastfs_shared_content_store_client
    tests/test_fastfs_shared_content_store_client.cpp
    # 仅独立客户端 E2E 编译应答丢失故障点，不污染正式 Store client 静态库。
    src/runtime/resources/shared_content_store/service_store_client.cpp
)
target_compile_definitions(test_fastfs_shared_content_store_client PRIVATE
    FASTFS_TEST_DROP_PIN_REPLY=1
)
target_include_directories(test_fastfs_shared_content_store_client PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_shared_content_store_client PRIVATE
    fastfs-service-core
)
add_dependencies(test_fastfs_shared_content_store_client fastfs-service-reconcile-test)

# FA10A：真实第二用户 Store domain authorization。该测试需要一个已登录的
# 第二用户 PID，并由提升父进程复制其 token；仅提供手工目标，不注册普通 CTest，
# 也不触碰 SCM/LocalService 生产实例。
add_executable(test_fastfs_shared_content_store_cross_user
    tests/test_fastfs_shared_content_store_cross_user.cpp
)
target_include_directories(test_fastfs_shared_content_store_cross_user PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_shared_content_store_cross_user PRIVATE
    fastfs-service-core
)
add_dependencies(test_fastfs_shared_content_store_cross_user fastfs-service-reconcile-test)

# FA04-I01：Worker 与现有 CLI 共用同一插件目录和 artifact manifest。显式
# 建立依赖，保证只构建 Worker/专项测试时也先生成可验证的插件闭包；Worker
# 本身仍只按 BackendPlan/Frontend 结果加载固定名称，不扫描 plugins/。
add_dependencies(fastfs-mount ${UNIONFS_PLUGIN_MANIFEST_TARGETS})
add_dependencies(test_fastfs_mount_worker ${UNIONFS_PLUGIN_MANIFEST_TARGETS})
add_dependencies(fastfs-mount unionfs-plugin-manifest)
add_dependencies(test_fastfs_mount_worker unionfs-plugin-manifest)

# FA05-I00/I01/I02B：每登录会话一个 Manager 的 public pipe、单实例锁、用户 runtime
# 状态、session 扫描和 mount control。Manager 只调用 mount plan 序列化 API，不加载
# Backend/Frontend/plugin，也不代理文件数据热路径。
# FA06.05：纯控制面文本/wire client adapter；无 Worker/Service/data-plane 依赖。
add_library(fastfs-manager-open-mount-codec STATIC src/runtime/manager/manager_open_mount_codec.cpp)
target_include_directories(fastfs-manager-open-mount-codec PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
add_executable(test_fastfs_manager_open_mount_codec tests/test_fastfs_manager_open_mount_codec.cpp)
target_link_libraries(test_fastfs_manager_open_mount_codec PRIVATE fastfs-manager-open-mount-codec)

set(FASTFS_MANAGER_CORE_SOURCES
    src/runtime/manager/caller_mount_outbox.cpp
    src/runtime/manager/manager_instance.cpp
    src/runtime/manager/manager_host.cpp
    src/runtime/manager/manager_runtime.cpp
    src/runtime/manager/manager_service_client.cpp
    src/runtime/manager/manager_mount_state.cpp
    src/runtime/manager/manager_mount_control_index.cpp
    src/runtime/manager/manager_mount_identity_selection.cpp
    src/runtime/manager/manager_mount_terminal_decision.cpp
    src/runtime/manager/manager_session_claim.cpp
    src/runtime/manager/manager_run_ledger.cpp
    src/runtime/manager/worker_control_owner.cpp
    src/runtime/manager/worker_reconnect_server.cpp
)
add_library(fastfs-manager-core STATIC ${FASTFS_MANAGER_CORE_SOURCES})
target_include_directories(fastfs-manager-core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(fastfs-manager-core PUBLIC
    fastfs-manager-open-mount-codec
    fastfs-manager-mount-request-journal
    fastfs-persistent-mount-definition
    fastfs-bound-mount-definition
    fastfs-manager-carrier-leaf-lease
    fastfs-mount-plan
    fastfs-mount-directory-identity
    fastfs-worker-session
    plyfs-runtime-config
    bcrypt
    advapi32
)

# FA07.44：仅隔离 3 进程 E2E 测试专用 Manager Fixture 静态库；生产 fastfs-manager 无 fixture。
add_library(fastfs-manager-core-bound-test STATIC ${FASTFS_MANAGER_CORE_SOURCES})
target_include_directories(fastfs-manager-core-bound-test PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(fastfs-manager-core-bound-test PUBLIC
    FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1
)
target_link_libraries(fastfs-manager-core-bound-test PUBLIC
    fastfs-manager-open-mount-codec
    fastfs-manager-mount-request-journal
    fastfs-persistent-mount-definition
    fastfs-bound-mount-definition
    fastfs-manager-carrier-leaf-lease-fixture
    fastfs-mount-plan
    fastfs-mount-directory-identity
    fastfs-worker-session
    plyfs-runtime-config
    bcrypt
    advapi32
)
target_link_libraries(test_fastfs_mount_worker PRIVATE
    fastfs-manager-core
)

add_executable(fastfs-manager
    src/runtime/manager/manager_main.cpp
)
set_target_properties(fastfs-manager PROPERTIES OUTPUT_NAME "plyfs-manager")
target_include_directories(fastfs-manager PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(fastfs-manager PRIVATE
    fastfs-manager-core
)
target_link_options(fastfs-manager PRIVATE -municode)

# FA11 发布前置：安装目标统一写入项目版本。可选插件仅在 target 存在时接入，
# mit-only 不会因不存在的 WinFsp/Dokan/Dwarfs target 被重新启用。
if(NOT _UNIONFS_EXTERNAL_PLYFS)
    unionfs_add_version_resource(vfsbridge VFT_DLL "plyfs.dll" "plyfs" "PlyFS VFS bridge")
endif()
unionfs_add_version_resource(unionfs_shared VFT_DLL "plyfs-overlay.dll" "plyfs-overlay" "PlyFS overlay core")
unionfs_add_version_resource(projfs-frontend VFT_DLL "projfs-frontend.dll" "projfs-frontend" "FastFS ProjFS frontend")
unionfs_add_version_resource(winfsp-frontend VFT_DLL "winfsp-frontend.dll" "winfsp-frontend" "FastFS WinFsp frontend")
unionfs_add_version_resource(dokany-frontend VFT_DLL "dokany-frontend.dll" "dokany-frontend" "FastFS Dokany frontend")
unionfs_add_version_resource(dwarfs-backend VFT_DLL "dwarfs-backend.dll" "dwarfs-backend" "FastFS Dwarfs backend")
unionfs_add_version_resource(archive-backend VFT_DLL "archive-backend.dll" "archive-backend" "FastFS Archive backend")
unionfs_add_version_resource(squashfs-backend VFT_DLL "squashfs-backend.dll" "squashfs-backend" "FastFS SquashFS backend")
unionfs_add_version_resource(git-backend VFT_DLL "git-backend.dll" "git-backend" "FastFS Git backend")
unionfs_add_version_resource(fat-backend VFT_DLL "fat-backend.dll" "fat-backend" "FastFS FAT32 backend")
unionfs_add_version_resource(ext2-backend VFT_DLL "ext2-backend.dll" "ext2-backend" "FastFS ext2 backend")
unionfs_add_version_resource(exfat-backend VFT_DLL "exfat-backend.dll" "exfat-backend" "FastFS exFAT backend")
unionfs_add_version_resource(iso-backend VFT_DLL "iso-backend.dll" "iso-backend" "FastFS ISO9660 backend")
unionfs_add_version_resource(erofs-backend VFT_DLL "erofs-backend.dll" "erofs-backend" "FastFS EROFS backend")
unionfs_add_version_resource(udf-backend VFT_DLL "udf-backend.dll" "udf-backend" "FastFS UDF backend")
unionfs_add_version_resource(asar-backend VFT_DLL "asar-backend.dll" "asar-backend" "FastFS ASAR backend")
unionfs_add_version_resource(f2fs-backend VFT_DLL "f2fs-backend.dll" "f2fs-backend" "FastFS F2FS readonly backend")
unionfs_add_version_resource(wim-backend VFT_DLL "wim-backend.dll" "wim-backend" "FastFS WIM readonly backend")
unionfs_add_version_resource(apfs-backend VFT_DLL "apfs-backend.dll" "apfs-backend" "FastFS APFS readonly backend")
unionfs_add_version_resource(ntfs-backend VFT_DLL "ntfs-backend.dll" "ntfs-backend" "FastFS NTFS-3G backend")
unionfs_add_version_resource(fuse2fs-backend VFT_DLL "fuse2fs-backend.dll" "fuse2fs-backend" "FastFS fuse2fs ext4 backend")
unionfs_add_version_resource(btrfs-backend VFT_DLL "btrfs-backend.dll" "btrfs-backend" "FastFS Btrfs readonly backend")
unionfs_add_version_resource(xfs-backend VFT_DLL "xfs-backend.dll" "xfs-backend" "FastFS XFS readonly backend")
unionfs_add_version_resource(sftp-backend VFT_DLL "sftp-backend.dll" "sftp-backend" "PlyFS SFTP readonly backend")
unionfs_add_version_resource(dwarfs-union VFT_APP "dwarfs-union.exe" "dwarfs-union" "FastFS compatibility CLI")
unionfs_add_version_resource(fastfsctl VFT_APP "fastfsctl.exe" "fastfsctl" "FastFS product CLI")
unionfs_add_version_resource(plyfs VFT_APP "plyfs.exe" "plyfs" "PlyFS unified CLI")
unionfs_add_version_resource(plyfs-sshfs VFT_APP "plyfs-sshfs.exe" "plyfs-sshfs" "PlyFS driverless SSHFS CLI")
unionfs_add_version_resource(cowgit VFT_APP "cowgit.exe" "cowgit" "CowGit instant COW Git workspace CLI")
unionfs_add_version_resource(git-cow VFT_APP "git-cow.exe" "git-cow" "CowGit Git subcommand plugin")
unionfs_add_version_resource(plyfs-rescue VFT_APP "plyfs-rescue.exe" "plyfs-rescue" "PlyFS standalone portable CoW & PLYSLAB3 rescue CLI")
unionfs_add_version_resource(plyfs-env VFT_APP "plyfs-env.exe" "plyfs-env" "PlyFS native environment & dedup control-plane CLI")
unionfs_add_version_resource(fastfs-service VFT_APP "plyfs-service.exe" "plyfs-service" "PlyFS service host")
unionfs_add_version_resource(fastfs-mount VFT_APP "plyfs-worker.exe" "plyfs-worker" "PlyFS mount worker")
unionfs_add_version_resource(fastfs-manager VFT_APP "plyfs-manager.exe" "plyfs-manager" "PlyFS user manager")

target_sources(dwarfs-union PRIVATE
    src/runtime/manager/manager_client.h
)
add_dependencies(dwarfs-union fastfs-manager)
add_dependencies(fastfsctl fastfs-manager fastfs-mount ${UNIONFS_PLUGIN_MANIFEST_TARGETS})
add_dependencies(plyfs fastfs-manager fastfs-mount ${UNIONFS_PLUGIN_MANIFEST_TARGETS})
add_dependencies(plyfs-sshfs plyfs)
add_dependencies(cowgit ${UNIONFS_PLUGIN_MANIFEST_TARGETS})
add_dependencies(git-cow ${UNIONFS_PLUGIN_MANIFEST_TARGETS})
if(_UNIONFS_EXTERNAL_PLYFS)
    install(TARGETS unionfs_shared fastfs-mount
                    fastfs-manager plyfs plyfs-sshfs cowgit git-cow
                    fastfs-shell-command fastfs-shell-open fastfs-shell-register
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    )
    install(FILES $<TARGET_FILE:plyfs::plyfs>
        DESTINATION ${CMAKE_INSTALL_BINDIR}
    )
else()
    install(TARGETS vfsbridge unionfs_shared fastfs-mount
                    fastfs-manager plyfs plyfs-sshfs cowgit git-cow
                    fastfs-shell-command fastfs-shell-open fastfs-shell-register
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    )
endif()

install(FILES
    "${CMAKE_CURRENT_SOURCE_DIR}/tools/plyfs-env.py"
    "${CMAKE_CURRENT_SOURCE_DIR}/tools/plyfs_env_store.py"
    "${CMAKE_CURRENT_SOURCE_DIR}/tools/mkfs-tool.py"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/plyfs/tools"
)

# REL-4 安装期许可文本、机器可读清单与 THIRD_PARTY_NOTICES.txt 打包。
# 必须在核心产物、插件与可选 dwarfs.dll 闭包复制完成后、安装闭包门禁之前运行。
set(UNIONFS_INSTALL_LICENSES_SCRIPT
    "${CMAKE_CURRENT_BINARY_DIR}/install-fastfs-licenses.cmake")
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/install-fastfs-licenses.cmake.in"
    "${UNIONFS_INSTALL_LICENSES_SCRIPT}"
    @ONLY
)
install(SCRIPT "${UNIONFS_INSTALL_LICENSES_SCRIPT}")

# 安装阶段门禁：按本次 configure 生成的插件 allowlist、核心二进制、动态闭包
# 与 REL-4 许可清单检查实际 install prefix，避免“构建目录可运行、独立安装目录缺文件”的回归。
set(UNIONFS_INSTALL_VERIFY_SCRIPT
    "${CMAKE_CURRENT_BINARY_DIR}/verify-fastfs-install.cmake")
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/verify-fastfs-install.cmake.in"
    "${UNIONFS_INSTALL_VERIFY_SCRIPT}"
    @ONLY
)
install(SCRIPT "${UNIONFS_INSTALL_VERIFY_SCRIPT}")

# FA05-I02B-6D：产品入口只做本地参数/绝对路径的 bounded 失败校验；
# 真正 SCM/ProjFS/Worker E2E 由独立产品命令记录，避免 CTest 隐式触碰 SCM。
add_executable(test_fastfs_product_entry
    tests/test_fastfs_product_entry.cpp
)
target_include_directories(test_fastfs_product_entry PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_product_entry PRIVATE
    fastfs-manager-client
)

# FA06：通过真实 fastfsctl.exe 验证 probe/mount/list/status/unmount/run 的
# stdout/stderr、JSON 和退出码。
add_executable(test_fastfsctl_cli
    tests/test_fastfsctl_cli.cpp
)
target_link_libraries(test_fastfsctl_cli PRIVATE
    kernel32
)
target_link_options(test_fastfsctl_cli PRIVATE -municode)
add_dependencies(test_fastfsctl_cli fastfsctl plyfs dwarfs-union)

# M1.3：ProjFS 环境前检、引导与异常残影清理专项单测
add_executable(test_projfs_preflight
    tests/test_projfs_preflight.cpp
)
target_include_directories(test_projfs_preflight PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_projfs_preflight PRIVATE
    fastfs-projfs-preflight
    kernel32
)
add_dependencies(test_projfs_preflight fastfsctl)

# 6C 真实满载 admission 专项：只对测试副本缩小 registry 实现容量，
# 产品 fastfs-manager 仍使用协议定义的 1024 上限；wire/list 校验不随之改变。
add_library(fastfs-manager-core-capacity-test STATIC
    src/runtime/manager/caller_mount_outbox.cpp
    src/runtime/manager/manager_instance.cpp
    src/runtime/manager/manager_host.cpp
    src/runtime/manager/manager_runtime.cpp
    src/runtime/manager/manager_service_client.cpp
    src/runtime/manager/manager_mount_state.cpp
    src/runtime/manager/manager_mount_control_index.cpp
    src/runtime/manager/manager_mount_identity_selection.cpp
    src/runtime/manager/manager_mount_terminal_decision.cpp
    src/runtime/manager/manager_session_claim.cpp
    src/runtime/manager/manager_run_ledger.cpp
    src/runtime/manager/worker_control_owner.cpp
    src/runtime/manager/worker_reconnect_server.cpp
)
target_include_directories(fastfs-manager-core-capacity-test PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(fastfs-manager-core-capacity-test PRIVATE
    FASTFS_MANAGER_REGISTRY_CAPACITY=4
)
target_link_libraries(fastfs-manager-core-capacity-test PUBLIC
    fastfs-manager-open-mount-codec
    fastfs-manager-mount-request-journal
    fastfs-persistent-mount-definition
    fastfs-bound-mount-definition
    fastfs-manager-carrier-leaf-lease
    fastfs-mount-plan
    fastfs-mount-directory-identity
    fastfs-worker-session
    plyfs-runtime-config
    bcrypt
    advapi32
)

add_executable(fastfs-manager-capacity-test
    src/runtime/manager/manager_main.cpp
)
target_include_directories(fastfs-manager-capacity-test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(fastfs-manager-capacity-test PRIVATE
    fastfs-manager-core-capacity-test
)
target_link_options(fastfs-manager-capacity-test PRIVATE -municode)

add_executable(test_fastfs_manager
    tests/test_fastfs_manager.cpp
)
target_include_directories(test_fastfs_manager PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_manager PRIVATE
    fastfs-manager-core
)
add_dependencies(test_fastfs_manager fastfs-manager)

# FA05-I02B-6A：Manager MOUNT 固定宽度 schema、bounded span、模式组合和
# request-key 作用域；不启动 Worker、不打开 source。
add_executable(test_fastfs_manager_protocol
    tests/test_fastfs_manager_protocol.cpp
)
target_include_directories(test_fastfs_manager_protocol PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_manager_protocol PRIVATE
    fastfs-manager-core
)

# FA10D 2-P0.2/P0.3：Worker private control pipe 单一 owner、response demux 和
# lifecycle STOP outbound queue；不打开生产 public RUN capability。
add_executable(test_fastfs_worker_control_owner
    tests/test_fastfs_worker_control_owner.cpp
)
target_include_directories(test_fastfs_worker_control_owner PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_worker_control_owner PRIVATE
    fastfs-manager-core
)

# FA10D 2-P0.3/3：Manager public RUN ledger/forwarding 的纯状态专项；生产
# capability 仍保持关闭，不以此伪造 Manager→Worker 成功 E2E。
add_executable(test_fastfs_manager_run_forwarding
    tests/test_fastfs_manager_run_forwarding.cpp
)
target_include_directories(test_fastfs_manager_run_forwarding PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_manager_run_forwarding PRIVATE
    fastfs-manager-core
)

add_executable(test_fastfs_manager_registration
    tests/test_fastfs_manager_registration.cpp
)
target_include_directories(test_fastfs_manager_registration PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_manager_registration PRIVATE
    fastfs-manager-core
)
add_dependencies(test_fastfs_manager_registration fastfs-service fastfs-manager)

add_executable(test_fastfs_manager_mount_state
    tests/test_fastfs_manager_mount_state.cpp
)
target_include_directories(test_fastfs_manager_mount_state PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_manager_mount_state PRIVATE
    fastfs-manager-core
)

# FA10 SHARE-50：调用方持久 MOUNT outbox codec/ACL/原子发布专项；不连接
# Service/SCM/Worker，也不发送真实挂载请求。
add_executable(test_fastfs_caller_mount_outbox
    tests/test_fastfs_caller_mount_outbox.cpp
)
target_include_directories(test_fastfs_caller_mount_outbox PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_caller_mount_outbox PRIVATE
    fastfs-manager-client
)

add_executable(test_fastfs_manager_control_index tests/test_fastfs_manager_control_index.cpp)
target_link_libraries(test_fastfs_manager_control_index PRIVATE fastfs-manager-core)

# FA06.03 仅独立目录/租约基础，不接 Host/Worker 或自动挂载产品入口。
add_library(fastfs-manager-mount-point-lease STATIC
    src/runtime/manager/manager_mount_point_lease.cpp)
target_compile_definitions(fastfs-manager-mount-point-lease PUBLIC WINVER=0x0A00 _WIN32_WINNT=0x0A00)
target_include_directories(fastfs-manager-mount-point-lease PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(fastfs-manager-mount-point-lease PUBLIC
    fastfs-manager-client fastfs-readonly-mount-root fastfs-carrier-binding shell32 ole32)
add_executable(test_fastfs_manager_mount_point_lease tests/test_fastfs_manager_mount_point_lease.cpp)
target_link_libraries(test_fastfs_manager_mount_point_lease PRIVATE fastfs-manager-mount-point-lease)

# FA07.19：独立 v2 Reserved 表，未链接到 Manager Host 或发布/恢复路由。
add_library(fastfs-manager-carrier-leaf-lease STATIC src/runtime/manager/manager_carrier_leaf_lease.cpp)
target_link_libraries(fastfs-manager-carrier-leaf-lease PUBLIC fastfs-manager-carrier-broker fastfs-manager-mount-point-lease)
add_library(fastfs-manager-carrier-leaf-lease-fixture STATIC src/runtime/manager/manager_carrier_leaf_lease.cpp)
target_compile_definitions(fastfs-manager-carrier-leaf-lease-fixture PRIVATE FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1)
target_link_libraries(fastfs-manager-carrier-leaf-lease-fixture PUBLIC fastfs-manager-carrier-broker-fixture fastfs-manager-mount-point-lease)

# FA07.20：仅独立只读审计；不把 Service/Worker 反向链接到 Manager runtime。
add_library(fastfs-carrier-binding-audit STATIC src/runtime/security/carrier_binding_audit.cpp)
target_link_libraries(fastfs-carrier-binding-audit PUBLIC fastfs-carrier-binding fastfs-carrier-bootstrap-native fastfs-readonly-mount-root)
add_library(fastfs-carrier-binding-audit-fixture STATIC src/runtime/security/carrier_binding_audit.cpp)
target_compile_definitions(fastfs-carrier-binding-audit-fixture PRIVATE FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1)
target_link_libraries(fastfs-carrier-binding-audit-fixture PUBLIC fastfs-carrier-binding fastfs-carrier-bootstrap-native-fixture fastfs-readonly-mount-root-test)

# FA06.04：独立 immutable 请求/identity 恢复记录，不接产品 Host/Worker/CLI。
add_library(fastfs-manager-mount-request-journal STATIC src/runtime/manager/manager_mount_request_journal.cpp)
target_link_libraries(fastfs-manager-mount-request-journal PUBLIC
    fastfs-manager-mount-point-lease fastfs-persistent-mount-definition fastfs-manager-open-mount-codec)
add_executable(test_fastfs_manager_mount_request_journal tests/test_fastfs_manager_mount_request_journal.cpp)
target_link_libraries(test_fastfs_manager_mount_request_journal PRIVATE fastfs-manager-mount-request-journal)
add_executable(test_fastfs_manager_open_mount_journal tests/test_fastfs_manager_open_mount_journal.cpp)
target_link_libraries(test_fastfs_manager_open_mount_journal PRIVATE fastfs-manager-mount-request-journal)
add_executable(test_fastfs_manager_carrier_binding tests/test_fastfs_manager_carrier_binding.cpp)
target_link_libraries(test_fastfs_manager_carrier_binding PRIVATE fastfs-manager-mount-request-journal)

# FA06.07：Host start() 恢复门禁与 live 租约安装；仅隔离 runtime，无 Service/Worker。
add_executable(test_fastfs_manager_recovery_gate tests/test_fastfs_manager_recovery_gate.cpp)
target_link_libraries(test_fastfs_manager_recovery_gate PRIVATE fastfs-manager-core)

# FA06.09：显式 MOUNT/OPEN 共用 lease/journal authority 的消费门禁；仅隔离 runtime。
add_executable(test_fastfs_manager_authority_guard tests/test_fastfs_manager_authority_guard.cpp)
target_link_libraries(test_fastfs_manager_authority_guard PRIVATE fastfs-manager-core)

# FA06.10：MOUNT 原始请求入账形状与可 dispatch 形状对齐；仅隔离 runtime。
add_executable(test_fastfs_manager_dispatch_shape tests/test_fastfs_manager_dispatch_shape.cpp)
target_link_libraries(test_fastfs_manager_dispatch_shape PRIVATE fastfs-manager-core)

# FA06.12：终态处置（retirement）机制；仅隔离 runtime，无 Service/Worker。
add_executable(test_fastfs_manager_retirement tests/test_fastfs_manager_retirement.cpp)
target_link_libraries(test_fastfs_manager_retirement PRIVATE fastfs-manager-core)

# FA06.13：占用目录的 identity 级冲突探测；仅隔离 runtime，无 Service/Worker。
add_executable(test_fastfs_manager_identity_conflict tests/test_fastfs_manager_identity_conflict.cpp)
target_link_libraries(test_fastfs_manager_identity_conflict PRIVATE fastfs-manager-core)

# FA06.16：终态决策腿的纯判定门禁；纯函数，无 Service/Worker。
add_executable(test_fastfs_manager_terminal_decision tests/test_fastfs_manager_terminal_decision.cpp)
target_link_libraries(test_fastfs_manager_terminal_decision PRIVATE fastfs-manager-core)

# FA06.16：终态决策腿的 Manager 级门禁；隔离 runtime，无 Service/Worker。
add_executable(test_fastfs_manager_terminal_retirement tests/test_fastfs_manager_terminal_retirement.cpp)
target_link_libraries(test_fastfs_manager_terminal_retirement PRIVATE fastfs-manager-core)

# FA06.17：受理事实门禁；隔离 runtime，无 Service/Worker。
add_executable(test_fastfs_manager_acceptance tests/test_fastfs_manager_acceptance.cpp)
target_link_libraries(test_fastfs_manager_acceptance PRIVATE fastfs-manager-core)

# 6C 真实满载 registry admission：Service + 测试容量 Manager + 真实 Worker。
add_executable(test_fastfs_manager_capacity
    tests/test_fastfs_manager_capacity.cpp
)
target_include_directories(test_fastfs_manager_capacity PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_manager_capacity PRIVATE
    fastfs-manager-core
)
add_dependencies(test_fastfs_manager_capacity
    fastfs-service
    fastfs-mount
    fastfs-manager-capacity-test
)

# FA05-I02B：Worker private pipe reconnect proof；只覆盖 bounded wire 和身份拒绝，
# 不安装 SCM、不执行 Manager claim，也不进入文件数据热路径。
add_executable(test_fastfs_worker_reconnect
    tests/test_fastfs_worker_reconnect.cpp
)
target_include_directories(test_fastfs_worker_reconnect PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_worker_reconnect PRIVATE
    fastfs-manager-core
)

# FA05-I02B-4：Manager per-session reconnect watcher；只验证 Running session 的
# watcher 创建、客户端断开后的 pipe 重建和有界停止，不执行 claim 或文件数据操作。
add_executable(test_fastfs_manager_watcher
    tests/test_fastfs_manager_watcher.cpp
)
target_include_directories(test_fastfs_manager_watcher PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_manager_watcher PRIVATE
    fastfs-manager-core
)

# FA05-I02B-5：独立 claim marker/lease 的事实、冲突、释放和 reparse fail-closed。
add_executable(test_fastfs_manager_claim
    tests/test_fastfs_manager_claim.cpp
)
target_include_directories(test_fastfs_manager_claim PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_manager_claim PRIVATE
    fastfs-manager-core
)

# FA07.01-S0 新基线：同一测试 EXE 的 --service-child 链接隔离 recovery
# test-core，不提供 SCM 入口；Manager CLI 与真实 Worker 共用唯一 pipe。
# 旧 Manager-owned 专项保留在 tests/test_fastfs_manager_mount.cpp，当前
# 目标只验收 FA10 已接入的 Service-owned readonly 生命周期。
add_executable(test_fastfs_manager_mount
    tests/test_fastfs_manager_service_owned_mount.cpp
)
target_include_directories(test_fastfs_manager_mount PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_manager_mount PRIVATE
    fastfs-manager-core
    fastfs-service-worker-recovery-test-core
    fastfs-shell-runtime-test oleaut32 shlwapi
)
target_compile_definitions(test_fastfs_manager_mount PRIVATE
    UNIONFS_REAL_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
)
target_link_options(test_fastfs_manager_mount PRIVATE -municode)
add_dependencies(test_fastfs_manager_mount fastfs-manager fastfs-mount fastfsctl
    fastfs-shell-command-test fastfs-shell-open-test)
# Service supervisor 会清理 Worker PATH；独立 build-tree 也必须具备 CRT
# 与运行时加载闭包，不能依赖启动 CTest 的 MinGW PATH 碰巧可见。
foreach(_test_crt IN ITEMS libgcc_s_seh-1.dll libstdc++-6.dll libwinpthread-1.dll)
    add_custom_command(TARGET test_fastfs_manager_mount POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${MSYS2_MINGW64_BIN_DIR}/${_test_crt}"
            "$<TARGET_FILE_DIR:test_fastfs_manager_mount>"
        VERBATIM)
endforeach()
unionfs_copy_runtime_dlls(test_fastfs_manager_mount)

if(UNIONFS_BUILD_INJECT)
# P37-1：manifest v1 / OverlayViewSource / FrontendPipeline 专项
add_executable(test_inject_snapshot
    tests/test_inject_snapshot.cpp
)
target_include_directories(test_inject_snapshot PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_link_libraries(test_inject_snapshot PRIVATE
    inject-core unionfs_shared vfsbridge
)

# P37-4b：同位宽 CreateProcessW 子进程传播探针
add_executable(inject_child_probe
    tests/inject_child_probe.cpp
)
target_link_libraries(inject_child_probe PRIVATE shell32 psapi)

# P37-2：bootstrap 协议 / 路径归一化 / 失效表 / 内容 broker
add_executable(test_inject_runtime
    tests/test_inject_runtime.cpp
)
target_include_directories(test_inject_runtime PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_inject_runtime PRIVATE inject-frontend)
add_dependencies(test_inject_runtime inject_child_probe inject-hook)

# P38.10：C 兼容 Cooperative Object View ABI/profile 与 profile-scoped section broker；
# c 只使用 transport-neutral synthetic fixture，不选择真实程序，不新增通用 section hook。
add_executable(test_inject_cooperative_view
    tests/test_inject_cooperative_view.cpp
    tests/fixtures/inject_cooperative_target.cpp
    tests/inject_cooperative_c_header.c
    src/frontends/inject/cooperative_profile.cpp
    src/frontends/inject/cooperative_adapter/cooperative_adapter.cpp
    src/frontends/inject/object_digest.cpp
    src/frontends/inject/object_section_broker.cpp
    src/frontends/inject/protocol.cpp
)
target_include_directories(test_inject_cooperative_view PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_inject_cooperative_view PRIVATE kernel32 bcrypt)

# P38.10.d1：第一方独立进程 Cooperative Object View reference profile；
# host/target 共用同一可执行文件，但必须通过继承管道和真实 target process
# 走跨进程 section lease，不修改通用 hook 或 ABI。
add_executable(p38-cooperative-sample
    tests/p38_cooperative_sample/p38_cooperative_sample.cpp
    tests/p38_cooperative_sample/p38_cooperative_sample_transport.cpp
    src/frontends/inject/cooperative_profile.cpp
    src/frontends/inject/cooperative_adapter/cooperative_adapter.cpp
    src/frontends/inject/object_digest.cpp
    src/frontends/inject/object_section_broker.cpp
)
target_include_directories(p38-cooperative-sample PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(p38-cooperative-sample PRIVATE kernel32 bcrypt)
if(MINGW)
    # reference target 必须能作为独立 child 启动，不能依赖目标 PATH 中的
    # MinGW runtime；与 inject-only 的独立测试产物保持同一部署约束。
    target_link_options(p38-cooperative-sample PRIVATE -static)
endif()

# P38.06.a1：独立 ObjectDigest/PersistentContentStore 原语专项；不进入
# ContentBroker、Archive、Hook 或 IPC，保证可在 inject-only 中复用和验证。
add_executable(test_inject_persistent_content_store
    tests/test_inject_persistent_content_store.cpp
    src/frontends/inject/object_digest.cpp
    src/frontends/inject/persistent_content_store.cpp
)
target_include_directories(test_inject_persistent_content_store PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_inject_persistent_content_store PRIVATE bcrypt)

# P38.06.a2：prepare 侧 persistent hit/hotset 与 P37 回退专项；不进入
# hook、Manifest、protocol 或 IPC。
add_executable(test_inject_content_broker_persistent
    tests/test_inject_content_broker_persistent.cpp
    src/frontends/inject/content_broker.cpp
    src/frontends/inject/object_digest.cpp
    src/frontends/inject/persistent_content_store.cpp
)
target_include_directories(test_inject_content_broker_persistent PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_inject_content_broker_persistent PRIVATE bcrypt)

# P38.06.a4：session-scoped volatile real-object durability policy；不进入
# persistent publish、hook、Manifest、protocol 或 IPC。
add_executable(test_inject_content_broker_volatile
    tests/test_inject_content_broker_volatile.cpp
    src/frontends/inject/content_broker.cpp
    src/frontends/inject/object_digest.cpp
    src/frontends/inject/persistent_content_store.cpp
)
target_include_directories(test_inject_content_broker_volatile PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_inject_content_broker_volatile PRIVATE bcrypt)

# P38.08.a：独立的 H01-H24 API/句柄事实采集器；不加载生产 Inject hook，
# 只验证 native NTFS 上的公开 Win32/ntdll 入口和资源闭合。
add_executable(inject_handle_probe
    tests/inject_handle_probe.cpp
)
target_link_libraries(inject_handle_probe PRIVATE advapi32 shell32)
if(MINGW)
    target_link_options(inject_handle_probe PRIVATE -municode -static)
endif()

add_executable(test_inject_handle_matrix
    tests/test_inject_handle_matrix.cpp
)
target_link_libraries(test_inject_handle_matrix PRIVATE advapi32)
if(MINGW)
    target_link_options(test_inject_handle_matrix PRIVATE -static)
endif()
add_dependencies(test_inject_handle_matrix inject_handle_probe)

# P37-2：被注入 x64 探针与真实进程语义 E2E
add_executable(inject_probe
    tests/inject_probe.cpp
)
target_link_libraries(inject_probe PRIVATE shell32)

# P38-I00B：版本化 benchmark runner。旁路 benchmark 不改变生产 target，
# 通过现有 inject-frontend 控制面启动同一 executable 的 worker 子进程；
# schema/四层 suite/dry-run 入口见 tools/inject/。
add_executable(bench_inject_fast_plane
    tools/inject/bench_inject_fast_plane.cpp
)
target_include_directories(bench_inject_fast_plane PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(bench_inject_fast_plane PRIVATE
    inject-frontend psapi shell32 bcrypt
)
if(MINGW)
    target_link_options(bench_inject_fast_plane PRIVATE -municode)
endif()
add_dependencies(bench_inject_fast_plane inject-hook unionfs-inject-helper)

# P38.06.ab：路线一统一 admission 证据 probe。仅链接已完成的 Inject
# ContentBroker 与本地 Detours 观测层；不进入生产 hook/wire，也不修改
# expected/fixture。R1/R2/R3 的新 run-dir 由 tools/inject runner 创建。
add_executable(p38_06ab_admission
    tools/inject/p38_06ab_admission.cpp
    ${INJECT_DETOURS_SOURCES}
)
target_include_directories(p38_06ab_admission PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${DETOURS_INCLUDE_ROOT}
    ${DETOURS_SOURCE_DIR}
)
target_link_libraries(p38_06ab_admission PRIVATE
    inject-core psapi shell32 bcrypt
)
if(MINGW)
    target_link_options(p38_06ab_admission PRIVATE -municode -static)
endif()

add_executable(test_inject_e2e
    tests/test_inject_e2e.cpp
)
target_include_directories(test_inject_e2e PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_inject_e2e PRIVATE inject-frontend)
add_dependencies(test_inject_e2e
    inject_probe inject-hook dwarfs-union projfs-frontend
)

# P38.10.d6j：同一份冻结 ImHex workload 的 P37 real-substitute correctness
# runner。仅用于隔离测试；physical decoy 用来证明 hook 实际替换了读取。
add_executable(p38_imhex_p37_workload_runner
    tools/inject/p38_imhex_provider_probe/source/p38_imhex_p37_workload_runner.cpp
)
target_include_directories(p38_imhex_p37_workload_runner PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(p38_imhex_p37_workload_runner PRIVATE
    inject-frontend shell32 bcrypt
)
add_dependencies(p38_imhex_p37_workload_runner inject-hook)
if(MINGW)
    target_link_options(p38_imhex_p37_workload_runner PRIVATE -municode)
endif()

# P38.11.d：large-random scale target 的 generic P37 real-substitute preflight。
# 这是 test-only runner，消费既有 binding 的 substitute-source/physical-decoy，
# 不改变现有 ImHex d6j runner 的固定 identity 或历史 artifact。
add_executable(p38_scale_p37_workload_runner
    tools/inject/p38_scale_workload/p38_scale_p37_workload_runner.cpp
)
target_include_directories(p38_scale_p37_workload_runner PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(p38_scale_p37_workload_runner PRIVATE
    inject-frontend shell32 bcrypt
)
add_dependencies(p38_scale_p37_workload_runner inject-hook)
if(MINGW)
    target_link_options(p38_scale_p37_workload_runner PRIVATE -municode)
endif()

# P38.11.d：generic large-random cooperative-section host/target preflight。
# host/target 只通过既有 sample framing 传递 profile、section lease 和 release；
# workload bytes 与 .b binding 的 source 相同，不能复用 ImHex 固定 payload。
add_executable(p38_scale_cooperative_workload
    tools/inject/p38_scale_workload/p38_scale_cooperative_workload.cpp
    tests/p38_cooperative_sample/p38_cooperative_sample_transport.cpp
    src/frontends/inject/cooperative_profile.cpp
    src/frontends/inject/cooperative_adapter/cooperative_adapter.cpp
    src/frontends/inject/object_digest.cpp
    src/frontends/inject/object_section_broker.cpp
)
target_include_directories(p38_scale_cooperative_workload PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/p38_cooperative_sample
)
target_link_libraries(p38_scale_cooperative_workload PRIVATE kernel32 bcrypt)
if(MINGW)
    target_link_options(p38_scale_cooperative_workload PRIVATE -static)
endif()

# P38.11.d：generic large-random ProjFS mounted preflight host。
# 只加载既有 ProjFS plugin，显式完成 mount/target/unmount/cleanup；不复用 d6k 的
# ImHex identity，也不调用阻塞产品 CLI。
add_executable(p38_scale_mounted_host
    tools/inject/p38_scale_workload/p38_scale_mounted_host.cpp
    src/runtime/plugin/plugin_loader.cpp
)
target_include_directories(p38_scale_mounted_host PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(p38_scale_mounted_host PRIVATE
    unionfs_shared vfsbridge fastfs-plugin-manifest ole32 shell32 bcrypt
)
add_dependencies(p38_scale_mounted_host
    projfs-frontend unionfs-plugin-manifest
)
if(MINGW)
    target_link_options(p38_scale_mounted_host PRIVATE -municode)
endif()

# P38.10.d6k：仅测试用途的进程内 ProjFS mounted + P37 编排器。它显式
# mount/unmount，避免产品 CLI 的阻塞生命周期被强杀后留下无法归因的 reparse 根。
add_executable(p38_imhex_mounted_host
    tools/inject/p38_imhex_provider_probe/source/p38_imhex_mounted_host.cpp
    src/runtime/plugin/plugin_loader.cpp
)
target_include_directories(p38_imhex_mounted_host PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(p38_imhex_mounted_host PRIVATE
    unionfs_shared vfsbridge fastfs-plugin-manifest ole32 shell32 bcrypt
)
add_dependencies(p38_imhex_mounted_host
    projfs-frontend unionfs-plugin-manifest p38_imhex_p37_workload_runner
)
if(MINGW)
    target_link_options(p38_imhex_mounted_host PRIVATE -municode)
endif()

# P38.08.b：测试级 P37 real-substitute probe adapter；复用现有
# ProcessFrontend/ProjFS 启动链，不修改生产 ReadFast 或 synthetic handle。
add_executable(test_inject_handle_p37
    tests/test_inject_handle_p37.cpp
)
target_include_directories(test_inject_handle_p37 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_inject_handle_p37 PRIVATE inject-frontend)
add_dependencies(test_inject_handle_p37
    inject_handle_probe inject-hook dwarfs-union projfs-frontend
)
if(MINGW)
    target_link_options(test_inject_handle_p37 PRIVATE -static)
endif()

# P38.08.e：native explicit-offset/position/completion classifier corpus；不修改生产 hook。
add_executable(inject_read_contract_probe
    tests/inject_read_contract_probe.cpp
)
target_link_libraries(inject_read_contract_probe PRIVATE shell32)
if(MINGW)
    target_link_options(inject_read_contract_probe PRIVATE -municode -static)
endif()

add_executable(test_inject_read_contract
    tests/test_inject_read_contract.cpp
)
add_dependencies(test_inject_read_contract inject_read_contract_probe)
if(MINGW)
    target_link_options(test_inject_read_contract PRIVATE -static)
endif()

add_executable(test_inject_read_contract_p37
    tests/test_inject_read_contract_p37.cpp
)
target_include_directories(test_inject_read_contract_p37 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_inject_read_contract_p37 PRIVATE inject-frontend)
add_dependencies(test_inject_read_contract_p37
    inject_read_contract_probe inject-hook dwarfs-union projfs-frontend
)
if(MINGW)
    target_link_options(test_inject_read_contract_p37 PRIVATE -static)
endif()

# P38.08.f：只验证 real-handle classifier 决策，不接管读数据。
add_executable(test_inject_read_classifier
    tests/test_inject_read_classifier.cpp
    src/frontends/inject/hook/read_fast_classifier.cpp
)
target_include_directories(test_inject_read_classifier PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
if(MINGW)
    target_link_options(test_inject_read_classifier PRIVATE -static)
endif()

# P38.08.g：真实 P37 substitute ReadFile fallback；不接管数据、不启用旁路。
add_executable(inject_read_fallback_probe
    tests/inject_read_fallback_probe.cpp
)
if(MINGW)
    target_link_options(inject_read_fallback_probe PRIVATE -municode -static)
endif()

add_executable(test_inject_read_fallback_p37
    tests/test_inject_read_fallback_p37.cpp
)
target_include_directories(test_inject_read_fallback_p37 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_inject_read_fallback_p37 PRIVATE inject-frontend)
add_dependencies(test_inject_read_fallback_p37
    inject_read_fallback_probe inject-hook dwarfs-union projfs-frontend
)
if(MINGW)
    target_link_options(test_inject_read_fallback_p37 PRIVATE -static)
endif()

# P38.08.h：只读验证 range/EOF 与 guarded-copy capability 门，不执行数据复制。
add_executable(test_inject_read_capability
    tests/test_inject_read_capability.cpp
)
if(MINGW)
    target_link_options(test_inject_read_capability PRIVATE -static)
endif()

# P38.09.b：native/P37 section/mapping transcript；只读探针，不修改 production hook。
add_executable(inject_section_probe
    tests/inject_section_probe.cpp
)
if(MINGW)
    target_link_options(inject_section_probe PRIVATE -municode -static)
endif()

add_executable(test_inject_section_probe
    tests/test_inject_section_probe.cpp
)
add_dependencies(test_inject_section_probe inject_section_probe)
if(MINGW)
    target_link_options(test_inject_section_probe PRIVATE -static)
endif()

add_executable(test_inject_section_probe_p37
    tests/test_inject_section_probe_p37.cpp
)
target_include_directories(test_inject_section_probe_p37 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_inject_section_probe_p37 PRIVATE inject-frontend)
add_dependencies(test_inject_section_probe_p37
    inject_section_probe inject-hook dwarfs-union projfs-frontend
)
if(MINGW)
    target_link_options(test_inject_section_probe_p37 PRIVATE -static)
endif()
endif()

# PE 导入表解析器测试
add_executable(test_pe_imports
    tests/test_pe_imports.cpp
    src/frontends/projfs/pe_imports.cpp
)
target_include_directories(test_pe_imports PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(test_pe_imports PRIVATE kernel32)

# P37-3b：ProjFsViewSource 视图/通知/代际失效专项（不需要实际 ProjFS 驱动）
add_executable(test_projfs_view_source
    tests/test_projfs_view_source.cpp
    src/frontends/projfs/projfs_view_source.cpp
)
target_include_directories(test_projfs_view_source PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_projfs_view_source PRIVATE
    vfsbridge bcrypt kernel32 fastfs-readonly-mount-root
)

# SL-4.9：纯内存快照解析 / 完成路径规划，不链接GitCli、前端或vfsbridge DLL。
add_executable(test_gitfs_mutation_plan
    tests/test_gitfs_mutation_plan.cpp
    src/gitfs/view_mutation_plan.cpp)
target_include_directories(test_gitfs_mutation_plan PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)

# SL-4.14：真实source直入唯一owner；必要闭包接线在协调测试核心之后。
add_executable(test_gitfs_mutation_consumer
    tests/test_gitfs_mutation_consumer.cpp
    src/gitfs/view_mutation_consumer.cpp)
target_link_libraries(test_gitfs_mutation_consumer PRIVATE vfsbridge)

# SL-4.11：独立进程运行器与专用helper，不接Git / consumer或真实仓库。
add_executable(gitfs-process-helper tests/gitfs_process_helper.cpp)
add_executable(test_gitfs_process tests/test_gitfs_process.cpp src/gitfs/git_process.cpp)
target_include_directories(test_gitfs_process PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
if(MINGW)
    target_link_options(gitfs-process-helper PRIVATE -municode)
    target_link_options(test_gitfs_process PRIVATE -municode)
endif()
add_dependencies(test_gitfs_process gitfs-process-helper)

# SL-4.16：现有GitCli/位管理执行迁移；限定无挂载专项，不链接产品包。
add_executable(gitfs-cli-helper tests/gitfs_cli_helper.cpp)
add_executable(test_gitfs_cli_process tests/test_gitfs_cli_process.cpp
    src/gitfs/git_cli.cpp src/gitfs/git_process.cpp src/gitfs/skip_worktree.cpp)
target_include_directories(test_gitfs_cli_process PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
if(MINGW)
    target_link_options(gitfs-cli-helper PRIVATE -municode)
    target_link_options(test_gitfs_cli_process PRIVATE -municode)
endif()
add_dependencies(test_gitfs_cli_process gitfs-process-helper gitfs-cli-helper)

# SL-4.21：仅自有helper的实际身份/等待/报告专项；不接现有CLI或真实挂载宿主。
add_library(gitfs-host-exit-test OBJECT src/gitfs/host_exit.cpp)
target_include_directories(gitfs-host-exit-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(gitfs-host-exit-test PRIVATE FASTGIT_HOST_EXIT_TESTING)
add_executable(gitfs-host-exit-helper tests/gitfs_host_exit_helper.cpp $<TARGET_OBJECTS:gitfs-host-exit-test>)
add_executable(test_gitfs_host_exit tests/test_gitfs_host_exit.cpp $<TARGET_OBJECTS:gitfs-host-exit-test>)
foreach(target gitfs-host-exit-helper test_gitfs_host_exit)
    target_include_directories(${target} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_compile_definitions(${target} PRIVATE FASTGIT_HOST_EXIT_TESTING)
    target_link_libraries(${target} PRIVATE bcrypt)
    if(MINGW)
        target_link_options(${target} PRIVATE -municode)
    endif()
endforeach()
add_dependencies(test_gitfs_host_exit gitfs-host-exit-helper)

# SL-4.20：实际成果收集组件，故障宏仅定义于命名专项。
add_executable(test_gitfs_mount_cleanup tests/test_gitfs_mount_cleanup.cpp src/gitfs/mount_cleanup.cpp)
target_include_directories(test_gitfs_mount_cleanup PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(test_gitfs_mount_cleanup PRIVATE FASTGIT_MOUNT_CLEANUP_TESTING)
if(MINGW)
    target_link_options(test_gitfs_mount_cleanup PRIVATE -municode)
endif()

# SL-4.17：自有文件应用与成功门专项；不链接产品包、不运行Git或挂载。
add_executable(test_gitfs_cow_apply tests/test_gitfs_cow_apply.cpp src/gitfs/cow_apply.cpp)
target_include_directories(test_gitfs_cow_apply PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(test_gitfs_cow_apply PRIVATE FASTGIT_COW_APPLY_TESTING)
if(MINGW)
    target_link_options(test_gitfs_cow_apply PRIVATE -municode)
endif()

# SL-4.12：独立普通Git index事务；仅命名测试包含局部故障缝隙。
add_executable(test_gitfs_mutation_git tests/test_gitfs_mutation_git.cpp
    src/gitfs/view_mutation_git.cpp src/gitfs/view_mutation_plan.cpp src/gitfs/git_process.cpp)
target_include_directories(test_gitfs_mutation_git PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(test_gitfs_mutation_git PRIVATE FASTGIT_MUTATION_GIT_TESTING)
target_link_libraries(test_gitfs_mutation_git PRIVATE bcrypt)
if(MINGW)
    target_link_options(test_gitfs_mutation_git PRIVATE -municode)
endif()
add_dependencies(test_gitfs_mutation_git gitfs-process-helper)
find_program(FASTGIT_MUTATION_TEST_GIT NAMES git DOC "独立Git事务专项使用的显式Git可执行文件")

# SL-4.13：独立本机IPC/租约测试闭包，不接生产CLI或前端。
add_library(fastgit-coordination-test-core STATIC src/gitfs/view_mutation_coordination.cpp
    src/gitfs/view_mutation_git.cpp src/gitfs/view_mutation_plan.cpp src/gitfs/git_process.cpp
    src/gitfs/client_job_registry.cpp src/gitfs/view_mutation_barrier.cpp)
target_include_directories(fastgit-coordination-test-core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(fastgit-coordination-test-core PUBLIC
    FASTGIT_COORDINATION_TESTING FASTGIT_MUTATION_GIT_TESTING _WIN32_WINNT=0x0A00 WINVER=0x0A00)
target_link_libraries(fastgit-coordination-test-core PUBLIC bcrypt ole32)
add_executable(gitfs-coordination-helper tests/gitfs_coordination_helper.cpp)
target_link_libraries(gitfs-coordination-helper PRIVATE fastgit-coordination-test-core)
add_executable(test_gitfs_mutation_coordination tests/test_gitfs_mutation_coordination.cpp)
target_link_libraries(test_gitfs_mutation_coordination PRIVATE fastgit-coordination-test-core)
add_dependencies(test_gitfs_mutation_coordination gitfs-coordination-helper)
target_link_libraries(test_gitfs_mutation_consumer PRIVATE fastgit-coordination-test-core)
add_dependencies(test_gitfs_mutation_consumer gitfs-coordination-helper)
if(MINGW)
    target_link_options(gitfs-coordination-helper PRIVATE -municode)
    target_link_options(test_gitfs_mutation_coordination PRIVATE -municode)
    target_link_options(test_gitfs_mutation_consumer PRIVATE -municode)
endif()

# FG-N1 1A：纯 C++ 二进制 .git/index 读写与纯 C++ HEAD/refs 解析 Oracle 专项
add_executable(test_gitfs_native_index tests/test_gitfs_native_index.cpp)
target_link_libraries(test_gitfs_native_index PRIVATE fastgit-coordination-test-core)
if(MINGW)
    target_link_options(test_gitfs_native_index PRIVATE -municode)
endif()

# FG-N4 AS-1：M-1 前置验证 + AS-1a/1b/1c/1e + convert/merge 原生 set_all + PL-5 防抖/压实专项
add_executable(test_gitfs_as1
    tests/test_gitfs_as1.cpp
    ${FASTGIT_PRODUCT_SOURCES}
)
target_include_directories(test_gitfs_as1 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_compile_definitions(test_gitfs_as1 PRIVATE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
target_link_libraries(test_gitfs_as1 PRIVATE
    unionfs_shared vfsbridge fastfs-format-probe fastfs-manager-client
    ole32 advapi32 shlwapi z shell32 bcrypt)
if(MINGW)
    target_link_options(test_gitfs_as1 PRIVATE -municode)
endif()

# SL-4.3：测试与真实 ProjFS 使用同一完成通知 / source 生命周期实现，无需驱动。
add_executable(test_projfs_mutation_bridge
    tests/test_projfs_mutation_bridge.cpp
    src/frontends/projfs/projfs_mutation_bridge.cpp)
target_link_libraries(test_projfs_mutation_bridge PRIVATE vfsbridge)

# SL-4.2：只用测试插件验证完成事件与生产ABI门禁，不依赖任何真实前端。
foreach(_abi IN ITEMS 2 3)
    add_library(sl4-mutation-plugin-abi${_abi} SHARED tests/sl4_mutation_plugin.cpp)
    target_link_libraries(sl4-mutation-plugin-abi${_abi} PRIVATE vfsbridge)
    set_target_properties(sl4-mutation-plugin-abi${_abi} PROPERTIES
        PREFIX "" OUTPUT_NAME "projfs-frontend"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/sl4-test-plugins/abi${_abi}"
        ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/sl4-test-plugins/abi${_abi}")
endforeach()
target_compile_definitions(sl4-mutation-plugin-abi2 PRIVATE SL4_TEST_ABI2)
add_executable(test_view_mutation
    tests/test_view_mutation.cpp
    src/runtime/plugin/plugin_loader.cpp)
target_link_libraries(test_view_mutation PRIVATE vfsbridge fastfs-plugin-manifest bcrypt)
add_dependencies(test_view_mutation sl4-mutation-plugin-abi2 sl4-mutation-plugin-abi3)

# SL-4.4：只在七插件配置齐全时提供真实加载探针，避免部分配置冒充full闭包。
if(UNIONFS_BUILD_WINFSP AND UNIONFS_BUILD_DOKAN AND UNIONFS_BUILD_DWARFS)
    add_executable(test_fastgit_sl4_plugin_adoption
        tests/test_fastgit_sl4_plugin_adoption.cpp
        src/runtime/plugin/plugin_loader.cpp)
    target_link_libraries(test_fastgit_sl4_plugin_adoption PRIVATE vfsbridge fastfs-plugin-manifest bcrypt)
    add_dependencies(test_fastgit_sl4_plugin_adoption unionfs-plugin-manifest)
endif()

# 严格 single-SquashFS source 的真实 fixture 专项；不需要 ProjFS 驱动。
add_executable(test_fastfs_projfs_strict_source
    tests/test_fastfs_projfs_strict_source.cpp
    src/frontends/projfs/projfs_view_source.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/squashfs_backend.cpp"
    ${SQUASHFS_SOURCES}
)
target_include_directories(test_fastfs_projfs_strict_source PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${PLYFS_BACKENDS_DIR}/poc/libsquash
)
target_link_libraries(test_fastfs_projfs_strict_source PRIVATE
    fastfs-view-generation vfsbridge bcrypt kernel32 z lzma lz4 zstd
    fastfs-readonly-mount-root
)
target_compile_definitions(test_fastfs_projfs_strict_source PRIVATE
    UNIONFS_REAL_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
)

# FA10D 1B-P0.2.a：隔离的 ProjFS ABI/root-proof 探针。只验证受支持的
# Mark -> Start -> InstanceInfo 生命周期和 root 文件身份，不接入 Worker、
# Manager、wire 或 FASTFS_MANAGER_CAPABILITIES。
add_executable(test_fastfs_projfs_root_proof
    tests/test_fastfs_projfs_root_proof.cpp
)
target_include_directories(test_fastfs_projfs_root_proof PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_projfs_root_proof PRIVATE
    ${PROJFS_LIBRARY} ole32
)
if(MINGW)
    target_link_options(test_fastfs_projfs_root_proof PRIVATE -municode)
endif()

if(UNIONFS_BUILD_INJECT)
# P37-3c：真实 Archive/Git/DwarFS/NTFS lower + Overlay/COW 视图回归
add_executable(test_inject_real_sources
    tests/test_inject_real_sources.cpp
)
target_include_directories(test_inject_real_sources PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    $<$<BOOL:${PLYFS_HAS_PLUGINS_GPL}>:${PLYFS_PLUGINS_GPL_DIR}/src>
)
target_compile_definitions(test_inject_real_sources PRIVATE
    UNIONFS_REAL_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
)
target_link_libraries(test_inject_real_sources PRIVATE
    unionfs_shared vfsbridge fastfs-format-probe
)
add_dependencies(test_inject_real_sources
    archive-backend git-backend
)
if(TARGET dwarfs-backend)
    add_dependencies(test_inject_real_sources dwarfs-backend)
endif()
unionfs_copy_runtime_dlls(test_inject_real_sources)
endif()

if(UNIONFS_BUILD_DWARFS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_projfs_recursion.cpp" AND EXISTS "${PLYFS_PLUGINS_GPL_DIR}/tests/fixtures/nested.dwarfs")
# ProjFS 递归目录集成测试（需要管理员 + ProjFS，否则 SKIP）
add_executable(test_projfs_recursion
    tests/test_projfs_recursion.cpp
)
target_link_libraries(test_projfs_recursion PRIVATE
    ole32 advapi32 shell32
)
# fixture 镜像复制到 exe 同目录 fixtures/
add_custom_command(TARGET test_projfs_recursion POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E make_directory
            "$<TARGET_FILE_DIR:test_projfs_recursion>/fixtures"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${PLYFS_PLUGINS_GPL_DIR}/tests/fixtures/nested.dwarfs"
            "$<TARGET_FILE_DIR:test_projfs_recursion>/fixtures/"
)
endif()

# PL01：内存治理（config.toml、DwarfsCache/DwarfsBackend、WinFsp LRU、CachedPosixFsOps）单元+并发压测
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_pl01_memory_governance.cpp")
set(_pl01_test_sources
    tests/test_pl01_memory_governance.cpp
)
if(UNIONFS_BUILD_DWARFS)
    list(APPEND _pl01_test_sources "${PLYFS_PLUGINS_GPL_DIR}/src/backends/dwarfs_backend.cpp")
endif()
add_executable(test_pl01_memory_governance ${_pl01_test_sources})
target_include_directories(test_pl01_memory_governance PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    $<$<BOOL:${PLYFS_HAS_PLUGINS_GPL}>:${PLYFS_PLUGINS_GPL_DIR}/src>
)
target_compile_definitions(test_pl01_memory_governance PRIVATE
    PL01_TEST_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
)
if(UNIONFS_BUILD_DWARFS)
    target_compile_definitions(test_pl01_memory_governance PRIVATE PL01_TEST_HAS_DWARFS=1)
endif()
target_link_libraries(test_pl01_memory_governance PRIVATE
    vfsbridge
    plyfs-runtime-config
)
endif()

# DokanUnmountGuard 并发卸载竞态回归测试（回归 dokan-dev/dokany#1335）
if(PLYFS_HAS_PLUGINS_GPL AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_dokany_unmount_guard.cpp")
add_executable(test_dokany_unmount_guard
    tests/test_dokany_unmount_guard.cpp
)
target_include_directories(test_dokany_unmount_guard PRIVATE
    ${PLYFS_PLUGINS_GPL_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
endif()

# 统一外部驱动 DLL 准入校验器与 service_owned 前端策略测试
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_trusted_driver_dll.cpp")
add_executable(test_trusted_driver_dll
    tests/test_trusted_driver_dll.cpp
)
target_include_directories(test_trusted_driver_dll PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_trusted_driver_dll PRIVATE
    plyfs-runtime-config
    advapi32
)
add_test(NAME test_trusted_driver_dll COMMAND test_trusted_driver_dll)
endif()

# 原生设置对话框、config CLI 与右键「挂载到旁边」单元测试
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_settings_and_adjacent_mount.cpp")
add_executable(test_settings_and_adjacent_mount
    tests/test_settings_and_adjacent_mount.cpp
    src/shell/settings_dialog.cpp
)
target_include_directories(test_settings_and_adjacent_mount PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_settings_and_adjacent_mount PRIVATE
    plyfs-runtime-config
    fastfs-plugin-manifest
    user32 gdi32 comctl32 advapi32 version shell32 ole32
)
add_test(NAME test_settings_and_adjacent_mount COMMAND test_settings_and_adjacent_mount)
endif()

# 共享 OverlayMetaCache 边界与并发测试（WinFsp + Dokany 公共元数据缓存）
if(PLYFS_HAS_PLUGINS_GPL AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_overlay_meta_cache.cpp")
add_executable(test_overlay_meta_cache
    tests/test_overlay_meta_cache.cpp
)
target_include_directories(test_overlay_meta_cache PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_PLUGINS_GPL_DIR}/src
)
target_link_libraries(test_overlay_meta_cache PRIVATE
    unionfs_shared
    vfsbridge
)
unionfs_copy_runtime_dlls(test_overlay_meta_cache)
add_test(NAME test_overlay_meta_cache COMMAND test_overlay_meta_cache)
endif()

# v0.3.5: Unified pure-C11 UTF-8 VFS & Mount SDK contract test
add_executable(test_plyfs_sdk_c11
    tests/test_plyfs_sdk_c11.c
)
target_include_directories(test_plyfs_sdk_c11 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_options(test_plyfs_sdk_c11 PRIVATE
    -std=c11 -Wall -Wextra -Werror
)
set_target_properties(test_plyfs_sdk_c11 PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF
)
target_link_libraries(test_plyfs_sdk_c11 PRIVATE
    plyfs-sdk
)
add_dependencies(test_plyfs_sdk_c11
    plyfs-sdk
    unionfs-plugin-manifest
)
unionfs_copy_runtime_dlls(test_plyfs_sdk_c11)

# Phase 3 M2: Drop-in <fuse3/fuse.h> + fuse_main() pure-C99 demo executables
foreach(_dropin_name hello_fuse3 hello_fuse2 memfs_fuse3 passthrough_fuse3 hello_ll_fuse3 memfs_ll_fuse3)
    add_executable(${_dropin_name}
        examples/fuse3-dropin/${_dropin_name}.c
    )
    target_include_directories(${_dropin_name} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include/plyfs_fuse3
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_compile_options(${_dropin_name} PRIVATE
        -std=c99 -Wall -Wextra -Werror
    )
    set_target_properties(${_dropin_name} PROPERTIES
        C_STANDARD 99
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF
    )
    target_link_libraries(${_dropin_name} PRIVATE plyfs-sdk)
    add_dependencies(${_dropin_name} plyfs-sdk unionfs-plugin-manifest)
    unionfs_copy_runtime_dlls(${_dropin_name})
endforeach()

add_executable(tarfs_fuse3
    examples/fuse3-dropin/tarfs_fuse3_main.c
    examples/fuse-tarfs-port/tarfs_fuse.c
)
target_include_directories(tarfs_fuse3 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include/plyfs_fuse3
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_options(tarfs_fuse3 PRIVATE
    -std=c99 -Wall -Wextra -Werror
)
set_target_properties(tarfs_fuse3 PROPERTIES
    C_STANDARD 99
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF
)
target_link_libraries(tarfs_fuse3 PRIVATE plyfs-sdk)
add_dependencies(tarfs_fuse3 plyfs-sdk unionfs-plugin-manifest)
unionfs_copy_runtime_dlls(tarfs_fuse3)

# Phase 3 M3: Loopback ONC RPC / MOUNTv3 / NFSv3 protocol test (macOS kext-less frontend)
add_executable(test_nfs3_loopback
    tests/test_nfs3_loopback.cpp
    src/frontends/nfs3/nfs3_loopback_server.cpp
)
target_include_directories(test_nfs3_loopback PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_nfs3_loopback PRIVATE
    vfsbridge
    ws2_32
)
unionfs_copy_runtime_dlls(test_nfs3_loopback)

# Phase 3 L2: Userspace Linux /dev/fuse Wire-Protocol Engine test
add_executable(test_fuse_wire_engine
    tests/test_fuse_wire_engine.cpp
    src/frontends/fuse_wire/fuse_wire_posix_fs.cpp
)
target_include_directories(test_fuse_wire_engine PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fuse_wire_engine PRIVATE
    vfsbridge
    ws2_32
)
unionfs_copy_runtime_dlls(test_fuse_wire_engine)

# Phase 3: C++17 Drop-in FUSE3 ABI / statvfs / fuse_buf_copy / Win32 shim test
add_executable(test_fuse3_dropin_abi
    tests/test_fuse3_dropin_abi.cpp
)
target_include_directories(test_fuse3_dropin_abi PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include/plyfs_fuse3
    ${CMAKE_CURRENT_SOURCE_DIR}/include/plyfs_linux_compat
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fuse3_dropin_abi PRIVATE
    plyfs-sdk
)
add_dependencies(test_fuse3_dropin_abi plyfs-sdk)
unionfs_copy_runtime_dlls(test_fuse3_dropin_abi)

# Writable Backends Phase 1: Writable VHDX 1.0, FAT32-in-VHDX, Pure-MIT RW ZIP, and format_probe RW routing
add_executable(test_writable_backends_and_vhdx
    tests/test_writable_backends_and_vhdx.cpp
    "${PLYFS_BACKENDS_DIR}/src/backends/fat/fat32_image.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/fat/fat_backend.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/zip/zip_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/common/deflate_checkpoint.cpp"
)
target_include_directories(test_writable_backends_and_vhdx PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_compile_definitions(test_writable_backends_and_vhdx PRIVATE
    PLYFS_HAVE_ZLIB_HEADER=1
    PLYFS_HAVE_ZSTD_HEADER=1
)
target_link_libraries(test_writable_backends_and_vhdx PRIVATE
    fastfs-format-probe
    fastfs-block-container
    vfsbridge
    z
    zstd
    lz4
    lzma
    bcrypt
)
add_dependencies(test_writable_backends_and_vhdx unionfs-plugin-manifest)
unionfs_copy_runtime_dlls(test_writable_backends_and_vhdx)



# Signed update manifest (Ed25519 + SHA-256 + anti-rollback + edition pinning)
add_executable(test_update_manifest
    tests/test_update_manifest.cpp
)
target_include_directories(test_update_manifest PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_update_manifest PRIVATE
    plyfs-update-core
    plyfs-runtime-config
)
