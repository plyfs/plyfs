# 依赖方向门禁（C0）
#
# 目的：把 [FA11 拆分方案](docs/FA11/FA11-portable-core-split-plan.md) C0 的"边界冻结"
# 变成**可执行**的门禁——防止可移植层与内容库反向依赖产品侧代码。
#
# 用法：
#   cmake -DSRC_ROOT=<repo root> -P cmake/check_layer_boundaries.cmake
#   （CTest 入口：fastfs_layer_boundary）
#
# 规则分两类：
#   * 硬规则：当前必须为零违规（新增即失败）。
#   * 基线规则：当前存在**已知违规**（属于 C3 的抽离清单），按
#     cmake/layer_boundary_baseline.txt 冻结——**新增即失败**，存量只报告不失败。
#
# 退出码：0 = 通过（可能带已知债务）；1 = 出现新的违规。

cmake_minimum_required(VERSION 3.16)

if(NOT DEFINED SRC_ROOT)
    message(FATAL_ERROR "SRC_ROOT 未设置")
endif()
get_filename_component(_root "${SRC_ROOT}" ABSOLUTE)

if(DEFINED BACKENDS_ROOT AND NOT "${BACKENDS_ROOT}" STREQUAL "")
    get_filename_component(_backends_repo_root "${BACKENDS_ROOT}" ABSOLUTE)
elseif(IS_DIRECTORY "${_root}/src/backends/common")
    set(_backends_repo_root "${_root}")
elseif(IS_DIRECTORY "${_root}/../plyfs-backends/src/backends/common")
    get_filename_component(_backends_repo_root "${_root}/../plyfs-backends" ABSOLUTE)
else()
    set(_backends_repo_root "${_root}")
endif()

set(_baseline_file "${_root}/cmake/layer_boundary_baseline.txt")

# ---------------------------------------------------------------- 受检范围
# <目录>|<角色标签>
set(_scope_dirs
    "src/vfsbridge|layer"
    "src/backends/common|pure-backend"
    "src/backends/archive_basic|pure-backend"
    "src/backends/apfs|pure-backend"
    "src/backends/asar|pure-backend"
    "src/backends/btrfs|pure-backend"
    "src/backends/erofs|pure-backend"
    "src/backends/exfat|pure-backend"
    "src/backends/ext2|pure-backend"
    "src/backends/f2fs|pure-backend"
    "src/backends/fat|pure-backend"
    "src/backends/iso|pure-backend"
    "src/backends/sftp|pure-backend"
    "src/backends/udf|pure-backend"
    "src/backends/wim|pure-backend"
    "src/backends/xfs|pure-backend"
    "src/backends/zip|pure-backend"
    "src/backends/webdav|pure-backend"
    "src/control_sdk|control-sdk"
)
if(IS_DIRECTORY "${_root}/src/backends/archive")
    list(APPEND _scope_dirs "src/backends/archive|content-library")
else()
    message(STATUS "未检测到 src/backends/archive（已剥离闭源 arcfmt）：跳过 content-library 检查")
endif()

# ---------------------------------------------------------------- 规则定义
# 受检范围之外、属于产品侧的目录（可移植范围不得引用）
set(_src_root "${_root}/src")
set(_backends_src_root "${_backends_repo_root}/src")
set(_vfsbridge_root "${_root}/src/vfsbridge")
set(_backends_root "${_backends_repo_root}/src/backends")
set(_archive_root "${_root}/src/backends/archive")
set(_control_sdk_root "${_root}/src/control_sdk")
set(_include_roots
    "${_root}/src"
    "${_backends_src_root}"
    "${_backends_root}"
    "${_root}/src/backends"
    "${_root}/src/backends/archive"
    "${_root}/src/backends/archive/zstd_decompress"
    "${_root}/src/backends/archive/ppmd7"
    "${_root}/src/backends/archive/lizard"
)
set(_forbidden_roots
    "${_root}/src/runtime"
    "${_root}/src/cli"
    "${_root}/src/api"
    "${_root}/src/frontends"
    "${_root}/src/unionfs"
    "${_root}/src/gitfs"
)
set(_gpl_backend_roots
    "${_root}/src/backends/ntfs"
    "${_root}/src/backends/fuse2fs"
    "${_root}/src/backends/fuse_shim"
)
set(_pure_backend_prefixes
    "${_backends_root}/common/"
    "${_backends_root}/archive_basic/"
    "${_backends_root}/apfs/"
    "${_backends_root}/asar/"
    "${_backends_root}/btrfs/"
    "${_backends_root}/erofs/"
    "${_backends_root}/exfat/"
    "${_backends_root}/ext2/"
    "${_backends_root}/f2fs/"
    "${_backends_root}/fat/"
    "${_backends_root}/iso/"
    "${_backends_root}/sftp/"
    "${_backends_root}/udf/"
    "${_backends_root}/wim/"
    "${_backends_root}/xfs/"
    "${_backends_root}/zip/"
    "${_backends_root}/webdav/"
)

# ---------------------------------------------------------------- vendored 目录
# 第三方源码（vendored）**不是我们的可移植性债务**：项目规则禁止修改第三方源码，
# 它们的平台依赖靠"整体替换为该平台的构建"解决（例如 POSIX 侧换 zstd/lz4/lizard
# 的对应构建），而不是逐行打补丁。
# 因此 R4a（公开头不得依赖平台头）**不检查 vendored 目录**；
# 其余规则（R1/R5/R2）仍照常检查，避免 vendored 代码引到产品侧或 GPL 头。
set(_vendored_dirs
    "${_root}/src/backends/archive/zstd_decompress"
    "${_root}/src/backends/archive/lizard"
    "${_root}/src/backends/archive/ppmd7"
    "${_root}/src/backends/archive/rar5"
)

# ---------------------------------------------------------------- 平台适配层
# src/backends/archive/platform/ 是**我们自己**的平台适配层：按定义就是平台特定的
# （Windows/POSIX 各一套实现），因此 R4a 不检查该目录。
# 但为了防止可移植代码藏进适配层，R4b 强制该目录的文件名必须带平台后缀
# （_win32 / _windows / _posix / _unix / _linux / _macos）。
set(_platform_dir "${_root}/src/backends/archive/platform")
set(_platform_suffixes
    "_win32" "_windows" "_posix" "_unix" "_linux" "_macos"
)

# 硬规则：当前必须为零违规（新增即失败）
set(_hard_rules
    "R1 include-direction: forbidden cross-layer include or escaping src tree"
    "R5 no-gpl-header: no winfsp/dokan/dwarfs/ntfs-3g/e2fsprogs header in scope"
    "R6a no-layer-to-content: src/vfsbridge must not include src/backends/archive"
    "R6b no-content-to-layer: src/backends/archive must not include src/vfsbridge"
    "R6d no-pure-backend-or-sdk-to-archive: pure-backend and control-sdk must not include src/backends/archive"
)
# 基线规则：当前有已知违规，冻结在基线文件里
set(_baseline_rules
    "R4a no-windows-in-header: public header must not include <windows.h>"
    "R2 no-product-convention: no product path/constant convention in scope"
    "R6c no-external-archive-platform: product src must not include src/backends/archive/platform/*"
)

# ---------------------------------------------------------------- 工具函数
function(_collect_violations OUT_VAR OUT_UNRESOLVED)
    set(_violations "")
    set(_unresolved "")
    set(_all_files "")

    set(_file_role_entries "")
    foreach(_entry IN LISTS _scope_dirs)
        string(REPLACE "|" ";" _parts "${_entry}")
        list(GET _parts 0 _rel_dir)
        list(GET _parts 1 _role)
        if(_role STREQUAL "pure-backend")
            set(_abs "${_backends_repo_root}/${_rel_dir}")
        else()
            set(_abs "${_root}/${_rel_dir}")
        endif()
        if(NOT IS_DIRECTORY "${_abs}")
            if(_role STREQUAL "pure-backend")
                message(STATUS "未检测到平行后端目录 ${_abs}，跳过 ${_rel_dir}")
                continue()
            endif()
            message(FATAL_ERROR "受检目录不存在: ${_rel_dir}")
        endif()
        file(GLOB_RECURSE _files "${_abs}/*.h" "${_abs}/*.c" "${_abs}/*.cpp")
        foreach(_f IN LISTS _files)
            list(APPEND _all_files "${_f}")
            list(APPEND _file_role_entries "${_f}|${_role}")
        endforeach()
    endforeach()
    list(REMOVE_DUPLICATES _all_files)

    foreach(_file IN LISTS _all_files)
        file(READ "${_file}" _content)
        string(FIND "${_file}" "${_backends_repo_root}/" _in_backends_repo)
        if(NOT "${_backends_repo_root}" STREQUAL "${_root}" AND _in_backends_repo EQUAL 0)
            file(RELATIVE_PATH _rel "${_backends_repo_root}" "${_file}")
        else()
            file(RELATIVE_PATH _rel "${_root}" "${_file}")
        endif()
        string(REPLACE "\\" "/" _rel "${_rel}")
        get_filename_component(_dir "${_file}" DIRECTORY)

        set(_is_layer_file FALSE)
        string(FIND "${_file}" "${_vfsbridge_root}/" _is_layer_pos)
        if(_is_layer_pos EQUAL 0)
            set(_is_layer_file TRUE)
        endif()
        set(_is_archive_file FALSE)
        string(FIND "${_file}" "${_archive_root}/" _is_archive_pos)
        if(_is_archive_pos EQUAL 0)
            set(_is_archive_file TRUE)
        endif()
        set(_is_control_sdk_file FALSE)
        string(FIND "${_file}" "${_control_sdk_root}/" _is_sdk_pos)
        if(_is_sdk_pos EQUAL 0)
            set(_is_control_sdk_file TRUE)
        endif()
        set(_is_pure_backend_file FALSE)
        foreach(_pb_pre IN LISTS _pure_backend_prefixes)
            string(FIND "${_file}" "${_pb_pre}" _is_pb_pos)
            if(_is_pb_pos EQUAL 0)
                set(_is_pure_backend_file TRUE)
                break()
            endif()
        endforeach()

        # --- R1：引号 include 不得指向禁止跨层目录，也不得逃出 src 树
        # --- R6a/R6b/R6d：层、内容库、纯 MIT 后端与公共控制 SDK 边界隔离
        # 解析按编译器的真实顺序：先文件自身目录，再各 -I 根；只认**存在**的候选，
        # 否则会把经 PUBLIC include 根解析的 vendored 头误判为越界。
        string(REGEX MATCHALL "#[ \t]*include[ \t]*\"[^\"]+\"" _inc_lines "${_content}")
        foreach(_line IN LISTS _inc_lines)
            string(REGEX REPLACE [[.*"([^"]+)".*]] "\\1" _target "${_line}")
            if(_target STREQUAL "")
                continue()
            endif()
            set(_roots "${_dir}")
            list(APPEND _roots ${_include_roots})
            set(_bad FALSE)
            set(_bad_r6a FALSE)
            set(_bad_r6b FALSE)
            set(_bad_r6d FALSE)
            set(_resolved_any FALSE)
            foreach(_root_candidate IN LISTS _roots)
                get_filename_component(_resolved "${_root_candidate}/${_target}" ABSOLUTE)
                if(NOT EXISTS "${_resolved}")
                    continue()
                endif()
                set(_resolved_any TRUE)

                # 不得逃出 src 树（含平行 plyfs-backends 仓 src 树）
                string(LENGTH "${_src_root}" _slen)
                string(SUBSTRING "${_resolved}" 0 ${_slen} _spre)
                set(_in_allowed_src FALSE)
                if(_spre STREQUAL "${_src_root}")
                    set(_in_allowed_src TRUE)
                else()
                    string(LENGTH "${_backends_src_root}" _bslen)
                    string(SUBSTRING "${_resolved}" 0 ${_bslen} _bspre)
                    if(_bspre STREQUAL "${_backends_src_root}")
                        set(_in_allowed_src TRUE)
                    endif()
                endif()
                if(NOT _in_allowed_src)
                    set(_bad TRUE)
                endif()

                # 产品侧禁止目录（control-sdk 作为 L3 允许引用 src/runtime）
                foreach(_forbid IN LISTS _forbidden_roots)
                    if(_is_control_sdk_file AND _forbid STREQUAL "${_root}/src/runtime")
                        continue()
                    endif()
                    string(LENGTH "${_forbid}" _flen)
                    string(SUBSTRING "${_resolved}" 0 ${_flen} _fpre)
                    if(_fpre STREQUAL "${_forbid}")
                        set(_bad TRUE)
                    endif()
                endforeach()
                if(_is_pure_backend_file)
                    string(FIND "${_resolved}" "${_control_sdk_root}/" _sdk_pos)
                    if(_sdk_pos EQUAL 0)
                        set(_bad TRUE)
                    endif()
                endif()

                # GPL 后端目录一律禁止
                foreach(_gplb IN LISTS _gpl_backend_roots)
                    string(FIND "${_resolved}" "${_gplb}/" _gplb_pos)
                    if(_gplb_pos EQUAL 0)
                        set(_bad TRUE)
                    endif()
                endforeach()

                # src/backends 按角色检查
                string(LENGTH "${_backends_root}" _blen)
                string(SUBSTRING "${_resolved}" 0 ${_blen} _bpre)
                if(_bpre STREQUAL "${_backends_root}")
                    if(_is_layer_file OR _is_archive_file)
                        # layer 与 content-library 禁引 src/backends 顶层及除 archive 外的后端
                        string(LENGTH "${_archive_root}" _alen)
                        string(SUBSTRING "${_resolved}" 0 ${_alen} _apre)
                        if(NOT _apre STREQUAL "${_archive_root}")
                            set(_bad TRUE)
                        endif()
                    elseif(_is_pure_backend_file)
                        set(_in_pure_sub FALSE)
                        foreach(_pb_pre IN LISTS _pure_backend_prefixes)
                            string(FIND "${_resolved}" "${_pb_pre}" _pb_pos)
                            if(_pb_pos EQUAL 0)
                                set(_in_pure_sub TRUE)
                                break()
                            endif()
                        endforeach()
                        string(FIND "${_resolved}" "${_archive_root}/" _arc_pos)
                        if(_arc_pos EQUAL 0)
                            set(_bad_r6d TRUE)
                        elseif(NOT _in_pure_sub)
                            set(_bad TRUE)
                        endif()
                    elseif(_is_control_sdk_file)
                        string(FIND "${_resolved}" "${_archive_root}/" _arc_pos)
                        string(FIND "${_resolved}" "${_backends_root}/common/" _com_pos)
                        if(_arc_pos EQUAL 0)
                            set(_bad_r6d TRUE)
                        elseif(NOT _com_pos EQUAL 0)
                            set(_bad TRUE)
                        endif()
                    endif()
                endif()

                # R6a：层不得引用内容库
                if(_is_layer_file)
                    string(FIND "${_resolved}" "${_archive_root}/" _r6a_pos)
                    if(_r6a_pos EQUAL 0)
                        set(_bad_r6a TRUE)
                    endif()
                endif()
                # R6b：内容库不得引用层
                if(_is_archive_file)
                    string(FIND "${_resolved}" "${_vfsbridge_root}/" _r6b_pos)
                    if(_r6b_pos EQUAL 0)
                        set(_bad_r6b TRUE)
                    endif()
                endif()
            endforeach()
            if(_bad)
                list(APPEND _violations "R1|${_rel}")
            endif()
            if(_bad_r6a)
                list(APPEND _violations "R6a|${_rel}")
            endif()
            if(_bad_r6b)
                list(APPEND _violations "R6b|${_rel}")
            endif()
            if(_bad_r6d)
                list(APPEND _violations "R6d|${_rel}")
            endif()
            if(NOT _resolved_any)
                list(APPEND _unresolved "${_rel}|${_target}")
            endif()
        endforeach()

        # --- R5：不得引入 GPL/LGPL 组件头
        string(REGEX MATCHALL "#[ \t]*include[ \t]*[<\"][^>\"]*(winfsp|dokan|dwarfs|ntfs-3g|ext2fs/ext2_fs)[^>\"]*[>\"]"
               _gpl_lines "${_content}")
        if(_gpl_lines)
            list(APPEND _violations "R5|${_rel}")
        endif()

        # --- R4a：公开头不得 include <windows.h>（基线规则；vendored 除外；pure-backend 允许带 _WIN32 守卫的头）
        if(_rel MATCHES "\\.h$")
            set(_is_vendored FALSE)
            foreach(_vendored IN LISTS _vendored_dirs)
                # 按**路径**前缀判定（带分隔符），避免 "…/rar5" 误命中 "…/rar5_reader.h"
                string(LENGTH "${_vendored}/" _vlen)
                string(SUBSTRING "${_file}" 0 ${_vlen} _vpre)
                if(_vpre STREQUAL "${_vendored}/")
                    set(_is_vendored TRUE)
                    break()
                endif()
            endforeach()
            # 平台适配层：R4a 豁免，但 R4b 要求文件名带平台后缀
            set(_in_platform FALSE)
            string(LENGTH "${_platform_dir}/" _plen)
            string(SUBSTRING "${_file}" 0 ${_plen} _ppre)
            if(_ppre STREQUAL "${_platform_dir}/")
                set(_in_platform TRUE)
            endif()
            if(_in_platform)
                set(_has_suffix FALSE)
                foreach(_sfx IN LISTS _platform_suffixes)
                    string(FIND "${_rel}" "${_sfx}" _spos)
                    if(_spos GREATER -1)
                        set(_has_suffix TRUE)
                        break()
                    endif()
                endforeach()
                if(NOT _has_suffix)
                    list(APPEND _violations "R4b|${_rel}")
                endif()
            elseif(NOT _is_vendored)
                set(_has_platform_guard FALSE)
                string(FIND "${_content}" "_WIN32" _guard_pos)
                if(NOT _guard_pos EQUAL -1)
                    set(_has_platform_guard TRUE)
                endif()
                string(REGEX MATCHALL "#[ \t]*include[ \t]*<[ \t]*[Ww]indows\\.h[ \t]*>"
                       _win_lines "${_content}")
                if(_is_pure_backend_file AND _has_platform_guard)
                    set(_win_lines "")
                endif()
                # MSVC 专有关键字同样算平台依赖（POSIX 编译会直接失败）
                set(_msvc_lines "")
                if(NOT _has_platform_guard)
                    string(REGEX MATCHALL
                           "(__cdecl|__stdcall|__declspec|WINAPI|__forceinline|_MSC_VER)"
                           _msvc_lines "${_content}")
                endif()
                if(_win_lines OR _msvc_lines)
                    list(APPEND _violations "R4a|${_rel}")
                endif()
            endif()
        endif()

        # --- R2：产品路径/常量约定不得出现在可移植范围（control-sdk 仅消费常量，不在 R2 约束内）
        set(_r2_needles
            "ProgramData\\FastFS"
            "ProgramData\\PlyFS"
            "unionfs-win\\cache"
            "unionfs-win/cache"
            "LocalAppData"
        )
        if(_is_layer_file OR _is_archive_file)
            list(APPEND _r2_needles "FASTFS_")
        endif()
        if(NOT _is_control_sdk_file)
            foreach(_needle IN LISTS _r2_needles)
                string(FIND "${_content}" "${_needle}" _pos)
                if(NOT _pos EQUAL -1)
                    list(APPEND _violations "R2|${_rel}")
                    break()
                endif()
            endforeach()
        endif()
    endforeach()

    # --- R6c：产品 src（src/backends/archive/ 之外）不得直接引用 platform/* 内部头
    file(GLOB_RECURSE _product_src_files
         "${_src_root}/*.h" "${_src_root}/*.c" "${_src_root}/*.cpp")
    list(REMOVE_DUPLICATES _product_src_files)
    set(_r6c_include_roots
        "${_src_root}"
        "${_backends_root}"
        "${_archive_root}"
    )
    foreach(_pfile IN LISTS _product_src_files)
        string(FIND "${_pfile}" "${_archive_root}/" _in_arc)
        if(_in_arc EQUAL 0)
            continue()
        endif()
        file(READ "${_pfile}" _pcontent)
        file(RELATIVE_PATH _prel "${_root}" "${_pfile}")
        string(REPLACE "\\" "/" _prel "${_prel}")
        get_filename_component(_pdir "${_pfile}" DIRECTORY)

        string(REGEX MATCHALL "#[ \t]*include[ \t]*\"[^\"]+\"" _pinc_lines "${_pcontent}")
        foreach(_pline IN LISTS _pinc_lines)
            string(REGEX REPLACE [[.*"([^"]+)".*]] "\\1" _ptarget "${_pline}")
            if(_ptarget STREQUAL "")
                continue()
            endif()
            set(_proots "${_pdir}")
            list(APPEND _proots ${_r6c_include_roots})
            foreach(_proot_cand IN LISTS _proots)
                get_filename_component(_presolved "${_proot_cand}/${_ptarget}" ABSOLUTE)
                if(NOT EXISTS "${_presolved}")
                    continue()
                endif()
                string(FIND "${_presolved}" "${_platform_dir}/" _in_plat)
                if(_in_plat EQUAL 0)
                    list(APPEND _violations "R6c|${_prel}")
                    break()
                endif()
            endforeach()
        endforeach()
    endforeach()

    if(_violations)
        list(REMOVE_DUPLICATES _violations)
        list(SORT _violations)
    endif()
    set(${OUT_VAR} "${_violations}" PARENT_SCOPE)
    set(${OUT_UNRESOLVED} "${_unresolved}" PARENT_SCOPE)
endfunction()

# ---------------------------------------------------------------- 基线读取
# 基线解析：整读 + 显式换行切分 + 形状校验。
# 不用 file(STRINGS)：它在非 UTF-8 locale 下会丢弃并切碎多字节字符，
# 且列表语义会把 ";" 当分隔符。基线文件本身也保持 ASCII-only。
set(_baseline "")
if(EXISTS "${_baseline_file}")
    file(READ "${_baseline_file}" _baseline_text)
    string(REPLACE "\r\n" "\n" _baseline_text "${_baseline_text}")
    # 逐行手工切分：CMake 列表以 ";" 分隔，注释里的 ";" 会把行切碎，
    # 因此这里不依赖列表语义，直接按换行取行。
    set(_rest "${_baseline_text}")
    while(NOT "${_rest}" STREQUAL "")
        string(FIND "${_rest}" "\n" _nl)
        if(_nl EQUAL -1)
            set(_line "${_rest}")
            set(_rest "")
        else()
            string(SUBSTRING "${_rest}" 0 ${_nl} _line)
            math(EXPR _skip "${_nl} + 1")
            string(SUBSTRING "${_rest}" ${_skip} -1 _rest)
        endif()
        string(STRIP "${_line}" _s)
        if(_s STREQUAL "" OR _s MATCHES "^#")
            continue()
        endif()
        if(NOT _s MATCHES "^R[0-9a-z]+\\|[A-Za-z0-9_./-]+\\.(h|c|cpp)$")
            message(WARNING "基线行形状不合法（忽略）: ${_s}")
            continue()
        endif()
        list(APPEND _baseline "${_s}")
    endwhile()
    list(REMOVE_DUPLICATES _baseline)
endif()

# ---------------------------------------------------------------- 执行
_collect_violations(_violations _unresolved)

set(_new "")
set(_known "")
foreach(_v IN LISTS _violations)
    # 仅基线规则（R2 / R4a / R6c）允许匹配已知基线；硬规则即使误写进基线也不豁免。
    set(_allow_baseline FALSE)
    if(_v MATCHES "^(R2|R4a|R6c)\\|")
        set(_allow_baseline TRUE)
    endif()
    list(FIND _baseline "${_v}" _idx)
    if(_allow_baseline AND NOT _idx EQUAL -1)
        list(APPEND _known "${_v}")
    else()
        list(APPEND _new "${_v}")
    endif()
endforeach()

# 基线中已不再出现的条目（债务已偿还）→ 提示清理
set(_stale "")
foreach(_b IN LISTS _baseline)
    list(FIND _violations "${_b}" _idx)
    if(_idx EQUAL -1)
        list(APPEND _stale "${_b}")
    endif()
endforeach()

message(STATUS "=== 依赖方向门禁：层与内容库边界 ===")
message(STATUS "受检范围：${_scope_dirs}")
message(STATUS "硬规则：${_hard_rules}")
message(STATUS "基线规则：${_baseline_rules}")

if(_known)
    list(LENGTH _known _known_count)
    message(STATUS "已知违规（冻结在基线，新增即失败）：${_known_count} 项")
    foreach(_k IN LISTS _known)
        message(STATUS "  [known] ${_k}")
    endforeach()
endif()

if(_stale)
    message(WARNING "基线中存在已不再出现的条目（可从基线文件移除）：")
    foreach(_s IN LISTS _stale)
        message(WARNING "  [stale] ${_s}")
    endforeach()
endif()

if(_new)
    list(LENGTH _new _new_count)
    foreach(_n IN LISTS _new)
        message(SEND_ERROR "  [NEW] ${_n}")
    endforeach()
    message(FATAL_ERROR
        "依赖方向门禁失败：出现 ${_new_count} 项新违规（可移植范围不得反向依赖产品侧）")
endif()

if(_unresolved)
    list(LENGTH _unresolved _unresolved_count)
    message(STATUS "提示：${_unresolved_count} 条引号 include 在已知 include 根下未解析到文件（多为注释或外部依赖，不计入违规）")
endif()
message(STATUS "依赖方向门禁通过：无新违规。")
