/**
 * @file plyfs_error.h
 *
 * plyfs 平台中立错误模型（FA11 层规范 v1 §5）。
 *
 * 本头不引入任何平台头（无 <windows.h>）或产品侧头；
 * 仅提供平台中立错误分类、可恢复性与纯函数映射助手。
 */

#pragma once

#include <cerrno>
#include <cstdint>

#ifndef VFSBRIDGE_API
#  ifdef _WIN32
#    if defined(VFSBRIDGE_BUILD) || defined(PLYFS_BUILD)
#      define VFSBRIDGE_API __declspec(dllexport)
#    else
#      define VFSBRIDGE_API __declspec(dllimport)
#    endif
#  else
#    define VFSBRIDGE_API
#  endif
#endif

namespace plyfs {

/// 规范 §5.1：平台中立错误分类。
enum class Error : uint32_t {
    Ok = 0,
    InvalidArgument,
    InvalidPath,
    PathEscapesRoot,
    PathNotRepresentable,
    Unsupported,
    NotFound,
    AlreadyExists,
    AccessDenied,
    IoError,
    Corrupt,
    OutOfResources,
    ImplementationNotFound,
    AbiMismatch,
    Internal,
};

/// 规范 §5.2：可恢复性分级。
enum class Recoverability : uint8_t {
    None = 0,
    Fatal,
    Retryable,
    Recoverable,
};

/// 稳定错误分类名（用于测试报告与诊断输出）。
inline const char *error_name(Error e) {
    switch (e) {
    case Error::Ok: return "OK";
    case Error::InvalidArgument: return "INVALID_ARGUMENT";
    case Error::InvalidPath: return "INVALID_PATH";
    case Error::PathEscapesRoot: return "PATH_ESCAPES_ROOT";
    case Error::PathNotRepresentable: return "PATH_NOT_REPRESENTABLE";
    case Error::Unsupported: return "UNSUPPORTED";
    case Error::NotFound: return "NOT_FOUND";
    case Error::AlreadyExists: return "ALREADY_EXISTS";
    case Error::AccessDenied: return "ACCESS_DENIED";
    case Error::IoError: return "IO_ERROR";
    case Error::Corrupt: return "CORRUPT";
    case Error::OutOfResources: return "OUT_OF_RESOURCES";
    case Error::ImplementationNotFound: return "IMPLEMENTATION_NOT_FOUND";
    case Error::AbiMismatch: return "ABI_MISMATCH";
    case Error::Internal: return "INTERNAL";
    default: return "UNKNOWN";
    }
}

/// 规范 §5.2：按错误分类返回可恢复性。
inline Recoverability error_recoverability(Error e) {
    switch (e) {
    case Error::Ok:
        return Recoverability::None;
    case Error::IoError:
    case Error::OutOfResources:
        return Recoverability::Retryable;
    case Error::Corrupt:
        return Recoverability::Recoverable;
    case Error::InvalidArgument:
    case Error::InvalidPath:
    case Error::PathEscapesRoot:
    case Error::PathNotRepresentable:
    case Error::Unsupported:
    case Error::NotFound:
    case Error::AlreadyExists:
    case Error::AccessDenied:
    case Error::ImplementationNotFound:
    case Error::AbiMismatch:
    case Error::Internal:
    default:
        return Recoverability::Fatal;
    }
}

/// 规范 §5.4：POSIX errno 到平台中立错误分类的纯映射。
inline Error map_posix_errno(int err) {
    switch (err) {
    case 0:
        return Error::Ok;
    case ENOENT:
    case ENOTDIR:
        return Error::NotFound;
    case EEXIST:
        return Error::AlreadyExists;
    case EACCES:
    case EPERM:
        return Error::AccessDenied;
    case ENOSPC:
        return Error::OutOfResources;
    case EBUSY:
        return Error::IoError;
    case EINVAL:
        return Error::InvalidArgument;
    default:
        return Error::IoError;
    }
}

/// 规范 §5.4：Win32 错误码到平台中立错误分类的纯映射（不依赖 <windows.h>）。
inline Error map_win32_error(uint32_t err) {
    switch (err) {
    case 0u:     // ERROR_SUCCESS
        return Error::Ok;
    case 2u:     // ERROR_FILE_NOT_FOUND
    case 3u:     // ERROR_PATH_NOT_FOUND
        return Error::NotFound;
    case 183u:   // ERROR_ALREADY_EXISTS
        return Error::AlreadyExists;
    case 5u:     // ERROR_ACCESS_DENIED
        return Error::AccessDenied;
    case 112u:   // ERROR_DISK_FULL
        return Error::OutOfResources;
    case 32u:    // ERROR_SHARING_VIOLATION
        return Error::IoError;
    case 123u:   // ERROR_INVALID_NAME
        return Error::InvalidPath;
    default:
        return Error::IoError;
    }
}

} // namespace plyfs
