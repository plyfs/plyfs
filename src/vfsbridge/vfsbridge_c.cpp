/**
 * @file vfsbridge_c.cpp
 *
 * vfsbridge 纯 C API 实现（包装 C++ 内部接口）。
 * 编译进 vfsbridge.dll（MIT 纯净核心）。
 */

#include "vfsbridge_c.h"
#include "vfsbridge.h"
#include <cstdio>
#include <cstring>
#include <exception>
#include <memory>
#include <string>

// ------------------------------------------------------------------
// 前端句柄（内部持有 C++ VfsFrontend）
// ------------------------------------------------------------------
struct vfsbridge_frontend {
    std::unique_ptr<VfsFrontend> impl;
    std::string last_error;
};

// ------------------------------------------------------------------
// 生命周期
// ------------------------------------------------------------------

VFSBRIDGE_API vfsbridge_frontend* vfsbridge_frontend_create(
    int type,
    const wchar_t* upper_path,
    const wchar_t* lower_path,
    const wchar_t* mount_point,
    char* error_buf, int error_buf_size)
{
    try {
        // 参数校验
        if (!upper_path || !upper_path[0] || !mount_point || !mount_point[0]) {
            if (error_buf && error_buf_size > 0)
                snprintf(error_buf, error_buf_size, "upper_path and mount_point are required");
            return nullptr;
        }

        // 前端类型映射
        FrontendType ftype;
        switch (type) {
        case VFSBRIDGE_FRONTEND_WINFSP: ftype = FrontendType::WinFsp; break;
        case VFSBRIDGE_FRONTEND_PROJFS: ftype = FrontendType::ProjFs; break;
        default:                        ftype = FrontendType::Auto;   break;
        }

        // 构建配置
        FrontendConfig cfg;
        cfg.upper_path = upper_path;
        cfg.lower_path = lower_path ? lower_path : L"";
        cfg.mount_point = mount_point;

        // 创建前端（vfsbridge C++ 工厂）
        std::string err;
        auto frontend = create_vfsbridge(ftype, cfg, &err);
        if (!frontend) {
            if (error_buf && error_buf_size > 0)
                snprintf(error_buf, error_buf_size, "%s", err.c_str());
            return nullptr;
        }

        auto* f = new vfsbridge_frontend();
        f->impl = std::move(frontend);
        f->last_error = err;
        return f;
    } catch (const std::exception& e) {
        if (error_buf && error_buf_size > 0)
            snprintf(error_buf, error_buf_size, "exception: %s", e.what());
        return nullptr;
    } catch (...) {
        if (error_buf && error_buf_size > 0)
            snprintf(error_buf, error_buf_size, "unknown internal exception");
        return nullptr;
    }
}

VFSBRIDGE_API int vfsbridge_frontend_mount(vfsbridge_frontend* f) {
    if (!f || !f->impl) return 1;
    try {
        return f->impl->mount();
    } catch (...) {
        return 1;
    }
}

VFSBRIDGE_API int vfsbridge_frontend_run(vfsbridge_frontend* f) {
    if (!f || !f->impl) return 1;
    try {
        return f->impl->run();
    } catch (...) {
        return 1;
    }
}

VFSBRIDGE_API void vfsbridge_frontend_stop(vfsbridge_frontend* f) {
    if (!f || !f->impl) return;
    try {
        f->impl->stop();
    } catch (...) {
    }
}

VFSBRIDGE_API void vfsbridge_frontend_destroy(vfsbridge_frontend* f) {
    try {
        delete f;
    } catch (...) {
    }
}

// ------------------------------------------------------------------
// 查询
// ------------------------------------------------------------------

VFSBRIDGE_API const char* vfsbridge_version(void) {
    return "0.2.2";
}

VFSBRIDGE_API const char* vfsbridge_frontend_type_name(int type) {
    switch (type) {
    case VFSBRIDGE_FRONTEND_WINFSP: return "winfsp";
    case VFSBRIDGE_FRONTEND_PROJFS: return "projfs";
    default:                        return "auto";
    }
}
