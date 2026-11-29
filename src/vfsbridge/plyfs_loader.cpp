/**
 * @file plyfs_loader.cpp
 *
 * plyfs 窄 C ABI Loader、版本/能力协商与实例生命周期实现（FA11 §4 / §6 / V-CAP-*）。
 */

#include "plyfs_c.h"
#include "plyfs_error.h"

#include <condition_variable>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <vector>

static_assert(PLYFS_OK == static_cast<uint32_t>(plyfs::Error::Ok), "error mismatch");
static_assert(PLYFS_ERR_INVALID_ARGUMENT == static_cast<uint32_t>(plyfs::Error::InvalidArgument), "error mismatch");
static_assert(PLYFS_ERR_INVALID_PATH == static_cast<uint32_t>(plyfs::Error::InvalidPath), "error mismatch");
static_assert(PLYFS_ERR_PATH_ESCAPES_ROOT == static_cast<uint32_t>(plyfs::Error::PathEscapesRoot), "error mismatch");
static_assert(PLYFS_ERR_PATH_NOT_REPRESENTABLE == static_cast<uint32_t>(plyfs::Error::PathNotRepresentable), "error mismatch");
static_assert(PLYFS_ERR_UNSUPPORTED == static_cast<uint32_t>(plyfs::Error::Unsupported), "error mismatch");
static_assert(PLYFS_ERR_NOT_FOUND == static_cast<uint32_t>(plyfs::Error::NotFound), "error mismatch");
static_assert(PLYFS_ERR_ALREADY_EXISTS == static_cast<uint32_t>(plyfs::Error::AlreadyExists), "error mismatch");
static_assert(PLYFS_ERR_ACCESS_DENIED == static_cast<uint32_t>(plyfs::Error::AccessDenied), "error mismatch");
static_assert(PLYFS_ERR_IO_ERROR == static_cast<uint32_t>(plyfs::Error::IoError), "error mismatch");
static_assert(PLYFS_ERR_CORRUPT == static_cast<uint32_t>(plyfs::Error::Corrupt), "error mismatch");
static_assert(PLYFS_ERR_OUT_OF_RESOURCES == static_cast<uint32_t>(plyfs::Error::OutOfResources), "error mismatch");
static_assert(PLYFS_ERR_IMPLEMENTATION_NOT_FOUND == static_cast<uint32_t>(plyfs::Error::ImplementationNotFound), "error mismatch");
static_assert(PLYFS_ERR_ABI_MISMATCH == static_cast<uint32_t>(plyfs::Error::AbiMismatch), "error mismatch");
static_assert(PLYFS_ERR_INTERNAL == static_cast<uint32_t>(plyfs::Error::Internal), "error mismatch");

namespace {

struct RegisteredImpl {
    std::string name;
    std::string impl_version;
    uint32_t min_layer_abi = 0;
    uint32_t max_layer_abi = 0;
    uint64_t raw_capabilities = 0;
    uint32_t thread_safety = PLYFS_THREAD_SAFETY_INDEPENDENT;
    uint32_t reentrant = 0;
    plyfs_impl_ops_t ops{};
    void *impl_ctx = nullptr;

    ~RegisteredImpl() {
        if (ops.on_retired) {
            ops.on_retired(impl_ctx);
        }
    }
};

struct LoaderRegistry {
    std::mutex mu;
    std::vector<std::shared_ptr<RegisteredImpl>> impls;
};

LoaderRegistry &registry() {
    static LoaderRegistry reg;
    return reg;
}

bool abi_compatible(uint32_t min_abi, uint32_t max_abi) {
    const uint32_t current = PLYFS_ABI_VERSION_CURRENT;
    if (PLYFS_ABI_MAJOR(min_abi) != PLYFS_ABI_MAJOR(current) ||
        PLYFS_ABI_MAJOR(max_abi) != PLYFS_ABI_MAJOR(current)) {
        return false; // V-CAP-002
    }
    if (min_abi > max_abi || current < min_abi || current > max_abi) {
        return false; // V-CAP-003
    }
    return true;
}

} // namespace

struct plyfs_instance_t {
    std::mutex mu;
    std::condition_variable cv;
    std::shared_ptr<RegisteredImpl> impl;
    void *impl_instance = nullptr;
    uint64_t negotiated_caps = 0;
    size_t in_flight = 0;
    bool closed = false;
    bool destroyed = false;
};

extern "C" {

PLYFS_API uint32_t plyfs_abi_version(void) {
    return PLYFS_ABI_VERSION_CURRENT;
}

PLYFS_API uint64_t plyfs_layer_capabilities(void) {
    return PLYFS_LAYER_CAP_KNOWN_MASK;
}

PLYFS_API const char *plyfs_error_name(plyfs_error_t err) {
    return plyfs::error_name(static_cast<plyfs::Error>(err));
}

PLYFS_API plyfs_error_t plyfs_register_implementation(
    const plyfs_implementation_desc_t *desc)
{
    try {
    if (!desc || desc->struct_size < sizeof(plyfs_implementation_desc_t) ||
        desc->version == 0 || !desc->name || !desc->name[0] || !desc->ops ||
        desc->ops->struct_size < sizeof(plyfs_impl_ops_t) ||
        desc->ops->version == 0 || !desc->ops->create_instance ||
        !desc->ops->destroy_instance ||
        desc->thread_safety > PLYFS_THREAD_SAFETY_FULLY_THREAD_SAFE) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }

    if (!abi_compatible(desc->min_layer_abi, desc->max_layer_abi)) {
        return PLYFS_ERR_ABI_MISMATCH;
    }

    auto entry = std::make_shared<RegisteredImpl>();
    entry->name = desc->name;
    entry->impl_version = desc->impl_version ? desc->impl_version : "";
    entry->min_layer_abi = desc->min_layer_abi;
    entry->max_layer_abi = desc->max_layer_abi;
    entry->raw_capabilities = desc->capabilities;
    entry->thread_safety = desc->thread_safety;
    entry->reentrant = desc->reentrant ? 1u : 0u;
    entry->ops = *desc->ops;
    entry->impl_ctx = desc->impl_ctx;

    LoaderRegistry &reg = registry();
    std::lock_guard<std::mutex> lk(reg.mu);
    for (const auto &existing : reg.impls) {
        if (existing->name == entry->name) {
            return PLYFS_ERR_ALREADY_EXISTS;
        }
    }
    reg.impls.push_back(std::move(entry));
    return PLYFS_OK;
    } catch (const std::bad_alloc &) {
        return PLYFS_ERR_OUT_OF_RESOURCES;
    } catch (...) {
        return PLYFS_ERR_INTERNAL;
    }
}

PLYFS_API plyfs_error_t plyfs_unregister_implementation(const char *name) {
    try {
    if (!name || !name[0]) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }

    std::shared_ptr<RegisteredImpl> retired;
    {
        LoaderRegistry &reg = registry();
        std::lock_guard<std::mutex> lk(reg.mu);
        for (auto it = reg.impls.begin(); it != reg.impls.end(); ++it) {
            if ((*it)->name == name) {
                retired = std::move(*it);
                reg.impls.erase(it);
                break;
            }
        }
    }
    // 锁外释放 retired（若无存量实例持有，在此触发 on_retired 回调）
    if (!retired) {
        return PLYFS_ERR_NOT_FOUND;
    }
    return PLYFS_OK;
    } catch (const std::bad_alloc &) {
        return PLYFS_ERR_OUT_OF_RESOURCES;
    } catch (...) {
        return PLYFS_ERR_INTERNAL;
    }
}

PLYFS_API plyfs_error_t plyfs_query_implementation(
    const char *name,
    plyfs_implementation_info_t *out)
{
    try {
    if (!name || !name[0] || !out ||
        out->struct_size < sizeof(plyfs_implementation_info_t)) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }

    LoaderRegistry &reg = registry();
    std::lock_guard<std::mutex> lk(reg.mu);
    for (const auto &impl : reg.impls) {
        if (impl->name == name) {
            out->version = 1u;
            out->min_layer_abi = impl->min_layer_abi;
            out->max_layer_abi = impl->max_layer_abi;
            out->raw_capabilities = impl->raw_capabilities;
            out->known_capabilities =
                impl->raw_capabilities & PLYFS_IMPL_CAP_KNOWN_MASK;
            out->thread_safety = impl->thread_safety;
            out->reentrant = impl->reentrant;
            out->registered = 1u;
            out->reserved = 0u;
            return PLYFS_OK;
        }
    }
    return PLYFS_ERR_IMPLEMENTATION_NOT_FOUND;
    } catch (const std::bad_alloc &) {
        return PLYFS_ERR_OUT_OF_RESOURCES;
    } catch (...) {
        return PLYFS_ERR_INTERNAL;
    }
}

PLYFS_API plyfs_error_t plyfs_open_instance(
    const plyfs_open_request_t *req,
    plyfs_instance_t **out_instance)
{
    try {
    if (out_instance) *out_instance = nullptr;
    if (!req || req->struct_size < sizeof(plyfs_open_request_t) ||
        req->version == 0 || !out_instance) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }

    // V-CAP-004：遍历扩展链，未知 ext_type 一律按 struct_size 跳过，
    // 后续已识别扩展仍正常解析。
    const char *ext_preferred_name = nullptr;
    const plyfs_extension_header_t *ext = req->extensions;
    for (int hops = 0; ext != nullptr; ++hops) {
        if (hops >= 64 || ext->struct_size < sizeof(plyfs_extension_header_t)) {
            return PLYFS_ERR_INVALID_ARGUMENT;
        }
        if (ext->ext_type == PLYFS_EXT_TYPE_PREFERRED_NAME) {
            if (ext->struct_size < sizeof(plyfs_ext_preferred_name_t)) {
                return PLYFS_ERR_INVALID_ARGUMENT;
            }
            const auto *pref =
                reinterpret_cast<const plyfs_ext_preferred_name_t *>(ext);
            if (pref->preferred_name && pref->preferred_name[0]) {
                ext_preferred_name = pref->preferred_name;
            }
        }
        ext = ext->next;
    }

    const char *target_name = nullptr;
    if (req->explicit_name && req->explicit_name[0]) {
        target_name = req->explicit_name;
    } else if (ext_preferred_name) {
        target_name = ext_preferred_name;
    }

    std::shared_ptr<RegisteredImpl> chosen;
    {
        LoaderRegistry &reg = registry();
        std::lock_guard<std::mutex> lk(reg.mu);
        if (reg.impls.empty()) {
            return PLYFS_ERR_IMPLEMENTATION_NOT_FOUND; // V-CAP-007
        }
        if (target_name) {
            for (const auto &impl : reg.impls) {
                if (impl->name == target_name) {
                    chosen = impl;
                    break;
                }
            }
            if (!chosen) {
                return PLYFS_ERR_IMPLEMENTATION_NOT_FOUND; // V-CAP-005
            }
            if ((chosen->raw_capabilities & req->required_capabilities) !=
                req->required_capabilities) {
                return PLYFS_ERR_IMPLEMENTATION_NOT_FOUND; // V-CAP-006
            }
        } else {
            for (const auto &impl : reg.impls) {
                if ((impl->raw_capabilities & req->required_capabilities) ==
                    req->required_capabilities) {
                    chosen = impl;
                    break;
                }
            }
            if (!chosen) {
                return PLYFS_ERR_IMPLEMENTATION_NOT_FOUND; // V-CAP-006
            }
        }
    }

    // V-CAP-001：未知能力位被忽略；只协商双方支持且已识别的能力位。
    const uint64_t requested_caps =
        req->required_capabilities | req->optional_capabilities;
    const uint64_t negotiated_caps =
        requested_caps & chosen->raw_capabilities & PLYFS_IMPL_CAP_KNOWN_MASK;

    void *impl_inst = nullptr;
    const plyfs_error_t create_rc = chosen->ops.create_instance(
        chosen->impl_ctx, negotiated_caps, req->extensions, &impl_inst);
    if (create_rc != PLYFS_OK) {
        return create_rc;
    }

    std::unique_ptr<plyfs_instance_t> inst;
    try {
        inst = std::make_unique<plyfs_instance_t>();
    } catch (...) {
        if (chosen->ops.destroy_instance && impl_inst) {
            try { chosen->ops.destroy_instance(impl_inst); } catch (...) {}
        }
        throw;
    }
    inst->impl = std::move(chosen);
    inst->impl_instance = impl_inst;
    inst->negotiated_caps = negotiated_caps;
    inst->closed = false;
    inst->destroyed = false;
    *out_instance = inst.release();
    return PLYFS_OK;
    } catch (const std::bad_alloc &) {
        return PLYFS_ERR_OUT_OF_RESOURCES;
    } catch (...) {
        return PLYFS_ERR_INTERNAL;
    }
}

PLYFS_API plyfs_error_t plyfs_instance_negotiated_capabilities(
    const plyfs_instance_t *inst,
    uint64_t *caps_out)
{
    try {
    if (!inst || !caps_out) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }
    auto *mutable_inst = const_cast<plyfs_instance_t *>(inst);
    std::lock_guard<std::mutex> lk(mutable_inst->mu);
    if (mutable_inst->closed) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }
    *caps_out = mutable_inst->negotiated_caps;
    return PLYFS_OK;
    } catch (...) {
        return PLYFS_ERR_INTERNAL;
    }
}

PLYFS_API plyfs_error_t plyfs_instance_invoke_capability(
    plyfs_instance_t *inst,
    uint64_t capability_bit,
    uint64_t *result_out)
{
    try {
    if (!inst || capability_bit == 0) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }
    std::shared_ptr<RegisteredImpl> impl;
    void *impl_inst = nullptr;
    {
        std::lock_guard<std::mutex> lk(inst->mu);
        if (inst->closed) {
            return PLYFS_ERR_INVALID_ARGUMENT; // §6.2 关闭后调用报错不崩溃
        }
        if ((inst->negotiated_caps & capability_bit) != capability_bit) {
            return PLYFS_ERR_UNSUPPORTED; // V-CAP-009
        }
        if (!inst->impl || !inst->impl->ops.invoke_capability) {
            return PLYFS_ERR_UNSUPPORTED;
        }
        impl = inst->impl;
        impl_inst = inst->impl_instance;
        ++inst->in_flight;
    }
    struct InFlightGuard {
        plyfs_instance_t *inst;
        ~InFlightGuard() {
            bool notify = false;
            {
                std::lock_guard<std::mutex> lk(inst->mu);
                if (inst->in_flight > 0) --inst->in_flight;
                notify = (inst->in_flight == 0 && inst->closed);
            }
            if (notify) inst->cv.notify_all();
        }
    } guard{inst};
    return impl->ops.invoke_capability(impl_inst, capability_bit, result_out);
    } catch (const std::bad_alloc &) {
        return PLYFS_ERR_OUT_OF_RESOURCES;
    } catch (...) {
        return PLYFS_ERR_INTERNAL;
    }
}

PLYFS_API plyfs_error_t plyfs_instance_close(plyfs_instance_t *inst) {
    try {
    if (!inst) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }
    std::shared_ptr<RegisteredImpl> impl;
    void *impl_inst = nullptr;
    {
        std::unique_lock<std::mutex> lk(inst->mu);
        if (inst->closed) {
            inst->cv.wait(lk, [&] { return inst->in_flight == 0 && inst->destroyed; });
            return PLYFS_OK; // 幂等，且等待在途销毁完成
        }
        inst->closed = true;
        inst->cv.wait(lk, [&] { return inst->in_flight == 0; });
        impl = inst->impl;
        impl_inst = inst->impl_instance;
        inst->impl_instance = nullptr;
    }
    if (impl && impl->ops.destroy_instance && impl_inst) {
        try {
            impl->ops.destroy_instance(impl_inst);
        } catch (...) {
        }
    }
    {
        std::lock_guard<std::mutex> lk(inst->mu);
        inst->destroyed = true;
    }
    inst->cv.notify_all();
    return PLYFS_OK;
    } catch (...) {
        return PLYFS_ERR_INTERNAL;
    }
}

PLYFS_API void plyfs_instance_release(plyfs_instance_t *inst) {
    if (!inst) return;
    try {
        (void)plyfs_instance_close(inst);
        delete inst;
    } catch (...) {
    }
}

} // extern "C"
