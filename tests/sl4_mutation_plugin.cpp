// SL-4.2 测试插件：仅用于版本门禁 / 工厂能力查询，绝不运行挂载。
#include "vfsbridge/vfsbridge.h"
#include <atomic>

namespace {
std::atomic<uint32_t> abi_queries{0}, init_calls{0}, factory_calls{0}, lifecycle_calls{0};

class AbsentFrontend : public VfsFrontend {
public:
    int mount() override { ++lifecycle_calls; return 1; }
    int run() override { ++lifecycle_calls; return 1; }
    void stop() override { ++lifecycle_calls; }
    void unmount() override { ++lifecycle_calls; }
    const char *name() const override { return "sl4-test-absent"; }
};

class MutationFrontend final : public AbsentFrontend {
public:
    std::shared_ptr<ViewMutationSource> mutation_source() override { return source_; }
private:
    std::shared_ptr<ViewMutationDispatcher> source_ = std::make_shared<ViewMutationDispatcher>();
};

std::unique_ptr<VfsFrontend> create_present(const FrontendConfig &) {
    ++factory_calls;
    return std::make_unique<MutationFrontend>();
}
std::unique_ptr<VfsFrontend> create_absent(const FrontendConfig &) {
    ++factory_calls;
    return std::make_unique<AbsentFrontend>();
}
}

extern "C" __declspec(dllexport) uint32_t vfsbridge_plugin_abi_version() {
    ++abi_queries;
#ifdef SL4_TEST_ABI2
    return 2; // 版本拒绝对照；不会调用其 init 或 factory。
#else
    return VFSBRIDGE_PLUGIN_ABI_VERSION;
#endif
}
extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    ++init_calls;
    vfsbridge_register(FrontendType::ProjFs, create_present);
    vfsbridge_register(FrontendType::Dokan, create_absent);
}
extern "C" __declspec(dllexport) void sl4_test_counts(uint32_t *out) {
    out[0] = abi_queries.load(); out[1] = init_calls.load();
    out[2] = factory_calls.load(); out[3] = lifecycle_calls.load();
}
extern "C" __declspec(dllexport) void sl4_test_publish(ViewMutationSource *source) {
    static_cast<ViewMutationDispatcher *>(source)->publish({
        ViewMutationKind::Renamed, ViewMutationScope::Path, L"before.txt",
        ViewMutationScope::Path, L"after.txt"});
}
