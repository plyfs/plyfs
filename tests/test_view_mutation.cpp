// SL-4.2：完成事件 / 生命周期 / 生产插件版本门禁，无挂载。
#include "vfsbridge/vfsbridge.h"
#include "runtime/plugin/plugin_loader.h"
#include <windows.h>
#include <bcrypt.h>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <stdexcept>
#include <thread>

namespace fs = std::filesystem;
using namespace std::chrono_literals;
namespace {
int total = 0, failed = 0;
void check(bool ok, const char *label) {
    ++total;
    if (!ok) ++failed;
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", label);
}
struct Sink : ViewMutationSink {
    std::vector<ViewMutation> events;
    int unavailable = 0;
    void on_mutation(const ViewMutation &event) override { events.push_back(event); }
    void source_unavailable() override { ++unavailable; }
};
struct OldSink : ViewChangeSink {
    int changes = 0;
    void invalidate(const ViewChange &) override { ++changes; }
};
const ViewMutation changed{ViewMutationKind::Changed, ViewMutationScope::Path, L"file.txt"};

void fields_and_isolation() {
    ViewMutationDispatcher source;
    Sink sink;
    auto sub = source.subscribe(sink);
    source.publish(changed);
    source.publish({ViewMutationKind::Deleted, ViewMutationScope::Subtree, L"dir"});
    source.publish({ViewMutationKind::Renamed, ViewMutationScope::Subtree, L"old",
                    ViewMutationScope::Subtree, L"new"});
    check(sub && sink.events.size() == 3, "同步投递且rename只发一次");
    if (sink.events.size() != 3) throw std::runtime_error("event count");
    check(sink.events[0].kind == ViewMutationKind::Changed &&
          sink.events[0].relative_path == L"file.txt" &&
          sink.events[1].kind == ViewMutationKind::Deleted &&
          sink.events[1].scope == ViewMutationScope::Subtree,
          "修改与删除字段准确");
    const auto &rename = sink.events[2];
    check(rename.kind == ViewMutationKind::Renamed && rename.relative_path == L"old" &&
          rename.scope == ViewMutationScope::Subtree && rename.destination_path == L"new" &&
          rename.destination_scope == ViewMutationScope::Subtree, "rename两端与范围准确");
    ViewChangeDispatcher old;
    OldSink old_sink;
    auto old_sub = old.subscribe(old_sink);
    old.publish({ViewChangeKind::Global, L"", 0});
    check(old_sink.changes == 1 && sink.events.size() == 3, "旧失效不进入完成流");
    source.publish(changed);
    check(old_sink.changes == 1 && sink.events.size() == 4, "完成事件不进入旧失效流");
    sub->stop(); sub->stop();
    source.publish(changed);
    source.close(); source.close();
    check(sink.events.size() == 4 && sink.unavailable == 0, "重复stop / close且正常stop不报源失效");
    check(!source.subscribe(sink), "关闭后拒绝新订阅");
}

struct GateSink final : ViewMutationSink {
    std::mutex mutex;
    std::condition_variable cv;
    int entered = 0, active = 0, probes = 0, unavailable = 0;
    bool released = false, timeout = false, early_unavailable = false;
    void on_mutation(const ViewMutation &event) override {
        std::unique_lock<std::mutex> lock(mutex);
        if (event.relative_path == L"probe") { ++probes; return; }
        ++entered; ++active; cv.notify_all();
        if (!cv.wait_for(lock, 10s, [&] { return released; })) timeout = true;
        --active;
    }
    void source_unavailable() override {
        std::lock_guard<std::mutex> lock(mutex);
        ++unavailable;
        if (active != 0) early_unavailable = true;
    }
    bool wait_entered(int count) {
        std::unique_lock<std::mutex> lock(mutex);
        return cv.wait_for(lock, 5s, [&] { return entered == count; });
    }
    int probe_count() { std::lock_guard<std::mutex> lock(mutex); return probes; }
    bool is_active() { std::lock_guard<std::mutex> lock(mutex); return active != 0; }
    void release() { std::lock_guard<std::mutex> lock(mutex); released = true; cv.notify_all(); }
};
template<class Predicate> bool observe(Predicate predicate) {
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    do {
        if (predicate()) return true;
        std::this_thread::yield();
    } while (std::chrono::steady_clock::now() < deadline);
    return false;
}
void stop_drains() {
    ViewMutationDispatcher source;
    GateSink sink;
    auto sub = source.subscribe(sink);
    std::thread publisher([&] { source.publish(changed); });
    const bool entered = sink.wait_entered(1);
    std::atomic<bool> returned{false}, early{false};
    std::thread stopper([&] { sub->stop(); early = sink.is_active(); returned = true; });
    // 用同步发布是否送达观察准入已关闭，不用“线程已启动”冒充stop已进入。
    const bool admission_closed = observe([&] {
        const int before = sink.probe_count();
        source.publish({ViewMutationKind::Changed, ViewMutationScope::Path, L"probe"});
        return sink.probe_count() == before;
    });
    check(entered && admission_closed && !returned.load(), "stop关闭准入并等待在途回调");
    sink.release(); publisher.join(); stopper.join();
    source.publish(changed); source.close();
    check(!early.load() && !sink.timeout && sink.entered == 1 && sink.unavailable == 0,
          "stop返回后不再访问sink且不误报失效");
}
void close_drains() {
    ViewMutationDispatcher source;
    GateSink sink;
    Sink other;
    auto sub = source.subscribe(sink);
    auto other_sub = source.subscribe(other);
    std::thread first([&] { source.publish(changed); });
    std::thread second([&] { source.publish(changed); });
    const bool entered = sink.wait_entered(2);
    std::atomic<bool> returned{false};
    std::thread closer([&] { source.close(); returned = true; });
    Sink probe;
    // 保留探测订阅直到close返回，不在探测期间并发调用stop / close。
    std::vector<std::unique_ptr<ViewMutationSubscription>> probes;
    const bool admission_closed = observe([&] {
        auto trial = source.subscribe(probe);
        if (!trial) return true;
        probes.push_back(std::move(trial));
        return false;
    });
    source.publish({ViewMutationKind::Changed, ViewMutationScope::Path, L"probe"});
    check(entered && admission_closed && !returned.load() && sink.probe_count() == 0,
          "并发publish可进入同sink且close关闭全局准入");
    sink.release(); first.join(); second.join(); closer.join();
    source.close(); source.publish(changed);
    check(!sink.timeout && !sink.early_unavailable && sink.unavailable == 1 &&
          other.unavailable == 1 && other.events.empty(), "close先排空全部修改回调再各通知一次不可用");
    sub.reset(); other_sub.reset(); probes.clear();
}
struct ThrowSink final : ViewMutationSink {
    int mutations = 0, unavailable = 0;
    void on_mutation(const ViewMutation &) override { ++mutations; throw std::runtime_error("mutation"); }
    void source_unavailable() override { ++unavailable; throw std::runtime_error("close"); }
};
void exceptions_and_lifetime() {
    ThrowSink throws;
    Sink tail;
    std::unique_ptr<ViewMutationSubscription> surviving;
    {
        ViewMutationDispatcher source;
        surviving = source.subscribe(throws);
        auto tail_sub = source.subscribe(tail);
        source.publish(changed); source.close();
        check(throws.mutations == 1 && throws.unavailable == 1 && tail.events.size() == 1 &&
              tail.unavailable == 1, "消费者异常仍排空且不跳过其他订阅");
    }
    surviving->stop(); surviving.reset();
    check(throws.unavailable == 1, "分发器关闭销毁后订阅仍可安全停止");
}

std::string file_sha(const fs::path &path) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0)
        throw std::runtime_error("SHA256 provider");
    if (BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) < 0) {
        BCryptCloseAlgorithmProvider(algorithm, 0); throw std::runtime_error("SHA256 hash");
    }
    std::ifstream input(path, std::ios::binary);
    std::array<char, 32768> buffer;
    bool ok = input.good();
    while (input) {
        input.read(buffer.data(), buffer.size());
        if (input.gcount() && BCryptHashData(hash, reinterpret_cast<PUCHAR>(buffer.data()),
                                           static_cast<ULONG>(input.gcount()), 0) < 0) ok = false;
    }
    std::array<unsigned char, 32> digest{};
    ok = ok && input.eof() && BCryptFinishHash(hash, digest.data(), digest.size(), 0) >= 0;
    BCryptDestroyHash(hash); BCryptCloseAlgorithmProvider(algorithm, 0);
    if (!ok) throw std::runtime_error("SHA256 file");
    std::string result;
    for (auto byte : digest) {
        result.push_back("0123456789abcdef"[byte >> 4]);
        result.push_back("0123456789abcdef"[byte & 15]);
    }
    return result;
}
fs::path fixture_plugin(const fs::path &root, const char *name, const fs::path &source) {
    const fs::path dir = root / name;
    if (!fs::create_directory(dir)) throw std::runtime_error("fixture collision");
    const auto dll = dir / "projfs-frontend.dll";
    fs::copy_file(source, dll);
    std::ofstream manifest(dir / "plugins.manifest", std::ios::binary);
    manifest << "unionfs-plugin-manifest-v1\nprojfs-frontend.dll\t" << fs::file_size(dll)
             << '\t' << file_sha(dll) << '\n';
    manifest.close();
    if (!manifest) throw std::runtime_error("manifest write");
    return dir;
}
struct Module {
    HMODULE handle;
    explicit Module(const fs::path &path) : handle(LoadLibraryW(path.c_str())) {
        if (!handle) throw std::runtime_error("observer LoadLibrary");
    }
    ~Module() { FreeLibrary(handle); }
};
using CountsFn = void (*)(uint32_t *);
void plugin_contract(const fs::path &abi2, const fs::path &abi3) {
    const auto root = fs::current_path() /
        ("sl4-" + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(GetTickCount64()));
    if (!fs::create_directory(root)) throw std::runtime_error("fixture collision");
    std::printf("fixture=%s\n", root.u8string().c_str());
    const auto old_dir = fixture_plugin(root, "abi2", abi2);
    const auto new_dir = fixture_plugin(root, "abi3", abi3);
    // 保留观察引用，使生产loader拒绝并FreeLibrary后仍能查询计数；不调用其ABI/init。
    {
        Module observer(old_dir / "projfs-frontend.dll");
        auto counts = reinterpret_cast<CountsFn>(GetProcAddress(observer.handle, "sl4_test_counts"));
        if (!counts) throw std::runtime_error("counter export");
        std::array<uint32_t, 4> before{}, after{};
        counts(before.data());
        fastfs::runtime::PluginLoader loader(old_dir.wstring());
        fastfs::runtime::PluginLoadResult result;
        std::string error;
        const bool loaded = loader.load_fixed(L"projfs-frontend.dll", false, &result, &error);
        counts(after.data());
        check(before == std::array<uint32_t, 4>{} && !loaded &&
              error == "插件 ABI 版本不匹配" && after[0] == 1 && after[1] == 0 &&
              after[2] == 0 && after[3] == 0, "生产loader实际查询ABI2并在init / factory前拒绝");
        check(!loader.loaded_export(L"projfs-frontend.dll", "sl4_test_publish"),
              "被拒绝模块不提供可信导出");
    }
    {
        fastfs::runtime::PluginLoader loader(new_dir.wstring());
        fastfs::runtime::PluginLoadResult result;
        std::string error;
        if (!loader.load_fixed(L"projfs-frontend.dll", false, &result, &error))
            throw std::runtime_error(error);
        check(result == fastfs::runtime::PluginLoadResult::Loaded && error.empty(), "生产loader接受同批ABI3插件");
        auto counts = reinterpret_cast<CountsFn>(loader.loaded_export(L"projfs-frontend.dll", "sl4_test_counts"));
        auto publish = reinterpret_cast<void (*)(ViewMutationSource *)>(
            loader.loaded_export(L"projfs-frontend.dll", "sl4_test_publish"));
        if (!counts || !publish) throw std::runtime_error("trusted export");
        FrontendConfig config;
        auto frontend = create_vfsbridge(FrontendType::ProjFs, config, &error);
        auto absent = create_vfsbridge(FrontendType::Dokan, config, &error);
        if (!frontend || !absent) throw std::runtime_error("public factory");
        auto source = frontend->mutation_source();
        check(source && !absent->mutation_source(), "公开factory对象可查询能力且默认getter缺席");
        if (!source) throw std::runtime_error("mutation source");
        Sink sink;
        auto subscription = source->subscribe(sink);
        publish(source.get());
        check(subscription && sink.events.size() == 1 &&
              sink.events[0].kind == ViewMutationKind::Renamed &&
              sink.events[0].relative_path == L"before.txt" &&
              sink.events[0].destination_path == L"after.txt", "跨插件完成事件单次传递rename两端");
        subscription->stop(); subscription.reset(); source.reset(); frontend.reset(); absent.reset();
        std::array<uint32_t, 4> observed{};
        counts(observed.data());
        check(observed[0] == 1 && observed[1] == 1 && observed[2] == 2 && observed[3] == 0,
              "ABI3只执行查询 / init / factory，不执行挂载生命周期");
    } // 所有source / subscription / frontend先销毁，最后才卸载插件。
}
}

int main(int argc, char **argv) {
    try {
        if (argc != 3) throw std::runtime_error("expected ABI2/ABI3 plugin paths");
        fields_and_isolation(); stop_drains(); close_drains(); exceptions_and_lifetime();
        plugin_contract(fs::absolute(fs::u8path(argv[1])), fs::absolute(fs::u8path(argv[2])));
    } catch (const std::exception &error) {
        std::fprintf(stderr, "FATAL: %s\n", error.what());
        return 1;
    }
    std::printf("SL-4.2: %d/%d PASS\n", total - failed, total);
    return failed ? 1 : 0;
}
