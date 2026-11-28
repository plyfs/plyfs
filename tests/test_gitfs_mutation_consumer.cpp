// SL-4.14：真实source/单owner/真实事务；一个新普通本地仓库，无挂载。
#include "gitfs_consumer_test_fixture.h"
#include "gitfs/view_mutation_consumer.h"
#include <algorithm>
#include <atomic>
#include <mutex>
#include <thread>
using namespace consumer_test;
namespace {
std::mutex gates_mutex;
std::vector<HANDLE> abort_gates;
std::atomic<bool> aborting{false};
void release_gates() {
    std::lock_guard lock(gates_mutex);
    for (const auto handle : abort_gates) SetEvent(handle);
}
struct Gate {
    Event entered{L""}, release{L""};
    Gate() { std::lock_guard lock(gates_mutex); abort_gates.push_back(release.handle); }
    ~Gate() {
        std::lock_guard lock(gates_mutex); SetEvent(release.handle);
        abort_gates.erase(std::remove(abort_gates.begin(), abort_gates.end(), release.handle), abort_gates.end());
    }
    void block() { entered.set(); release.wait(); }
};
CoordinationOptions options(Fixture &f) {
    CoordinationOptions value; value.git = f.request; value.lease_timeout_ms = 15000; return value;
}
struct Evidence {
    ViewMutationConsumer &consumer;
    bool saved = false;
    explicit Evidence(ViewMutationConsumer &value) : consumer(value) {}
    ~Evidence() {
        if (!saved) {
            release_gates();
            try { log_status("unwind", consumer.stop().coordination); }
            catch (const std::exception &e) { std::printf("CONSUMER_UNWIND error=%s\n", e.what()); log_status("unwind-partial", consumer.status().coordination); }
        }
    }
};
void closed(ViewMutationConsumer &c, Evidence &evidence, const char *name, Fixture &f) {
    const auto state = c.stop(); log_status(name, state.coordination); evidence.saved = true;
    std::printf("CONSUMER %s subscribed=%d stopping=%d stopped=%d failure=%u active=%d drained=%d\n", name,
        state.subscribed, state.stopping, state.stopped, static_cast<unsigned>(state.failure), state.active(), state.drained());
    check(state.stopped && !state.subscribed && !state.active() && state.coordination.phase == CoordinationPhase::Closed &&
        state.coordination.worker_exited && state.coordination.server_exited && !state.coordination.inflight &&
        !state.coordination.lease_active && state.coordination.assigned_client_jobs == state.coordination.closed_client_jobs &&
        !state.coordination.client_job_error, "订阅/worker/IPC及获准客户端Job均已收齐");
    check(c.endpoint().pipe.empty() && !c.wait_for_completion(state.coordination.accepted + 1, 0ms), "关闭能力缺席且未完成等待明确结束");
    f.protect();
}
bool published(const CoordinationStatus &s) {
    return std::any_of(s.git.begin(), s.git.end(), [](const auto &r) {
        return r.phase == "normal/apply" && r.transaction.publication == IndexPublication::Published && r.transaction.success();
    });
}
bool traced(const CoordinationStatus &s, const std::string &action) {
    return std::any_of(s.trace.begin(), s.trace.end(), [&](const auto &t) { return t.action == action; });
}
struct SyncSource final : ViewMutationSource {
    enum class Mode { Valid, Reject, Throw, Unavailable } mode;
    ViewMutationDispatcher dispatcher;
    std::function<void()> observe;
    explicit SyncSource(Mode value) : mode(value) {}
    std::unique_ptr<ViewMutationSubscription> subscribe(ViewMutationSink &sink) override {
        auto token = dispatcher.subscribe(sink);
        dispatcher.publish(changed(L"alpha.txt"));
        if (observe) observe();
        if (mode == Mode::Unavailable) dispatcher.close();
        if (mode == Mode::Reject) return nullptr;
        if (mode == Mode::Throw) throw std::runtime_error("controlled synchronous subscription exception");
        return token;
    }
};
// 真dispatcher的窄转发订阅：分别观察callback排空和subscription.stop返回。
struct ForwardSource final : ViewMutationSource, ViewMutationSink {
    ViewMutationDispatcher dispatcher;
    ViewMutationSink *target = nullptr;
    Gate callback, stop_return;
    Event stop_entered{L""}, drained{L""}, delivered{L""};
    struct Subscription final : ViewMutationSubscription {
        ForwardSource &source;
        std::unique_ptr<ViewMutationSubscription> inner;
        Subscription(ForwardSource &value, std::unique_ptr<ViewMutationSubscription> token) : source(value), inner(std::move(token)) {}
        ~Subscription() override { stop(); }
        void stop() override {
            if (!inner) return;
            source.stop_entered.set(); inner->stop(); inner.reset(); source.target = nullptr;
            source.drained.set(); source.stop_return.block();
        }
    };
    std::unique_ptr<ViewMutationSubscription> subscribe(ViewMutationSink &sink) override {
        target = &sink; return std::make_unique<Subscription>(*this, dispatcher.subscribe(*this));
    }
    void on_mutation(const ViewMutation &event) override { callback.block(); target->on_mutation(event); delivered.set(); }
    void source_unavailable() override { target->source_unavailable(); }
};
void exercise(Fixture &f) {
    {
        std::printf("CASE dispatcher_real_transactions_and_batches\n");
        ViewMutationDispatcher source; Gate first; std::atomic<bool> block{true}; auto o = options(f);
        o.test_hook = [&](CoordinationTestPoint p) { if (p == CoordinationTestPoint::BeforeNormal && block.exchange(false)) first.block(); };
        ViewMutationConsumer c(o); Evidence evidence(c);
        check(c.start(&source) && c.status().active() && !c.endpoint().pipe.empty(), "有效订阅及真实owner健康后才提供能力");
        source.publish(changed(L"alpha.txt")); first.entered.wait();
        std::thread a([&] { source.publish(changed(L"dir/中文.txt")); });
        std::thread b([&] { source.publish(changed(L"plain.txt")); }); a.join(); b.join();
        auto s = c.status().coordination;
        check(s.accepted == 3 && s.acknowledged == 0 && s.inputs.size() == 3 && s.inputs[0].state == CoordinationInputState::Processing &&
            s.inputs[1].state == CoordinationInputState::Pending && s.inputs[2].state == CoordinationInputState::Pending,
            "callback返回即已在唯一owner台账；在途批与并发新批分离且不提前ack");
        const std::vector<std::wstring> expected{L"dir/中文.txt", L"plain.txt"};
        std::vector<std::wstring> actual{s.inputs[1].event.relative_path, s.inputs[2].event.relative_path}; std::sort(actual.begin(), actual.end());
        check(s.inputs[0].sequence == 1 && s.inputs[1].sequence == 2 && s.inputs[2].sequence == 3 && actual == expected &&
            std::all_of(s.inputs.begin(), s.inputs.end(), [](const auto &input) { return input.event.kind == ViewMutationKind::Changed && input.event.scope == ViewMutationScope::Path; }),
            "并发序号唯一连续，原路径集合/中文/kind/scope逐项保持");
        first.release.set(); check(c.wait_for_completion(3, 15s) && c.status().drained(), "真实整次事务处理三个输入并完成确认");
        s = c.status().coordination;
        check(std::count_if(s.git.begin(), s.git.end(), [](const auto &r) { return r.phase == "normal/apply"; }) == 2 && published(s),
            "确定性两批分别执行完整真实Git事务并保留Published原件");
        const auto flags = f.flags();
        check(flags.at("alpha.txt") == 'h' && flags.at(utf8(L"dir/中文.txt")) == 'H' && flags.at("plain.txt") == 'H' && flags.at("keep.txt") == 's',
            "实际候选skip清除，assume与非候选skip/assume保持");
        closed(c, evidence, "batches", f); const auto bytes = read(f.index), id = file_id(f.index); const auto count = c.status().coordination.git.size();
        source.publish(changed(L"keep.txt")); source.close();
        check(read(f.index) == bytes && file_id(f.index) == id && c.status().coordination.git.size() == count && c.status().failure == MutationConsumerFailure::None,
            "正常停止后发布/源关闭不再访问sink、无新命令或index写入");
    }
    {
        std::printf("CASE begin_watermark_has_no_adapter_gap\n"); ViewMutationDispatcher source; Gate work; auto o = options(f);
        o.test_hook = [&](CoordinationTestPoint p) { if (p == CoordinationTestPoint::BeforeNormal) work.block(); };
        // 即使调用方给测试域，source适配器也强制真实来源域。
        o.input_domain = CoordinationInputDomain::ControlledNoCallbacks;
        ViewMutationConsumer c(o); Evidence evidence(c); check(c.start(&source), "水位source/owner启动");
        source.publish(changed(L"alpha.txt")); work.entered.wait();
        Gates g("consumer-watermark"); Client client(f, c.endpoint(), "consumer-watermark", "hold", g, CoordinationCode::AmbiguousInput);
        check(c.wait_for_phase(CoordinationPhase::Quiescing, 5s) && !g.acquired.signaled() &&
            c.status().coordination.begin_watermark == 1 && c.status().coordination.acknowledged == 0,
            "真实CLI Begin看见已返回callback的水位并等待在途事务");
        source.publish(changed(L"dir/中文.txt")); auto s = c.status().coordination;
        check(s.accepted == 2 && s.inputs[1].state == CoordinationInputState::Quarantined && s.inputs[1].epoch == 1,
            "Begin之后接受的callback保留为隔离epoch，不冒充旧水位");
        work.release.set(); g.acquired.wait(); g.go.set(); g.managed.wait(); g.end.set(); client.finish();
        s = c.status().coordination;
        check(s.begin_watermark == 1 && s.acknowledged == 1 && s.failure == CoordinationCode::AmbiguousInput && s.inputs[1].state == CoordinationInputState::Quarantined,
            "真实源即使显式请求测试域也不能凭End恢复健康；隔离输入未ack");
        closed(c, evidence, "watermark", f);
    }
    {
        std::printf("CASE begin_capture_source_unavailable\n"); ViewMutationDispatcher source; Gate capture; auto o = options(f);
        o.test_hook = [&](CoordinationTestPoint p) { if (p == CoordinationTestPoint::BeforeBeginCapture) capture.block(); };
        ViewMutationConsumer c(o); Evidence evidence(c); check(c.start(&source), "Begin代际窗口owner启动");
        Gates g("consumer-capture"); Client client(f, c.endpoint(), "consumer-capture", "hold", g, CoordinationCode::SourceUnavailable);
        capture.entered.wait(); source.close();
        check(c.status().failure == MutationConsumerFailure::SourceUnavailable && !c.status().active(), "Begin代际核对期间source unavailable立即撤销健康");
        capture.release.set(); client.finish(); const auto s = c.status().coordination;
        check(!s.lease_active && s.assigned_client_jobs == 0 && traced(s, "begin-capture-source-failed"), "代际重锁后复查源失败，不能Assign或确认新租约");
        closed(c, evidence, "capture-unavailable", f);
    }
    {
        std::printf("CASE source_missing\n"); ViewMutationConsumer c(options(f)); Evidence evidence(c);
        check(!c.start(nullptr) && c.status().failure == MutationConsumerFailure::SourceMissing && c.status().coordination.git.empty() && c.endpoint().pipe.empty(),
            "缺席source明确失败，不执行Git或提供能力"); closed(c, evidence, "missing", f);
    }
    for (auto mode : {SyncSource::Mode::Reject, SyncSource::Mode::Throw, SyncSource::Mode::Valid, SyncSource::Mode::Unavailable}) {
        const char *name = mode == SyncSource::Mode::Reject ? "sync-reject" : mode == SyncSource::Mode::Throw ? "sync-throw" :
            mode == SyncSource::Mode::Valid ? "sync-valid" : "sync-unavailable";
        std::printf("CASE %s\n", name); SyncSource source(mode); ViewMutationConsumer c(options(f)); Evidence evidence(c);
        bool staged = false;
        source.observe = [&] { const auto s = c.status(); staged = !s.active() && s.coordination.phase == CoordinationPhase::Starting &&
            s.coordination.accepted == 1 && s.coordination.acknowledged == 0 && s.coordination.inputs[0].event.relative_path == L"alpha.txt" &&
            std::none_of(s.coordination.git.begin(), s.coordination.git.end(), [](const auto &r) { return r.phase == "normal/apply"; }); };
        const bool started = c.start(&source);
        check(staged, "subscribe同步事件直入owner，确认订阅前不运行普通事务或报告active");
        if (mode == SyncSource::Mode::Valid) {
            check(started && c.wait_for_completion(1, 15s) && c.status().active(), "有效同步订阅确认后执行真实事务");
        } else {
            const auto s = c.status(); const auto expected = mode == SyncSource::Mode::Reject ? MutationConsumerFailure::SubscriptionRejected :
                mode == SyncSource::Mode::Throw ? MutationConsumerFailure::SubscriptionException : MutationConsumerFailure::SourceUnavailable;
            check(!started && s.failure == expected && !s.active() && s.coordination.accepted == 1 && s.coordination.acknowledged == 0 &&
                s.coordination.inputs[0].event.relative_path == L"alpha.txt" && !published(s.coordination), "同步拒绝/异常/unavailable保留已入账原事件，未ack且不执行普通写入");
        }
        closed(c, evidence, name, f);
    }
    {
        std::printf("CASE already_closed_source\n"); ViewMutationDispatcher source; source.close(); ViewMutationConsumer c(options(f)); Evidence evidence(c);
        check(!c.start(&source) && c.status().failure == MutationConsumerFailure::SubscriptionRejected && !c.status().active(), "已关闭dispatcher拒绝订阅，不能仅靠owner准备报告能力");
        closed(c, evidence, "early-close", f);
    }
    for (bool after_publish : {false, true}) {
        const char *name = after_publish ? "published-unavailable" : "transaction-unavailable";
        std::printf("CASE %s\n", name); ViewMutationDispatcher source; Gate work; auto o = options(f);
        if (after_publish) o.test_hook = [&](CoordinationTestPoint p) { if (p == CoordinationTestPoint::BeforeNormalAck) work.block(); };
        else o.git.test_hook = [&](MutationGitTestPoint p, const std::string &, const std::wstring &, ProcessRequest *) { if (p == MutationGitTestPoint::AfterUpdate) work.block(); };
        ViewMutationConsumer c(o); Evidence evidence(c); check(c.start(&source), "实际事务源失败窗口owner启动");
        source.publish(changed(L"alpha.txt")); work.entered.wait(); const auto before = c.status().coordination;
        check(before.inflight && before.acknowledged == 0 && (after_publish ? published(before) : fs::exists(f.git / L"index.lock")),
            after_publish ? "实际Published原件已保留，但owner尚未ack" : "真实Git update已返回且事务仍持实际index锁");
        source.close();
        check(c.status().failure == MutationConsumerFailure::SourceUnavailable && c.status().coordination.failure == CoordinationCode::SourceUnavailable &&
            !c.wait_for_completion(1, 0ms) && !c.status().active(), "源失效回调只失败/唤醒，不join在途Git或伪造确认");
        auto stopping = std::async(std::launch::async, [&] { return c.stop(); });
        check(c.wait_for_phase(CoordinationPhase::Closing, 5s) && stopping.wait_for(0ms) != std::future_status::ready, "外部停止继续等待实际事务写者收束");
        work.release.set(); const auto state = stopping.get(); const auto &s = state.coordination;
        check(published(s) && s.accepted == 1 && s.acknowledged == 0 && s.inputs[0].state == CoordinationInputState::Failed &&
            std::find(s.visible_paths.begin(), s.visible_paths.end(), "alpha.txt") != s.visible_paths.end() && s.failure == CoordinationCode::SourceUnavailable,
            "真实发布事实/已确认可见路径保留，源失败首因及原输入未ack保持");
        closed(c, evidence, name, f);
    }
    {
        std::printf("CASE callback_drain_then_owner_join\n"); ForwardSource source; Gate transaction; auto o = options(f);
        o.git.test_hook = [&](MutationGitTestPoint p, const std::string &, const std::wstring &, ProcessRequest *) { if (p == MutationGitTestPoint::AfterUpdate) transaction.block(); };
        ViewMutationConsumer c(o); Evidence evidence(c); check(c.start(&source), "两道停止屏障source/owner启动"); const auto endpoint = c.endpoint();
        auto publishing = std::async(std::launch::async, [&] { source.dispatcher.publish(changed(L"alpha.txt")); }); source.callback.entered.wait();
        auto stopping = std::async(std::launch::async, [&] { return c.stop(); }); source.stop_entered.wait();
        check(!source.drained.signaled() && stopping.wait_for(0ms) != std::future_status::ready && c.status().coordination.accepted == 0,
            "订阅stop等待真实dispatcher中已进入但尚未owner接受的callback");
        Gates g("consumer-stop-begin"); Client client(f, endpoint, "consumer-stop-begin", "hold", g, CoordinationCode::Closed); client.finish();
        check(traced(c.status().coordination, "management-admission-closed"), "callback排空前仅封管理准入，真实CLI Begin已拒绝");
        source.callback.release.set(); publishing.get(); source.drained.wait(); transaction.entered.wait();
        check(c.status().coordination.accepted == 1 && c.status().coordination.inputs[0].event.relative_path == L"alpha.txt" &&
            c.status().coordination.inflight && c.status().failure == MutationConsumerFailure::None,
            "停止途中callback仍进入唯一台账，普通真实Git事务已经在途");
        source.stop_return.release.set();
        check(c.wait_for_phase(CoordinationPhase::Closing, 5s) && stopping.wait_for(0ms) != std::future_status::ready,
            "订阅已排空仍不代表关闭，owner继续join真实在途事务");
        transaction.release.set(); const auto state = stopping.get();
        check(state.failure == MutationConsumerFailure::None && state.drained() && published(state.coordination), "正常停止未误报source unavailable，实际在途发布与确认完成");
        closed(c, evidence, "stop-barriers", f);
        const auto bytes = read(f.index), id = file_id(f.index); const auto count = c.status().coordination.git.size();
        source.dispatcher.publish(changed(L"keep.txt")); source.dispatcher.close();
        check(read(f.index) == bytes && file_id(f.index) == id && c.status().coordination.git.size() == count, "两道屏障完成后发布无效且无index后续写入");
    }
    {
        std::printf("CASE retention_limit_failure\n"); ViewMutationDispatcher source; Gate work; auto o = options(f); o.input_limit = 1;
        o.test_hook = [&](CoordinationTestPoint p) { if (p == CoordinationTestPoint::BeforeNormal) work.block(); };
        ViewMutationConsumer c(o); Evidence evidence(c); check(c.start(&source), "有界输入保留owner启动");
        source.publish(changed(L"alpha.txt")); work.entered.wait(); source.publish(changed(L"keep.txt"));
        check(c.status().failure == MutationConsumerFailure::EnqueueFailed && c.status().coordination.accepted == 1 && c.status().coordination.acknowledged == 0 &&
            c.status().coordination.inputs[0].event.relative_path == L"alpha.txt" && !c.status().active(), "达到保留上限明确失败，水位不虚增且已有输入未丢失");
        work.release.set(); closed(c, evidence, "retention-limit", f);
    }
}
} // namespace
int wmain(int argc, wchar_t **argv) {
    try {
        failure_hook = [] { aborting = true; release_gates(); };
        require(argc == 4, "explicit Git/helper/new fixture"); Fixture f; f.executable = argv[1]; f.helper = argv[2]; f.root = argv[3];
        f.setup(); exercise(f); check(!aborting, "全部确定性交错未触发异常停止");
        std::printf("SL-4.14 consumer: %u/%u PASS\n", total, total); return 0;
    } catch (const std::exception &e) {
        release_gates(); std::printf("STOP: %s; no subsequent cases; inflight drained/logged; retained fixture\n", e.what()); std::fflush(stdout); return 1;
    }
}
