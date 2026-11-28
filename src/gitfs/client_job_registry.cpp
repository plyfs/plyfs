#include "client_job_registry.h"
#include <bcrypt.h>
#include <map>
#include <mutex>
#include <utility>

namespace gitfs::jobs {
namespace {
struct Handle {
    HANDLE value = nullptr;
    Handle() = default;
    explicit Handle(HANDLE h) : value(h) {}
    ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
    Handle(Handle &&o) noexcept : value(std::exchange(o.value, nullptr)) {}
    Handle &operator=(Handle &&o) noexcept {
        if (this != &o) {
            if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value);
            value = std::exchange(o.value, nullptr);
        }
        return *this;
    }
};
Result error(Code c, const char *stage, DWORD e = 0) { return {c,e,stage}; }
Result copy(HANDLE source, Handle &target) {
    if (!DuplicateHandle(GetCurrentProcess(),source,GetCurrentProcess(),&target.value,0,FALSE,DUPLICATE_SAME_ACCESS))
        return error(Code::Unavailable,"duplicate local HANDLE",GetLastError());
    return {};
}
Result live(HANDLE h, const char *stage) {
    const auto w=WaitForSingleObject(h,0);
    if (w==WAIT_TIMEOUT) return {};
    return error(Code::Unavailable,stage,w==WAIT_FAILED?GetLastError():ERROR_PROCESS_ABORTED);
}
Ack binding(const Delivery &d) {
    Ack a; a.count=d.count;a.supervisor=d.supervisor;a.supervisor_thread=d.supervisor_thread;a.epoch=d.epoch;a.revision=d.revision;a.ticket=d.ticket;
    for (std::uint32_t i=0;i<d.count;++i) a.ids[i]=d.items[i].id;
    return a;
}
bool matches(const Ack &a,const Delivery &d) {
    if(a.version!=protocol_version||a.count!=d.count||a.supervisor!=d.supervisor||a.supervisor_thread!=d.supervisor_thread||a.epoch!=d.epoch||
       a.revision!=d.revision||a.ticket!=d.ticket) return false;
    for(std::uint32_t i=0;i<d.count;++i) if(a.ids[i]!=d.items[i].id) return false;
    return true;
}
}
Result identify(HANDLE h,Identity &id) {
    id={}; FILETIME c{},e{},k{},u{};
    const auto pid=GetProcessId(h);
    if(!pid) return error(Code::Identity,"process PID",GetLastError());
    if(!GetProcessTimes(h,&c,&e,&k,&u)) return error(Code::Identity,"process creation",GetLastError());
    id={pid,(std::uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime};return {};
}
struct Registry::State {
    struct Entry {
        std::uint64_t id=0; Handle job,client; Identity identity;
        Phase phase=Phase::Prepared; bool assigned=false,operating=false; std::uint32_t pins=0;
    };
    mutable std::mutex mutex;
    Handle g,thread; Identity supervisor,owner;
    ThreadIdentity original_thread;
    std::uint64_t epoch=0,revision=1,next_id=1,next_ticket=1,confirmed=0;
    std::map<std::uint64_t,std::shared_ptr<Entry>> entries;
    std::unique_ptr<Delivery> pending;
    std::vector<std::shared_ptr<Entry>> pins;
    bool exporting=false,acknowledged=false;
    Result failure;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
    Fault fault=Fault::None;
    std::function<void()> after_pin;
    bool take(Fault f) { if(fault!=f)return false;fault=Fault::None;return true; }
#endif
    Result alive() const {
        auto r=live(g.value,"G no longer live");if(!r)return r;
        return live(thread.value,"G original thread no longer live");
    }
    Result fail(Result r) { if(failure)failure=std::move(r);confirmed=0;return failure; }
    void change() { ++revision;confirmed=0; }
    Result peer(HANDLE pipe) const {
        ULONG pid=0;
        if(!GetNamedPipeClientProcessId(pipe,&pid))return error(Code::Identity,"actual ACK peer",GetLastError());
        if(pid!=supervisor.pid)return error(Code::Identity,"ACK peer is not G");
        return alive();
    }
};
Registry::Registry(std::unique_ptr<State> s):state_(std::move(s)){}
Registry::~Registry()=default;
Result Registry::open(HANDLE supervisor,HANDLE thread,std::unique_ptr<Registry> &out) {
    out.reset();auto s=std::make_unique<State>();
    auto r=identify(supervisor,s->supervisor);if(!r)return r;
    r=identify(GetCurrentProcess(),s->owner);if(!r)return r;
    if(s->supervisor==s->owner)return error(Code::Identity,"G must be a separate process");
    const auto thread_pid=GetProcessIdOfThread(thread);
    if(!thread_pid)return error(Code::Identity,"G original thread PID",GetLastError());
    if(thread_pid!=s->supervisor.pid)return error(Code::Identity,"G thread process mismatch");
    FILETIME tc{},te{},tk{},tu{};
    const auto tid=GetThreadId(thread);
    if(!tid||!GetThreadTimes(thread,&tc,&te,&tk,&tu))return error(Code::Identity,"G original thread identity",GetLastError());
    s->original_thread={tid,(std::uint64_t(tc.dwHighDateTime)<<32)|tc.dwLowDateTime};
    r=copy(supervisor,s->g);if(!r)return r;r=copy(thread,s->thread);if(!r)return r;
    r=s->alive();if(!r)return r;
    if(BCryptGenRandom(nullptr,reinterpret_cast<PUCHAR>(&s->epoch),sizeof(s->epoch),BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0||!s->epoch)
        return error(Code::Unavailable,"registry epoch entropy");
    out.reset(new Registry(std::move(s)));return {};
}
Result Registry::prepare(HANDLE client,std::uint64_t &id) {
    id=0;auto &s=*state_;Identity actual;auto r=identify(client,actual);if(!r)return r;
    // 角色拒绝早于登记、建Job及revision变化。
    if(actual==s.supervisor||actual==s.owner)return error(Code::Identity,"supervisor/owner cannot be client");
    r=live(client,"client no longer live");if(!r)return r;
    r=s.alive();
    std::shared_ptr<State::Entry> e;bool inject=false;
    {
        std::lock_guard lock(s.mutex);if(!s.failure)return s.failure;if(!r)return s.fail(r);
        if(s.entries.size()>=max_jobs)return error(Code::Limit,"registry job bound");
        e=std::make_shared<State::Entry>();e->id=s.next_id++;e->identity=actual;e->operating=true;
        s.entries.emplace(e->id,e);s.change();id=e->id;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
        inject=s.take(Fault::Create);
#endif
    }
    r=copy(client,e->client);
    if(r) {
        if(inject)r=error(Code::Unavailable,"injected CreateJob failure",ERROR_ACCESS_DENIED);
        else {e->job.value=CreateJobObjectW(nullptr,nullptr);if(!e->job.value)r=error(Code::Unavailable,"CreateJob",GetLastError());}
    }
    std::lock_guard lock(s.mutex);e->operating=false;
    if(!r){e->phase=Phase::Failed;return s.fail(r);}return {};
}
Result Registry::assign(std::uint64_t id) {
    auto &s=*state_;std::shared_ptr<State::Entry> e;bool bad_assign=false,bad_query=false;
    auto r=s.alive();
    {
        std::lock_guard lock(s.mutex);if(!s.failure)return s.failure;if(!r)return s.fail(r);
        auto it=s.entries.find(id);if(it==s.entries.end())return error(Code::Stale,"unknown job");e=it->second;
        if(e->phase!=Phase::Prepared||e->operating||!e->job.value)return error(Code::Phase,"assign phase");
        e->operating=true;s.change();
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
        bad_assign=s.take(Fault::Assign);bad_query=s.take(Fault::Query);
#endif
    }
    const bool assigned=AssignProcessToJobObject(bad_assign?nullptr:e->job.value,e->client.value)!=FALSE;
    if(!assigned)r=error(Code::Unavailable,"AssignProcessToJobObject",GetLastError());
    else {
        BOOL member=FALSE;
        if(!IsProcessInJob(s.g.value,bad_query?GetCurrentProcess():e->job.value,&member))r=error(Code::Unavailable,"post-Assign concrete G query",GetLastError());
        else if(member)r=error(Code::Identity,"G belongs to client Job");
    }
    std::lock_guard lock(s.mutex);e->operating=false;e->assigned=assigned;
    if(!r){e->phase=Phase::Failed;return s.fail(r);}e->phase=Phase::Assigned;return {};
}
Result Registry::retire(std::uint64_t id) {
    auto &s=*state_;std::lock_guard lock(s.mutex);if(!s.failure)return s.failure;
    auto it=s.entries.find(id);if(it==s.entries.end())return error(Code::Stale,"retire unknown job");
    auto &e=*it->second;if(e.operating||e.phase!=Phase::Assigned)return error(Code::Phase,"retire phase");
    e.phase=Phase::Retired;s.change();return {};
}
Result Registry::begin_drain(std::uint64_t id) {
    auto &s=*state_;std::lock_guard lock(s.mutex);if(!s.failure)return s.failure;
    auto it=s.entries.find(id);if(it==s.entries.end())return error(Code::Stale,"drain unknown job");
    auto &e=*it->second;if(e.operating||(e.phase!=Phase::Assigned&&e.phase!=Phase::Retired))return error(Code::Phase,"drain phase");
    e.phase=Phase::Draining;s.change();return {};
}
Result Registry::try_collect(std::uint64_t id) {
    auto &s=*state_;std::shared_ptr<State::Entry> e;
    {
        std::lock_guard lock(s.mutex);if(!s.failure)return s.failure;
        auto it=s.entries.find(id);if(it==s.entries.end())return error(Code::Stale,"collect unknown job");e=it->second;
        if(e->operating||(e->phase!=Phase::Retired&&e->phase!=Phase::Draining))return error(Code::Phase,"collect phase");
        e->operating=true;
    }
    Result r;const auto w=WaitForSingleObject(e->client.value,0);DWORD exit=0;
    if(w==WAIT_TIMEOUT)r=error(Code::Waiting,"original client still live");
    else if(w!=WAIT_OBJECT_0)r=error(Code::Unavailable,"original client wait",w==WAIT_FAILED?GetLastError():w);
    else if(!GetExitCodeProcess(e->client.value,&exit))r=error(Code::Unavailable,"original client exit",GetLastError());
    else {
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info{};
        if(!QueryInformationJobObject(e->job.value,JobObjectBasicAccountingInformation,&info,sizeof(info),nullptr))r=error(Code::Unavailable,"collect Job accounting",GetLastError());
        else if(info.ActiveProcesses)r=error(Code::Waiting,"client descendants still live");
    }
    std::lock_guard lock(s.mutex);e->operating=false;
    if(!r){if(r.code!=Code::Waiting)return s.fail(r);return r;}
    if(e->pins)return error(Code::Waiting,"proof copies/pins remain");
    s.entries.erase(id);s.change();return {};
}
Result Registry::export_proof(Delivery &out) {
    out={};auto &s=*state_;auto r=s.alive();bool bad_duplicate=false;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
    std::function<void()> hook;
#endif
    {
        std::lock_guard lock(s.mutex);if(!s.failure)return s.failure;if(!r)return s.fail(r);
        if(s.pending)return error(Code::Busy,"proof delivery outstanding");
        for(const auto &[id,e]:s.entries){(void)id;if(e->operating||!e->job.value)return error(Code::Waiting,"job preparation/operation pending");}
        auto d=std::make_unique<Delivery>();d->owner=s.owner;d->supervisor=s.supervisor;d->supervisor_thread=s.original_thread;d->epoch=s.epoch;
        d->revision=s.revision;d->ticket=s.next_ticket++;d->count=static_cast<std::uint32_t>(s.entries.size());
        std::uint32_t i=0;for(const auto &[id,e]:s.entries){d->items[i++]={id,0,e->identity,e->phase};++e->pins;s.pins.push_back(e);}
        s.pending=std::move(d);out=*s.pending;s.exporting=true;s.acknowledged=false;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
        bad_duplicate=s.take(Fault::Duplicate);hook=s.after_pin;
#endif
    }
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
    if(hook)hook();
#endif
    for(std::uint32_t i=0;i<out.count;++i){
        HANDLE remote=nullptr;
        // 注入第二项失败，以实测保留此前缀；只有一项时在首项失败。
        const bool inject=bad_duplicate&&i==(out.count>1?1u:0u);
        if(!DuplicateHandle(GetCurrentProcess(),inject?nullptr:s.pins[i]->job.value,s.g.value,&remote,JOB_OBJECT_QUERY,FALSE,0)){
            r=error(Code::Unavailable,"duplicate Job to G",GetLastError());break;
        }
        out.items[i].remote_job=reinterpret_cast<std::uintptr_t>(remote);++out.copied;
    }
    std::lock_guard lock(s.mutex);*s.pending=out;s.exporting=false;
    if(!r)return s.fail(r);
    return {};
}
Result Registry::acknowledge(HANDLE pipe,const Ack &a) {
    auto &s=*state_;auto r=s.peer(pipe);std::lock_guard lock(s.mutex);
    if(!r){s.confirmed=0;return s.fail(r);}if(!s.failure)return s.failure;
    if(!s.pending||s.exporting||s.acknowledged||!matches(a,*s.pending)||a.revision!=s.revision){s.confirmed=0;return error(Code::Stale,"proof ACK binding/replay/revision");}
    if(s.pending->copied!=s.pending->count){s.confirmed=0;return error(Code::Blocked,"proof incomplete copies");}
    for(const auto &[id,e]:s.entries){(void)id;if(e->operating||!e->assigned||e->phase==Phase::Failed){s.confirmed=0;return error(Code::Waiting,"unassigned/unproven job");}}
    s.acknowledged=true;s.confirmed=s.revision;return {};
}
Result Registry::release_proof(HANDLE pipe,const Release &release) {
    auto &s=*state_;auto r=s.peer(pipe);std::lock_guard lock(s.mutex);
    // 即使已有首因，也允许真实G确认关闭此前实际复制的副本；绝不清首因。
    if(!r)return s.fail(r);
    if(!s.pending||s.exporting||!matches(release.binding,*s.pending)||!release.all_closed||release.closed!=s.pending->copied)
        return s.fail(error(Code::Blocked,"proof release incomplete/binding"));
    for(const auto &e:s.pins)--e->pins;
    s.pins.clear();s.pending.reset();s.acknowledged=false;return {};
}
Result Registry::ready() {
    auto &s=*state_;auto r=s.alive();std::lock_guard lock(s.mutex);
    if(!s.failure)return s.failure;
    if(!r)return s.fail(r);
    if(!s.confirmed||s.confirmed!=s.revision||s.exporting)return error(Code::Waiting,"full current proof not confirmed");
    return {};
}
Status Registry::inspect() const {
    auto &s=*state_;std::lock_guard lock(s.mutex);Status result;
    result.epoch=s.epoch;result.revision=s.revision;result.confirmed_revision=s.confirmed;
    result.pending_ticket=s.pending?s.pending->ticket:0;result.copied=s.pending?s.pending->copied:0;result.failure=s.failure;
    for(const auto &[id,e]:s.entries)result.rows.push_back({id,e->phase,e->identity,e->pins,e->assigned});
    return result;
}
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
void Registry::test_fault(Fault f){std::lock_guard lock(state_->mutex);state_->fault=f;}
void Registry::test_after_pin(std::function<void()> f){std::lock_guard lock(state_->mutex);state_->after_pin=std::move(f);}
HANDLE Registry::test_job(std::uint64_t id) const {std::lock_guard lock(state_->mutex);return state_->entries.at(id)->job.value;}
#endif

struct Receiver::State {
    Handle thread;DWORD tid=GetCurrentThreadId();Identity self,owner;ThreadIdentity original_thread;
    std::uint64_t epoch=0,last_ticket=0;
    Delivery delivery;bool held=false,query_failure=false;
    Result original() const {
        if(tid!=GetCurrentThreadId())return error(Code::Thread,"receiver original G thread required");
        return live(thread.value,"receiver original thread no longer live");
    }
};
Receiver::Receiver():state_(std::make_unique<State>()) {
    auto &s=*state_;copy(GetCurrentThread(),s.thread);identify(GetCurrentProcess(),s.self);
    FILETIME c{},e{},k{},u{};
    if(GetThreadTimes(s.thread.value,&c,&e,&k,&u))s.original_thread={s.tid,(std::uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime};
}
Receiver::~Receiver(){auto &s=*state_;if(s.held)for(std::uint32_t i=0;i<s.delivery.count;++i)
    if(s.delivery.items[i].remote_job)CloseHandle(reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(s.delivery.items[i].remote_job)));}
Result Receiver::adopt(HANDLE pipe,const Delivery &d) {
    auto &s=*state_;auto r=s.original();if(!r)return r;if(s.held)return error(Code::Busy,"receiver copies outstanding");
    if(d.version!=protocol_version||d.count>max_jobs||d.copied>d.count||d.supervisor!=s.self||d.supervisor_thread!=s.original_thread||!d.epoch||!d.ticket)
        return error(Code::Identity,"delivery bounds/target binding");
    ULONG pid=0;if(!GetNamedPipeServerProcessId(pipe,&pid))return error(Code::Identity,"actual proof server",GetLastError());
    if(pid!=d.owner.pid)return error(Code::Identity,"proof server not owner");
    Handle owner(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid));Identity actual;
    r=identify(owner.value,actual);if(!r)return r;if(actual!=d.owner)return error(Code::Identity,"proof owner identity");
    if(s.epoch&&(s.epoch!=d.epoch||s.owner!=d.owner))return error(Code::Identity,"receiver cannot rebind owner/epoch");
    if(d.ticket<=s.last_ticket)return error(Code::Stale,"receiver consumed delivery replay");
    // 接收后无论verify成功与否，都保持已复制前缀，直到明确release。
    s.delivery=d;s.held=true;s.epoch=d.epoch;s.owner=d.owner;s.last_ticket=d.ticket;return {};
}
Result Receiver::verify(Ack &out) {
    out={};auto &s=*state_;auto r=s.original();if(!r)return r;if(!s.held)return error(Code::Phase,"receiver no delivery");
    if(s.delivery.copied!=s.delivery.count)return error(Code::Blocked,"partial delivery cannot prove full set");
    for(std::uint32_t i=0;i<s.delivery.count;++i){
        BOOL member=FALSE;HANDLE job=reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(s.delivery.items[i].remote_job));
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
        if(s.query_failure){job=GetCurrentProcess();s.query_failure=false;}
#endif
        if(!job||!IsProcessInJob(GetCurrentProcess(),job,&member))return error(Code::Unavailable,"receiver concrete G query",job?GetLastError():ERROR_INVALID_HANDLE);
        if(member)return error(Code::Identity,"receiver G belongs to client Job");
    }
    out=binding(s.delivery);return {};
}
Result Receiver::release(Release &out) {
    out={};auto &s=*state_;auto r=s.original();if(!r)return r;if(!s.held)return error(Code::Phase,"receiver no copies");
    out.binding=binding(s.delivery);
    for(std::uint32_t i=0;i<s.delivery.count;++i){
        auto &raw=s.delivery.items[i].remote_job;if(!raw)continue;
        if(!CloseHandle(reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(raw))))return error(Code::Unavailable,"receiver close copied Job",GetLastError());
        raw=0;++out.closed;
    }
    out.all_closed=out.closed==s.delivery.copied;
    if(!out.all_closed)return error(Code::Blocked,"receiver released copy count");
    s.held=false;return {};
}
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
void Receiver::test_query_failure(){state_->query_failure=true;}
#endif
namespace {
HANDLE raw(std::uint64_t value) { return reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(value)); }
std::uint64_t number(HANDLE value) { return reinterpret_cast<std::uintptr_t>(value); }
Result terminal_zero(HANDLE client,HANDLE job) {
    const auto w=WaitForSingleObject(client,0);DWORD code=0;
    if(w==WAIT_TIMEOUT)return error(Code::Waiting,"custody original R still live");
    if(w!=WAIT_OBJECT_0)return error(Code::Unavailable,"custody original R wait",GetLastError());
    if(!GetExitCodeProcess(client,&code))return error(Code::Unavailable,"custody original R exit",GetLastError());
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info{};
    if(!QueryInformationJobObject(job,JobObjectBasicAccountingInformation,&info,sizeof(info),nullptr))
        return error(Code::Unavailable,"custody Job accounting",GetLastError());
    if(info.ActiveProcesses)return error(Code::Waiting,"custody Job not zero");
    return {};
}
Result excluded(HANDLE job,HANDLE owner,HANDLE supervisor) {
    for(HANDLE process:{owner,supervisor}) {
        BOOL member=FALSE;
        if(!IsProcessInJob(process,job,&member))return error(Code::Unavailable,"custody protected role query",GetLastError());
        if(member)return error(Code::Blocked,"custody protected role in Job");
    }
    return {};
}
// 保留表无析构、无动态节点分配；失败析构将整份State链接到进程寿命根。
// 回收必须在对象析构之前显式完成；进程退出边界见设计合同。
template<class T> void retain(T *state) noexcept {
    static SRWLOCK mutex=SRWLOCK_INIT;
    static T *head=nullptr;
    AcquireSRWLockExclusive(&mutex);state->retained_next=head;head=state;ReleaseSRWLockExclusive(&mutex);
}
}
struct CustodyRegistry::State {
    struct Entry {
        CustodyDelivery delivery;
        Handle job,client,port;
        bool confirmed=false,assigned=false,retired=false,sealed=false,released=false;
        std::uint32_t pins=0;
        std::uint64_t sequence=0;
    };
    mutable std::mutex mutex;
    Handle supervisor,thread;
    Identity owner,g;ThreadIdentity tid;
    std::uint64_t epoch=0,revision=1,confirmed_revision=0,next=1,next_proof_ticket=1;
    std::map<std::uint64_t,std::shared_ptr<Entry>> entries;
    std::unique_ptr<CustodyProofDelivery> pending_proof;
    std::vector<std::shared_ptr<Entry>> proof_pins;
    bool proof_consumed=false;
    Result failure;
    State *retained_next=nullptr;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
    Fault fault=Fault::None;
    bool fail_client_copy=false;
    bool take(Fault f) { if(fault!=f)return false;fault=Fault::None;return true; }
#endif
    Result fail(Result r) { if(failure)failure=std::move(r);confirmed_revision=0;return failure; }
    Result alive() const {auto r=live(supervisor.value,"custody G lost");return r?live(thread.value,"custody G thread lost"):r;}
    Result peer(HANDLE pipe) const {
        ULONG pid=0;
        if(!GetNamedPipeClientProcessId(pipe,&pid)||pid!=g.pid)return error(Code::Identity,"custody ACK actual G");
        return alive();
    }
};
CustodyRegistry::CustodyRegistry(std::unique_ptr<State> s):state_(std::move(s)){}
Result CustodyRegistry::open(HANDLE g,HANDLE thread,std::unique_ptr<CustodyRegistry> &out) {
    if(out)return error(Code::Busy,"custody output already occupied");
    // 复用已冻结的G原进程/线程身份检查；临时Registry不创建任何Job。
    std::unique_ptr<Registry> validation;auto r=Registry::open(g,thread,validation);if(!r)return r;
    auto s=std::make_unique<State>();s->epoch=validation->inspect().epoch;
    r=identify(GetCurrentProcess(),s->owner);if(!r)return r;r=identify(g,s->g);if(!r)return r;
    FILETIME c{},e{},k{},u{};
    if(!GetThreadTimes(thread,&c,&e,&k,&u))return error(Code::Unavailable,"custody G thread time",GetLastError());
    s->tid={GetThreadId(thread),(std::uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime};
    r=copy(g,s->supervisor);if(!r)return r;r=copy(thread,s->thread);if(!r)return r;
    out.reset(new CustodyRegistry(std::move(s)));return {};
}
CustodyRegistry::~CustodyRegistry() {
    if(!state_)return;
    for(const auto &[id,e]:state_->entries){(void)id;if(e->job.value&&!e->released){retain(state_.release());return;}}
}
Result CustodyRegistry::prepare(HANDLE client,CustodyDelivery &out) {
    out={};auto &s=*state_;Identity actual;auto r=identify(client,actual);if(!r)return r;
    if(actual==s.owner||actual==s.g)return error(Code::Identity,"custody protected client rejected");
    std::lock_guard lock(s.mutex);if(!s.failure)return s.failure;r=s.alive();if(!r)return s.fail(r);
    r=live(client,"custody R lost");if(!r)return r;
    if(s.entries.size()>=max_jobs)return error(Code::Limit,"custody lifetime item bound");
    auto item=std::make_shared<State::Entry>();const auto id=s.next++;
    item->delivery.binding={protocol_version,s.owner,s.g,actual,s.tid,s.epoch,id,id};
    auto &e=*item;s.entries.emplace(id,std::move(item));++s.revision;s.confirmed_revision=0;
    r=copy(client,e.client);
    if(r){
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
        if(s.take(Fault::CreateJob)){SetLastError(ERROR_ACCESS_DENIED);e.job.value=nullptr;}
        else
#endif
        e.job.value=CreateJobObjectW(nullptr,nullptr);
        if(!e.job.value)r=error(Code::Unavailable,"custody create Job",GetLastError());
    }
    if(r){JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        HANDLE cfg_job=e.job.value;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
        if(s.take(Fault::ConfigureJob))cfg_job=GetCurrentProcess();
#endif
        if(!SetInformationJobObject(cfg_job,JobObjectExtendedLimitInformation,&limits,sizeof(limits)))
            r=error(Code::Unavailable,"custody configure Job",GetLastError());}
    if(r){
        e.port.value=CreateIoCompletionPort(INVALID_HANDLE_VALUE,nullptr,0,1);
        if(!e.port.value)r=error(Code::Unavailable,"custody create Job port",GetLastError());
        else{JOBOBJECT_ASSOCIATE_COMPLETION_PORT assoc{&e,e.port.value};
            if(!SetInformationJobObject(e.job.value,JobObjectAssociateCompletionPortInformation,&assoc,sizeof(assoc)))
                r=error(Code::Unavailable,"custody bind Job port",GetLastError());}
    }
    // Job先复制，部分复制即使后续失败也保留远端前缀；没有重发或强制回收远端HANDLE。
    HANDLE remote=nullptr;
    if(r){if(!DuplicateHandle(GetCurrentProcess(),e.job.value,s.supervisor.value,&remote,JOB_OBJECT_QUERY,FALSE,0))
            r=error(Code::Unavailable,"custody copy Job",GetLastError());
        else {e.delivery.remote_job=number(remote);e.delivery.copied=1;}}
    HANDLE client_source=e.client.value;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
    if(s.fail_client_copy){s.fail_client_copy=false;client_source=nullptr;}
#endif
    if(r){if(!DuplicateHandle(GetCurrentProcess(),client_source,s.supervisor.value,&remote,PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,0))
            r=error(Code::Unavailable,"custody copy original R",GetLastError());
        else {e.delivery.remote_client=number(remote);e.delivery.copied=2;}}
    out=e.delivery;return r?r:s.fail(r);
}
Result CustodyRegistry::acknowledge(HANDLE pipe,const CustodyAck &ack) {
    auto &s=*state_;std::lock_guard lock(s.mutex);auto r=s.peer(pipe);if(!r)return s.fail(r);if(!s.failure)return s.failure;
    const auto it=s.entries.find(ack.binding.id);
    if(it==s.entries.end()||it->second->delivery.binding!=ack.binding)return error(Code::Stale,"custody ACK binding");
    auto &e=*it->second;
    if(e.sealed||e.released||e.delivery.copied!=2)return error(Code::Phase,"custody ACK phase");
    if(!e.confirmed){e.confirmed=true;++s.revision;s.confirmed_revision=0;}
    return {};
}
Result CustodyRegistry::assign(std::uint64_t id) {
    auto &s=*state_;std::lock_guard lock(s.mutex);if(!s.failure)return s.failure;
    auto it=s.entries.find(id);if(it==s.entries.end())return error(Code::Stale,"custody Assign unknown");auto &e=*it->second;
    if(!e.confirmed||e.sealed||e.assigned||e.released)return error(Code::Phase,"custody Assign requires confirmed unsealed item");
    auto r=s.alive();if(!r)return s.fail(r);r=live(e.client.value,"custody Assign R lost");if(!r)return s.fail(r);
    HANDLE pre_job=e.job.value;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
    if(s.take(Fault::PreAssignRoleQuery))pre_job=GetCurrentProcess();
#endif
    r=excluded(pre_job,GetCurrentProcess(),s.supervisor.value);if(!r)return s.fail(r);
    HANDLE assign_job=e.job.value;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
    if(s.take(Fault::Assign))assign_job=GetCurrentProcess();
#endif
    if(!AssignProcessToJobObject(assign_job,e.client.value))return s.fail(error(Code::Unavailable,"custody Assign",GetLastError()));
    e.assigned=true;++s.revision;s.confirmed_revision=0;
    BOOL member=FALSE;
    HANDLE member_job=e.job.value;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
    if(s.take(Fault::PostAssignClientQuery))member_job=GetCurrentProcess();
#endif
    if(!IsProcessInJob(e.client.value,member_job,&member))return s.fail(error(Code::Unavailable,"custody assigned R query",GetLastError()));
    if(!member)return s.fail(error(Code::Blocked,"custody assigned R not in Job"));
    HANDLE post_job=e.job.value;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
    if(s.take(Fault::PostAssignRoleQuery))post_job=GetCurrentProcess();
#endif
    r=excluded(post_job,GetCurrentProcess(),s.supervisor.value);return r?r:s.fail(r);
}
Result CustodyRegistry::retire(std::uint64_t id) {
    auto &s=*state_;std::lock_guard lock(s.mutex);
    auto it=s.entries.find(id);if(it==s.entries.end())return error(Code::Stale,"custody retire unknown");
    auto &e=*it->second;
    if(e.released)return error(Code::Phase,"custody retire already released");
    if(!e.retired){e.retired=true;++s.revision;s.confirmed_revision=0;}
    return {};
}
Result CustodyRegistry::export_proof(CustodyProofDelivery &out) {
    out={};auto &s=*state_;std::lock_guard lock(s.mutex);if(!s.failure)return s.failure;
    auto r=s.alive();if(!r)return s.fail(r);
    if(s.pending_proof)return error(Code::Busy,"custody proof delivery outstanding");
    auto d=std::make_unique<CustodyProofDelivery>();
    d->owner=s.owner;d->supervisor=s.g;d->supervisor_thread=s.tid;
    d->epoch=s.epoch;d->revision=s.revision;d->proof_ticket=s.next_proof_ticket++;
    std::vector<std::shared_ptr<State::Entry>> pinned;
    for(const auto &[id,e]:s.entries){
        if(e->released)continue;
        if(!e->job.value)return error(Code::Waiting,"custody job handle missing for proof");
        if(d->count>=max_jobs)return error(Code::Limit,"custody proof item bound");
        d->items[d->count++]={id,0,e->delivery.binding.client,e->assigned,e->retired,e->sealed};
        pinned.push_back(e);
    }
    for(const auto &e:pinned)++e->pins;
    s.proof_pins=std::move(pinned);
    for(std::uint32_t i=0;i<d->count;++i){
        HANDLE remote=nullptr;
        if(!DuplicateHandle(GetCurrentProcess(),s.proof_pins[i]->job.value,s.supervisor.value,&remote,JOB_OBJECT_QUERY,FALSE,0)){
            r=error(Code::Unavailable,"custody duplicate proof Job",GetLastError());break;
        }
        d->items[i].remote_job=number(remote);++d->copied;
    }
    s.pending_proof=std::make_unique<CustodyProofDelivery>(*d);s.proof_consumed=false;out=*d;
    return r?r:s.fail(r);
}
CustodyCommitResult CustodyRegistry::commit_proof_for_begin(HANDLE pipe,const CustodyProofAck &ack,
                                                             std::uint64_t expected_revision,
                                                             std::uint64_t expected_job_id) noexcept {
    auto &s=*state_;std::lock_guard lock(s.mutex);
    if(!s.failure)return {s.failure.code,s.failure.error,"custody prior failure"};
    ULONG pid=0;
    if(!GetNamedPipeClientProcessId(pipe,&pid)||pid!=s.g.pid)return {Code::Identity,GetLastError(),"custody proof ACK actual G"};
    const auto gw=WaitForSingleObject(s.supervisor.value,0);
    if(gw!=WAIT_TIMEOUT)return {Code::Unavailable,gw==WAIT_FAILED?GetLastError():ERROR_PROCESS_ABORTED,"custody G lost"};
    const auto tw=WaitForSingleObject(s.thread.value,0);
    if(tw!=WAIT_TIMEOUT)return {Code::Unavailable,tw==WAIT_FAILED?GetLastError():ERROR_PROCESS_ABORTED,"custody G thread lost"};
    if(!s.pending_proof||s.proof_consumed)return {Code::Phase,0,"custody proof not pending/already consumed"};
    const auto &p=*s.pending_proof;
    if(p.copied!=p.count)return {Code::Blocked,0,"custody proof incomplete copies"};
    if(ack.version!=protocol_version||ack.count!=p.count||ack.supervisor!=p.supervisor||
       ack.supervisor_thread!=p.supervisor_thread||ack.epoch!=p.epoch||ack.revision!=p.revision||
       ack.proof_ticket!=p.proof_ticket)
        return {Code::Stale,0,"custody proof ACK binding"};
    for(std::uint32_t i=0;i<p.count;++i)if(ack.ids[i]!=p.items[i].id)return {Code::Stale,0,"custody proof ACK items"};
    if(s.revision!=expected_revision||ack.revision!=s.revision)return {Code::Stale,0,"custody proof revision stale"};
    const auto target=s.entries.find(expected_job_id);
    if(target==s.entries.end())return {Code::Stale,0,"custody commit unknown job"};
    const auto &te=*target->second;
    if(te.released||!te.confirmed||!te.assigned||te.sealed||!te.pins)return {Code::Phase,0,"custody commit target state"};
    for(const auto &[id,e]:s.entries){
        (void)id;
        if(e->released)continue;
        if(!e->confirmed||!e->pins)return {Code::Waiting,0,"custody entry unconfirmed or unpinned"};
    }
    s.proof_consumed=true;s.confirmed_revision=s.revision;return {Code::Ok,0,""};
}
Result CustodyRegistry::release_proof(HANDLE pipe,const CustodyProofRelease &release) {
    auto &s=*state_;std::lock_guard lock(s.mutex);auto r=s.peer(pipe);if(!r)return s.fail(r);
    if(!s.pending_proof)return error(Code::Phase,"custody proof not outstanding");
    const auto &p=*s.pending_proof;const auto &b=release.binding;
    bool match=b.version==protocol_version&&b.count==p.count&&b.supervisor==p.supervisor&&
        b.supervisor_thread==p.supervisor_thread&&b.epoch==p.epoch&&b.revision==p.revision&&b.proof_ticket==p.proof_ticket;
    if(match)for(std::uint32_t i=0;i<p.count;++i)if(b.ids[i]!=p.items[i].id){match=false;break;}
    if(!match||!release.all_closed||release.closed!=p.copied)
        return s.fail(error(Code::Blocked,"custody proof release incomplete/binding"));
    for(const auto &e:s.proof_pins)if(e->pins)--e->pins;
    s.proof_pins.clear();s.pending_proof.reset();s.proof_consumed=false;return {};
}
Result CustodyRegistry::seal(std::uint64_t id,CustodySeal &out) {
    out={};auto &s=*state_;std::lock_guard lock(s.mutex);
    auto it=s.entries.find(id);if(it==s.entries.end())return error(Code::Stale,"custody Seal unknown");auto &e=*it->second;
    // 首因失败不妨碍显式收束；封口后永不再Assign。
    if(!e.sealed){e.sealed=true;++s.revision;s.confirmed_revision=0;}
    if(!e.sequence)e.sequence=1;
    if(!e.confirmed)return error(Code::Blocked,"custody Seal without confirmed custody");
    if(e.pins>0)return error(Code::Waiting,"custody proof pins remain");
    HANDLE query_job=e.job.value;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
    if(s.take(Fault::SealAccountingQuery))query_job=GetCurrentProcess();
#endif
    auto r=terminal_zero(e.client.value,query_job);if(!r){if(r.code!=Code::Waiting)s.fail(r);return r;}
    out={e.delivery.binding,e.sequence};return {};
}
Result CustodyRegistry::collect(HANDLE pipe,const CustodyReleased &released) {
    auto &s=*state_;std::lock_guard lock(s.mutex);auto r=s.peer(pipe);if(!r)return s.fail(r);
    auto it=s.entries.find(released.seal.binding.id);
    if(it==s.entries.end()||it->second->delivery.binding!=released.seal.binding)return error(Code::Stale,"custody Released binding");
    auto &e=*it->second;
    if(!e.sealed||!e.sequence||e.sequence!=released.seal.sequence)return error(Code::Stale,"custody Released seal sequence");
    if(e.released)return {};
    if(e.pins>0)return error(Code::Waiting,"custody proof pins remain");
    HANDLE query_job=e.job.value;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
    if(s.take(Fault::CollectAccountingQuery))query_job=GetCurrentProcess();
#endif
    r=terminal_zero(e.client.value,query_job);if(!r){if(r.code!=Code::Waiting)s.fail(r);return r;}
    if(!CloseHandle(e.job.value))return s.fail(error(Code::Unavailable,"custody O close Job",GetLastError()));
    e.job.value=nullptr;if(e.port.value){CloseHandle(e.port.value);e.port.value=nullptr;}
    e.released=true;++s.revision;s.confirmed_revision=0;return {};
}
Result CustodyRegistry::check_active_count(std::uint64_t id,DWORD &active_out) const {
    active_out=0;std::shared_ptr<State::Entry> e;
    {
        auto &s=*state_;std::lock_guard lock(s.mutex);auto it=s.entries.find(id);
        if(it==s.entries.end())return error(Code::Stale,"custody count unknown");
        e=it->second;
    }
    if(!e->job.value)return error(Code::Phase,"custody count missing Job");
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info{};
    if(!QueryInformationJobObject(e->job.value,JobObjectBasicAccountingInformation,&info,sizeof(info),nullptr))
        return error(Code::Unavailable,"custody count query",GetLastError());
    active_out=info.ActiveProcesses;return {};
}
Result CustodyRegistry::is_client_live(std::uint64_t id,bool &live_out) const {
    live_out=false;std::shared_ptr<State::Entry> e;
    {
        auto &s=*state_;std::lock_guard lock(s.mutex);auto it=s.entries.find(id);
        if(it==s.entries.end())return error(Code::Stale,"custody live unknown");
        e=it->second;
    }
    if(!e->client.value)return error(Code::Phase,"custody live missing client");
    const auto w=WaitForSingleObject(e->client.value,0);
    if(w==WAIT_TIMEOUT){live_out=true;return {};}
    if(w==WAIT_OBJECT_0){live_out=false;return {};}
    return error(Code::Unavailable,"custody live wait",GetLastError());
}
bool CustodyRegistry::wait_job_wakeup(std::uint64_t id,DWORD timeout_ms) const {
    std::shared_ptr<State::Entry> e;
    {auto &s=*state_;std::lock_guard lock(s.mutex);auto it=s.entries.find(id);if(it==s.entries.end())return false;e=it->second;}
    if(!e->port.value)return false;
    DWORD msg=0;ULONG_PTR key=0;LPOVERLAPPED ov=nullptr;
    return GetQueuedCompletionStatus(e->port.value,&msg,&key,&ov,timeout_ms)!=FALSE;
}
CustodyStatus CustodyRegistry::inspect() const {
    auto &s=*state_;std::lock_guard lock(s.mutex);CustodyStatus out;out.failure=s.failure;
    out.epoch=s.epoch;out.revision=s.revision;out.confirmed_revision=s.confirmed_revision;
    for(const auto &[id,e]:s.entries){(void)id;if(e->released)++out.released;else if(e->job.value)++out.held;if(e->pins)++out.pinned;}
    return out;
}
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
void CustodyRegistry::test_fault(Fault f) {std::lock_guard lock(state_->mutex);state_->fault=f;}
void CustodyRegistry::test_fail_client_copy() {std::lock_guard lock(state_->mutex);state_->fail_client_copy=true;}
HANDLE CustodyRegistry::test_job(std::uint64_t id) const {std::lock_guard lock(state_->mutex);return state_->entries.at(id)->job.value;}
#endif
struct CustodyReceiver::State {
    struct Entry {CustodyDelivery delivery;Handle job,client;std::uint64_t seal=0;bool released=false;};
    struct ProofTable {CustodyProofDelivery delivery;std::vector<Handle> jobs;bool active=false;};
    mutable std::mutex mutex;Handle owner,original_thread;Identity self,owner_id;ThreadIdentity thread;
    DWORD tid=GetCurrentThreadId();std::uint64_t epoch=0,last_ticket=0,last_proof_ticket=0;
    std::map<std::uint64_t,std::unique_ptr<Entry>> entries;ProofTable proof;Result failure;State *retained_next=nullptr;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
    Fault fault=Fault::None;
    bool take(Fault f) { if(fault!=f)return false;fault=Fault::None;return true; }
#endif
    Result fail(Result r) { if(failure)failure=std::move(r);return failure; }
    Result peer_common(HANDLE pipe,const Identity &b_owner,std::uint64_t b_epoch,const Identity &b_sup,const ThreadIdentity &b_thread) {
        if(GetCurrentThreadId()!=tid)return error(Code::Thread,"custody original G thread required");
        auto original=live(original_thread.value,"custody original G thread lost");if(!original)return original;
        if(b_sup!=self||b_thread!=thread||!b_epoch)return error(Code::Identity,"custody delivery target");
        ULONG pid=0;if(!GetNamedPipeServerProcessId(pipe,&pid)||pid!=b_owner.pid)return error(Code::Identity,"custody actual O pipe");
        if(epoch){if(epoch!=b_epoch||owner_id!=b_owner)return error(Code::Identity,"custody cannot rebind O/epoch");
            return live(owner.value,"custody original O lost; use orphan collection");}
        Handle captured(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid));Identity actual;
        auto r=identify(captured.value,actual);if(!r)return r;if(actual!=b_owner)return error(Code::Identity,"custody O creation");
        r=live(captured.value,"custody O lost");if(!r)return r;
        owner.value=captured.value;captured.value=nullptr;owner_id=actual;epoch=b_epoch;return {};
    }
    Result peer(HANDLE pipe,const CustodyBinding &b) {
        if(b.version!=protocol_version||!b.id||!b.ticket)return error(Code::Identity,"custody delivery target");
        return peer_common(pipe,b.owner,b.epoch,b.supervisor,b.supervisor_thread);
    }
    Result release_entry(Entry &e) {
        if(e.released)return {};
        if(!e.job.value||!e.client.value)return error(Code::Blocked,"custody incomplete prefix held");
        if(proof.active){for(std::uint32_t i=0;i<proof.delivery.count;++i)
            if(proof.delivery.items[i].id==e.delivery.binding.id)return error(Code::Waiting,"custody G proof still in use");}
        HANDLE query_job=e.job.value;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
        if(take(Fault::ReleaseAccountingQuery))query_job=GetCurrentProcess();
#endif
        auto r=terminal_zero(e.client.value,query_job);if(!r){if(r.code!=Code::Waiting)fail(r);return r;}
        if(!CloseHandle(e.job.value))return fail(error(Code::Unavailable,"custody G close Job",GetLastError()));
        e.job.value=nullptr;e.released=true;return {};
    }
};
CustodyReceiver::CustodyReceiver():state_(std::make_unique<State>()) {
    auto &s=*state_;s.failure=identify(GetCurrentProcess(),s.self);FILETIME c{},e{},k{},u{};
    auto copied=copy(GetCurrentThread(),s.original_thread);if(!copied)s.failure=copied;
    if(!GetThreadTimes(GetCurrentThread(),&c,&e,&k,&u))s.failure=error(Code::Unavailable,"custody G thread identity",GetLastError());
    s.thread={s.tid,(std::uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime};
}
CustodyReceiver::~CustodyReceiver() {
    if(!state_)return;
    if(state_->proof.active){retain(state_.release());return;}
    for(const auto &[id,e]:state_->entries){(void)id;if(e->job.value&&!e->released){retain(state_.release());return;}}
}
Result CustodyReceiver::adopt(HANDLE pipe,const CustodyDelivery &d,CustodyAck &out) {
    out={};auto &s=*state_;std::lock_guard lock(s.mutex);if(!s.failure)return s.failure;
    auto r=s.peer(pipe,d.binding);if(!r)return r;
    if(d.copied>2||d.copied<1||!d.remote_job||(d.copied==2)!=bool(d.remote_client))return error(Code::Identity,"custody delivery prefix");
    auto it=s.entries.find(d.binding.id);
    if(it!=s.entries.end()) {
        const auto &old=it->second->delivery;
        if(old.binding!=d.binding||old.remote_job!=d.remote_job||old.remote_client!=d.remote_client||old.copied!=d.copied||it->second->released||it->second->seal)
            return error(Code::Stale,"custody adoption replay mismatch/sealed");
        // 已收账项仍须完成下面的核验，失败项不能用重发变成成功ACK。
    } else {
        if(d.binding.ticket<=s.last_ticket)return error(Code::Stale,"custody consumed ticket");
        if(s.entries.size()>=max_jobs)return error(Code::Limit,"custody receiver lifetime bound");
        auto e=std::make_unique<State::Entry>();e->delivery=d;
        e->job.value=raw(d.remote_job);e->client.value=raw(d.remote_client);
        it=s.entries.emplace(d.binding.id,std::move(e)).first;s.last_ticket=d.binding.ticket;
    }
    auto &e=*it->second;
    if(d.copied!=2)return error(Code::Blocked,"custody partial prefix retained");
    Identity client;r=identify(e.client.value,client);if(!r)return r;
    if(client!=d.binding.client||client==s.self||client==s.owner_id)return error(Code::Identity,"custody original R identity");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    HANDLE policy_job=e.job.value;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
    if(s.take(Fault::AdoptPolicyQuery))policy_job=GetCurrentProcess();
#endif
    if(!QueryInformationJobObject(policy_job,JobObjectExtendedLimitInformation,&limits,sizeof(limits),nullptr))
        return s.fail(error(Code::Unavailable,"custody receiver Job policy query",GetLastError()));
    if(!(limits.BasicLimitInformation.LimitFlags&JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE))return s.fail(error(Code::Blocked,"custody receiver requires KillOnClose"));
    HANDLE role_job=e.job.value;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
    if(s.take(Fault::AdoptRoleQuery))role_job=GetCurrentProcess();
#endif
    r=excluded(role_job,s.owner.value,GetCurrentProcess());if(!r)return s.fail(r);
    out.binding=d.binding;return {};
}
Result CustodyReceiver::verify_proof(HANDLE pipe,const CustodyProofDelivery &d,CustodyProofAck &out) {
    out={};auto &s=*state_;std::lock_guard lock(s.mutex);if(!s.failure)return s.failure;
    if(d.version!=protocol_version||d.count>max_jobs||d.copied>d.count||!d.revision||!d.proof_ticket)
        return error(Code::Identity,"custody proof bounds");
    auto r=s.peer_common(pipe,d.owner,d.epoch,d.supervisor,d.supervisor_thread);if(!r)return r;
    if(s.proof.active)return error(Code::Busy,"custody proof copies outstanding");
    if(d.proof_ticket<=s.last_proof_ticket)return error(Code::Stale,"custody proof consumed ticket");
    s.proof.delivery=d;s.proof.jobs.clear();s.proof.jobs.reserve(d.copied);
    for(std::uint32_t i=0;i<d.copied;++i)s.proof.jobs.emplace_back(raw(d.items[i].remote_job));
    s.proof.active=true;s.last_proof_ticket=d.proof_ticket;
    if(d.copied!=d.count)return s.fail(error(Code::Blocked,"custody partial proof copies"));
    for(std::uint32_t i=0;i<d.count;++i){
        const auto it=s.entries.find(d.items[i].id);
        if(it==s.entries.end()||it->second->released)return s.fail(error(Code::Blocked,"custody proof entry not in custody"));
        if(!s.proof.jobs[i].value)return s.fail(error(Code::Unavailable,"custody proof missing handle"));
        r=excluded(s.proof.jobs[i].value,s.owner.value,GetCurrentProcess());if(!r)return s.fail(r);
    }
    out.version=protocol_version;out.count=d.count;out.supervisor=d.supervisor;out.supervisor_thread=d.supervisor_thread;
    out.epoch=d.epoch;out.revision=d.revision;out.proof_ticket=d.proof_ticket;
    for(std::uint32_t i=0;i<d.count;++i)out.ids[i]=d.items[i].id;
    return {};
}
Result CustodyReceiver::release_proof(HANDLE pipe,CustodyProofRelease &out) {
    out={};auto &s=*state_;std::lock_guard lock(s.mutex);
    if(GetCurrentThreadId()!=s.tid)return error(Code::Thread,"custody original G thread required");
    auto original=live(s.original_thread.value,"custody original G thread lost");if(!original)return original;
    if(!s.proof.active)return error(Code::Phase,"custody no proof copies");
    ULONG pid=0;if(!GetNamedPipeServerProcessId(pipe,&pid)||pid!=s.owner_id.pid)return error(Code::Identity,"custody proof release O pipe");
    const auto &d=s.proof.delivery;
    out.binding={protocol_version,d.count,d.supervisor,d.supervisor_thread,d.epoch,d.revision,d.proof_ticket,{}};
    for(std::uint32_t i=0;i<d.count;++i)out.binding.ids[i]=d.items[i].id;
    for(auto &h:s.proof.jobs){
        if(!h.value)continue;
        if(!CloseHandle(h.value))return s.fail(error(Code::Unavailable,"custody close proof Job",GetLastError()));
        h.value=nullptr;++out.closed;
    }
    s.proof.jobs.clear();out.all_closed=out.closed==d.copied;
    if(!out.all_closed)return s.fail(error(Code::Blocked,"custody proof release count mismatch"));
    s.proof.active=false;return {};
}
Result CustodyReceiver::release(HANDLE pipe,const CustodySeal &seal,CustodyReleased &out) {
    out={};auto &s=*state_;std::lock_guard lock(s.mutex);auto r=s.peer(pipe,seal.binding);if(!r)return r;
    auto it=s.entries.find(seal.binding.id);
    // 本独立协议每项只有一次不可撤销封口，序号固定为1；不能由首个收到的值决定。
    if(it==s.entries.end()||it->second->delivery.binding!=seal.binding||seal.sequence!=1)return error(Code::Stale,"custody G Seal binding");
    auto &e=*it->second;
    if(e.seal&&e.seal!=seal.sequence)return error(Code::Stale,"custody G Seal replay sequence");
    e.seal=seal.sequence;r=s.release_entry(e);if(!r)return r;out.seal=seal;return {};
}
Result CustodyReceiver::collect_orphan(std::uint64_t id) {
    auto &s=*state_;std::lock_guard lock(s.mutex);
    if(!s.owner.value||WaitForSingleObject(s.owner.value,0)!=WAIT_OBJECT_0)return error(Code::Waiting,"custody original O still live/unknown");
    auto it=s.entries.find(id);if(it==s.entries.end())return error(Code::Stale,"custody orphan unknown");
    return s.release_entry(*it->second);
}
CustodyStatus CustodyReceiver::inspect() const {
    auto &s=*state_;std::lock_guard lock(s.mutex);CustodyStatus out;out.failure=s.failure;
    out.epoch=s.epoch;out.pinned=s.proof.active?static_cast<std::uint32_t>(s.proof.delivery.count):0;
    for(const auto &[id,e]:s.entries){(void)id;if(e->released)++out.released;else if(e->job.value)++out.held;}return out;
}
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
void CustodyReceiver::test_fault(Fault f) {std::lock_guard lock(state_->mutex);state_->fault=f;}
HANDLE CustodyReceiver::test_job(std::uint64_t id) const {std::lock_guard lock(state_->mutex);return state_->entries.at(id)->job.value;}
#endif
} // namespace gitfs::jobs
