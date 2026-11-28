// 单新根，首差异停止；所有helper由事件释放并以真实HANDLE核对收束。
#include "gitfs_host_exit_fixture.h"
#include <future>
using namespace host_fixture;
using namespace gitfs;
static int checks=0,cases=0,drained=0;
static bool drain_failed=false;
static void check(bool b,const std::string &text){std::cout<<(b?"PASS: ":"FAIL: ")<<text<<std::endl;if(!b)throw std::runtime_error(text);++checks;}
static std::string error_text(const HostError &e){
    std::string p;for(wchar_t c:e.path)p+=c<128?static_cast<char>(c):'?';
    return std::to_string(static_cast<int>(e.operation))+":"+std::to_string(e.error)+":"+std::to_string(static_cast<int>(e.domain))+":"+p;
}
struct Case {
    std::string name;fs::path base;std::wstring prefix;Handle ready,request,reported,release,process;HostIdentity id;bool drained_once=false;
    Case(const fs::path &fixture,const fs::path &exe,const std::string &label,const std::wstring &mode):name(label),base(fixture/label),
        prefix(std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(++cases)),
        ready(CreateEventW(nullptr,TRUE,FALSE,event_name(prefix,L"ready").c_str())),request(CreateEventW(nullptr,TRUE,FALSE,event_name(prefix,L"request").c_str())),
        reported(CreateEventW(nullptr,TRUE,FALSE,event_name(prefix,L"reported").c_str())),release(CreateEventW(nullptr,TRUE,FALSE,event_name(prefix,L"release").c_str())){
        need(!drain_failed,"prior helper not drained; stop before next case");
        std::cout<<"CASE "<<name<<std::endl;check(!present(base),"新用例根不存在");fs::create_directories(base/L"repo");fs::create_directories(base/L"data");
        put(base/L"materials/source","retained-source");put(base/L"materials/old-cow","retained-old-cow");
        check(ready.value&&request.value&&reported.value&&release.value,"本用例事件句柄已建立");
        std::wstring cmd=quote(exe.native())+L" "+quote(base.native())+L" "+quote(mode)+L" "+quote(prefix);STARTUPINFOW si{};si.cb=sizeof(si);PROCESS_INFORMATION pi{};
        check(CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,base.c_str(),&si,&pi),"启动固定自有helper");
        process.value=pi.hProcess;CloseHandle(pi.hThread);id.pid=pi.dwProcessId;
        try{
            HANDLE both[]={ready.value,process.value};
            need(WaitForMultipleObjects(2,both,FALSE,10000)==WAIT_OBJECT_0,"helper ready before terminal");
            HostIdentity locator;locator.data_root.path=(base/L"data").native();check(read_host_identity(host_marker_path(locator),&id).success,"完整marker和目录身份已核对");
            check(id.pid==pi.dwProcessId&&id.creation_time!=0,"真实PID及原始64位创建时间");
            put(base/L"marker-before.json",get(host_marker_path(id)));
            put(base/L"source-before.txt",file_id(base/L"materials/source")+"|"+get(base/L"materials/source"));
            put(base/L"cow-before.txt",file_id(base/L"materials/old-cow")+"|"+get(base/L"materials/old-cow"));
        }catch(...){drain();throw;}
    }
    ~Case(){drain();}
    void drain()noexcept{
        if(process.value&&!drained_once){drained_once=true;SetEvent(release.value);SetEvent(request.value);const auto w=WaitForSingleObject(process.value,15000);DWORD code=0;const bool valid=w==WAIT_OBJECT_0&&GetExitCodeProcess(process.value,&code);
            std::cout<<"DRAIN pid="<<id.pid<<" creation="<<id.creation_time<<" wait="<<w<<" valid="<<valid<<" exit="<<code<<std::endl;
            try{put(base/L"helper-drain.txt","pid="+std::to_string(id.pid)+" creation="+std::to_string(id.creation_time)+" wait="+std::to_string(w)+" valid="+std::to_string(valid)+" exit="+std::to_string(code)+"\n");}catch(...){drain_failed=true;}
            if(valid)++drained;else drain_failed=true;}
    }
    void start_request(){auto r=publish_host_request(id);check(r.success&&!r.reused,"首次请求完整无覆盖发布");const auto identity=file_id(host_request_path(id));const auto bytes=get(host_request_path(id));
        auto again=publish_host_request(id);check(again.success&&again.reused&&file_id(host_request_path(id))==identity&&get(host_request_path(id))==bytes,"重复请求复用同一文件与原字节");SetEvent(request.value);}
    void wait_report(){check(WaitForSingleObject(reported.value,10000)==WAIT_OBJECT_0,"helper报告阶段握手");}
    void release_and_wait(){SetEvent(release.value);check(WaitForSingleObject(process.value,10000)==WAIT_OBJECT_0,"同一helper真实终态");}
    void save(const HostExitObservation &o){
        std::string b="code="+std::to_string(static_cast<int>(o.code))+" match="+std::to_string(o.identity_match)+" opens="+std::to_string(o.process_opens)+
            " wait="+std::to_string(o.raw_wait)+" exited="+std::to_string(o.exited)+" valid="+std::to_string(o.exit_code_valid)+" exit="+std::to_string(o.raw_exit_code)+
            " report="+std::to_string(o.report_valid)+" request="+std::to_string(o.request_published)+" reused="+std::to_string(o.request_reused)+" marker="+std::to_string(o.marker_present)+"\nprimary="+error_text(o.primary)+"\n";
        b+="expected_pid="+std::to_string(o.expected.pid)+" expected_creation="+std::to_string(o.expected.creation_time)+" actual_pid="+std::to_string(o.actual.pid)+" actual_creation="+std::to_string(o.actual.creation_time)+"\n";
        b+="cleanup_moved="+std::to_string(o.report.cleanup.files_moved)+" cleanup_error="+std::to_string(o.report.cleanup.error)+"\n";
        for(const auto &e:o.secondary)b+="secondary="+error_text(e)+"\n";
        for(const auto &p:o.retained_paths){std::string s;for(auto c:p)s+=static_cast<char>(c);b+="retained="+s+"\n";}
        put(base/L"observation.txt",b);
        check(get(base/L"source-before.txt")==file_id(base/L"materials/source")+"|"+get(base/L"materials/source")&&
            get(base/L"cow-before.txt")==file_id(base/L"materials/old-cow")+"|"+get(base/L"materials/old-cow"),"本票不消费模拟成果材料身份及字节");
    }
    void successful(const HostExitObservation &o){check(o.success()&&o.identity_match&&o.process_opens==1&&o.exited&&o.raw_wait==WAIT_OBJECT_0&&o.exit_code_valid&&o.raw_exit_code==0&&o.report_valid,"同一HANDLE终态退出码与完整报告合取");
        check(get(base/L"helper-result.txt").find("executed=1 first=1 second_reused=1")!=std::string::npos,"helper重复consume仅模拟执行一次");
        check(get(base/L"helper-result.txt").find("report_no_cover=1")!=std::string::npos,"已发布报告拒绝不同内容覆盖且保留身份字节");}
};
int wmain(int argc,wchar_t **argv){
 try{
    check(argc==3,"固定helper与唯一夹具参数");const fs::path exe=fs::path(argv[1]).make_preferred(),fixture=fs::path(argv[2]).make_preferred();
    check(exe.is_absolute()&&fixture.is_absolute()&&fixture==fs::current_path()/L"fixture"&&!present(fixture),"单一绝对新根不存在");check(fs::create_directory(fixture),"独占创建并保留根");
    {
        Case c(fixture,exe,"normal",L"normal");HostExitSession session(c.id);c.start_request();c.wait_report();c.release_and_wait();auto o=session.observe(3000,requirements());c.save(o);c.successful(o);
    }
    {
        Case c(fixture,exe,"marker-before-exit",L"normal");HostExitSession session(c.id);c.start_request();c.wait_report();
        check(!present(host_marker_path(c.id))&&present(host_report_path(c.id))&&WaitForSingleObject(c.process.value,0)==WAIT_TIMEOUT,"marker已消失且报告存在但真实进程仍活");
        Handle entered(CreateEventW(nullptr,TRUE,FALSE,nullptr));auto future=std::async(std::launch::async,[&]{SetEvent(entered.value);return session.observe(3000,requirements());});
        check(WaitForSingleObject(entered.value,3000)==WAIT_OBJECT_0&&future.wait_for(std::chrono::milliseconds(50))==std::future_status::timeout,"观察不能因marker或报告提前成功");
        SetEvent(c.release.value);auto o=future.get();c.save(o);c.successful(o);
    }
    {
        Case c(fixture,exe,"timeout",L"normal");HostExitSession session(c.id);c.start_request();c.wait_report();auto o=session.observe(20,requirements());c.save(o);
        check(o.code==HostExitCode::Timeout&&!o.exited&&!o.exit_code_valid&&o.raw_wait==WAIT_TIMEOUT&&o.primary.error==WAIT_TIMEOUT&&o.process_opens==1,"真实同HANDLE等待超时保留原观察");
        check(WaitForSingleObject(c.process.value,0)==WAIT_TIMEOUT&&present(host_request_path(c.id))&&present(host_report_path(c.id)),"超时不kill且保留请求报告");c.release_and_wait();
    }
    for(const auto mode:{L"no-report",L"natural-no-report",L"wrong-report",L"truncated",L"oversize",L"version",L"trailing",L"bad-stage",L"bad-error",L"bad-cleanup-error",L"cleanup-failed",L"pointer-failed",L"pointer-not-required",L"nonzero",L"marker-left",L"marker-failed",L"report-short",L"report-close",L"report-publish"}){
        std::wstring m=mode;std::string label(m.begin(),m.end());Case c(fixture,exe,label,m);HostExitSession session(c.id);
        if(m==L"natural-no-report")SetEvent(c.request.value);else c.start_request();c.wait_report();c.release_and_wait();
        auto o=session.observe(3000,requirements());c.save(o);check(!o.success()&&o.identity_match&&o.exited&&o.exit_code_valid&&o.process_opens==1,"真实终态不能代替有效成功报告");
        if(m==L"nonzero")check(o.code==HostExitCode::ProcessFailed&&o.raw_exit_code==259&&o.report_valid,"signaled后259为有效非零退出且报告仍保留");
        else if(m==L"marker-left")check(o.code==HostExitCode::MarkerRemaining&&o.marker_present&&o.raw_exit_code==0&&o.report_valid,"终态后marker残留拒绝但终态不丢");
        else if(m==L"marker-failed")check(o.code==HostExitCode::ProcessFailed&&o.raw_exit_code==53&&o.marker_present&&o.report_valid&&!o.secondary.empty(),"marker错误不覆盖非零首因");
        else if(m.rfind(L"report-",0)==0){
            check(o.code==HostExitCode::ProcessFailed&&o.raw_exit_code==55&&!o.report_valid,"报告发布失败经非零和缺报告拒绝");
            const auto journal=get(c.base/L"helper-result.txt"),intended=get(c.base/L"report-intended.json");
            const auto op=m==L"report-short"?HostExitOp::WriteFile:(m==L"report-close"?HostExitOp::CloseFile:HostExitOp::Publish);
            const auto error=m==L"report-short"?ERROR_WRITE_FAULT:(m==L"report-close"?ERROR_INVALID_HANDLE:ERROR_ACCESS_DENIED);
            const auto at=journal.find("retained=");check(at!=std::string::npos,"报告暂存路径已记录");const auto start=at+9,end=journal.find('\n',start);const auto temp=fs::u8path(journal.substr(start,end-start));
            check(temp.parent_path()==fs::path(host_report_path(c.id)).parent_path()&&present(temp)&&get(temp)==intended.substr(0,m==L"report-short"?intended.size()/2:intended.size()),"真实报告暂存文件及精确前缀保留");
            check(journal.find("publish_op="+std::to_string(static_cast<int>(op))+" publish_error="+std::to_string(error)+" publish_path="+fs::path(host_report_path(c.id)).u8string())!=std::string::npos&&!present(host_report_path(c.id)),"报告发布局部原操作原码原路径且未发布");
        }
        else if(m==L"cleanup-failed")check(o.code==HostExitCode::StageFailed&&o.report_valid&&o.primary.error==32&&o.report.cleanup.error==32&&o.report.cleanup.files_moved==1,"exit0且cleanup失败保留首错与部分计数");
        else if(m==L"pointer-failed")check(o.code==HostExitCode::StageFailed&&o.report_valid&&o.primary.error==5,"exit0且pointer失败不能通过");
        else if(m==L"pointer-not-required")check(o.code==HostExitCode::StageFailed&&o.report_valid,"报告不得自行将必要pointer改成NotRequired");
        else check(o.code==HostExitCode::ReportFailed&&!o.report_valid&&o.primary.domain!=HostErrorDomain::None,"缺失或坏格式或错实例报告拒绝");
    }
    {
        Case c(fixture,exe,"pointer-exempt-by-receiver",L"pointer-not-required");HostExitSession session(c.id);c.start_request();c.wait_report();c.release_and_wait();auto expected=requirements();expected.stages[2]=HostFact::NotRequired;
        auto o=session.observe(3000,expected);c.save(o);c.successful(o);check(o.report.stages[2]==HostFact::NotRequired,"不适用由接收方明确指定");
    }
    for(const auto name:{"creation-mismatch","missing-marker","legacy-marker","binding-mismatch","open-failed","query-failed","policy-bypass"}){
        Case c(fixture,exe,name,L"normal");auto expected=c.id;
        if(c.name=="creation-mismatch"){
            ++expected.creation_time;need(MoveFileW(host_marker_path(c.id).c_str(),(c.base/L"marker-original.json").c_str()),"preserve creation marker");
            check(publish_host_identity(expected).success,"自有错创建时间marker用于真实进程查询反例");
        }
        if(c.name=="binding-mismatch")++expected.repo.file_id;
        if(c.name=="missing-marker")need(MoveFileW(host_marker_path(c.id).c_str(),(c.base/L"marker-original.json").c_str()),"preserve missing marker");
        if(c.name=="legacy-marker")replace_owned(host_marker_path(c.id),"{\"pid\":1}",c.base/L"marker-original.json");
        if(c.name=="open-failed")host_exit_test_fault(HostExitOp::OpenProcess,L"",ERROR_ACCESS_DENIED);
        if(c.name=="query-failed")host_exit_test_fault(HostExitOp::QueryProcess,L"",ERROR_ACCESS_DENIED);
        HostExitSession session(expected);auto required=requirements();if(c.name=="policy-bypass")required.stages[1]=HostFact::CalledAndReturned;
        auto o=session.observe(100,required);host_exit_test_clear();c.save(o);check(!o.success()&&!o.request_published&&!present(host_request_path(c.id)),"身份或准入失败不发布请求");
        if(c.name=="missing-marker")check(o.code==HostExitCode::Missing,"marker缺席明确拒绝");
        else if(c.name=="legacy-marker")check(o.code==HostExitCode::Protocol,"旧格式拒绝");
        else if(c.name=="open-failed"||c.name=="query-failed")check(o.code==HostExitCode::Unavailable&&o.primary.error==5,"不可查询不当作死进程");
        else if(c.name=="policy-bypass")check(o.primary.operation==HostExitOp::Validate&&!o.exited,"接收方不能降低必要cleanup证明");
        else {check(o.code==HostExitCode::IdentityMismatch,"创建时间或真实路径身份错配拒绝");
            if(c.name=="creation-mismatch")check(o.process_opens==1&&o.actual.creation_time==c.id.creation_time&&o.expected.creation_time!=o.actual.creation_time,"实际HANDLE查询创建时间反例");}
    }
    {
        Case c(fixture,exe,"late-terminal-binding",L"marker-left");auto first=publish_host_request(c.id);check(first.success,"预置自有请求");SetEvent(c.request.value);c.wait_report();c.release_and_wait();
        HostExitSession late(c.id);auto o=late.observe(100,requirements());c.save(o);check(o.code==HostExitCode::ExitedUnverified&&o.exited&&!o.exit_code_valid&&!o.success(),"新打开旧终态HANDLE不补造此前绑定证明");
    }
    {
        Case c(fixture,exe,"stale-request",L"normal");HostExitSession session(c.id);auto wrong=c.id;wrong.instance[0]=wrong.instance[0]=='a'?'b':'a';check(publish_host_request(wrong).success,"保留旧实例请求");
        put(host_request_path(c.id),get(host_request_path(wrong)));const auto before=file_id(host_request_path(c.id)),bytes=get(host_request_path(c.id));auto o=session.observe(100,requirements());c.save(o);
        check(o.code==HostExitCode::RequestFailed&&o.primary.operation==HostExitOp::Publish&&o.primary.error==ERROR_FILE_EXISTS&&!o.exited,"冲突请求不覆盖不进入等待成功");
        check(file_id(host_request_path(c.id))==before&&get(host_request_path(c.id))==bytes,"旧请求身份及字节保留");HostRequestGate gate(c.id);bool execute=true;check(!gate.consume(&execute).success&&!execute,"错实例不触发模拟清理");
    }
    for(auto op:{HostExitOp::CreateTemporary,HostExitOp::WriteFile,HostExitOp::CloseFile,HostExitOp::Publish}){
        const auto label="request-fault-"+std::to_string(static_cast<int>(op));Case c(fixture,exe,label,L"normal");HostExitSession session(c.id);
        auto expected=get(host_marker_path(c.id));expected.replace(expected.find("fastgit-host-identity"),std::string("fastgit-host-identity").size(),"fastgit-host-request");
        DWORD code=op==HostExitOp::WriteFile?ERROR_WRITE_FAULT:ERROR_ACCESS_DENIED;host_exit_test_fault(op,host_request_path(c.id),code);auto o=session.observe(100,requirements());host_exit_test_clear();c.save(o);
        check(o.code==HostExitCode::RequestFailed&&o.primary.operation==op&&o.primary.error==code&&o.primary.path==host_request_path(c.id)&&!o.request_published&&!o.exited&&!present(host_request_path(c.id)),"请求局部原错路径完整传播并阻断等待");
        if(op!=HostExitOp::CreateTemporary){check(o.retained_paths.size()==1&&get(o.retained_paths[0])==expected.substr(0,op==HostExitOp::WriteFile?expected.size()/2:expected.size()),"独占暂存字节与未完成前缀保留");}
    }
    for(auto op:{HostExitOp::Wait,HostExitOp::ExitCode,HostExitOp::ReadFile}){
        Case c(fixture,exe,"observation-fault-"+std::to_string(static_cast<int>(op)),L"normal");HostExitSession session(c.id);c.start_request();c.wait_report();c.release_and_wait();
        const auto path=op==HostExitOp::ReadFile?host_report_path(c.id):L"";host_exit_test_fault(op,path,ERROR_ACCESS_DENIED);auto o=session.observe(100,requirements());host_exit_test_clear();c.save(o);
        check(!o.success()&&o.primary.operation==op&&o.primary.error==5&&o.process_opens==1,"观察故障保留原操作错误与一次HANDLE");
        if(op==HostExitOp::Wait)check(o.code==HostExitCode::WaitFailed&&!o.exited&&!o.exit_code_valid,"wait失败不伪造终态");
        else if(op==HostExitOp::ExitCode)check(o.code==HostExitCode::ExitedUnverified&&o.exited&&!o.exit_code_valid&&o.report_valid,"退出码不可读保留终态与报告");
        else check(o.code==HostExitCode::ReportFailed&&o.exited&&o.exit_code_valid&&!o.report_valid,"报告不可读不丢终态");
    }
    check(cases==39,"完整命名场景数");check(drained==cases&&!drain_failed,"全部自有helper终态收束");
    std::cout<<"RESULT SL-4.21 "<<cases<<" cases / "<<checks<<"/"<<checks<<" PASS"<<std::endl;return 0;
 }catch(const std::exception &e){std::cout<<"STOP: "<<e.what()<<"; own events released; retained fixture; no retry/cleanup"<<std::endl;return 1;}
}
