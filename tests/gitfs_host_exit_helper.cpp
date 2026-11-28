// 真实普通子进程；只模拟已报告阶段，不启动前端/cleanup/Git业务。
#include "gitfs_host_exit_fixture.h"
using namespace host_fixture;
using namespace gitfs;
int wmain(int argc,wchar_t **argv){
 try{
    need(argc==4,"helper arguments");const fs::path base=argv[1];const std::wstring mode=argv[2],prefix=argv[3];
    Handle ready(OpenEventW(EVENT_MODIFY_STATE,FALSE,event_name(prefix,L"ready").c_str()));
    Handle request(OpenEventW(SYNCHRONIZE,FALSE,event_name(prefix,L"request").c_str()));
    Handle reported(OpenEventW(EVENT_MODIFY_STATE,FALSE,event_name(prefix,L"reported").c_str()));
    Handle release(OpenEventW(SYNCHRONIZE,FALSE,event_name(prefix,L"release").c_str()));
    need(ready.value&&request.value&&reported.value&&release.value,"own events");
    HostIdentity id;auto captured=capture_host_identity((base/L"repo").native(),(base/L"data").native(),(base/L"repo").native(),&id);
    need(captured.success,"capture helper identity");need(publish_host_identity(id).success,"publish helper marker");SetEvent(ready.value);
    need(WaitForSingleObject(request.value,10000)==WAIT_OBJECT_0,"request handshake");
    unsigned executed=0;bool report_no_cover=false;HostFileResult first,second,publication,marker;
    if(mode!=L"natural-no-report"){
        HostRequestGate gate(id);bool execute=false;first=gate.consume(&execute);if(execute)++executed;
        second=gate.consume(&execute);if(execute)++executed;
    }
    const bool accepted=mode==L"natural-no-report"||first.success;
    HostExitReport report;report.identity=id;report.reason="controlled-helper";
    report.stages=requirements().stages;for(auto &s:report.cleanup.stages)s=CleanupState::Succeeded;
    report.cleanup.files_moved=1;report.cleanup.source=(base/L"materials/source").native();
    report.cleanup.retained_paths.push_back((base/L"materials/source").native());
    if(mode==L"cleanup-failed"){
        report.stages[1]=HostFact::Failed;report.cleanup.stages[2]=CleanupState::Failed;
        for(size_t n=3;n<report.cleanup.stages.size();++n)report.cleanup.stages[n]=CleanupState::NotAttempted;
        report.cleanup.error_domain=CleanupErrorDomain::Win32;report.cleanup.error=ERROR_SHARING_VIOLATION;
        report.cleanup.operation=CleanupOperation::Transfer;report.cleanup.stage=CleanupStage::Upper;
        report.cleanup.failure_path=report.cleanup.source;report.primary={HostExitOp::ReportStages,ERROR_SHARING_VIOLATION,report.cleanup.source,HostErrorDomain::Stage};
    }
    if(mode==L"pointer-failed"){report.stages[2]=HostFact::Failed;report.primary={HostExitOp::ReportStages,ERROR_ACCESS_DENIED,(base/L"data/pointer").native(),HostErrorDomain::Stage};}
    if(mode==L"pointer-not-required")report.stages[2]=HostFact::NotRequired;
    if(mode==L"bad-error")report.primary={HostExitOp::WriteFile,ERROR_ACCESS_DENIED,(base/L"bad").native(),HostErrorDomain::None};
    if(mode==L"bad-cleanup-error")report.cleanup.error=ERROR_ACCESS_DENIED;
    if(mode==L"bad-stage")report.stages[0]=static_cast<HostFact>(99);
    if(mode==L"wrong-report")report.identity.instance[0]=report.identity.instance[0]=='a'?'b':'a';
    if(mode==L"report-short")host_exit_test_fault(HostExitOp::WriteFile,host_report_path(id),ERROR_WRITE_FAULT);
    if(mode==L"report-close")host_exit_test_fault(HostExitOp::CloseFile,host_report_path(id),ERROR_INVALID_HANDLE);
    if(mode==L"report-publish")host_exit_test_fault(HostExitOp::Publish,host_report_path(id),ERROR_ACCESS_DENIED);
    if(accepted&&mode!=L"no-report"&&mode!=L"natural-no-report"){
        put(base/L"report-intended.json",host_exit_test_report_bytes(report));
        publication=publish_host_report(report);host_exit_test_clear();
        if(publication.success){
            const fs::path published=host_report_path(report.identity);const auto identity=file_id(published),bytes=get(published);
            auto changed=report;changed.reason+="-changed";const auto denied=publish_host_report(changed);
            report_no_cover=!denied.success&&denied.primary.operation==HostExitOp::Publish&&denied.primary.error==ERROR_FILE_EXISTS&&file_id(published)==identity&&get(published)==bytes;
            need(report_no_cover,"published report no-cover identity and bytes");
            const fs::path path=host_report_path(id);
            if(mode==L"wrong-report")put(path,get(host_report_path(report.identity)));
            if(mode==L"truncated")replace_owned(path,"[\"fastgit-host-report\",1",base/L"report-original.json");
            if(mode==L"oversize")replace_owned(path,std::string(1048577,'x'),base/L"report-original.json");
            if(mode==L"version"){auto b=get(path);const auto at=b.find(",1,");need(at!=std::string::npos,"wire version field");b[at+1]='2';replace_owned(path,b,base/L"report-original.json");}
            if(mode==L"trailing"){auto b=get(path);b.insert(b.size()-1,",0");replace_owned(path,b,base/L"report-original.json");}
        }
    }
    if(mode==L"marker-failed")host_exit_test_fault(HostExitOp::RemoveMarker,host_marker_path(id),ERROR_ACCESS_DENIED);
    if(accepted&&mode!=L"marker-left")marker=remove_host_marker(id);
    host_exit_test_clear();
    std::string journal="pid="+std::to_string(id.pid)+" creation="+std::to_string(id.creation_time)+" executed="+std::to_string(executed)+
        " first="+std::to_string(first.success)+" second_reused="+std::to_string(second.reused)+" publish="+std::to_string(publication.success)+
        " publish_op="+std::to_string(static_cast<int>(publication.primary.operation))+" publish_error="+std::to_string(publication.primary.error)+
        " publish_path="+fs::path(publication.primary.path).u8string()+" report_no_cover="+std::to_string(report_no_cover)+
        " marker="+std::to_string(marker.success)+" marker_error="+std::to_string(marker.primary.error)+"\n";
    for(const auto &p:publication.retained_paths){const auto b=p;const int n=WideCharToMultiByte(CP_UTF8,0,b.c_str(),-1,nullptr,0,nullptr,nullptr);std::string t(n,'\0');WideCharToMultiByte(CP_UTF8,0,b.c_str(),-1,t.data(),n,nullptr,nullptr);t.pop_back();journal+="retained="+t+"\n";}
    put(base/L"helper-result.txt",journal);SetEvent(reported.value);
    need(WaitForSingleObject(release.value,10000)==WAIT_OBJECT_0,"release handshake");
    if(mode==L"nonzero")return 259; // signaled后的259仍是有效非零退出码。
    if(mode==L"marker-failed")return 53;
    if(mode==L"report-short"||mode==L"report-close"||mode==L"report-publish")return 55;
    return accepted?0:42;
 }catch(const std::exception &e){std::cout<<"HELPER STOP: "<<e.what()<<std::endl;return 61;}
}
