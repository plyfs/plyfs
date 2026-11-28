// 身份/终态/报告分别保留；marker与报告都不能代替进程HANDLE终态。
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "host_exit.h"
#include <windows.h>
#include <winioctl.h>
#include <bcrypt.h>
#include <atomic>
#include <filesystem>
#include <limits>
#include <stdexcept>
#include <utility>

namespace gitfs {
namespace {
namespace fs = std::filesystem;
using Op=HostExitOp; using Domain=HostErrorDomain;
constexpr size_t max_record=1024*1024, max_items=256;
std::atomic<uint64_t> serial{0};
struct Handle {
    HANDLE value=nullptr;
    explicit Handle(HANDLE h=nullptr):value(h==INVALID_HANDLE_VALUE?nullptr:h){}
    ~Handle(){if(value)CloseHandle(value);}
    bool close(DWORD &e){const auto h=std::exchange(value,nullptr);if(!h||CloseHandle(h))return true;e=GetLastError();return false;}
};
#ifdef FASTGIT_HOST_EXIT_TESTING
thread_local Op fault_op=Op::None;
thread_local fs::path fault_path;
thread_local DWORD fault_error=0;
#endif
bool same_path(const std::wstring &a,const std::wstring &b){return CompareStringOrdinal(a.c_str(),-1,b.c_str(),-1,TRUE)==CSTR_EQUAL;}
DWORD injected(Op op,const fs::path &path={}){
#ifdef FASTGIT_HOST_EXIT_TESTING
    if(op==fault_op && (fault_path.empty()||same_path(path.native(),fault_path.native())))return fault_error;
#else
    (void)op;(void)path;
#endif
    return 0;
}
struct Failure {HostError error;};
[[noreturn]] void fail(Op op,DWORD e,const fs::path &p={},Domain d=Domain::Win32){throw Failure{{op,e,p.native(),d}};}
void protocol(){fail(Op::Decode,ERROR_INVALID_DATA,{},Domain::Protocol);}
bool missing(DWORD e){return e==ERROR_FILE_NOT_FOUND||e==ERROR_PATH_NOT_FOUND;}
std::string utf8(const std::wstring &s){
    if(s.empty())return {};
    const auto n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),nullptr,0,nullptr,nullptr);
    if(!n)protocol();std::string b(n,'\0');WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),b.data(),n,nullptr,nullptr);return b;
}
std::wstring wide(const std::string &s){
    if(s.empty())return {};
    const auto n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),nullptr,0);
    if(!n)protocol();std::wstring b(n,L'\0');MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),b.data(),n);return b;
}
std::string hex(const std::string &s){static const char h[]="0123456789abcdef";std::string b;for(unsigned char c:s){b+=h[c>>4];b+=h[c&15];}return b;}
bool is_hex(const std::string &s){for(char c:s)if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;return true;}
std::string unhex(const std::string &s){
    if(s.size()%2||!is_hex(s))protocol();std::string b;
    auto digit=[](char c){return c<='9'?c-'0':c-'a'+10;};
    for(size_t i=0;i<s.size();i+=2)b+=static_cast<char>((digit(s[i])<<4)|digit(s[i+1]));return b;
}
// 固定位置数组避免重复字段/阶段；严格消费所有token，拒绝溢出、未知枚举和尾随字节。
struct Wire {
    std::string bytes;size_t at=0;bool reading=false;uint32_t version=1;
    explicit Wire(const char *kind,uint32_t ver=1):bytes("[\""+std::string(kind)+"\","+std::to_string(ver)),version(ver){
        if(version!=1&&version!=2)protocol();
    }
    Wire(std::string b,const char *kind):bytes(std::move(b)),reading(true){
        const auto v1="[\""+std::string(kind)+"\",1";
        const auto v2="[\""+std::string(kind)+"\",2";
        if(bytes.size()>max_record)protocol();
        if(bytes.compare(0,v1.size(),v1)==0){version=1;at=v1.size();}
        else if(bytes.compare(0,v2.size(),v2)==0){version=2;at=v2.size();}
        else protocol();
    }
    void put(uint64_t n){bytes+=","+std::to_string(n);}
    void put(const std::string &s){if(s.size()>32768||s.find('\0')!=std::string::npos)protocol();bytes+=",\""+hex(s)+"\"";}
    uint64_t number(){
        if(at>=bytes.size()||bytes[at++]!=',')protocol();const auto start=at;uint64_t n=0;
        while(at<bytes.size()&&bytes[at]>='0'&&bytes[at]<='9'){
            auto d=static_cast<unsigned>(bytes[at++]-'0');if(n>(UINT64_MAX-d)/10)protocol();n=n*10+d;
        }
        if(at==start||(at-start>1&&bytes[start]=='0'))protocol();return n;
    }
    uint32_t u32(){auto n=number();if(n>UINT32_MAX)protocol();return static_cast<uint32_t>(n);}
    std::string text(){
        if(at+2>bytes.size()||bytes[at++]!=','||bytes[at++]!='"')protocol();const auto end=bytes.find('"',at);
        if(end==std::string::npos||end-at>65536)protocol();auto s=unhex(bytes.substr(at,end-at));at=end+1;
        if(s.find('\0')!=std::string::npos)protocol();wide(s);return s;
    }
    void end(){if(reading){if(at+1!=bytes.size()||bytes[at]!=']')protocol();}else{bytes+=']';if(bytes.size()>max_record)protocol();}}
};
template<class E> E enumeration(Wire &w,E last){const auto n=w.u32();if(n>static_cast<uint32_t>(last))protocol();return static_cast<E>(n);}
bool request_id_valid(const std::string &id){
    if(id.empty()||id.size()>64)return false;
    for(unsigned char c:id)if(c<0x21||c>0x7e)return false;
    return true;
}
void identity_valid(const HostIdentity &i){
    if((i.version!=1&&i.version!=2)||!i.pid||!i.creation_time||i.instance.size()!=32||!is_hex(i.instance))fail(Op::Validate,ERROR_INVALID_DATA,{},Domain::Protocol);
    if(i.version==1&&(i.gate_epoch!=0||!i.request_id.empty()))fail(Op::Validate,ERROR_INVALID_DATA,{},Domain::Protocol);
    if(i.version==2&&(!i.gate_epoch||!request_id_valid(i.request_id)))fail(Op::Validate,ERROR_INVALID_DATA,{},Domain::Protocol);
    for(auto p:{&i.executable,&i.repo,&i.data_root,&i.mount_point}){
        fs::path f(p->path);if(p->path.empty()||p->path.find(L'\0')!=std::wstring::npos||!f.is_absolute()||!p->file_id)fail(Op::Validate,ERROR_INVALID_NAME,f,Domain::Protocol);
    }
}
bool is_overlay_volume_reparse_bytes(const BYTE *data,DWORD bytes){
    if(bytes<16||*reinterpret_cast<const ULONG *>(data)!=IO_REPARSE_TAG_MOUNT_POINT)return false;
    const USHORT data_len=*reinterpret_cast<const USHORT *>(data+4);
    const USHORT sub_off=*reinterpret_cast<const USHORT *>(data+8);
    const USHORT sub_len=*reinterpret_cast<const USHORT *>(data+10);
    if(data_len<8||sub_len==0||(sub_len%sizeof(wchar_t))!=0||(sub_off%sizeof(wchar_t))!=0)return false;
    if(static_cast<size_t>(sub_off)+sub_len>static_cast<size_t>(data_len)-8)return false;
    if(16u+static_cast<size_t>(sub_off)+sub_len>bytes)return false;
    std::wstring sub(reinterpret_cast<const wchar_t *>(data+16+sub_off),sub_len/sizeof(wchar_t));
    for(wchar_t &c:sub)if(c>=L'A'&&c<=L'Z')c=static_cast<wchar_t>(c+32);
    return sub.rfind(L"\\device\\volume{",0)==0||sub.rfind(L"\\??\\volume{",0)==0||
           sub.rfind(L"\\device\\dokan",0)==0||sub.rfind(L"\\device\\winfsp",0)==0;
}
HostPathIdentity capture_path(const std::wstring &text,bool directory){
    auto plain=text;
    if(plain.rfind(L"\\\\?\\UNC\\",0)==0)plain=L"\\\\"+plain.substr(8);
    else if(plain.rfind(L"\\\\?\\",0)==0)plain=plain.substr(4);
    fs::path p(plain);if(!p.is_absolute()||text.find(L'\0')!=std::wstring::npos)fail(Op::Capture,ERROR_INVALID_NAME,p);
    p=p.lexically_normal().make_preferred();fs::path part=p.root_path();HostPathIdentity result;
    auto query=[&](bool leaf){
        Handle h(CreateFileW(part.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,nullptr));
        if(!h.value)fail(Op::Capture,GetLastError(),part);BY_HANDLE_FILE_INFORMATION info{};
        if(!GetFileInformationByHandle(h.value,&info))fail(Op::Capture,GetLastError(),part);
        if(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT){
            BYTE data[MAXIMUM_REPARSE_DATA_BUFFER_SIZE]{};DWORD n=0;
            if(!DeviceIoControl(h.value,FSCTL_GET_REPARSE_POINT,nullptr,0,data,sizeof(data),&n,nullptr))fail(Op::Capture,GetLastError(),part);
            const bool allowed=(n>=8&&*reinterpret_cast<ULONG *>(data)==0x9000001c)||
                               (leaf&&directory&&is_overlay_volume_reparse_bytes(data,n));
            if(!allowed)fail(Op::Capture,ERROR_NOT_SUPPORTED,part);
        }
        const bool dir=(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0;
        if((!leaf&&!dir)||(leaf&&dir!=directory))fail(Op::Capture,ERROR_DIRECTORY,part);
        if(leaf){
            wchar_t canonical[32768];const auto n=GetFinalPathNameByHandleW(h.value,canonical,32768,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
            if(!n||n>=32768)fail(Op::Capture,n?ERROR_INSUFFICIENT_BUFFER:GetLastError(),part);
            std::wstring path(canonical,n);
            if(path.rfind(L"\\\\?\\UNC\\",0)==0)path=L"\\\\"+path.substr(8);
            else if(path.rfind(L"\\\\?\\",0)==0)path=path.substr(4);
            result={std::move(path),info.dwVolumeSerialNumber,(static_cast<uint64_t>(info.nFileIndexHigh)<<32)|info.nFileIndexLow};
        }
    };
    query(p==part);
    for(const auto &name:p.relative_path()){
        auto s=name.native();if(s.empty()||s==L"."||s==L".."||s.back()==L'.'||s.back()==L' '||s.find(L':')!=std::wstring::npos)fail(Op::Capture,ERROR_INVALID_NAME,p);
        part/=name;query(part==p);
    }
    return result;
}
bool equal(const HostPathIdentity &a,const HostPathIdentity &b){return same_path(a.path,b.path)&&a.volume==b.volume&&a.file_id==b.file_id;}
bool equal(const HostIdentity &a,const HostIdentity &b){return a.version==b.version&&a.pid==b.pid&&a.creation_time==b.creation_time&&a.instance==b.instance&&
    a.gate_epoch==b.gate_epoch&&a.request_id==b.request_id&&
    equal(a.executable,b.executable)&&equal(a.repo,b.repo)&&equal(a.data_root,b.data_root)&&equal(a.mount_point,b.mount_point);}
void verify_binding(const HostIdentity &i){
    identity_valid(i);for(auto pair:{std::make_pair(&i.repo,true),std::make_pair(&i.data_root,true),std::make_pair(&i.mount_point,true),std::make_pair(&i.executable,false)})
        if(!equal(*pair.first,capture_path(pair.first->path,pair.second)))fail(Op::Binding,ERROR_INVALID_DATA,pair.first->path,Domain::Protocol);
}
bool root_tag_recreated_repo(const HostExitReport &r){
    return r.cleanup.stages[static_cast<size_t>(CleanupStage::RootTag)]==CleanupState::Succeeded &&
           r.cleanup.tag_delete_error!=0 &&
           r.cleanup.directories_created>0 &&
           r.cleanup.directories_removed>0 &&
           same_path(r.identity.repo.path,r.identity.mount_point.path);
}
bool overlay_unmounted_recreated_repo(const HostExitReport &r){
    return r.identity.version==2 &&
           r.stages[static_cast<size_t>(HostStage::Frontend)]==HostFact::CalledAndReturned &&
           r.stages[static_cast<size_t>(HostStage::Cleanup)]==HostFact::Succeeded &&
           same_path(r.identity.repo.path,r.identity.mount_point.path);
}
void verify_report_binding(const HostExitReport &r){
    const auto &i=r.identity;
    identity_valid(i);
    if(!equal(i.data_root,capture_path(i.data_root.path,true)))
        fail(Op::Binding,ERROR_INVALID_DATA,i.data_root.path,Domain::Protocol);
    if(!equal(i.executable,capture_path(i.executable.path,false)))
        fail(Op::Binding,ERROR_INVALID_DATA,i.executable.path,Domain::Protocol);
    const bool allow_recreated=root_tag_recreated_repo(r)||overlay_unmounted_recreated_repo(r);
    for(auto p:{&i.repo,&i.mount_point}){
        const auto actual=capture_path(p->path,true);
        const bool ok=allow_recreated
            ? (same_path(p->path,actual.path)&&p->volume==actual.volume&&actual.file_id!=0)
            : equal(*p,actual);
        if(!ok)fail(Op::Binding,ERROR_INVALID_DATA,p->path,Domain::Protocol);
    }
}
void put_identity(Wire &w,const HostIdentity &i){
    identity_valid(i);if(i.version!=w.version)protocol();
    w.put(i.version);w.put(i.pid);w.put(i.creation_time);w.put(i.instance);
    for(auto p:{&i.executable,&i.repo,&i.data_root,&i.mount_point}){w.put(utf8(p->path));w.put(p->volume);w.put(p->file_id);}
    if(w.version==2){w.put(i.gate_epoch);w.put(i.request_id);}
}
HostIdentity get_identity(Wire &w){
    HostIdentity i;i.version=w.u32();if(i.version!=w.version)protocol();
    i.pid=w.u32();i.creation_time=w.number();i.instance=w.text();
    for(auto p:{&i.executable,&i.repo,&i.data_root,&i.mount_point}){p->path=wide(w.text());p->volume=w.u32();p->file_id=w.number();}
    if(w.version==2){i.gate_epoch=w.number();i.request_id=w.text();}
    identity_valid(i);return i;
}
void put_bool(Wire &w,bool v){w.put(static_cast<uint64_t>(v?1:0));}
bool get_bool(Wire &w){const auto n=w.number();if(n>1)protocol();return n==1;}
bool consumer_valid(const HostConsumerSummary &c){
    if(!c.enabled)return !c.barrier_proven&&!c.drained&&!c.owner_closed&&!c.close_blocked&&!c.consumer_failure&&!c.owner_phase&&!c.owner_failure&&
        !c.accepted&&!c.acknowledged&&!c.barrier_passes&&!c.custody_held&&!c.custody_released;
    if(c.drained&&(!c.enabled||c.consumer_failure!=0||c.owner_failure!=0||c.accepted!=c.acknowledged))return false;
    return true;
}
void put_consumer(Wire &w,const HostConsumerSummary &c){
    if(!consumer_valid(c))protocol();
    put_bool(w,c.enabled);put_bool(w,c.barrier_proven);put_bool(w,c.drained);put_bool(w,c.owner_closed);put_bool(w,c.close_blocked);
    w.put(c.consumer_failure);w.put(c.owner_phase);w.put(c.owner_failure);
    w.put(c.accepted);w.put(c.acknowledged);w.put(c.barrier_passes);
    w.put(c.custody_held);w.put(c.custody_released);
}
HostConsumerSummary get_consumer(Wire &w){
    HostConsumerSummary c;
    c.enabled=get_bool(w);c.barrier_proven=get_bool(w);c.drained=get_bool(w);c.owner_closed=get_bool(w);c.close_blocked=get_bool(w);
    c.consumer_failure=w.u32();c.owner_phase=w.u32();c.owner_failure=w.u32();
    c.accepted=w.number();c.acknowledged=w.number();c.barrier_passes=w.number();
    c.custody_held=w.u32();c.custody_released=w.u32();
    if(!consumer_valid(c))protocol();
    return c;
}
void put_error(Wire &w,const HostError &e){w.put(static_cast<uint32_t>(e.operation));w.put(e.error);w.put(utf8(e.path));w.put(static_cast<uint32_t>(e.domain));}
HostError get_error(Wire &w){
    HostError e;e.operation=enumeration(w,Op::ProcessExit);e.error=w.u32();e.path=wide(w.text());e.domain=enumeration(w,Domain::Process);
    if(e.domain==Domain::None){if(e.operation!=Op::None||e.error||!e.path.empty())protocol();}
    else if(e.operation==Op::None)protocol();return e;
}
void put_paths(Wire &w,const std::vector<std::wstring> &v){if(v.size()>max_items)protocol();w.put(v.size());for(auto &p:v)w.put(utf8(p));}
void get_paths(Wire &w,std::vector<std::wstring> &v){auto n=w.number();if(n>max_items)protocol();while(n--)v.push_back(wide(w.text()));}
void put_cleanup(Wire &w,const MountCleanupResult &c){
    for(auto s:c.stages)w.put(static_cast<uint32_t>(s));w.put(static_cast<uint32_t>(c.stage));w.put(static_cast<uint32_t>(c.operation));w.put(static_cast<uint32_t>(c.error_domain));
    w.put(c.error);w.put(c.recovery_error);w.put(c.tag_delete_error);w.put(utf8(c.source));w.put(utf8(c.target));w.put(utf8(c.failure_path));
    put_paths(w,c.retained_paths);put_paths(w,c.preserved_targets);
    for(auto n:{c.files_moved,c.files_materialized,c.deletion_records,c.sources_consumed,c.directories_created,c.directories_removed,c.bytes_read,c.bytes_written})w.put(n);
}
MountCleanupResult get_cleanup(Wire &w){
    MountCleanupResult c;for(auto &s:c.stages)s=enumeration(w,CleanupState::Failed);
    c.stage=enumeration(w,CleanupStage::Pointer);c.operation=enumeration(w,CleanupOperation::External);c.error_domain=enumeration(w,CleanupErrorDomain::Diagnostic);
    c.error=w.u32();c.recovery_error=w.u32();c.tag_delete_error=w.u32();c.source=wide(w.text());c.target=wide(w.text());c.failure_path=wide(w.text());
    get_paths(w,c.retained_paths);get_paths(w,c.preserved_targets);
    for(auto p:{&c.files_moved,&c.files_materialized,&c.deletion_records,&c.sources_consumed,&c.directories_created,&c.directories_removed,&c.bytes_read,&c.bytes_written})*p=w.number();
    if(c.error_domain==CleanupErrorDomain::None&&(c.error||c.recovery_error||c.operation!=CleanupOperation::None))protocol();
    return c;
}
std::string encode_identity(const HostIdentity &i,const char *kind){Wire w(kind,i.version);put_identity(w,i);w.end();return w.bytes;}
HostIdentity decode_identity(std::string b,const char *kind){Wire w(std::move(b),kind);auto i=get_identity(w);w.end();return i;}
std::string encode_report(const HostExitReport &r){
    Wire w("fastgit-host-report",r.identity.version);put_identity(w,r.identity);w.put(r.reason);w.put(r.run_result);
    for(auto s:r.stages)w.put(static_cast<uint32_t>(s));put_error(w,r.primary);
    if(r.secondary.size()>max_items)protocol();w.put(r.secondary.size());for(auto &e:r.secondary)put_error(w,e);put_cleanup(w,r.cleanup);
    if(w.version==2)put_consumer(w,r.consumer);
    w.end();return w.bytes;
}
HostExitReport decode_report(std::string b){
    Wire w(std::move(b),"fastgit-host-report");HostExitReport r;r.identity=get_identity(w);r.reason=w.text();r.run_result=w.u32();
    for(auto &s:r.stages)s=enumeration(w,HostFact::CalledAndReturned);r.primary=get_error(w);
    auto n=w.number();if(n>max_items)protocol();while(n--)r.secondary.push_back(get_error(w));r.cleanup=get_cleanup(w);
    if(w.version==2)r.consumer=get_consumer(w);
    w.end();return r;
}
void mkdir(const fs::path &p){
    DWORD a=GetFileAttributesW(p.c_str());if(a!=INVALID_FILE_ATTRIBUTES){capture_path(p.native(),true);return;}
    auto e=GetLastError();if(!missing(e))fail(Op::Capture,e,p);mkdir(p.parent_path());
    if(!CreateDirectoryW(p.c_str(),nullptr))fail(Op::CreateTemporary,GetLastError(),p);capture_path(p.native(),true);
}
std::string read(const fs::path &p){
    auto e=injected(Op::ReadFile,p);if(e)fail(Op::ReadFile,e,p);
    capture_path(p.parent_path().native(),true);
    Handle h(CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    if(!h.value)fail(Op::ReadFile,GetLastError(),p);BY_HANDLE_FILE_INFORMATION info{};
    if(!GetFileInformationByHandle(h.value,&info))fail(Op::ReadFile,GetLastError(),p);
    if(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)||info.nNumberOfLinks!=1||info.nFileSizeHigh||info.nFileSizeLow>max_record)
        fail(Op::Decode,ERROR_INVALID_DATA,p,Domain::Protocol);
    std::string b(info.nFileSizeLow,'\0');DWORD n=0;
    if(!ReadFile(h.value,b.data(),static_cast<DWORD>(b.size()),&n,nullptr))fail(Op::ReadFile,GetLastError(),p);
    if(n!=b.size())fail(Op::ReadFile,ERROR_READ_FAULT,p);DWORD close=0;if(!h.close(close))fail(Op::CloseFile,close,p);return b;
}
HostFileResult publish(const HostIdentity &i,const fs::path &p,const std::string &bytes,const HostExitReport *report=nullptr){
    HostFileResult result;
    try{
        if(report)verify_report_binding(*report);else verify_binding(i);
        mkdir(p.parent_path());
        auto attr=GetFileAttributesW(p.c_str());if(attr!=INVALID_FILE_ATTRIBUTES){
            if(read(p)!=bytes)fail(Op::Publish,ERROR_FILE_EXISTS,p);result.success=result.reused=true;return result;
        }
        auto probe=GetLastError();if(!missing(probe))fail(Op::Publish,probe,p);
        const auto tmp=fs::path(p.native()+L".tmp-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(++serial));
        auto e=injected(Op::CreateTemporary,p);if(e)fail(Op::CreateTemporary,e,p);
        Handle h(CreateFileW(tmp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
        if(!h.value)fail(Op::CreateTemporary,GetLastError(),tmp);result.retained_paths.push_back(tmp.native());
        e=injected(Op::WriteFile,p);DWORD n=0;
#ifdef FASTGIT_HOST_EXIT_TESTING
        if(e==ERROR_WRITE_FAULT)WriteFile(h.value,bytes.data(),static_cast<DWORD>(bytes.size()/2),&n,nullptr);
#endif
        if(!e&&!WriteFile(h.value,bytes.data(),static_cast<DWORD>(bytes.size()),&n,nullptr))e=GetLastError();
        if(!e&&n!=bytes.size())e=ERROR_WRITE_FAULT;if(e)fail(Op::WriteFile,e,p);
        e=injected(Op::FlushFile,p);if(!e&&!FlushFileBuffers(h.value))e=GetLastError();if(e)fail(Op::FlushFile,e,p);
        DWORD close=0;const bool closed=h.close(close);e=injected(Op::CloseFile,p);if(!closed||e)fail(Op::CloseFile,closed?e:close,p);
        e=injected(Op::Publish,p);if(!e&&!MoveFileW(tmp.c_str(),p.c_str()))e=GetLastError();if(e)fail(Op::Publish,e,p);
        result.retained_paths.clear();result.success=true;
    }catch(const Failure &f){result.primary=f.error;}
    return result;
}
template<class F> HostFileResult file_action(F fn){HostFileResult r;try{fn();r.success=true;}catch(const Failure &f){r.primary=f.error;}return r;}
void process_identity(HANDLE h,HostIdentity &i){
    auto e=injected(Op::QueryProcess);if(e)fail(Op::QueryProcess,e);
    FILETIME c{},x{},k{},u{};if(!GetProcessTimes(h,&c,&x,&k,&u))fail(Op::QueryProcess,GetLastError());
    i.creation_time=(static_cast<uint64_t>(c.dwHighDateTime)<<32)|c.dwLowDateTime;
    wchar_t p[32768];DWORD n=32768;if(!QueryFullProcessImageNameW(h,0,p,&n))fail(Op::QueryProcess,GetLastError());
    i.executable=capture_path(std::wstring(p,n),false);
}
void add(HostExitObservation &o,HostExitCode code,HostError e){
    if(o.primary.domain==Domain::None){o.primary=std::move(e);o.code=code;}else o.secondary.push_back(std::move(e));
}
} // namespace

std::wstring host_marker_path(const HostIdentity &i){return (fs::path(i.data_root.path)/L"meta/host-exit/active.json").make_preferred().native();}
std::wstring host_request_path(const HostIdentity &i){return (fs::path(i.data_root.path)/L"meta/host-exit/requests"/wide(i.instance+".json")).make_preferred().native();}
std::wstring host_report_path(const HostIdentity &i){return (fs::path(i.data_root.path)/L"meta/host-exit"/wide(i.instance+".json")).make_preferred().native();}
HostFileResult capture_host_identity(const std::wstring &repo,const std::wstring &data,const std::wstring &mount,HostIdentity *out){
    return file_action([&]{HostIdentity i;i.pid=GetCurrentProcessId();process_identity(GetCurrentProcess(),i);
        i.repo=capture_path(repo,true);i.data_root=capture_path(data,true);i.mount_point=capture_path(mount,true);
        std::string random(16,'\0');const auto status=BCryptGenRandom(nullptr,reinterpret_cast<PUCHAR>(random.data()),16,BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if(status)fail(Op::Capture,static_cast<DWORD>(status),{},Domain::Stage);i.instance=hex(random);identity_valid(i);*out=std::move(i);});
}
HostFileResult capture_host_identity_bound(const std::wstring &repo,const std::wstring &data,const std::wstring &mount,uint64_t gate_epoch,const std::string &request_id,HostIdentity *out){
    return file_action([&]{
        if(!gate_epoch||!request_id_valid(request_id))fail(Op::Validate,ERROR_INVALID_PARAMETER,{},Domain::Protocol);
        HostIdentity i;
        i.version=2;
        i.gate_epoch=gate_epoch;
        i.request_id=request_id;
        i.pid=GetCurrentProcessId();
        process_identity(GetCurrentProcess(),i);
        i.repo=capture_path(repo,true);
        i.data_root=capture_path(data,true);
        i.mount_point=capture_path(mount,true);
        std::string random(16,'\0');
        const auto status=BCryptGenRandom(nullptr,reinterpret_cast<PUCHAR>(random.data()),16,BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if(status)fail(Op::Capture,static_cast<DWORD>(status),{},Domain::Stage);
        i.instance=hex(random);
        identity_valid(i);
        *out=std::move(i);
    });
}
HostFileResult publish_host_identity(const HostIdentity &i){try{return publish(i,host_marker_path(i),encode_identity(i,"fastgit-host-identity"));}catch(const Failure &f){HostFileResult r;r.primary=f.error;return r;}}
HostFileResult read_host_identity(const std::wstring &p,HostIdentity *out){return file_action([&]{*out=decode_identity(read(p),"fastgit-host-identity");verify_binding(*out);});}
HostFileResult publish_host_request(const HostIdentity &i){
    try {
        auto r = publish(i,host_request_path(i),encode_identity(i,"fastgit-host-request"));
        if (r.success && !i.instance.empty()) {
            const std::wstring wake_name = L"Local\\fastgit-host-req-" + wide(i.instance);
            if (HANDLE ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, wake_name.c_str())) {
                SetEvent(ev);
                CloseHandle(ev);
            }
        }
        return r;
    } catch(const Failure &f) {
        HostFileResult r; r.primary=f.error; return r;
    }
}
HostFileResult publish_host_report(const HostExitReport &r){try{return publish(r.identity,host_report_path(r.identity),encode_report(r),&r);}catch(const Failure &f){HostFileResult fresult;fresult.primary=f.error;return fresult;}}
HostFileResult read_host_report(const HostIdentity &i,HostExitReport *out){return file_action([&]{auto r=decode_report(read(host_report_path(i)));if(!equal(i,r.identity))fail(Op::Binding,ERROR_INVALID_DATA,host_report_path(i),Domain::Protocol);*out=std::move(r);});}
HostFileResult remove_host_marker(const HostIdentity &i){return file_action([&]{
    const auto p=host_marker_path(i);auto actual=decode_identity(read(p),"fastgit-host-identity");if(!equal(i,actual))fail(Op::Binding,ERROR_INVALID_DATA,p,Domain::Protocol);
    auto e=injected(Op::RemoveMarker,p);if(!e&&!DeleteFileW(p.c_str()))e=GetLastError();if(e)fail(Op::RemoveMarker,e,p);
});}
HostFileResult HostRequestGate::consume(bool *execute){
    *execute=false;auto r=file_action([&]{auto i=decode_identity(read(host_request_path(identity_)),"fastgit-host-request");
        if(!equal(i,identity_))fail(Op::Binding,ERROR_INVALID_DATA,host_request_path(identity_),Domain::Protocol);});
    if(r.success){r.reused=consumed_;*execute=!consumed_;consumed_=true;}return r;
}
struct HostExitSession::State {
    HostExitObservation value;Handle process;bool observed=false;
    explicit State(const HostIdentity &expected){
        value.expected=expected;value.actual=expected;
        try{
            verify_binding(expected);
            const auto marker=decode_identity(read(host_marker_path(expected)),"fastgit-host-identity");
            if(!equal(marker,expected))fail(Op::Binding,ERROR_INVALID_DATA,host_marker_path(expected),Domain::Protocol);
            auto e=injected(Op::OpenProcess);if(e)fail(Op::OpenProcess,e);
            ++value.process_opens;process.value=OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,expected.pid);
            if(!process.value)fail(Op::OpenProcess,GetLastError());
            const auto bound=WaitForSingleObject(process.value,0);
            if(bound==WAIT_FAILED)fail(Op::Wait,GetLastError());
            if(bound==WAIT_OBJECT_0){value.exited=true;value.raw_wait=bound;
                add(value,HostExitCode::ExitedUnverified,{Op::Binding,ERROR_INVALID_DATA,{},Domain::Protocol});return;}
            process_identity(process.value,value.actual);
            if(!equal(expected,value.actual))fail(Op::Binding,ERROR_INVALID_DATA,{},Domain::Protocol);
            value.identity_match=true;
        }catch(const Failure &f){
            const auto code=f.error.domain==Domain::Protocol?(f.error.operation==Op::Binding?HostExitCode::IdentityMismatch:HostExitCode::Protocol):
                (missing(f.error.error)?HostExitCode::Missing:HostExitCode::Unavailable);
            add(value,code,f.error);
        }
    }
};
HostExitSession::HostExitSession(const HostIdentity &i):state_(std::make_unique<State>(i)){}
HostExitSession::~HostExitSession()=default;
const HostExitObservation &HostExitSession::identity()const{return state_->value;}
HostExitObservation HostExitSession::observe(uint32_t timeout,const HostExitRequirements &required){
    auto &s=*state_;auto o=s.value;
    auto finish=[&]{DWORD e=0;if(!s.process.close(e))add(o,HostExitCode::Unavailable,{Op::CloseFile,e,{},Domain::Win32});return o;};
    if(s.observed){add(o,HostExitCode::Unavailable,{Op::Validate,ERROR_INVALID_FUNCTION,{},Domain::Protocol});return finish();}s.observed=true;
    if(!o.identity_match||o.primary.domain!=Domain::None)return finish();
    try{
        if(!timeout||timeout>60000)fail(Op::Validate,ERROR_INVALID_PARAMETER);
        if((required.stages[0]!=HostFact::Succeeded&&required.stages[0]!=HostFact::CalledAndReturned)||
           required.stages[1]!=HostFact::Succeeded||
           (required.stages[2]!=HostFact::Succeeded&&required.stages[2]!=HostFact::NotRequired)||
           required.stages[3]!=HostFact::Succeeded)fail(Op::Validate,ERROR_INVALID_PARAMETER,{},Domain::Protocol);
        const bool has_gate_req=required.expected_gate_epoch!=0||!required.expected_request_id.empty();
        if(has_gate_req&&(!required.expected_gate_epoch||!request_id_valid(required.expected_request_id)))
            fail(Op::Validate,ERROR_INVALID_PARAMETER,{},Domain::Protocol);
        if(required.require_barrier_proven&&!required.require_consumer_drained)
            fail(Op::Validate,ERROR_INVALID_PARAMETER,{},Domain::Protocol);
        if(has_gate_req&&(o.expected.version!=2||o.expected.gate_epoch!=required.expected_gate_epoch||
            o.expected.request_id!=required.expected_request_id)){
            add(o,HostExitCode::IdentityMismatch,{Op::Binding,ERROR_INVALID_DATA,{},Domain::Protocol});return finish();
        }
        if(required.require_consumer_drained&&o.expected.version!=2){
            add(o,HostExitCode::IdentityMismatch,{Op::Binding,ERROR_INVALID_DATA,{},Domain::Protocol});return finish();
        }
        const auto deadline=GetTickCount64()+timeout;
        const auto initial=WaitForSingleObject(s.process.value,0);
        if(initial==WAIT_FAILED)fail(Op::Wait,GetLastError());
        if(initial!=WAIT_OBJECT_0){
            auto r=publish_host_request(o.expected);o.retained_paths=r.retained_paths;
            if(!r.success){add(o,HostExitCode::RequestFailed,r.primary);return finish();}
            o.request_published=true;o.request_reused=r.reused;
        }
        auto e=injected(Op::Wait);const auto now=GetTickCount64();
        o.raw_wait=e?WAIT_FAILED:WaitForSingleObject(s.process.value,now>=deadline?0:static_cast<DWORD>(deadline-now));
        if(o.raw_wait==WAIT_TIMEOUT){add(o,HostExitCode::Timeout,{Op::Wait,WAIT_TIMEOUT,{},Domain::Win32});return finish();}
        if(o.raw_wait!=WAIT_OBJECT_0){add(o,HostExitCode::WaitFailed,{Op::Wait,e?e:GetLastError(),{},Domain::Win32});return finish();}
        o.exited=true;DWORD code=0;e=injected(Op::ExitCode);
        if(!e&&!GetExitCodeProcess(s.process.value,&code))e=GetLastError();
        if(e)add(o,HostExitCode::ExitedUnverified,{Op::ExitCode,e,{},Domain::Win32});
        else{o.exit_code_valid=true;o.raw_exit_code=code;if(code)add(o,HostExitCode::ProcessFailed,{Op::ProcessExit,code,{},Domain::Process});}
        auto report=read_host_report(o.expected,&o.report);o.report_valid=report.success;
        if(!report.success)add(o,HostExitCode::ReportFailed,report.primary);
        else{
            if(o.report.primary.domain!=Domain::None)add(o,HostExitCode::StageFailed,o.report.primary);
            for(const auto &extra:o.report.secondary)if(extra.domain!=Domain::None)add(o,HostExitCode::StageFailed,extra);
            bool stages=o.report.run_result==0;
            for(size_t n=0;n<required.stages.size();++n)stages=stages&&o.report.stages[n]==required.stages[n];
            if(o.report.stages[static_cast<size_t>(HostStage::Cleanup)]==HostFact::Succeeded){
                stages=stages&&o.report.cleanup.complete();for(auto fact:o.report.cleanup.stages)stages=stages&&fact==CleanupState::Succeeded;
            }
            if(required.require_consumer_drained){
                const auto &cs=o.report.consumer;
                stages=stages&&o.report.identity.version==2&&cs.enabled&&cs.drained&&cs.owner_closed&&!cs.close_blocked&&
                    cs.consumer_failure==0&&cs.owner_failure==0&&cs.accepted==cs.acknowledged&&cs.custody_held==0;
            }
            if(required.require_barrier_proven){
                stages=stages&&o.report.consumer.barrier_proven&&o.report.consumer.barrier_passes>=1;
            }
            if(!stages)add(o,HostExitCode::StageFailed,{Op::ReportStages,ERROR_INVALID_DATA,host_report_path(o.expected),Domain::Stage});
        }
        const auto marker=host_marker_path(o.expected);const auto a=GetFileAttributesW(marker.c_str());
        if(a!=INVALID_FILE_ATTRIBUTES){o.marker_present=true;add(o,HostExitCode::MarkerRemaining,{Op::RemoveMarker,ERROR_FILE_EXISTS,marker,Domain::Stage});}
        else{const auto probe=GetLastError();if(!missing(probe))add(o,HostExitCode::Unavailable,{Op::ReadFile,probe,marker,Domain::Win32});}
        if(o.primary.domain==Domain::None)o.code=HostExitCode::Success;
    }catch(const Failure &f){add(o,HostExitCode::Unavailable,f.error);}
    return finish();
}
#ifdef FASTGIT_HOST_EXIT_TESTING
void host_exit_test_fault(Op op,const std::wstring &p,uint32_t e){fault_op=op;fault_path=fs::path(p);fault_error=e;}
void host_exit_test_clear(){fault_op=Op::None;fault_path.clear();fault_error=0;}
std::string host_exit_test_report_bytes(const HostExitReport &r){return encode_report(r);}
#endif
} // namespace gitfs
