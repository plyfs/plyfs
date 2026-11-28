// SL-4.20：实际收集组件的单新根专项；不运行Git、挂载或完整管理。
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>
#include "gitfs/mount_cleanup.h"
#include <cstring>
#include <filesystem>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
using Stage = gitfs::CleanupStage;
using Op = gitfs::CleanupOperation;
static int checks = 0, cases = 0;
static void check(bool ok, const std::string &label) {
    std::cout << (ok ? "PASS: " : "FAIL: ") << label << std::endl;
    if (!ok) throw std::runtime_error(label);
    ++checks;
}
static std::string utf8(const std::wstring &s) {
    const auto n = WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    std::string b(n, '\0');
    if (n) WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), b.data(), n, nullptr, nullptr);
    return b;
}
struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    ~Handle() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
static void put(const fs::path &p, const std::string &bytes) {
    fs::create_directories(p.parent_path());
    Handle h{CreateFileW(p.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
    check(h.value != INVALID_HANDLE_VALUE, "独占创建 " + utf8(p.filename().native()));
    DWORD written = 0;
    check(WriteFile(h.value, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) && written == bytes.size(), "写入自有样本");
}
static std::string get(const fs::path &p) {
    Handle h{CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
    if (h.value == INVALID_HANDLE_VALUE) throw std::runtime_error("读取自有样本失败");
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(h.value, &size) || size.QuadPart > 1048576) throw std::runtime_error("样本大小异常");
    std::string bytes(static_cast<size_t>(size.QuadPart), '\0'); DWORD got = 0;
    if (!ReadFile(h.value, bytes.data(), static_cast<DWORD>(bytes.size()), &got, nullptr) || got != bytes.size()) throw std::runtime_error("读取样本失败");
    return bytes;
}
static std::string identity(const fs::path &p) {
    Handle h{CreateFileW(p.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    BY_HANDLE_FILE_INFORMATION info{};
    if (h.value == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(h.value, &info)) throw std::runtime_error("读取文件身份失败");
    return std::to_string(info.dwVolumeSerialNumber) + ":" + std::to_string(info.nFileIndexHigh) + ":" + std::to_string(info.nFileIndexLow);
}
static bool present(const fs::path &p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }
static void snapshot_walk(const fs::path &p, const fs::path &base, std::string &out) {
    const auto attr = GetFileAttributesW(p.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) throw std::runtime_error("快照属性读取失败");
    out += utf8(p.lexically_relative(base).native()) + "|" + std::to_string(attr) + "|" + identity(p);
    if (attr & FILE_ATTRIBUTE_REPARSE_POINT) { out += "|REPARSE_NOT_FOLLOWED\n"; return; }
    if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        static const char hex[] = "0123456789abcdef";
        out += "|";
        for (const unsigned char c : get(p)) { out += hex[c >> 4]; out += hex[c & 15]; }
        out += "\n"; return;
    }
    out += "\n";
    WIN32_FIND_DATAW e{}; HANDLE h = FindFirstFileW((p / L"*").c_str(), &e);
    if (h == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_FILE_NOT_FOUND) return;
        throw std::runtime_error("快照枚举失败");
    }
    do {
        if (wcscmp(e.cFileName, L".") && wcscmp(e.cFileName, L"..")) snapshot_walk(p / e.cFileName, base, out);
    } while (FindNextFileW(h, &e));
    const auto code = GetLastError(); FindClose(h);
    if (code != ERROR_NO_MORE_FILES) throw std::runtime_error("快照枚举结束错误");
}
static void junction(const fs::path &link, const fs::path &target) {
    check(fs::create_directory(link), "独占建立自有junction载体");
    const auto substitute = L"\\??\\" + target.native();
    struct Header { DWORD tag; WORD length, reserved, sub_offset, sub_length, print_offset, print_length; };
    static_assert(sizeof(Header) == 16);
    const auto path_bytes = (substitute.size() + 2) * sizeof(wchar_t);
    Header head{IO_REPARSE_TAG_MOUNT_POINT, static_cast<WORD>(sizeof(Header) - 8 + path_bytes), 0, 0,
        static_cast<WORD>(substitute.size() * sizeof(wchar_t)), static_cast<WORD>((substitute.size() + 1) * sizeof(wchar_t)), 0};
    std::vector<unsigned char> bytes(sizeof(head) + path_bytes, 0);
    memcpy(bytes.data(), &head, sizeof(head)); memcpy(bytes.data() + sizeof(head), substitute.data(), substitute.size() * sizeof(wchar_t));
    Handle h{CreateFileW(link.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    DWORD returned = 0;
    check(h.value != INVALID_HANDLE_VALUE && DeviceIoControl(h.value, FSCTL_SET_REPARSE_POINT, bytes.data(), static_cast<DWORD>(bytes.size()), nullptr, 0, &returned, nullptr), "创建仅指向本用例目录的junction");
}

using Presence = gitfs::CleanupSourcePresence;
struct Case {
    std::string name; fs::path base,data,repo,sentinel;
    gitfs::MountCleanupRequest request; gitfs::MountCleanupResult result;
    std::string error; int rc=0,pointer_calls=0;
    Case(const fs::path &fixture,const char *label,bool w=false,bool z=false):name(label),base(fixture/label),repo(base/L"worktree"),sentinel(base/L"pointer-completed.txt") {
        std::cout<<"CASE "<<name<<std::endl; check(!present(base),"新用例目录不存在");
        data=w?repo/L".git"/L"fastgit":base/L"data";
        fs::create_directories(data/L"meta");fs::create_directories(repo);
        put(data/L"meta"/L"state.txt","state");put(data/L".git"/L"keep.txt","git-control");
        if(w)put(repo/L".git"/L"keep.txt","project-git");
        if(z)put(repo/L".fastgit","owned-pointer");
        request.repo=repo.native();request.data_root=data.native();request.in_place=w;request.centralized=z;
        request.source=[](const std::wstring &){return gitfs::CleanupSourceResult{Presence::Absent,0};};
        request.restore_pointer=[this] {++pointer_calls;put(sentinel,"owned-pointer-result");return gitfs::CleanupHookResult{};};
        gitfs::mount_cleanup_test_clear();
    }
    fs::path upper(const wchar_t *p)const{return data/L"upper"/p;}
    fs::path cow(const wchar_t *p)const{return data/L"cow"/p;}
    fs::path record(const wchar_t *p)const{return data/L"meta"/L"deleted"/p;}
    void tagged(const fs::path &p,uint32_t tag=0x9000001C){gitfs::mount_cleanup_test_tag(p.native(),tag);}
    void fault(Stage stage,Op op,const fs::path &p,DWORD e=ERROR_ACCESS_DENIED,uint64_t moved=0,uint64_t read=0){gitfs::mount_cleanup_test_fault(stage,op,p.native(),e,moved,read);}
    void snapshot(const char *suffix){std::string b;snapshot_walk(base,base,b);put(base.parent_path()/(name+suffix),b);}
    void run(){
        snapshot("-before.txt");rc=gitfs::collect_mount_residue(request,&result,&error);snapshot("-after.txt");
        std::string b="rc="+std::to_string(rc)+" pointer_calls="+std::to_string(pointer_calls)+" stage="+std::to_string(static_cast<int>(result.stage))+
            " operation="+std::to_string(static_cast<int>(result.operation))+" domain="+std::to_string(static_cast<int>(result.error_domain))+" error="+std::to_string(result.error)+
            " recovery_error="+std::to_string(result.recovery_error)+" moved="+std::to_string(result.files_moved)+" materialized="+std::to_string(result.files_materialized)+
            " records="+std::to_string(result.deletion_records)+" consumed="+std::to_string(result.sources_consumed)+" created="+std::to_string(result.directories_created)+
            " removed="+std::to_string(result.directories_removed)+" read="+std::to_string(result.bytes_read)+" written="+std::to_string(result.bytes_written)+
            " tag_delete_error="+std::to_string(result.tag_delete_error)+"\nsource="+utf8(result.source)+"\ntarget="+utf8(result.target)+"\nfailure_path="+utf8(result.failure_path)+"\n"+error+"\nstages=";
        for(auto s:result.stages)b+=std::to_string(static_cast<int>(s))+",";
        for(const auto &p:result.retained_paths)b+="\nretained="+utf8(p);
        for(const auto &p:result.preserved_targets)b+="\npreserved="+utf8(p);
        put(base.parent_path()/(name+"-result.txt"),b+"\n");
        check(get(data/L"meta"/L"state.txt")=="state"&&get(data/L".git"/L"keep.txt")=="git-control","数据根控制材料保持");
        ++cases;
    }
    void success(){check(rc==0&&result.complete()&&error.empty()&&pointer_calls==1&&present(sentinel),"完整收集后才进入pointer门");for(auto s:result.stages)check(s==gitfs::CleanupState::Succeeded,"每个必要阶段均成功");}
    void failed(Stage s,Op op,DWORD e,const fs::path &src,const fs::path &dst={},const fs::path &actual={},gitfs::CleanupErrorDomain domain=gitfs::CleanupErrorDomain::Win32){
        check(rc==-1&&!result.complete()&&!error.empty(),"首错传播到调用者");
        check(result.stage==s&&result.operation==op&&result.error==e&&result.error_domain==domain,"精确阶段操作错误域与原码");
        check(result.source==src.native()&&result.target==dst.native()&&result.failure_path==(actual.empty()?src:actual).native(),"首错源目标与失败路径精确保持");
        check(result.stages[static_cast<size_t>(s)]==gitfs::CleanupState::Failed,"失败阶段明确标记");
        for(size_t i=static_cast<size_t>(s)+1;i<result.stages.size();++i)check(result.stages[i]==gitfs::CleanupState::NotAttempted,"依赖后段未执行");
        if(s!=Stage::Pointer)check(pointer_calls==0&&!present(sentinel),"失败没有进入pointer收尾");
    }
};
int wmain(int argc,wchar_t **argv){
 try{
    check(argc==2,"唯一夹具参数");const fs::path fixture=fs::path(argv[1]).make_preferred();
    check(fixture.is_absolute()&&fixture==fs::current_path()/L"fixture"&&!present(fixture),"固定新根不存在");check(fs::create_directory(fixture),"独占创建夹具并全部保留");
    {
        Case c(fixture,"mixed-success");put(c.upper(L"nested/中文.bin"),std::string("a\0b",3));put(c.upper(L"gone.wh"),"");
        fs::create_directories(c.upper(L"empty"));put(c.repo/L"entity.txt","entity");fs::create_directory(c.repo/L"newempty");
        c.run();c.success();check(c.result.files_moved==2&&c.result.deletion_records==1&&c.result.sources_consumed==1,"混合移动和登记计数");
        check(get(c.cow(L"nested/中文.bin"))==std::string("a\0b",3)&&get(c.cow(L"entity.txt"))=="entity"&&present(c.record(L"gone")),"混合字节及删除记录准确");
        check(fs::is_directory(c.cow(L"empty"))&&fs::is_directory(c.cow(L"newempty")),"两种空目录成果保留");
    }
    {
        Case c(fixture,"optional-missing");c.run();c.success();check(c.result.files_moved==0&&c.result.files_materialized==0&&c.result.deletion_records==0,"缺席upper和空实体不是错误");
    }
    {
        Case c(fixture,"overwrite-preserves-old");put(c.upper(L"file"),"new");put(c.cow(L"file"),"old");const auto oldid=identity(c.cow(L"file"));
        c.run();c.success();check(get(c.cow(L"file"))=="new"&&!present(c.upper(L"file")),"最新成果发布后源已消费");
        check(c.result.preserved_targets.size()==1&&identity(c.result.preserved_targets[0])==oldid&&get(c.result.preserved_targets[0])=="old","旧cow身份字节保留在显式备份");
    }
    {
        Case c(fixture,"move-failure-restores-target");put(c.upper(L"file"),"new");put(c.cow(L"file"),"old");const auto sid=identity(c.upper(L"file")),tid=identity(c.cow(L"file"));
        c.fault(Stage::Upper,Op::Transfer,c.cow(L"file"),ERROR_SHARING_VIOLATION);c.run();c.failed(Stage::Upper,Op::Transfer,ERROR_SHARING_VIOLATION,c.upper(L"file"),c.cow(L"file"),c.cow(L"file"));
        check(identity(c.upper(L"file"))==sid&&get(c.upper(L"file"))=="new"&&identity(c.cow(L"file"))==tid&&get(c.cow(L"file"))=="old","提交失败保留源并恢复旧目标身份字节");
        check(c.result.recovery_error==0&&c.result.files_moved==0,"补偿不覆盖首因或虚增移动");
    }
    {
        Case c(fixture,"real-sharing-violation");put(c.upper(L"file"),"new");put(c.cow(L"file"),"old");
        const auto sid=identity(c.upper(L"file")),tid=identity(c.cow(L"file"));
        Handle locked{CreateFileW(c.upper(L"file").c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr)};
        check(locked.value!=INVALID_HANDLE_VALUE,"真实自有句柄拒绝删除共享");c.run();c.failed(Stage::Upper,Op::Transfer,ERROR_SHARING_VIOLATION,c.upper(L"file"),c.cow(L"file"),c.cow(L"file"));
        check(identity(c.upper(L"file"))==sid&&get(c.upper(L"file"))=="new"&&identity(c.cow(L"file"))==tid&&get(c.cow(L"file"))=="old","真实移动拒绝保留源并恢复旧cow");
    }
    for(bool tomb:{false,true}){
        Case c(fixture,tomb?"tombstone-record-failure":"whiteout-record-failure");const auto src=tomb?c.repo/L"gone":c.upper(L"gone.wh");put(src,"");if(tomb)c.tagged(src,0xA0000022);
        const auto sid=identity(src);c.fault(tomb?Stage::Entities:Stage::Upper,Op::RegisterDeletion,c.record(L"gone"));c.run();c.failed(tomb?Stage::Entities:Stage::Upper,Op::RegisterDeletion,ERROR_ACCESS_DENIED,src,c.record(L"gone"),c.record(L"gone"));
        check(identity(src)==sid&&!present(c.record(L"gone"))&&c.result.deletion_records==0,"登记失败不消费whiteout或tombstone");
    }
    {
        Case c(fixture,"record-success-consume-failure");put(c.upper(L"gone.wh"),"");c.fault(Stage::Upper,Op::ConsumeSource,c.upper(L"gone.wh"));c.run();c.failed(Stage::Upper,Op::ConsumeSource,ERROR_ACCESS_DENIED,c.upper(L"gone.wh"));
        check(c.result.deletion_records==1&&c.result.sources_consumed==0&&present(c.record(L"gone"))&&present(c.upper(L"gone.wh")),"保留已登记与源仍在的部分成果");
    }
    for(int mode=0;mode<4;++mode){
        Case c(fixture,mode==0?"materialize-eof-success":mode==1?"read-error-after-data":mode==2?"short-write-retains-temp":"publish-failure-retains-temp");
        const auto src=c.repo/L"renamed";const std::string bytes(65536+31,'Q');put(src,bytes);put(c.cow(L"renamed"),"old-cow");const auto sid=identity(src),tid=identity(c.cow(L"renamed"));c.tagged(src);
        if(mode==1)c.fault(Stage::Entities,Op::ReadData,src,ERROR_READ_FAULT,0,1);
        if(mode==2)c.fault(Stage::Entities,Op::WriteData,src,ERROR_WRITE_FAULT);
        if(mode==3)c.fault(Stage::Entities,Op::Publish,c.cow(L"renamed"),ERROR_ACCESS_DENIED);
        c.run();
        if(!mode){c.success();check(c.result.files_materialized==1&&c.result.bytes_read==bytes.size()&&c.result.bytes_written==bytes.size()&&get(c.cow(L"renamed"))==bytes&&!present(src),"正常EOF完整发布再消费源");}
        else{
            c.failed(Stage::Entities,mode==1?Op::ReadData:mode==2?Op::WriteData:Op::Publish,mode==1?ERROR_READ_FAULT:mode==2?ERROR_WRITE_FAULT:ERROR_ACCESS_DENIED,src,c.cow(L"renamed"),mode==1?src:mode==2?fs::path(c.result.retained_paths.at(0)):c.cow(L"renamed"));
            check(identity(src)==sid&&get(src)==bytes&&identity(c.cow(L"renamed"))==tid&&get(c.cow(L"renamed"))=="old-cow","失败时源和原cow身份字节保持");
            check(c.result.retained_paths.size()==1&&present(c.result.retained_paths[0])&&!get(c.result.retained_paths[0]).empty(),"实际已生成的非零暂存保留并报告路径");
            check(c.result.files_materialized==0&&c.result.sources_consumed==0,"未完成提交不计为成功物化或源消费");
            const uint64_t expected_read=mode==3?65567:65536,expected_written=mode==2?32768:expected_read;
            check(c.result.bytes_read==expected_read&&c.result.bytes_written==expected_written&&get(c.result.retained_paths[0])==bytes.substr(0,expected_written),"部分读写计数与暂存长度和源前缀一致");
        }
    }
    {
        Case c(fixture,"provided-source-no-blob-needed");put(c.repo/L"virtual","placeholder-seam");c.tagged(c.repo/L"virtual");
        c.request.source=[](const std::wstring &){return gitfs::CleanupSourceResult{Presence::Provided,0};};c.run();c.success();
        check(!present(c.repo/L"virtual")&&!present(c.cow(L"virtual"))&&c.result.sources_consumed==1,"已证实来源提供才消费模拟占位符");
    }
    {
        Case c(fixture,"unknown-source-retained");put(c.repo/L"virtual","keep");const auto sid=identity(c.repo/L"virtual");c.tagged(c.repo/L"virtual");
        c.request.source=[](const std::wstring &){return gitfs::CleanupSourceResult{Presence::Unknown,5};};c.run();c.failed(Stage::Entities,Op::QuerySource,5,c.repo/L"virtual",c.cow(L"virtual"),c.repo/L"virtual",gitfs::CleanupErrorDomain::Source);
        check(identity(c.repo/L"virtual")==sid&&get(c.repo/L"virtual")=="keep","未知来源不消费源");
    }
    {
        Case c(fixture,"mkdir-failure");put(c.upper(L"folder/file"),"keep");c.fault(Stage::Upper,Op::MakeDirectory,c.cow(L"folder"));c.run();c.failed(Stage::Upper,Op::MakeDirectory,ERROR_ACCESS_DENIED,c.cow(L"folder"));check(get(c.upper(L"folder/file"))=="keep","建目录失败保留子树");
    }
    {
        Case c(fixture,"enumerate-begin-failure");put(c.upper(L"file"),"keep");c.fault(Stage::Upper,Op::EnumerateBegin,c.data/L"upper");c.run();c.failed(Stage::Upper,Op::EnumerateBegin,ERROR_ACCESS_DENIED,c.data/L"upper");check(get(c.upper(L"file"))=="keep","枚举失败不是空目录");
    }
    {
        Case c(fixture,"partial-before-enumerate-error");put(c.upper(L"a"),"a");put(c.upper(L"b"),"b");c.fault(Stage::Upper,Op::EnumerateNext,c.data/L"upper",ERROR_READ_FAULT,1);c.run();c.failed(Stage::Upper,Op::EnumerateNext,ERROR_READ_FAULT,c.data/L"upper");
        check(c.result.files_moved==1&&((present(c.cow(L"a"))&&!present(c.upper(L"a"))&&present(c.upper(L"b")))||(present(c.cow(L"b"))&&!present(c.upper(L"b"))&&present(c.upper(L"a")))),"一项已成功后首错停下且不依赖枚举顺序");
    }
    {
        Case c(fixture,"recursive-directory-remove-error");put(c.upper(L"folder/file"),"moved");c.fault(Stage::Upper,Op::EraseDirectory,c.upper(L"folder"));c.run();c.failed(Stage::Upper,Op::EraseDirectory,ERROR_ACCESS_DENIED,c.upper(L"folder"));check(c.result.files_moved==1&&get(c.cow(L"folder/file"))=="moved"&&present(c.upper(L"folder")),"递归尾错保留已移动和未删目录");
    }
    {
        Case c(fixture,"root-tag-query-error");put(c.repo/L"file","moved");c.fault(Stage::RootTag,Op::QueryTag,c.repo);c.run();c.failed(Stage::RootTag,Op::QueryTag,ERROR_ACCESS_DENIED,c.repo);check(c.result.files_moved==1&&get(c.cow(L"file"))=="moved","tag查询失败不当作无tag，前段成果保留");
    }
    {
        Case c(fixture,"w-control-and-tag-fallback",true);const auto gid=identity(c.repo/L".git"/L"keep.txt");put(c.repo/L"file","moved");c.tagged(c.repo);c.fault(Stage::RootTag,Op::DeleteTag,c.repo);c.run();c.success();
        check(identity(c.repo/L".git"/L"keep.txt")==gid&&get(c.repo/L".git"/L"keep.txt")=="project-git"&&get(c.cow(L"file"))=="moved","W真实.git与内含数据根跨受控tag兜底保持");check(c.result.tag_delete_error==ERROR_ACCESS_DENIED,"直接tag删除错误独立记录且兜底成功");
    }
    {
        Case c(fixture,"z-controls",false,true);put(c.upper(L".git/keep"),"git-channel");put(c.upper(L".fastgit"),"upper-pointer");put(c.upper(L".fastgit.wh"),"");put(c.repo/L"file","moved");const auto pid=identity(c.repo/L".fastgit");c.run();c.success();
        check(identity(c.repo/L".fastgit")==pid&&get(c.repo/L".fastgit")=="owned-pointer"&&get(c.upper(L".git/keep"))=="git-channel"&&get(c.upper(L".fastgit"))=="upper-pointer"&&present(c.upper(L".fastgit.wh")),"Z控制材料不当成果搬运或消费");
    }
    {
        Case c(fixture,"junction-body-only");put(c.base/L"outside/keep","outside");const auto oid=identity(c.base/L"outside/keep");junction(c.repo/L"link",c.base/L"outside");const auto lid=identity(c.repo/L"link");c.run();c.success();
        check(identity(c.cow(L"link"))==lid&&identity(c.base/L"outside/keep")==oid&&get(c.base/L"outside/keep")=="outside","真实junction仅移动本体且目标保持");
    }
    {
        Case c(fixture,"junction-tag-query-failure");put(c.base/L"outside/keep","outside");junction(c.repo/L"link",c.base/L"outside");const auto lid=identity(c.repo/L"link");c.fault(Stage::Entities,Op::QueryTag,c.repo/L"link");c.run();c.failed(Stage::Entities,Op::QueryTag,ERROR_ACCESS_DENIED,c.repo/L"link");check(identity(c.repo/L"link")==lid&&get(c.base/L"outside/keep")=="outside","未知tag拒绝且不随链接");
    }
    {
        Case c(fixture,"pointer-failure-after-collection");put(c.repo/L"file","moved");c.request.restore_pointer=[&]{++c.pointer_calls;return gitfs::CleanupHookResult{false,"pointer-owned-error"};};c.run();c.failed(Stage::Pointer,Op::External,0,c.repo,c.data,c.repo,gitfs::CleanupErrorDomain::Diagnostic);
        check(c.pointer_calls==1&&c.result.files_moved==1&&get(c.cow(L"file"))=="moved"&&c.error.find("pointer-owned-error")!=std::string::npos,"pointer独立失败保留前段成果与诊断");
    }
    check(cases==24,"完整命名场景数");std::cout<<"RESULT SL-4.20 "<<cases<<" cases / "<<checks<<"/"<<checks<<" PASS"<<std::endl;return 0;
 }catch(const std::exception &e){std::cout<<"STOP: "<<e.what()<<"; retained fixture, no retry or cleanup"<<std::endl;return 1;}
}
