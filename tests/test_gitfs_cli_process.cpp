// SL-4.16：现有GitCli / 位管理实际入口；仅新本地合成仓库，无挂载或恢复。
#include "gitfs/git_cli.h"
#include "gitfs/skip_worktree.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <map>
#include <optional>
#include <stdexcept>

namespace fs=std::filesystem;
using namespace gitfs;
namespace {
unsigned total=0, records=0;
fs::path fixture;
void check(bool ok,const char *label) {
    ++total; std::printf("%s: %s\n",ok?"PASS":"FAIL",label); std::fflush(stdout);
    if(!ok) throw std::runtime_error(label);
}
void write(const fs::path &p,const std::string &s) {
    std::ofstream f(p,std::ios::binary); f.write(s.data(),s.size()); if(!f)throw std::runtime_error("fixture write");
}
std::string read(const fs::path &p) { std::ifstream f(p,std::ios::binary); if(!f)throw std::runtime_error("fixture read"); return {std::istreambuf_iterator<char>(f),{}}; }
void log(const char *label,const GitRunResult &r) {
    const auto &p=r.process; const auto name=std::to_string(++records)+"-"+label;
    write(fixture/(name+".out"),p.out); write(fixture/(name+".err"),p.err);
    std::printf("RESULT %s legacy=%d started=%d exited=%d raw=%u valid=%d timeout=%d stdin=%d stdout=%d stderr=%d cleanup=%d job=%d tree=%d terminated=%d prepare=%u start=%u wait=%u internal=%u inputerr=%u outerr=%u errerr=%u cleanerr=%u joberr=%u inputbytes=%zu outbytes=%zu errbytes=%zu\n",
        name.c_str(),r.exit_code,p.started,p.exited,p.exit_code,p.exit_code_valid,p.timed_out,p.stdin_complete,p.stdout_complete,p.stderr_complete,p.cleanup_complete,
        p.job_assigned,p.tree_complete,p.tree_terminated,p.prepare_error,p.start_error,p.wait_error,p.internal_error,p.stdin_error,p.stdout_error,p.stderr_error,p.cleanup_error,p.job_error,p.stdin_written,p.out.size(),p.err.size());
    std::fflush(stdout);
}
std::optional<std::wstring> env(const std::wstring &key) {
    LPWCH block=GetEnvironmentStringsW(); if(!block)throw std::runtime_error("parent env");
    std::optional<std::wstring> value;
    for(auto p=block;*p;) { std::wstring v=p; p+=v.size()+1; const auto eq=v.find(L'=');
        if(eq!=std::wstring::npos && CompareStringOrdinal(v.c_str(),static_cast<int>(eq),key.c_str(),-1,TRUE)==CSTR_EQUAL)value=v.substr(eq+1); }
    FreeEnvironmentStringsW(block); return value;
}
struct Parent {
    std::map<std::wstring,std::optional<std::wstring>> original,expected;
    Parent() {
        const std::map<std::wstring,std::optional<std::wstring>> values={{L"FG_PROCESS_OVERRIDE",std::wstring(4096,L'x')},
            {L"FG_PROCESS_DELETE",L"parent delete"},{L"FG_PROCESS_EMPTY",L""},{L"FG_PROCESS_NEW",std::nullopt},
            {L"FG_PROCESS_KEEP",L"继承值"},{L"FASTGIT_HOOK_BYPASS",L"parent-controlled"}};
        for(const auto &[k,v]:values){
            original[k]=env(k);
            if(!SetEnvironmentVariableW(k.c_str(),v?v->c_str():nullptr) || env(k)!=v)
                throw std::runtime_error("controlled parent environment setup");
            expected[k]=v;
        }
    }
    ~Parent(){for(const auto &[k,v]:original)SetEnvironmentVariableW(k.c_str(),v?v->c_str():nullptr);}
    void unchanged(){bool ok=true;for(const auto &[k,v]:expected)ok=ok&&env(k)==v;check(ok,"父环境缺席 / 空值 / 长值 / BYPASS逐项未变");}
};
struct Frames {
    const std::string &s;size_t n=0;
    uint32_t u32(){if(s.size()-n<4)throw std::runtime_error("short frame");uint32_t v;std::memcpy(&v,s.data()+n,4);n+=4;return v;}
    std::wstring wide(){const auto len=u32();if(len>(s.size()-n)/2)throw std::runtime_error("short wide frame");std::wstring v(len,L'\0');std::memcpy(v.data(),s.data()+n,len*2);n+=len*2;return v;}
};
GitCliOptions options(const std::wstring &exe,const fs::path &cwd){GitCliOptions o;o.executable=exe;o.cwd=cwd.wstring();return o;}
// 所有异步场景在异常时先放行，再收齐future，最后释放事件。
struct Work {
    std::vector<HANDLE> handles,releases;std::future<GitRunResult> future;
    ~Work(){for(auto h:releases)SetEvent(h);if(future.valid()){try{const auto r=future.get();log("unwind",r);}catch(...){}}for(auto h:handles)CloseHandle(h);}
    HANDLE event(const std::wstring &name,bool release=false){auto h=CreateEventW(nullptr,TRUE,FALSE,name.c_str());if(!h)throw std::runtime_error("event");handles.push_back(h);if(release)releases.push_back(h);return h;}
    void own(HANDLE h){if(!h)throw std::runtime_error("process handle");handles.push_back(h);}
};
std::wstring prefix(const wchar_t *name){return L"Local\\FastGitCli-"+std::to_wstring(GetCurrentProcessId())+L"-"+name;}
uint64_t created(HANDLE h){FILETIME c{},e{},k{},u{};if(!GetProcessTimes(h,&c,&e,&k,&u))return 0;return(static_cast<uint64_t>(c.dwHighDateTime)<<32)|c.dwLowDateTime;}
void adapter(const std::wstring &helper,const std::wstring &cli_helper,const fs::path &cwd,Parent &parent) {
    std::printf("CASE adapter\n");
    auto o=options(helper,cwd);o.environment={{L"FG_PROCESS_OVERRIDE",L"子进程值"},{L"FG_PROCESS_DELETE",std::nullopt},{L"FG_PROCESS_EMPTY",L""},{L"FG_PROCESS_NEW",L"新增"}};
    GitCli cli(L"",o);
    const std::vector<std::wstring> args={L"",L"中文 空格",L"a\"b",L"tail \\",L"\\\"mixed"};
    std::vector<std::wstring> command={L"inspect"};command.insert(command.end(),args.begin(),args.end());
    const auto inspect=cli.run(command);log("inspect",inspect);check(inspect.success()&&inspect.exit_code==0,"现有GitCli执行显式helper并保留完整结果");
    Frames f{inspect.out};check(f.u32()==args.size(),"参数数量保留空项");for(const auto &a:args)check(f.wide()==a,"参数中文 / 空格 / 引号 / 尾反斜杠保真");
    check(fs::path(f.wide())==cwd,"显式cwd准确且不与-C混同");
    check(f.u32()==1&&f.wide()==L"子进程值"&&f.u32()==0,"typed覆盖与删除私有生效");
    check(f.u32()==1&&f.wide().empty()&&f.u32()==1&&f.wide()==L"新增","空值存在且新增不污染父环境");
    check(f.u32()==1&&f.wide()==L"继承值"&&f.n==inspect.out.size(),"未编辑环境继承且原始帧完整");parent.unchanged();
    const auto legacy=GitCli(L"",options(helper,cwd)).run_with_env({L"inspect"},{"FG_PROCESS_OVERRIDE=utf8-中文","FG_PROCESS_NEW="});log("legacy-env",legacy);
    Frames lf{legacy.out};check(legacy.success()&&lf.u32()==0&&fs::path(lf.wide())==cwd&&lf.u32()==1&&lf.wide()==L"utf8-中文","旧KEY=VALUE接口严格UTF8适配仍实际执行");parent.unchanged();
    for(const auto &bad:std::vector<std::vector<std::string>>{{"noequal"},{"=value"},{std::string("BAD=\xff",5)},{"X=1","x=2"},{std::string("X=a\0b",5)}}){auto r=cli.run_with_env({L"empty"},bad);log("invalid-env",r);check(!r.process.started&&r.process.prepare_error==ERROR_INVALID_PARAMETER&&r.exit_code==-1,"坏环境 / 等价重复键未启动且非成功");}
    std::string bytes("a\0b\r\n",6);const auto raw=cli.run({L"bytes"},&bytes);log("bytes",raw);
    uint64_t count=bytes.size(),hash=14695981039346656037ull;for(unsigned char c:bytes){hash^=c;hash*=1099511628211ull;}
    std::string suffix(reinterpret_cast<const char*>(&count),8);suffix.append(reinterpret_cast<const char*>(&hash),8);
    auto pattern=[](size_t count,unsigned salt){std::string s(count,'\0');for(size_t i=0;i<count;++i)s[i]=static_cast<char>((i*37+salt)%256);s[0]='\0';s[1]=static_cast<char>(0xff);s[2]='\r';s[3]='\n';return s;};
    check(raw.success()&&raw.process.stdin_written==bytes.size()&&raw.out==pattern(196613,7)+suffix&&raw.err==pattern(214127,19)&&raw.process.out==raw.out&&raw.process.err==raw.err,"NUL / 非UTF8 / CRLF输入与双输出完整原字节及消费摘要保留");
    const auto eof=cli.run({L"bytes"});log("eof",eof);check(eof.success()&&eof.out.size()>=16,"缺席输入的helper正常返回完整字节");uint64_t zero=1;std::memcpy(&zero,eof.out.data()+eof.out.size()-16,8);check(zero==0,"缺席stdin显式EOF不继承终端");
    auto captured=options(helper,cwd);captured.cwd.clear();const auto capture=GitCli(L"",captured).run({L"inspect"});log("captured-cwd",capture);Frames cf{capture.out};check(capture.success()&&cf.u32()==0&&fs::path(cf.wide())==fs::current_path(),"默认cwd在请求构造时捕获，空repo不隐式改目录");
    const auto nonzero=cli.run({L"exit"});log("nonzero",nonzero);check(nonzero.complete()&&!nonzero.success()&&nonzero.exit_code==23&&nonzero.process.exit_code==23&&nonzero.out==std::string("e\0\xff\r\n",5),"真实非零退出和原始字节独立于传输失败");
    auto limit=o;limit.output_limit=64;const auto limited=GitCli(L"",limit).run({L"bytes"});log("limit",limited);check(!limited.complete()&&limited.exit_code==-1&&limited.process.stdout_error==ERROR_BUFFER_OVERFLOW&&limited.process.tree_complete,"输出超限不能映射为成功且Job收齐");
    auto missing=o;missing.executable=(cwd/L"missing.exe").wstring();const auto absent=GitCli(L"",missing).run({L"empty"});log("missing",absent);check(!absent.process.started&&absent.process.start_error==ERROR_FILE_NOT_FOUND&&absent.exit_code==-1,"启动失败保留系统错误");
    std::string large(4*1024*1024,'z');const auto incomplete=cli.run({L"close-input"},&large);log("input-incomplete",incomplete);check(incomplete.process.exit_code_valid&&incomplete.process.exit_code==0&&!incomplete.complete()&&incomplete.exit_code==-1&&incomplete.process.stdin_error,"直接exit0但输入不完整仍禁止旧成功码");parent.unchanged();
    Work a,b;const auto an=prefix(L"env-a"),bn=prefix(L"env-b");auto ar=a.event(an),br=b.event(bn);auto ax=a.event(an+L"-release",true),bx=b.event(bn+L"-release",true);
    auto ao=options(cli_helper,cwd),bo=ao;ao.environment={{L"FG_PROCESS_OVERRIDE",L"并发A"}};bo.environment={{L"FG_PROCESS_OVERRIDE",L"并发B"}};
    a.future=std::async(std::launch::async,[=]{return GitCli(L"",ao).run({L"env-gate",an,an+L"-release"});});
    b.future=std::async(std::launch::async,[=]{return GitCli(L"",bo).run({L"env-gate",bn,bn+L"-release"});});
    check(WaitForSingleObject(ar,5000)==WAIT_OBJECT_0&&WaitForSingleObject(br,5000)==WAIT_OBJECT_0,"两个私有环境调用同时到达实际子进程门闩");parent.unchanged();SetEvent(ax);SetEvent(bx);
    const auto av=a.future.get(),bv=b.future.get();log("concurrent-a",av);log("concurrent-b",bv);
    const std::wstring as=L"并发A",bs=L"并发B";check(av.success()&&bv.success()&&av.out==std::string(reinterpret_cast<const char*>(as.data()),as.size()*2)&&bv.out==std::string(reinterpret_cast<const char*>(bs.data()),bs.size()*2),"并发子环境互不串扰");parent.unchanged();
}
void tree(const std::wstring &helper,const fs::path &cwd,bool timeout,Parent &parent){
    std::printf("CASE %s\n",timeout?"job-timeout":"job-normal");Work w;const auto n=prefix(timeout?L"timeout":L"normal");
    const auto leaf=n+L"-leaf",release=n+L"-release",ready=n+L"-ready";w.event(leaf);auto x=w.event(release,true);auto r=w.event(ready);
    const auto file=fixture/(timeout?"timeout.pids":"normal.pids");auto o=options(helper,cwd);
    w.future=std::async(std::launch::async,[=]{return GitCli(L"",o).run({timeout?L"tree-timeout":L"tree-normal",leaf,release,ready,file.wstring()},nullptr,timeout?4000:15000);});
    check(WaitForSingleObject(r,5000)==WAIT_OBJECT_0,"实际后代就绪握手");const auto saved=read(file);uint32_t pids[2]{};check(saved.size()==sizeof(pids),"实际父子PID原件完整");std::memcpy(pids,saved.data(),sizeof(pids));
    auto child=OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pids[1]);w.own(child);check(WaitForSingleObject(child,0)==WAIT_TIMEOUT&&created(child),"持有后代真实句柄和创建时间");
    auto direct=OpenProcess(SYNCHRONIZE,FALSE,pids[0]);const auto open_error=direct?0:GetLastError();if(direct)w.own(direct);
    if(!timeout){check((direct?WaitForSingleObject(direct,5000)==WAIT_OBJECT_0:open_error==ERROR_INVALID_PARAMETER)&&w.future.wait_for(std::chrono::milliseconds(0))==std::future_status::timeout,"主进程退出 / 管道关闭后GitCli仍等待Job后代");SetEvent(x);}
    const auto result=w.future.get();log(timeout?"job-timeout":"job-normal",result);
    check(result.process.job_assigned&&result.process.tree_complete&&result.process.cleanup_complete&&!result.process.job_error&&WaitForSingleObject(child,0)==WAIT_OBJECT_0,"普通Job后代和IO全部收束后返回");
    check(timeout?result.timed_out&&result.process.tree_terminated&&result.exit_code==-1:result.success()&&!result.process.tree_terminated,"正常放行 / 超时独立事实准确");parent.unchanged();
}
std::vector<ProcessEnvironmentEdit> isolated(const fs::path &empty){
    std::vector<ProcessEnvironmentEdit> edits;LPWCH block=GetEnvironmentStringsW();if(!block)throw std::runtime_error("Git env");
    for(auto p=block;*p;){std::wstring s=p;p+=s.size()+1;const auto eq=s.find(L'=');if(eq!=std::wstring::npos&&eq>=4&&CompareStringOrdinal(s.c_str(),4,L"GIT_",4,TRUE)==CSTR_EQUAL)edits.push_back({s.substr(0,eq),std::nullopt});}FreeEnvironmentStringsW(block);
    auto set=[&](const std::wstring &k,const std::wstring &v){for(auto &e:edits)if(CompareStringOrdinal(e.key.c_str(),-1,k.c_str(),-1,TRUE)==CSTR_EQUAL){e.value=v;return;}edits.push_back({k,v});};
    set(L"GIT_CONFIG_NOSYSTEM",L"1");set(L"GIT_CONFIG_GLOBAL",empty.wstring());set(L"GIT_CONFIG_SYSTEM",empty.wstring());set(L"GIT_TERMINAL_PROMPT",L"0");set(L"GIT_NO_LAZY_FETCH",L"1");return edits;
}
void actual_git(const std::wstring &git,const std::wstring &helper,const std::wstring &cli_helper,const fs::path &cwd,Parent &parent,bool filter_only){
    std::string err;
    if(!filter_only){
    std::printf("CASE skip-private-policy\n");auto fake=options(cli_helper,cwd);const auto fakefile=fixture/"skip-calls.txt";fake.environment={{L"FG_CLI_SKIP_RECORD",fakefile.wstring()}};
    SkipWorktreeManager f(cwd.wstring(),fake);check(f.set_all(&err)==0&&f.clear_all(&err)==0&&f.set_paths({"alpha.txt"},false,&err)==0&&f.count_skip(&err)==1,"四种旧位管理入口及ls-files便捷调用均带私有bypass");
    check(read(fakefile)=="ls-files|1\nupdate-index|1\nls-files|1\nupdate-index|1\nupdate-index|1\nls-files|1\n","受控调用清单完整且未增加普通实例默认放行");parent.unchanged();
    }
    std::printf("CASE actual-local-git\n");const auto repo=fixture/"repo",control=fixture/"control";check(fs::create_directory(repo)&&fs::create_directory(control)&&fs::create_directory(control/"template"),"只创建新夹具内的普通本地仓库和空模板");write(control/"empty-config","");
    auto o=options(git,cwd);o.environment=isolated(control/"empty-config");GitCli cli(repo.wstring(),o);
    auto run=[&](const char *label,const std::vector<std::wstring> &args,const std::string *input=nullptr){auto r=cli.run(args,input);log(label,r);check(r.success(),"实际本地Git命令完整成功");return r;};
    run("init",{L"init",L"--template="+(control/"template").wstring(),L"--initial-branch=main",L"."});
    const std::map<std::string,std::string> files={{"alpha.txt",std::string("alpha\0data\r\n",12)},{"plain.txt","plain\n"},{".gitattributes","filter.txt filter=fgcli\n"},{"filter.txt","source content\n"}};
    for(const auto &[name,bytes]:files)write(repo/name,bytes);
    run("add",{L"-c",L"core.autocrlf=false",L"add",L"--",L"alpha.txt",L"plain.txt",L".gitattributes"});
    run("commit",{L"-c",L"user.name=FastGit Fixture",L"-c",L"user.email=fixture@invalid",L"commit",L"-m",L"SL-4.16 local seed"});
    const auto head=read(repo/".git/HEAD"),ref=read(repo/".git/refs/heads/main");const auto stage=run("stage-before",{L"ls-files",L"--stage",L"-z"}).out;
    if(!filter_only){
    SkipWorktreeManager skip(repo.wstring(),o);check(skip.set_all(&err)==0&&skip.count_skip(&err)==3,"真实位管理set_all及count_skip准确");
    check(skip.set_paths({"alpha.txt"},false,&err)==0&&skip.count_skip(&err)==2,"真实窄路径清位准确");check(skip.clear_all(&err)==0&&skip.count_skip(&err)==0,"真实clear_all恢复原始skip状态");
    check(run("stage-after",{L"ls-files",L"--stage",L"-z"}).out==stage&&read(repo/".git/HEAD")==head&&read(repo/".git/refs/heads/main")==ref,"位操作未改完整stage / HEAD文件及实际ref");
    for(const auto &[name,bytes]:files)check(read(repo/name)==bytes,"本地夹具工作文件完整字节保持");parent.unchanged();
    check(!fs::exists(repo/".git/index.lock"),"真实index锁已收束");
    // 保留额外-C和显式git-dir路径语义；cwd始终是外层Unicode测试目录。
    check(run("nested-C",{L"-C",L"..",L"-C",L"repo",L"rev-parse",L"--show-toplevel"}).out==run("top",{L"rev-parse",L"--show-toplevel"}).out,"额外-C保持顺序解析");
    GitCli unbound(L"",o);const auto explicit_dir=unbound.run({L"--git-dir="+(repo/".git").wstring(),L"rev-parse",L"--verify",L"HEAD"});log("explicit-git-dir",explicit_dir);check(explicit_dir.success(),"空repo与显式git-dir实际调用保持");
    }
    std::printf("CASE actual-git-filter-job\n");Work w;const auto n=prefix(L"filter"),ready=n+L"-ready",release=n+L"-release",leaf=n+L"-leaf",leafrelease=n+L"-leaf-release";
    auto r=w.event(ready),x=w.event(release,true);w.event(leaf);auto lx=w.event(leafrelease,true);const auto record=fixture/"filter-facts.bin";
    auto filter=o;filter.environment.insert(filter.environment.end(),{{L"FG_CLI_FILTER_READY",ready},{L"FG_CLI_FILTER_RELEASE",release},{L"FG_CLI_LEAF_READY",leaf},{L"FG_CLI_LEAF_RELEASE",leafrelease},{L"FG_CLI_FILTER_RECORD",record.wstring()},{L"FG_CLI_LEAF_EXE",helper},{L"FG_CLI_GIT",git},{L"FASTGIT_HOOK_BYPASS",L"1"}});
    std::wstring slash=cli_helper;for(auto &c:slash)if(c==L'\\')c=L'/';const auto filter_command=L"'"+slash+L"' filter";
    // 只有固定本地helper的shell配置；测试路径不含单引号。
    check(slash.find(L'\'')==std::wstring::npos,"受控filter绝对路径可按固定shell引号表示");
    w.future=std::async(std::launch::async,[=]{return GitCli(repo.wstring(),filter).run({L"-c",L"filter.fgcli.clean="+filter_command,L"-c",L"filter.fgcli.required=true",L"hash-object",L"--path=filter.txt",L"filter.txt"},nullptr,15000);});
    check(WaitForSingleObject(r,5000)==WAIT_OBJECT_0,"真实Git clean filter及后代到达握手，未假设pre-command支持");
    const auto facts=read(record);uint64_t ids[6]{};check(facts.size()==sizeof(ids)+2,"filter记录PID / 创建时间与私有bypass完整");std::memcpy(ids,facts.data(),sizeof(ids));
    auto git_process=OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,static_cast<DWORD>(ids[2]));auto leaf_process=OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,static_cast<DWORD>(ids[1]));w.own(git_process);w.own(leaf_process);
    check(created(git_process)==ids[5]&&created(leaf_process)==ids[4]&&WaitForSingleObject(leaf_process,0)==WAIT_TIMEOUT&&facts.substr(sizeof(ids))==std::string("1\0",2),"持有匹配创建时间的真实Git / 后代句柄且filter子环境正确");
    SetEvent(x);check(WaitForSingleObject(git_process,5000)==WAIT_OBJECT_0&&w.future.wait_for(std::chrono::milliseconds(0))==std::future_status::timeout,"实际Git已退出但filter后代仍活时适配调用不提前返回");SetEvent(lx);
    const auto filtered=w.future.get();log("actual-filter",filtered);check(filtered.success()&&filtered.process.pid==ids[2]&&filtered.process.tree_complete&&WaitForSingleObject(leaf_process,0)==WAIT_OBJECT_0,"实际Git / filter链和普通后代完整收束");
    const std::string expected("filtered\0payload\r\n",18);const auto expected_oid=run("expected-filter-oid",{L"hash-object",L"--stdin"},&expected).out;check(filtered.out==expected_oid,"实际filter输出OID等于已知原始字节内容OID");
    check(read(repo/".git/HEAD")==head&&read(repo/".git/refs/heads/main")==ref&&run("final-stage",{L"ls-files",L"--stage",L"-z"}).out==stage&&!fs::exists(repo/".git/index.lock"),"filter未改变HEAD / stage且无遗留index锁");for(const auto &[name,bytes]:files)check(read(repo/name)==bytes,"filter后工作文件原字节未变");parent.unchanged();
}
} // namespace
// 本专项不调用masked/tombstone；链接替身若触达即失败，绝不伪造挂载覆盖。
namespace gitfs { bool is_projfs_tombstone(const std::wstring &){throw std::runtime_error("unexpected tombstone path in CLI-only test");} }
int wmain(int argc,wchar_t **argv){
    try{const bool filter_only=argc==6&&std::wstring(argv[5])==L"filter-only";
        if(argc!=5&&!filter_only)throw std::runtime_error("git/helper/filter-helper/fresh-root [filter-only] arguments required");fixture=fs::path(argv[4]);
        check(fixture==fs::current_path()/(filter_only?"fixture-filter":"fixture")&&!fs::exists(fixture)&&fs::create_directory(fixture),"冻结的唯一夹具根首次创建");const auto cwd=fixture/L"运行 空格";check(fs::create_directory(cwd),"创建夹具内Unicode cwd");Parent parent;
        if(!filter_only){adapter(argv[2],argv[3],cwd,parent);tree(argv[2],cwd,false,parent);tree(argv[2],cwd,true,parent);}
        actual_git(argv[1],argv[2],argv[3],cwd,parent,filter_only);
        std::printf("SL-4.16 GitCli: %u/%u PASS; process_records=%u\n",total,total,records);return 0;
    }catch(const std::exception &e){std::printf("STOP: %s; later cases unrun; fixture retained\n",e.what());return 1;}
}
