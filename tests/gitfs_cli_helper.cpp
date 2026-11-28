// SL-4.16：受控子环境 / 位管理替身 / 实际Git clean filter；不运行用户命令。
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <tlhelp32.h>
#include <cstdint>
#include <string>

namespace {
std::wstring env(const wchar_t *key) {
    const auto n = GetEnvironmentVariableW(key, nullptr, 0);
    if (!n) return {};
    std::wstring v(n, L'\0'); const auto size = GetEnvironmentVariableW(key, v.data(), n);
    if (size >= n) return {};
    v.resize(size);
    return v;
}
bool write(HANDLE h, const void *p, size_t n) {
    DWORD done = 0; return WriteFile(h, p, static_cast<DWORD>(n), &done, nullptr) && done == n;
}
uint64_t created(HANDLE h) {
    FILETIME c{},e{},k{},u{};
    return GetProcessTimes(h,&c,&e,&k,&u) ? (static_cast<uint64_t>(c.dwHighDateTime)<<32)|c.dwLowDateTime : 0;
}
uint32_t git_ancestor() {
    HANDLE expected_file = CreateFileW(env(L"FG_CLI_GIT").c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    BY_HANDLE_FILE_INFORMATION expected{};
    const bool known = expected_file != INVALID_HANDLE_VALUE && GetFileInformationByHandle(expected_file, &expected);
    if (expected_file != INVALID_HANDLE_VALUE) CloseHandle(expected_file);
    if (!known) return 0;
    HANDLE trace = CreateFileW((env(L"FG_CLI_FILTER_RECORD") + L".ancestors").c_str(), GENERIC_WRITE,
        FILE_SHARE_READ, nullptr, CREATE_NEW, 0, nullptr);
    const auto identity = [](const BY_HANDLE_FILE_INFORMATION &v) {
        return std::to_wstring(v.dwVolumeSerialNumber) + L":" + std::to_wstring(v.nFileIndexHigh) + L":" + std::to_wstring(v.nFileIndexLow);
    };
    const auto requested = L"requested|" + env(L"FG_CLI_GIT") + L"|" + identity(expected) + L"\n";
    if (trace != INVALID_HANDLE_VALUE) write(trace,requested.data(),requested.size()*sizeof(wchar_t));
    DWORD pid = GetCurrentProcessId();
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) { if (trace != INVALID_HANDLE_VALUE) CloseHandle(trace); return 0; }
    uint32_t found = 0;
    for (unsigned hop=0; hop!=8; ++hop) {
        PROCESSENTRY32W entry{}; entry.dwSize=sizeof(entry); DWORD parent=0;
        if (Process32FirstW(snapshot,&entry)) do { if (entry.th32ProcessID==pid) { parent=entry.th32ParentProcessID; break; } } while(Process32NextW(snapshot,&entry));
        if (!parent) break;
        HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,parent);
        wchar_t path[32768]; DWORD length=32768;
        bool match = false;
        if (process && QueryFullProcessImageNameW(process,0,path,&length)) {
            HANDLE file = CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr, OPEN_EXISTING, 0, nullptr);
            BY_HANDLE_FILE_INFORMATION info{};
            match = file != INVALID_HANDLE_VALUE && GetFileInformationByHandle(file, &info) &&
                info.dwVolumeSerialNumber == expected.dwVolumeSerialNumber &&
                info.nFileIndexHigh == expected.nFileIndexHigh && info.nFileIndexLow == expected.nFileIndexLow;
            if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
            const auto line = std::to_wstring(parent) + L"|" + std::to_wstring(created(process)) + L"|" +
                std::wstring(path,length) + L"|" + identity(info) + (match?L"|match\n":L"|other\n");
            if (trace != INVALID_HANDLE_VALUE) write(trace,line.data(),line.size()*sizeof(wchar_t));
        }
        if (process) CloseHandle(process);
        if (match) { found = parent; break; }
        pid=parent;
    }
    CloseHandle(snapshot);
    if (trace != INVALID_HANDLE_VALUE) CloseHandle(trace);
    return found;
}
int filter() {
    char input[1024]; DWORD size=0;
    while (ReadFile(GetStdHandle(STD_INPUT_HANDLE),input,sizeof(input),&size,nullptr) && size) {}
    const auto ready_name=env(L"FG_CLI_FILTER_READY"), release_name=env(L"FG_CLI_FILTER_RELEASE");
    const auto leaf_name=env(L"FG_CLI_LEAF_READY"), leaf_release=env(L"FG_CLI_LEAF_RELEASE");
    HANDLE ready=OpenEventW(EVENT_MODIFY_STATE,FALSE,ready_name.c_str());
    HANDLE release=OpenEventW(SYNCHRONIZE,FALSE,release_name.c_str());
    HANDLE leaf_ready=OpenEventW(SYNCHRONIZE,FALSE,leaf_name.c_str());
    const auto exe=env(L"FG_CLI_LEAF_EXE");
    auto cmd=L"\""+exe+L"\" tree-leaf \""+leaf_name+L"\" \""+leaf_release+L"\"";
    STARTUPINFOW si{}; si.cb=sizeof(si); PROCESS_INFORMATION child{};
    if (!ready || !release || !leaf_ready || !CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,nullptr,&si,&child)) return 71;
    CloseHandle(child.hThread);
    if (WaitForSingleObject(leaf_ready,5000)!=WAIT_OBJECT_0) return 72;
    const auto git_pid=git_ancestor(); HANDLE git=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,git_pid);
    const uint64_t facts[]={GetCurrentProcessId(),child.dwProcessId,git_pid,created(GetCurrentProcess()),created(child.hProcess),git?created(git):0};
    HANDLE file=CreateFileW(env(L"FG_CLI_FILTER_RECORD").c_str(),GENERIC_WRITE,FILE_SHARE_READ,nullptr,CREATE_NEW,0,nullptr);
    const auto bypass=env(L"FASTGIT_HOOK_BYPASS");
    const bool saved=file!=INVALID_HANDLE_VALUE && write(file,facts,sizeof(facts)) && write(file,bypass.data(),bypass.size()*sizeof(wchar_t));
    if (file!=INVALID_HANDLE_VALUE) CloseHandle(file);
    if (git) CloseHandle(git);
    CloseHandle(child.hProcess); CloseHandle(leaf_ready);
    if (!saved || !git_pid || !SetEvent(ready) || WaitForSingleObject(release,10000)!=WAIT_OBJECT_0) return 73;
    const char output[]={'f','i','l','t','e','r','e','d','\0','p','a','y','l','o','a','d','\r','\n'};
    const bool ok=write(GetStdHandle(STD_OUTPUT_HANDLE),output,sizeof(output));
    CloseHandle(ready); CloseHandle(release); return ok?0:74;
}
} // namespace
int wmain(int argc,wchar_t **argv) {
    if (argc>=2 && std::wstring(argv[1])==L"filter") return filter();
    if (argc==4 && std::wstring(argv[1])==L"env-gate") {
        HANDLE ready=OpenEventW(EVENT_MODIFY_STATE,FALSE,argv[2]);
        HANDLE release=OpenEventW(SYNCHRONIZE,FALSE,argv[3]);
        if (!ready || !release || !SetEvent(ready) || WaitForSingleObject(release,10000)!=WAIT_OBJECT_0) return 75;
        const auto v=env(L"FG_PROCESS_OVERRIDE");
        const bool ok=write(GetStdHandle(STD_OUTPUT_HANDLE),v.data(),v.size()*sizeof(wchar_t));
        CloseHandle(ready); CloseHandle(release); return ok?0:76;
    }
    // 位管理替身只验证真实SkipWorktreeManager发出的命令与子环境。
    if (argc>=4 && std::wstring(argv[1])==L"-C") {
        const auto bypass=env(L"FASTGIT_HOOK_BYPASS"); if(bypass!=L"1") return 77;
        HANDLE file=CreateFileW(env(L"FG_CLI_SKIP_RECORD").c_str(),FILE_APPEND_DATA,FILE_SHARE_READ,nullptr,OPEN_ALWAYS,0,nullptr);
        const std::wstring cmd=argv[3]; const auto bytes=cmd==L"ls-files"?"ls-files|1\n":"update-index|1\n";
        const bool saved=file!=INVALID_HANDLE_VALUE && write(file,bytes,cmd==L"ls-files"?11:15);
        if(file!=INVALID_HANDLE_VALUE) CloseHandle(file);
        if(!saved)return 78;
        if(cmd==L"ls-files") {
            const std::string text=argc>4 && std::wstring(argv[4])==L"-v"?"S alpha.txt\n":"100644 1111111111111111111111111111111111111111 0\talpha.txt\n";
            return write(GetStdHandle(STD_OUTPUT_HANDLE),text.data(),text.size())?0:79;
        }
        if(cmd==L"update-index") { char b[256]; DWORD n=0; while(ReadFile(GetStdHandle(STD_INPUT_HANDLE),b,sizeof(b),&n,nullptr)&&n){} return 0; }
    }
    return 80;
}
