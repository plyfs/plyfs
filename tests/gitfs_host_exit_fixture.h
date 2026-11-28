// SL-4.21仅用于自有helper夹具；文件独占创建，所有材料保留。
#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include "gitfs/host_exit.h"
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
namespace host_fixture {
namespace fs=std::filesystem;
struct Handle {
    HANDLE value=nullptr;
    explicit Handle(HANDLE h=nullptr):value(h==INVALID_HANDLE_VALUE?nullptr:h){}
    ~Handle(){if(value)CloseHandle(value);}
    Handle(const Handle &)=delete;Handle &operator=(const Handle &)=delete;
};
inline void need(bool b,const char *label){if(!b)throw std::runtime_error(label);}
inline void put(const fs::path &p,const std::string &b){
    fs::create_directories(p.parent_path());Handle h(CreateFileW(p.c_str(),GENERIC_WRITE,FILE_SHARE_READ,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
    need(h.value,"exclusive fixture file");DWORD n=0;need(WriteFile(h.value,b.data(),static_cast<DWORD>(b.size()),&n,nullptr)&&n==b.size(),"fixture bytes");
}
inline std::string get(const fs::path &p){
    Handle h(CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr));need(h.value,"read fixture");
    LARGE_INTEGER size{};need(GetFileSizeEx(h.value,&size)&&size.QuadPart<=1048577,"bounded fixture");std::string b(static_cast<size_t>(size.QuadPart),'\0');DWORD n=0;
    need(ReadFile(h.value,b.data(),static_cast<DWORD>(b.size()),&n,nullptr)&&n==b.size(),"read all fixture");return b;
}
inline bool present(const fs::path &p){return GetFileAttributesW(p.c_str())!=INVALID_FILE_ATTRIBUTES;}
inline std::string file_id(const fs::path &p){
    Handle h(CreateFileW(p.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,nullptr));
    BY_HANDLE_FILE_INFORMATION i{};need(h.value&&GetFileInformationByHandle(h.value,&i),"fixture file identity");
    return std::to_string(i.dwVolumeSerialNumber)+":"+std::to_string(i.nFileIndexHigh)+":"+std::to_string(i.nFileIndexLow);
}
inline std::wstring quote(const std::wstring &s){
    std::wstring b=L"\"";size_t slashes=0;
    for(wchar_t c:s){if(c==L'\\'){++slashes;continue;}if(c==L'"')b.append(slashes*2+1,L'\\');else b.append(slashes,L'\\');slashes=0;b+=c;}
    b.append(slashes*2,L'\\');return b+L'"';
}
inline std::wstring event_name(const std::wstring &prefix,const wchar_t *suffix){return L"Local\\fastgit-host-exit-"+prefix+L"-"+suffix;}
inline void replace_owned(const fs::path &p,const std::string &b,const fs::path &archive){need(MoveFileW(p.c_str(),archive.c_str()),"preserve prior fixture bytes");put(p,b);}
inline gitfs::HostExitRequirements requirements(){gitfs::HostExitRequirements r;r.stages[0]=gitfs::HostFact::CalledAndReturned;return r;}
} // namespace host_fixture
