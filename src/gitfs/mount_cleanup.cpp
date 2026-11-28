// SL-4.20：完整传播成果收集的首错，先确认成果/登记再消费源。
#include "mount_cleanup.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>
#include <atomic>
#include <filesystem>
#include <map>
#include <utility>

namespace gitfs {
namespace {
namespace fs = std::filesystem;
using Stage = CleanupStage; using Op = CleanupOperation; using State = CleanupState;
constexpr ULONG projfs_tag = 0x9000001C, tombstone_tag = 0xA0000022;
std::atomic<uint64_t> serial{0};
struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    ~Handle() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    bool close(DWORD &error) {
        const auto h = std::exchange(value, INVALID_HANDLE_VALUE);
        if (h == INVALID_HANDLE_VALUE || CloseHandle(h)) return true;
        error = GetLastError(); return false;
    }
};
struct Search { HANDLE value; ~Search() { if (value != INVALID_HANDLE_VALUE) FindClose(value); } };
struct Info { bool exists = false; BY_HANDLE_FILE_INFORMATION file{}; fs::path physical; };
bool same(const fs::path &a, const fs::path &b) { return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_EQUAL; }
bool inside(const fs::path &a, const fs::path &b) {
    const auto x=a.native(), y=b.native();
    return same(a,b) || (x.size()>y.size() && CompareStringOrdinal(x.data(),static_cast<int>(y.size()),y.c_str(),-1,TRUE)==CSTR_EQUAL && (y.back()==L'\\' || x[y.size()]==L'\\'));
}
bool missing(DWORD e) { return e==ERROR_FILE_NOT_FOUND || e==ERROR_PATH_NOT_FOUND; }
std::string utf8(const std::wstring &s) {
    const auto n=WideCharToMultiByte(CP_UTF8,0,s.data(),static_cast<int>(s.size()),nullptr,0,nullptr,nullptr);
    std::string r(n,'\0'); if(n) WideCharToMultiByte(CP_UTF8,0,s.data(),static_cast<int>(s.size()),r.data(),n,nullptr,nullptr); return r;
}
#ifdef FASTGIT_MOUNT_CLEANUP_TESTING
struct Fault { Stage stage=Stage::Validate; Op op=Op::None; fs::path path; DWORD error=0; uint64_t moved=0, read=0; } fault;
std::vector<std::pair<fs::path,ULONG>> tags;
#endif
struct Cleanup {
    const MountCleanupRequest &request;
    explicit Cleanup(const MountCleanupRequest &r) : request(r) {}
    MountCleanupResult result;
    Stage stage=Stage::Validate;
    fs::path repo,data,cow,deleted,data_physical,repo_physical;
    std::string detail;
    std::map<std::wstring,Info> verified_dirs_;
    bool fail(Op op, DWORD e, const fs::path &src, const fs::path &dst={}, const fs::path &actual={}, CleanupErrorDomain domain=CleanupErrorDomain::Win32) {
        if(result.error_domain!=CleanupErrorDomain::None) return false;
        result.stage=stage; result.operation=op; result.error=e; result.error_domain=domain;
        result.source=src.native(); result.target=dst.native(); result.failure_path=(actual.empty()?src:actual).native();
        result.stages[static_cast<size_t>(stage)]=State::Failed; return false;
    }
    DWORD injected(Op op,const fs::path &p) const {
#ifdef FASTGIT_MOUNT_CLEANUP_TESTING
        if(fault.error && fault.stage==stage && fault.op==op && same(p,fault.path) &&
           result.files_moved>=fault.moved && result.bytes_read>=fault.read) return fault.error;
#else
        (void)op; (void)p;
#endif
        return 0;
    }
    bool tag(const fs::path &p, ULONG &value) {
        if(auto e=injected(Op::QueryTag,p)) return fail(Op::QueryTag,e,p);
#ifdef FASTGIT_MOUNT_CLEANUP_TESTING
        for(const auto &v:tags) if(same(p,v.first)) { value=v.second; return true; }
#endif
        Handle h{CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(h.value==INVALID_HANDLE_VALUE) return fail(Op::QueryTag,GetLastError(),p);
        BYTE bytes[MAXIMUM_REPARSE_DATA_BUFFER_SIZE]{}; DWORD used=0;
        if(!DeviceIoControl(h.value,FSCTL_GET_REPARSE_POINT,nullptr,0,bytes,sizeof(bytes),&used,nullptr)) {
            const auto e=GetLastError();
            if(e==ERROR_NOT_A_REPARSE_POINT) { value=0; return true; }
            return fail(Op::QueryTag,e,p);
        }
        if(used<8) return fail(Op::QueryTag,ERROR_INVALID_DATA,p);
        value=*reinterpret_cast<ULONG *>(bytes); return true;
    }
    bool inspect(const fs::path &p, bool optional, bool reparse_leaf, Info &out) {
        fs::path part=p.root_path(); bool absent=false;
        auto query=[&](const fs::path &v,bool leaf) {
            if(!leaf && !injected(Op::Inspect,v)) {
                auto vit=verified_dirs_.find(v.native());
                if(vit!=verified_dirs_.end()) {
                    out=vit->second;
                    return true;
                }
            }
            if(auto e=injected(Op::Inspect,v)) return fail(Op::Inspect,e,v);
            Handle h{CreateFileW(v.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
            if(h.value==INVALID_HANDLE_VALUE) {
                const auto e=GetLastError();
                if(optional && missing(e) && !out.physical.empty()) { out.exists=false; out.physical/=v.filename(); absent=true; return true; }
                return fail(Op::Inspect,e,v);
            }
            BY_HANDLE_FILE_INFORMATION info{};
            if(!GetFileInformationByHandle(h.value,&info)) return fail(Op::Inspect,GetLastError(),v);
            if(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT) {
                if(!(leaf && reparse_leaf)) {
                    ULONG t=0; if(!inside(v,repo) || !tag(v,t)) return result.error_domain!=CleanupErrorDomain::None?false:fail(Op::Inspect,ERROR_NOT_SUPPORTED,v);
                    if(t!=projfs_tag && t!=tombstone_tag) return fail(Op::Inspect,ERROR_NOT_SUPPORTED,v);
                }
            }
            if(!leaf && !(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)) return fail(Op::Inspect,ERROR_DIRECTORY,v);
            const auto n=GetFinalPathNameByHandleW(h.value,nullptr,0,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
            if(!n) return fail(Op::Inspect,GetLastError(),v);
            std::wstring canonical(n,L'\0');
            const auto used=GetFinalPathNameByHandleW(h.value,canonical.data(),n,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
            if(!used || used>=n) return fail(Op::Inspect,used?ERROR_INSUFFICIENT_BUFFER:GetLastError(),v);
            canonical.resize(used); out={true,info,fs::path(canonical)};
            if(!(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT) && (info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)) {
                verified_dirs_.emplace(v.native(),out);
            }
            return true;
        };
        if(!query(part,same(part,p))) return false;
        for(const auto &name:p.relative_path()) {
            const auto s=name.native();
            if(s.empty() || s==L"." || s==L".." || s.back()==L'.' || s.back()==L' ' || s.find(L':')!=std::wstring::npos)
                return fail(Op::Inspect,ERROR_INVALID_NAME,p);
            part/=name;
            if(absent) { out.physical/=name; continue; }
            if(!query(part,same(part,p))) return false;
        }
        return true;
    }
    bool directory(const fs::path &p,bool optional,Info &info) {
        if(!inspect(p,optional,false,info)) return false;
        if(info.exists && !(info.file.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)) return fail(Op::Inspect,ERROR_DIRECTORY,p);
        return true;
    }
    bool mkdir(const fs::path &p) {
        Info i; if(!directory(p,true,i)) return false; if(i.exists) return true;
        if(!mkdir(p.parent_path())) return false;
        auto e=injected(Op::MakeDirectory,p); if(!e && !CreateDirectoryW(p.c_str(),nullptr)) e=GetLastError();
        if(e) return fail(Op::MakeDirectory,e,p);
        ++result.directories_created; return true;
    }
    fs::path scratch(const wchar_t *folder) {
        return data/L"meta"/folder/(std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(++serial));
    }
    bool guard_target(const fs::path &p,const fs::path &base,Info &i) {
        if(!inspect(p,true,true,i)) return false;
        Info b; if(!directory(base,true,b)) return false;
        if(!inside(i.physical,b.physical) || !inside(b.physical,data_physical)) return fail(Op::Inspect,ERROR_INVALID_PARAMETER,p);
        return true;
    }
    bool transfer(const fs::path &src,const fs::path &dst,Op op=Op::Transfer) {
        if(!mkdir(dst.parent_path())) return false;
        Info a,b; if(!inspect(src,false,true,a) || !guard_target(dst,cow,b)) return false;
        if(b.exists && a.file.dwVolumeSerialNumber==b.file.dwVolumeSerialNumber && a.file.nFileIndexHigh==b.file.nFileIndexHigh && a.file.nFileIndexLow==b.file.nFileIndexLow)
            return fail(op,ERROR_INVALID_PARAMETER,src,dst);
        if(b.exists && (b.file.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)) return fail(op,ERROR_DIRECTORY,src,dst);
        fs::path backup;
        if(b.exists) {
            backup=scratch(L"cleanup-preserved"); if(!mkdir(backup.parent_path())) return false;
            auto e=injected(Op::PreserveTarget,dst); if(!e && !MoveFileW(dst.c_str(),backup.c_str())) e=GetLastError();
            if(e) return fail(Op::PreserveTarget,e,src,dst,dst);
            result.preserved_targets.push_back(backup.native());
        }
        auto e=injected(op,dst);
        if(!e) {
            const bool link=(a.file.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)!=0;
            if(!(link?MoveFileW(src.c_str(),dst.c_str()):MoveFileExW(src.c_str(),dst.c_str(),MOVEFILE_COPY_ALLOWED))) e=GetLastError();
        }
        if(e) {
            // 仅在目标确证缺席时恢复旧目标；不覆盖可能已生成的新材料。
            if(!backup.empty()) {
                const auto attr=GetFileAttributesW(dst.c_str()); const auto probe=attr==INVALID_FILE_ATTRIBUTES?GetLastError():ERROR_SUCCESS;
                if(attr==INVALID_FILE_ATTRIBUTES && missing(probe)) {
                    auto recovery=injected(Op::RestoreTarget,dst);
                    if(!recovery && !MoveFileW(backup.c_str(),dst.c_str())) recovery=GetLastError();
                    result.recovery_error=recovery;
                    if(!recovery) result.preserved_targets.pop_back();
                } else { result.retained_paths.push_back(dst.native()); }
            }
            return fail(op,e,src,dst,dst);
        }
        return true;
    }
    bool consume(const fs::path &p,bool dir=false) {
        auto e=injected(dir?Op::EraseDirectory:Op::ConsumeSource,p);
        if(!e && !(dir?RemoveDirectoryW(p.c_str()):DeleteFileW(p.c_str()))) e=GetLastError();
        if(e) return fail(dir?Op::EraseDirectory:Op::ConsumeSource,e,p);
        if(dir) ++result.directories_removed; else ++result.sources_consumed; return true;
    }
    bool record(const fs::path &src,const fs::path &rel) {
        const auto dst=deleted/rel; if(!mkdir(dst.parent_path())) return false;
        Info i; if(!guard_target(dst,deleted,i)) return false;
        if(i.exists && (i.file.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))) return fail(Op::RegisterDeletion,ERROR_INVALID_DATA,src,dst,dst);
        auto e=injected(Op::RegisterDeletion,dst);
        if(e) return fail(Op::RegisterDeletion,e,src,dst,dst);
        if(!i.exists) {
            Handle h{CreateFileW(dst.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr)};
            if(h.value==INVALID_HANDLE_VALUE) return fail(Op::RegisterDeletion,GetLastError(),src,dst,dst);
            DWORD close_error=0; if(!h.close(close_error)) return fail(Op::CloseData,close_error,src,dst,dst);
        }
        ++result.deletion_records; return consume(src);
    }
    bool materialize(const fs::path &src,const fs::path &dst) {
        auto e=injected(Op::OpenInput,src); if(e) return fail(Op::OpenInput,e,src,dst);
        Handle input{CreateFileW(src.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr)};
        if(input.value==INVALID_HANDLE_VALUE) return fail(Op::OpenInput,GetLastError(),src,dst);
        auto tmp=scratch(L"cleanup-pending"); if(!mkdir(tmp.parent_path())) return false;
        e=injected(Op::OpenTemporary,dst); if(e) return fail(Op::OpenTemporary,e,src,dst,dst);
        Handle output{CreateFileW(tmp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr)};
        if(output.value==INVALID_HANDLE_VALUE) return fail(Op::OpenTemporary,GetLastError(),src,dst,tmp);
        result.retained_paths.push_back(tmp.native());
        char bytes[65536];
        for(;;) {
            DWORD got=0; e=injected(Op::ReadData,src);
            if(!e && !ReadFile(input.value,bytes,sizeof(bytes),&got,nullptr)) e=GetLastError();
            if(e) return fail(Op::ReadData,e,src,dst,src);
            if(!got) break;
            result.bytes_read+=got; DWORD written=0;
            e=injected(Op::WriteData,src);
            if(e==ERROR_WRITE_FAULT) { // 故障宏下仍留下真实非零短写材料。
#ifdef FASTGIT_MOUNT_CLEANUP_TESTING
                WriteFile(output.value,bytes,got/2,&written,nullptr); result.bytes_written+=written;
#endif
            } else if(!e && !WriteFile(output.value,bytes,got,&written,nullptr)) e=GetLastError();
            if(!e && written!=got) e=ERROR_WRITE_FAULT;
            if(e) return fail(Op::WriteData,e,src,dst,tmp);
            result.bytes_written+=written;
        }
        e=injected(Op::FlushData,src); if(!e && !FlushFileBuffers(output.value)) e=GetLastError();
        if(e) return fail(Op::FlushData,e,src,dst,tmp);
        DWORD close_error=0;
        if(!input.close(close_error) || !output.close(close_error)) return fail(Op::CloseData,close_error,src,dst,tmp);
        if(!transfer(tmp,dst,Op::Publish)) { if(same(fs::path(result.source),tmp)) result.source=src.native(); return false; }
        result.retained_paths.pop_back(); ++result.files_materialized;
        return consume(src);
    }
    template<class Entry> bool walk(const fs::path &dir,bool optional,Entry entry) {
        Info info; if(!directory(dir,optional,info)) return false; if(!info.exists) return true;
        auto e=injected(Op::EnumerateBegin,dir); WIN32_FIND_DATAW fd{};
        Search search{e?INVALID_HANDLE_VALUE:FindFirstFileExW((dir/L"*").c_str(),FindExInfoBasic,&fd,FindExSearchNameMatch,nullptr,FIND_FIRST_EX_LARGE_FETCH)};
        if(search.value==INVALID_HANDLE_VALUE) {
            if(!e) e=GetLastError();
            if(e==ERROR_FILE_NOT_FOUND) return true;
            return fail(Op::EnumerateBegin,e,dir);
        }
        for(;;) {
            if(wcscmp(fd.cFileName,L".") && wcscmp(fd.cFileName,L"..") && !entry(dir/fd.cFileName,fd)) return false;
            e=injected(Op::EnumerateNext,dir);
            if(e) return fail(Op::EnumerateNext,e,dir);
            if(!FindNextFileW(search.value,&fd)) {
                e=GetLastError(); if(e==ERROR_NO_MORE_FILES) return true; return fail(Op::EnumerateNext,e,dir);
            }
        }
    }
    bool upper_walk(const fs::path &dir,const fs::path &rel={}) {
        return walk(dir,rel.empty(),[&](const fs::path &p,const WIN32_FIND_DATAW &fd) {
            const auto name=p.filename().native(); const auto r=rel/p.filename();
            if(rel.empty() && _wcsicmp(name.c_str(),L".git")==0) return true;
            if(request.centralized && rel.empty() && (!_wcsicmp(name.c_str(),L".fastgit") || !_wcsicmp(name.c_str(),L".fastgit.wh"))) return true;
            if(rel.empty() && !_wcsicmp(name.c_str(),L".git.wh")) return fail(Op::Inspect,ERROR_INVALID_PARAMETER,p);
            if(!(fd.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT) && (fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)) {
                if(!mkdir(cow/r) || !upper_walk(p,r)) return false;
                return consume(p,true);
            }
            if(name.size()>3 && name.compare(name.size()-3,3,L".wh")==0) return record(p,rel/name.substr(0,name.size()-3));
            if(!transfer(p,cow/r)) return false;
            ++result.files_moved; return true;
        });
    }
    bool entities(const fs::path &dir,const fs::path &rel={},bool inside_absent_tombstone_dir=false) {
        return walk(dir,false,[&](const fs::path &p,const WIN32_FIND_DATAW &fd) {
            const auto name=p.filename().native(); const auto r=rel/p.filename();
            if(rel.empty() && !_wcsicmp(name.c_str(),L".git")) return true;
            if(request.centralized && rel.empty() && !_wcsicmp(name.c_str(),L".fastgit")) return true;
            ULONG t=0; bool special=(fd.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)!=0;
#ifdef FASTGIT_MOUNT_CLEANUP_TESTING
            for(const auto &v:tags) if(same(p,v.first)) special=true;
#endif
            if(special && !tag(p,t)) return false;
            const bool dir_entry=(fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0;
            if(t==projfs_tag) {
                if(dir_entry) { if(!entities(p,r,inside_absent_tombstone_dir)) return false; return consume(p,true); }
                const auto source=request.source?request.source(r.native()):CleanupSourceResult{};
                if(source.presence==CleanupSourcePresence::Unknown)
                    return fail(Op::QuerySource,static_cast<DWORD>(source.error),p,cow/r,p,CleanupErrorDomain::Source);
                if(source.presence==CleanupSourcePresence::Absent) return materialize(p,cow/r);
                return consume(p);
            }
            if(t==tombstone_tag) {
                if(dir_entry) {
                    const auto source=request.source?request.source(r.native()):CleanupSourceResult{};
                    if(source.presence!=CleanupSourcePresence::Absent)
                        return fail(Op::QueryTag,ERROR_NOT_SUPPORTED,p);
                    if(!entities(p,r,true)) return false;
                    return consume(p,true);
                }
                if(inside_absent_tombstone_dir) return consume(p);
                return record(p,r);
            }
            if(special) { if(!transfer(p,cow/r)) return false; ++result.files_moved; return true; }
            if(dir_entry) {
                if(!mkdir(cow/r) || !entities(p,r,inside_absent_tombstone_dir)) return false;
                return consume(p,true);
            }
            if(!transfer(p,cow/r)) return false; ++result.files_moved; return true;
        });
    }
    bool root_tag() {
        ULONG t=0; if(!tag(repo,t)) return false; if(!t) return true;
        if(t!=projfs_tag) return fail(Op::QueryTag,ERROR_NOT_SUPPORTED,repo);
        Handle h{CreateFileW(repo.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(h.value==INVALID_HANDLE_VALUE) return fail(Op::DeleteTag,GetLastError(),repo);
        BYTE bytes[8]{}; *reinterpret_cast<ULONG *>(bytes)=t; DWORD used=0;
        auto e=injected(Op::DeleteTag,repo);
        if(!e && !DeviceIoControl(h.value,FSCTL_DELETE_REPARSE_POINT,bytes,sizeof(bytes),nullptr,0,&used,nullptr)) e=GetLastError();
        result.tag_delete_error=e; // 即使随后关闭失败，也保留直接删除的首错。
        DWORD close_error=0;
        if(!h.close(close_error)) {
            if(e) { result.recovery_error=close_error; return fail(Op::DeleteTag,e,repo); }
            return fail(Op::CloseData,close_error,repo);
        }
        if(!e) return true;
        if(RemoveDirectoryW(repo.c_str())) {
            ++result.directories_removed;
            if(!CreateDirectoryW(repo.c_str(),nullptr)) return fail(Op::MakeDirectory,GetLastError(),repo);
            ++result.directories_created; return true;
        }
        const auto remove_error=GetLastError();
        if(remove_error!=ERROR_DIR_NOT_EMPTY && remove_error!=ERROR_ACCESS_DENIED) return fail(Op::EraseDirectory,remove_error,repo);
        const auto stash=fs::path(repo.native()+L".fastgit-tag-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(++serial));
        if(!MoveFileW(repo.c_str(),stash.c_str())) return fail(Op::Transfer,GetLastError(),repo,stash);
        result.retained_paths.push_back(stash.native());
        if(!CreateDirectoryW(repo.c_str(),nullptr)) {
            const auto first=GetLastError(); if(!MoveFileW(stash.c_str(),repo.c_str())) result.recovery_error=GetLastError();
            else result.retained_paths.pop_back();
            return fail(Op::MakeDirectory,first,repo);
        }
        // stash根仍带已知ProjFS tag，仅遍历该已验证根，不跟随子项reparse。
        WIN32_FIND_DATAW fd{}; Search search{FindFirstFileW((stash/L"*").c_str(),&fd)};
        if(search.value==INVALID_HANDLE_VALUE) return fail(Op::EnumerateBegin,GetLastError(),stash);
        for(;;) {
            if(wcscmp(fd.cFileName,L".") && wcscmp(fd.cFileName,L"..")) {
                const auto src=stash/fd.cFileName,dst=repo/fd.cFileName;
                if(!MoveFileW(src.c_str(),dst.c_str())) return fail(Op::Transfer,GetLastError(),src,dst);
            }
            if(!FindNextFileW(search.value,&fd)) { const auto next=GetLastError(); if(next!=ERROR_NO_MORE_FILES) return fail(Op::EnumerateNext,next,stash); break; }
        }
        if(!RemoveDirectoryW(stash.c_str())) return fail(Op::EraseDirectory,GetLastError(),stash);
        result.retained_paths.pop_back(); ++result.directories_created; ++result.directories_removed; return true;
    }
    bool external(const std::function<CleanupHookResult()> &fn) {
        if(!fn) return true;
        auto r=fn(); if(r.success) return true;
        detail=std::move(r.detail); return fail(Op::External,0,repo,data,repo,CleanupErrorDomain::Diagnostic);
    }
    bool run() {
        repo=fs::path(request.repo).lexically_normal().make_preferred(); data=fs::path(request.data_root).lexically_normal().make_preferred();
        if(!repo.is_absolute() || !data.is_absolute() || request.repo.find(L'\0')!=std::wstring::npos || request.data_root.find(L'\0')!=std::wstring::npos)
            return fail(Op::Inspect,ERROR_INVALID_NAME,repo,data);
        result.stages[0]=State::Succeeded;
        stage=Stage::Prepare; if(!external(request.prepare)) return false;
        Info a,b; if(!directory(data,false,a) || !directory(repo,false,b)) return false;
        data_physical=a.physical; repo_physical=b.physical;
        if(inside(repo_physical,data_physical) || (inside(data_physical,repo_physical) && (!request.in_place || !inside(data,repo/L".git"))))
            return fail(Op::Inspect,ERROR_INVALID_PARAMETER,repo,data);
        cow=data/L"cow"; deleted=data/L"meta"/L"deleted";
        result.stages[static_cast<size_t>(stage)]=State::Succeeded;
        stage=Stage::Upper; if(!upper_walk(data/L"upper")) return false; result.stages[static_cast<size_t>(stage)]=State::Succeeded;
        stage=Stage::GitChannel;
        if(!request.in_place) {
            Info git; if(!inspect(repo/L".git",true,true,git)) return false;
            if(git.exists) {
                ULONG t=0; if(!tag(repo/L".git",t)) return false;
                if(t!=IO_REPARSE_TAG_MOUNT_POINT) return fail(Op::Inspect,ERROR_INVALID_PARAMETER,repo/L".git");
                if(!consume(repo/L".git",true)) return false;
            }
        }
        result.stages[static_cast<size_t>(stage)]=State::Succeeded;
        stage=Stage::Entities; if(!entities(repo)) return false; result.stages[static_cast<size_t>(stage)]=State::Succeeded;
        stage=Stage::RootTag; if(!root_tag()) return false; result.stages[static_cast<size_t>(stage)]=State::Succeeded;
        stage=Stage::Pointer; if(!external(request.restore_pointer)) return false; result.stages[static_cast<size_t>(stage)]=State::Succeeded;
        return true;
    }
};
} // namespace
int collect_mount_residue(const MountCleanupRequest &request,MountCleanupResult *out,std::string *err) {
    Cleanup c{request}; const bool ok=c.run(); if(out) *out=c.result;
    if(err) {
        if(ok) err->clear();
        else *err="成果收集失败 stage="+std::to_string(static_cast<int>(c.result.stage))+" op="+std::to_string(static_cast<int>(c.result.operation))+
            " domain="+std::to_string(static_cast<int>(c.result.error_domain))+" error="+std::to_string(c.result.error)+
            " source="+utf8(c.result.source)+" target="+utf8(c.result.target)+(c.detail.empty()?"":"; "+c.detail);
    }
    return ok?0:-1;
}
#ifdef FASTGIT_MOUNT_CLEANUP_TESTING
void mount_cleanup_test_fault(Stage stage,Op op,const std::wstring &path,uint32_t error,uint64_t moved,uint64_t read) { fault={stage,op,fs::path(path),error,moved,read}; }
void mount_cleanup_test_tag(const std::wstring &path,uint32_t tag) { tags.emplace_back(fs::path(path),tag); }
void mount_cleanup_test_clear() { fault={}; tags.clear(); }
#endif
} // namespace gitfs
