#include "runtime/view_generation/snapshot_codec.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <vector>

namespace fastfs::view_generation {
namespace {

void error(std::string *out, const char *text) { if (out) *out = text; }
bool no_reparse_directory(const std::wstring &path, std::string *out) {
    DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY) || (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) { error(out,"store directory is missing or reparse"); return false; }
    return true;
}
bool ensure_directory(const std::wstring &path, std::string *out) {
    DWORD attributes=GetFileAttributesW(path.c_str());
    if (attributes==INVALID_FILE_ATTRIBUTES) {
        if (!CreateDirectoryW(path.c_str(),nullptr) && GetLastError()!=ERROR_ALREADY_EXISTS) { error(out,"cannot create store directory"); return false; }
    }
    return no_reparse_directory(path,out);
}
bool write_exact(HANDLE file, const uint8_t *data, size_t size) {
    while(size) { DWORD chunk=(DWORD)std::min<size_t>(size,0x7fffffff); DWORD wrote=0; if(!WriteFile(file,data,chunk,&wrote,nullptr)||wrote!=chunk) return false; data+=wrote; size-=wrote; } return true;
}
bool read_file_handle(HANDLE file, std::vector<uint8_t> *out, std::string *out_error) {
    BY_HANDLE_FILE_INFORMATION info{};
    bool ok=GetFileInformationByHandle(file,&info)!=FALSE &&
        !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT);
    ULARGE_INTEGER length{}; length.LowPart=info.nFileSizeLow; length.HighPart=info.nFileSizeHigh;
    if(!ok || length.QuadPart>SIZE_MAX){error(out_error,"artifact is reparse or too large");return false;}
    LARGE_INTEGER origin{};
    if (!SetFilePointerEx(file, origin, nullptr, FILE_BEGIN)) { error(out_error,"cannot seek artifact");return false; }
    out->assign((size_t)length.QuadPart,0); size_t at=0;
    while(ok&&at<out->size()){DWORD got=0;DWORD want=(DWORD)std::min<size_t>(out->size()-at,0x7fffffff);ok=ReadFile(file,out->data()+at,want,&got,nullptr)!=FALSE&&got!=0;at+=got;}
    if(!ok){error(out_error,"artifact read failed");return false;}return true;
}
bool read_file(const std::wstring &path, std::vector<uint8_t> *out, std::string *out_error) {
    HANDLE file=CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    if(file==INVALID_HANDLE_VALUE){error(out_error,"cannot open artifact");return false;}
    const bool ok=read_file_handle(file,out,out_error); CloseHandle(file); return ok;
}
bool sha(const std::vector<uint8_t> &bytes, Sha256 *output, std::string *out) { return sha256(bytes.data(),bytes.size(),output,out); }
void u32(std::vector<uint8_t> *out,uint32_t v){for(unsigned i=0;i<4;++i)out->push_back((uint8_t)(v>>(i*8)));}
void u64(std::vector<uint8_t> *out,uint64_t v){for(unsigned i=0;i<8;++i)out->push_back((uint8_t)(v>>(i*8)));}
bool verify_locator_bytes(std::vector<uint8_t> bytes,
                          const SnapshotDescriptor &expected,
                          std::string *out) {
    if (bytes.size() != 184 ||
        std::memcmp(bytes.data(), "FA10DP1", 7) != 0 ||
        bytes[7] != 0 || bytes[8] != 1 || bytes[9] != 0 ||
        bytes[10] != 0 || bytes[11] != 0 ||
        bytes[12] != 184 || bytes[13] != 0 || bytes[14] != 0 ||
        bytes[15] != 0 || bytes[16] != 184 || bytes[17] != 0 ||
        bytes[18] != 0 || bytes[19] != 0 || bytes[20] != 0 ||
        bytes[21] != 0 || bytes[22] != 0 || bytes[23] != 0) {
        error(out, "locator layout is invalid"); return false;
    }
    for (size_t i = 168; i != 184; ++i) if (bytes[i] != 0) {
        error(out, "locator reserved bytes are nonzero"); return false;
    }
    if (std::memcmp(bytes.data() + 24, expected.view_id.bytes, 16) != 0 ||
        std::memcmp(bytes.data() + 40, expected.generation_id.bytes, 16) != 0 ||
        std::memcmp(bytes.data() + 56, expected.snapshot_id.bytes, 16) != 0 ||
        std::memcmp(bytes.data() + 72, expected.manifest_digest.data(), 32) != 0 ||
        std::memcmp(bytes.data() + 104, expected.artifact_digest.data(), 32) != 0) {
        error(out, "locator identity does not match descriptor"); return false;
    }
    std::array<uint8_t, 32> expected_digest{};
    std::memcpy(expected_digest.data(), bytes.data() + 136, 32);
    std::fill(bytes.begin() + 136, bytes.begin() + 168, 0);
    Sha256 actual{};
    if (!sha(bytes, &actual, out) || actual != expected_digest) {
        error(out, "locator digest mismatches"); return false;
    }
    return true;
}
bool verify_locator(const std::wstring &path, const SnapshotDescriptor &expected,
                    std::string *out) {
    std::vector<uint8_t> bytes;
    return read_file(path, &bytes, out) &&
        verify_locator_bytes(std::move(bytes), expected, out);
}
bool write_locator(const std::wstring &directory, const SnapshotDescriptor &d, std::string *out) {
    std::vector<uint8_t> bytes; bytes.insert(bytes.end(),{'F','A','1','0','D','P','1',0});u32(&bytes,1);u32(&bytes,184);u64(&bytes,184);bytes.insert(bytes.end(),d.view_id.bytes,d.view_id.bytes+16);bytes.insert(bytes.end(),d.generation_id.bytes,d.generation_id.bytes+16);bytes.insert(bytes.end(),d.snapshot_id.bytes,d.snapshot_id.bytes+16);bytes.insert(bytes.end(),d.manifest_digest.begin(),d.manifest_digest.end());bytes.insert(bytes.end(),d.artifact_digest.begin(),d.artifact_digest.end());bytes.insert(bytes.end(),32,0);bytes.insert(bytes.end(),16,0);Sha256 digest{};if(!sha(bytes,&digest,out))return false;std::copy(digest.begin(),digest.end(),bytes.begin()+136);
    const std::wstring temp=directory+L"\\.current-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64())+L".tmp"; HANDLE f=CreateFileW(temp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,nullptr);if(f==INVALID_HANDLE_VALUE){error(out,"cannot create locator temporary file");return false;}bool ok=write_exact(f,bytes.data(),bytes.size())&&FlushFileBuffers(f);CloseHandle(f);if(!ok||!verify_locator(temp,d,out)){DeleteFileW(temp.c_str());if(ok)error(out,"locator reopen verification failed");return false;}const std::wstring final=directory+L"\\current.vgp";DWORD final_attributes=GetFileAttributesW(final.c_str());if(final_attributes!=INVALID_FILE_ATTRIBUTES&&(final_attributes&FILE_ATTRIBUTE_REPARSE_POINT)){DeleteFileW(temp.c_str());error(out,"current locator is reparse");return false;}if(!MoveFileExW(temp.c_str(),final.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)){DeleteFileW(temp.c_str());error(out,"cannot atomically publish locator");return false;}return true;
}
bool descriptor_equal(const SnapshotDescriptor &left,
                      const SnapshotDescriptor &right) {
    return left.schema_version == right.schema_version &&
        fastfs_runtime_id_equal(&left.view_id, &right.view_id) &&
        fastfs_runtime_id_equal(&left.generation_id, &right.generation_id) &&
        fastfs_runtime_id_equal(&left.snapshot_id, &right.snapshot_id) &&
        left.provenance.schema_version == right.provenance.schema_version &&
        left.provenance.source_generation == right.provenance.source_generation &&
        left.entry_count == right.entry_count &&
        left.payload_size == right.payload_size &&
        left.provenance.source_digest == right.provenance.source_digest &&
        left.provenance.backend_digest == right.provenance.backend_digest &&
        left.provenance.layer_digest == right.provenance.layer_digest &&
        left.provenance.policy_digest == right.provenance.policy_digest &&
        left.manifest_digest == right.manifest_digest &&
        left.artifact_digest == right.artifact_digest;
}
bool descriptor_ids_nonzero(const SnapshotDescriptor &value) {
    return fastfs_runtime_id_is_valid(&value.view_id) &&
        fastfs_runtime_id_is_valid(&value.generation_id) &&
        fastfs_runtime_id_is_valid(&value.snapshot_id) &&
        !fastfs_runtime_id_is_zero(&value.view_id) &&
        !fastfs_runtime_id_is_zero(&value.generation_id) &&
        !fastfs_runtime_id_is_zero(&value.snapshot_id);
}
bool verified_view_directory(const std::wstring &store_root,
                             const SnapshotDescriptor &descriptor,
                             std::wstring *view, std::string *out) {
    if (!no_reparse_directory(store_root, out)) return false;
    const std::wstring views=store_root+L"\\views";
    if (!no_reparse_directory(views, out)) return false;
    const std::wstring directory=views+L"\\"+runtime_id_hex(descriptor.view_id);
    if (!no_reparse_directory(directory, out)) return false;
    const std::wstring generations=directory+L"\\generations";
    if (!no_reparse_directory(generations, out)) return false;
    if (view) *view=directory;
    return true;
}
} // namespace

bool publish_generation_artifact(const std::wstring &store_root,const SnapshotDescriptor &descriptor,const std::vector<uint8_t> &artifact,std::wstring *artifact_path,std::string *out) {
    if (store_root.empty() || !descriptor_ids_nonzero(descriptor) || !descriptor.provenance.valid() ||
        runtime_id_hex(descriptor.view_id).empty() ||
        runtime_id_hex(descriptor.generation_id).empty()) { error(out,"store root or descriptor ID is invalid"); return false; }
    if(!ensure_directory(store_root,out))return false; const std::wstring views=store_root+L"\\views";if(!ensure_directory(views,out))return false;const std::wstring view=views+L"\\"+runtime_id_hex(descriptor.view_id);if(!ensure_directory(view,out))return false;const std::wstring generations=view+L"\\generations";if(!ensure_directory(generations,out))return false;
    const std::wstring final=generations+L"\\"+runtime_id_hex(descriptor.generation_id)+L".vgs"; if(GetFileAttributesW(final.c_str())!=INVALID_FILE_ATTRIBUTES){error(out,"generation already exists");return false;}
    const std::wstring temp=generations+L"\\.generation-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64())+L".tmp";HANDLE file=CreateFileW(temp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,nullptr);if(file==INVALID_HANDLE_VALUE){error(out,"cannot create generation temporary file");return false;}bool ok=write_exact(file,artifact.data(),artifact.size())&&FlushFileBuffers(file);CloseHandle(file);if(!ok){DeleteFileW(temp.c_str());error(out,"cannot flush generation");return false;}
    Artifact reopened; if(!open_verified_artifact(temp,&reopened,out) || !descriptor_equal(reopened.descriptor,descriptor)){DeleteFileW(temp.c_str());error(out,"generation reopen descriptor verification failed");return false;}
    if(!MoveFileExW(temp.c_str(),final.c_str(),MOVEFILE_WRITE_THROUGH)){DeleteFileW(temp.c_str());error(out,"generation final publish failed");return false;}
    if(artifact_path)*artifact_path=final; return true;
}

bool publish_current_locator(const std::wstring &store_root,
                             const SnapshotDescriptor &descriptor,
                             std::string *out) {
    if (store_root.empty() || !descriptor_ids_nonzero(descriptor) ||
        !descriptor.provenance.valid()) {
        error(out, "store root, descriptor ID, or provenance is invalid");
        return false;
    }
    std::wstring view;
    if (!verified_view_directory(store_root, descriptor, &view, out))
        return false;
    const std::wstring artifact_path=view+L"\\generations\\"+
        runtime_id_hex(descriptor.generation_id)+L".vgs";
    Artifact artifact;
    if (!open_verified_artifact(artifact_path, &artifact, out) ||
        !descriptor_equal(artifact.descriptor, descriptor)) {
        error(out, "current locator artifact is missing or descriptor mismatches");
        return false;
    }
    return write_locator(view, descriptor, out);
}

bool revoke_current_locator_if_matches(const std::wstring &store_root,
                                       const SnapshotDescriptor &expected,
                                       bool *revoked, std::string *out) {
    if (revoked)
        *revoked = false;
    if (store_root.empty() || !descriptor_ids_nonzero(expected)) {
        error(out, "store root or expected descriptor is invalid");
        return false;
    }
    const std::wstring locator = store_root + L"\\views\\" +
        runtime_id_hex(expected.view_id) + L"\\current.vgp";
    HANDLE file=CreateFileW(locator.c_str(), GENERIC_READ|DELETE,
        FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        const DWORD last_error=GetLastError();
        if (last_error == ERROR_FILE_NOT_FOUND || last_error == ERROR_PATH_NOT_FOUND)
            return true;
        error(out, "cannot inspect current locator");
        return false;
    }
    std::vector<uint8_t> bytes;
    if (!read_file_handle(file, &bytes, out)) { CloseHandle(file); return false; }
    if (!verify_locator_bytes(std::move(bytes), expected, out)) {
        CloseHandle(file);
        return true; // locator 已属于其他 generation，绝不能由旧请求撤回。
    }
    FILE_DISPOSITION_INFO disposition{}; disposition.DeleteFile=TRUE;
    if (!SetFileInformationByHandle(file, FileDispositionInfo, &disposition,
                                    sizeof(disposition))) {
        CloseHandle(file);
        error(out, "cannot revoke current locator");
        return false;
    }
    CloseHandle(file);
    if (revoked)
        *revoked = true;
    return true;
}

bool open_verified_artifact(const std::wstring &artifact_path,Artifact *output,std::string *out) { std::vector<uint8_t> bytes; return read_file(artifact_path,&bytes,out)&&decode_artifact(bytes.data(),bytes.size(),output,out); }

} // namespace fastfs::view_generation
