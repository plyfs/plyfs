#include "runtime/view_generation/view_generation.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <cstdio>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using fastfs::view_generation::Artifact;
using fastfs::view_generation::RandomBytes;
using fastfs::view_generation::SnapshotDescriptor;
using fastfs::view_generation::Status;
using fastfs::view_generation::ViewGenerationProvider;

namespace {
int total = 0, failed = 0;
#define CHECK(name, value) do { ++total; if (value) std::printf("  PASS: %s\n", name); else { ++failed; std::printf("  FAIL: %s\n", name); } } while (0)

std::wstring widen(const char *text) {
    if (!text) return {};
    const int count = MultiByteToWideChar(CP_UTF8, 0, text, -1, nullptr, 0);
    std::wstring result(count, L'\0');
    if (count) { MultiByteToWideChar(CP_UTF8, 0, text, -1, result.data(), count); result.resize(count - 1); }
    return result;
}
std::string narrow(const std::wstring &text) {
    const int count = WideCharToMultiByte(CP_UTF8, 0, text.data(), (int)text.size(), nullptr, 0, nullptr, nullptr);
    std::string result(count, '\0');
    if (count) WideCharToMultiByte(CP_UTF8, 0, text.data(), (int)text.size(), result.data(), count, nullptr, nullptr);
    return result;
}
std::wstring unique_root(const wchar_t *suffix) {
    // CTest 为本专项配置了 build/test-work 下的独立工作目录；不读取或写入
    // 系统缓存、用户目录或仓库外路径。PID/tick 防止并发子进程互相覆盖。
    wchar_t cwd[MAX_PATH]{};
    const DWORD length = GetCurrentDirectoryW(MAX_PATH, cwd);
    if (length == 0 || length >= MAX_PATH) return {};
    return std::wstring(cwd) + L"\\unionfs_fastfs_view_generation_" + suffix +
           L"_" + std::to_wstring(GetCurrentProcessId()) + L"_" +
           std::to_wstring(GetTickCount64());
}
void fill_id(fastfs_runtime_id *id, uint8_t seed) { fastfs_runtime_id_init(id); for (size_t i=0;i<sizeof(id->bytes);++i) id->bytes[i]=(uint8_t)(seed+i); }
ViewSnapshotProvenance provenance(uint8_t seed = 1) { ViewSnapshotProvenance p; p.schema_version=ViewSnapshotProvenance::kSchemaVersion; p.source_generation=77; for(size_t i=0;i<32;++i){p.source_digest[i]=(uint8_t)(seed+i);p.backend_digest[i]=(uint8_t)(seed+32+i);p.layer_digest[i]=(uint8_t)(seed+64+i);p.policy_digest[i]=(uint8_t)(seed+96+i);}return p; }
std::vector<ViewEntry> entries() {
    ViewEntry root; root.kind=ViewEntryKind::Directory; root.stat.is_directory=true; root.stat.attributes=FILE_ATTRIBUTE_DIRECTORY; root.completeness=DirectoryCompleteness::Complete; root.source_revision=1;
    ViewEntry dir; dir.relative_path=L"folder"; dir.kind=ViewEntryKind::Directory; dir.stat.is_directory=true; dir.stat.attributes=FILE_ATTRIBUTE_DIRECTORY; dir.completeness=DirectoryCompleteness::Complete; dir.source_revision=2;
    ViewEntry file; file.relative_path=L"folder\\file.bin"; file.kind=ViewEntryKind::ImmutableFile; file.completeness=DirectoryCompleteness::Complete; file.stat.file_size=7; file.stat.alloc_size=4096; file.stat.last_write_time=9; file.source_revision=3; for(size_t i=0;i<file.content_id.bytes.size();++i)file.content_id.bytes[i]=(uint8_t)(i+1);
    ViewEntry tomb; tomb.relative_path=L"gone"; tomb.kind=ViewEntryKind::Tombstone; tomb.completeness=DirectoryCompleteness::Complete; tomb.source_revision=4;
    return {root,dir,file,tomb};
}
SnapshotDescriptor descriptor() { SnapshotDescriptor d; fill_id(&d.view_id,1); fill_id(&d.generation_id,33); fill_id(&d.snapshot_id,65); d.provenance=provenance(); return d; }
bool encoded(std::vector<uint8_t> *bytes, SnapshotDescriptor *d = nullptr) { SnapshotDescriptor actual; const bool ok=fastfs::view_generation::encode_artifact(descriptor(),entries(),bytes,&actual,nullptr); if(d)*d=actual; return ok; }
void put64(std::vector<uint8_t> *bytes,size_t offset,uint64_t value){for(unsigned i=0;i<8;++i)(*bytes)[offset+i]=(uint8_t)(value>>(i*8));}
void refresh_artifact_digest(std::vector<uint8_t> *bytes) {
    std::array<uint8_t, 32> digest{};
    std::fill(bytes->begin() + 264, bytes->begin() + 296, 0);
    const bool ok = fastfs::view_generation::sha256(bytes->data(), bytes->size(),
                                                     &digest, nullptr);
    if (ok) std::copy(digest.begin(), digest.end(), bytes->begin() + 264);
}

class Source final : public VfsViewSource {
public:
    std::vector<ViewEntry> current = entries();
    bool allow_subscription = true;
    bool invalidate_during_build = false;
    DWORD build_delay_ms = 0;
    std::atomic<int> active_builds{0};
    std::atomic<int> maximum_active_builds{0};
    ViewSnapshotProvenance current_provenance = provenance();
    int build_snapshot(ViewSnapshotSink &sink, uint64_t *generation) override {
        ViewSnapshotProvenance ignored;
        const int rc = build(sink, &ignored);
        if (generation)
            *generation = ignored.source_generation;
        return rc;
    }
    int build_verified_snapshot(ViewSnapshotSink &sink,
                               ViewSnapshotProvenance *out) override {
        return build(sink, out);
    }
    int build(ViewSnapshotSink &sink, ViewSnapshotProvenance *out) {
        if (!out)
            return -1;
        const int active = ++active_builds;
        int observed = maximum_active_builds.load();
        while (active > observed && !maximum_active_builds.compare_exchange_weak(observed, active)) {}
        if (build_delay_ms) Sleep(build_delay_ms);
        for(const auto &entry:current) if(sink.add(entry)!=0){--active_builds;return -1;}
        *out=current_provenance;
        out->source_generation=next_generation++;
        if(invalidate_during_build) dispatcher.publish(ViewChange{});
        --active_builds;
        return 0;
    }
    int read_content(const ContentId &,void *,size_t,uint64_t,size_t *) override { return -1; }
    std::unique_ptr<ViewChangeSubscription> subscribe(ViewChangeSink &sink) override { return allow_subscription ? dispatcher.subscribe(sink) : nullptr; }
    void invalidate() { dispatcher.publish(ViewChange{}); }
    void close() { dispatcher.close(); }
private:
    ViewChangeDispatcher dispatcher;
    uint64_t next_generation = 100;
};

class LegacySource final : public VfsViewSource {
public:
    int build_snapshot(ViewSnapshotSink &sink, uint64_t *generation) override {
        for (const auto &entry : entries())
            if (sink.add(entry) != 0)
                return -1;
        if (generation)
            *generation = 1;
        return 0;
    }
    int read_content(const ContentId &, void *, size_t, uint64_t, size_t *) override {
        return -1;
    }
};

RandomBytes incremental_rng() { auto seed=std::make_shared<uint8_t>(1); return [seed](uint8_t *out,size_t size){for(size_t i=0;i<size;++i)out[i]=(*seed)++;return true;}; }
RandomBytes sequence_rng(std::vector<uint8_t> values) {
    auto sequence=std::make_shared<std::vector<uint8_t>>(std::move(values));
    auto index=std::make_shared<size_t>(0);
    return [sequence,index](uint8_t *out,size_t size) {
        if (*index >= sequence->size()) return false;
        std::memset(out, (*sequence)[(*index)++], size);
        return true;
    };
}

void test_codec() {
    std::vector<uint8_t> one,two; SnapshotDescriptor first,second;
    auto unordered=entries(); std::swap(unordered[1],unordered[3]);
    CHECK("codec accepts canonical semantic input", fastfs::view_generation::encode_artifact(descriptor(),unordered,&one,&first,nullptr));
    CHECK("ordinal canonicalization makes unordered input byte-identical", fastfs::view_generation::encode_artifact(descriptor(),entries(),&two,&second,nullptr) && one==two && first.manifest_digest==second.manifest_digest);
    auto changed=entries(); changed[2].stat.file_size++;
    CHECK("all FileStat semantic fields affect manifest digest", fastfs::view_generation::encode_artifact(descriptor(),changed,&two,&second,nullptr) && first.manifest_digest!=second.manifest_digest);
    Artifact parsed; CHECK("codec roundtrip verifies SHA-256", fastfs::view_generation::decode_artifact(one.data(),one.size(),&parsed,nullptr) && parsed.entries.size()==4);
}
void test_rejections() {
    std::vector<ViewEntry> bad=entries(); bad[2].relative_path=L"\\absolute"; std::vector<ViewEntry> canonical;
    CHECK("rejects absolute and noncanonical paths", !fastfs::view_generation::canonicalize_entries(bad,&canonical,nullptr));
    bad=entries(); bad[0].completeness=DirectoryCompleteness::Partial; CHECK("rejects partial root", !fastfs::view_generation::canonicalize_entries(bad,&canonical,nullptr));
    bad=entries(); bad[1].kind=ViewEntryKind::Passthrough; CHECK("rejects passthrough first slice", !fastfs::view_generation::canonicalize_entries(bad,&canonical,nullptr));
    bad=entries(); bad[1].relative_path=L"missing\\child"; CHECK("rejects missing parent directory", !fastfs::view_generation::canonicalize_entries(bad,&canonical,nullptr));
    bad=entries(); ViewEntry duplicate=bad[2]; duplicate.relative_path=L"FOLDER\\FILE.bin"; bad.push_back(duplicate); CHECK("rejects ordinal duplicate", !fastfs::view_generation::canonicalize_entries(bad,&canonical,nullptr));
}
void test_corruption() {
    std::vector<uint8_t> bytes; CHECK("prepare corruption artifact", encoded(&bytes)); Artifact parsed;
    CHECK("rejects truncation", !fastfs::view_generation::decode_artifact(bytes.data(),bytes.size()-1,&parsed,nullptr));
    auto corrupt=bytes; corrupt.push_back(0); CHECK("rejects trailing bytes", !fastfs::view_generation::decode_artifact(corrupt.data(),corrupt.size(),&parsed,nullptr));
    corrupt=bytes; corrupt[300]=1; CHECK("rejects reserved bytes", !fastfs::view_generation::decode_artifact(corrupt.data(),corrupt.size(),&parsed,nullptr));
    corrupt=bytes; corrupt[296]=0; CHECK("rejects missing provenance schema", !fastfs::view_generation::decode_artifact(corrupt.data(),corrupt.size(),&parsed,nullptr));
    corrupt=bytes; put64(&corrupt,32,UINT64_MAX); CHECK("rejects checked payload extent", !fastfs::view_generation::decode_artifact(corrupt.data(),corrupt.size(),&parsed,nullptr));
    corrupt=bytes; corrupt[264]^=0x40; CHECK("rejects artifact digest corruption", !fastfs::view_generation::decode_artifact(corrupt.data(),corrupt.size(),&parsed,nullptr));
    corrupt=bytes; put64(&corrupt,40,UINT64_MAX); refresh_artifact_digest(&corrupt);
    bool threw=false, accepted=false;
    try { accepted=fastfs::view_generation::decode_artifact(corrupt.data(),corrupt.size(),&parsed,nullptr); } catch (...) { threw=true; }
    CHECK("digest-valid huge entry count rejects before reserve without throw", !threw && !accepted);
}
void test_provider() {
    auto source=std::make_shared<Source>(); const std::wstring root=unique_root(L"provider"); ViewGenerationProvider provider(source,root,incremental_rng()); std::string error;
    CHECK("subscribed provider publishes verified current", provider.build(&error)==Status::Ok);
    ViewGenerationProvider::Lease old; CHECK("current generation can be pinned", provider.pin_current(&old,&error)==Status::Ok && old.valid());
    Artifact artifact; CHECK("current process reopens pinned generation", old.open_verified(&artifact,&error) && artifact.descriptor.entry_count==4);
    const std::wstring locator=root+L"\\views\\"+fastfs::view_generation::runtime_id_hex(old.descriptor().view_id)+L"\\current.vgp";
    CHECK("published current has matching locator hint", GetFileAttributesW(locator.c_str()) != INVALID_FILE_ATTRIBUTES);
    source->invalidate(); ViewGenerationProvider::Lease rejected; CHECK("invalidation rejects new current pin", provider.pin_current(&rejected,&error)==Status::AccessDenied);
    CHECK("invalidation retracts locator but not immutable artifact", GetFileAttributesW(locator.c_str()) == INVALID_FILE_ATTRIBUTES && old.open_verified(&artifact,&error));
    CHECK("old lease remains disk-verifiable after invalidation", old.open_verified(&artifact,&error));
    CHECK("release reports old generation collectable without physical GC", old.release());
    source->invalidate_during_build=false;
    CHECK("source can publish a fresh current after ordinary invalidate", provider.build(&error)==Status::Ok);
    ViewGenerationProvider::Lease raced;
    CHECK("fresh current is pinnable before build race", provider.pin_current(&raced,&error)==Status::Ok);
    source->invalidate_during_build=true;
    CHECK("invalidation during build withdraws current locator", provider.build(&error)==Status::AccessDenied && provider.pin_current(&rejected,&error)==Status::AccessDenied && GetFileAttributesW(locator.c_str()) == INVALID_FILE_ATTRIBUTES && raced.open_verified(&artifact,&error));
    source->invalidate_during_build=false;
    CHECK("source can republish before health close", provider.build(&error)==Status::Ok);
    ViewGenerationProvider::Lease closing;
    const bool pinned_before_close=provider.pin_current(&closing,&error)==Status::Ok;
    const uint64_t before_close=provider.invalidation_epoch(); source->close(); source->close(); CHECK("source close notifies exactly once and retires active current", pinned_before_close && provider.invalidation_epoch()==before_close+1 && provider.pin_current(&rejected,&error)==Status::AccessDenied && GetFileAttributesW(locator.c_str()) == INVALID_FILE_ATTRIBUTES && closing.open_verified(&artifact,&error));
    /* source 关闭是"已建立的 source 失效"，必须 fail closed（AccessDenied），
     * 不能与"该 source 不具备 verified snapshot 能力"（Unsupported，可回退
     * legacy READY）混为一谈。 */
    CHECK("closed source fails closed instead of falling back", provider.build(&error)==Status::AccessDenied);
}
void test_rng_and_publish_failure() {
    auto source=std::make_shared<Source>(); const std::wstring root=unique_root(L"collision"); RandomBytes same=[](uint8_t *out,size_t size){std::memset(out,7,size);return true;}; ViewGenerationProvider collision(source,root,same); std::string error;
    CHECK("RNG collision retry fails closed", collision.build(&error)==Status::IoError);
    auto no_subscription=std::make_shared<Source>(); no_subscription->allow_subscription=false; ViewGenerationProvider unsupported(no_subscription,unique_root(L"unsupported"),incremental_rng()); CHECK("missing source subscription is unsupported", unsupported.build(&error)==Status::Unsupported);
    auto legacy=std::make_shared<LegacySource>(); ViewGenerationProvider legacy_provider(legacy,unique_root(L"legacy"),incremental_rng()); CHECK("legacy source without verified provenance is unsupported", legacy_provider.build(&error)==Status::Unsupported);
    auto invalid_provenance=std::make_shared<Source>(); invalid_provenance->current_provenance.backend_digest.fill(0); ViewGenerationProvider invalid(invalid_provenance,unique_root(L"invalid_provenance"),incremental_rng()); ViewGenerationProvider::Lease invalid_lease; CHECK("missing or zero source provenance fails closed", invalid.build(&error)==Status::AccessDenied && invalid.pin_current(&invalid_lease,&error)==Status::AccessDenied);
    const std::wstring file_root=unique_root(L"publish_file"); HANDLE file=CreateFileW(file_root.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr); if(file!=INVALID_HANDLE_VALUE)CloseHandle(file); ViewGenerationProvider failed_publish(source,file_root,incremental_rng()); ViewGenerationProvider::Lease lease; CHECK("publish failure never creates current", failed_publish.build(&error)==Status::IoError && failed_publish.pin_current(&lease,&error)==Status::AccessDenied);
    std::vector<uint8_t> artifact_bytes; SnapshotDescriptor artifact_descriptor;
    const bool have_artifact=encoded(&artifact_bytes,&artifact_descriptor);
    SnapshotDescriptor mismatch=artifact_descriptor; fill_id(&mismatch.generation_id,201);
    std::wstring written;
    CHECK("store rejects descriptor and artifact identity mismatch", have_artifact && !fastfs::view_generation::publish_generation_artifact(unique_root(L"mismatch"),mismatch,artifact_bytes,&written,&error));
    SnapshotDescriptor zero=artifact_descriptor; fastfs_runtime_id_init(&zero.snapshot_id);
    CHECK("store rejects zero snapshot identity", have_artifact && !fastfs::view_generation::publish_generation_artifact(unique_root(L"zero"),zero,artifact_bytes,&written,&error));
    SnapshotDescriptor no_provenance=artifact_descriptor; no_provenance.provenance.schema_version=0;
    CHECK("store rejects missing provenance", have_artifact && !fastfs::view_generation::publish_current_locator(unique_root(L"missing_provenance"),no_provenance,&error));
    CHECK("locator publish rejects a missing immutable artifact", have_artifact && !fastfs::view_generation::publish_current_locator(unique_root(L"locator_without_artifact"),artifact_descriptor,&error));
    const std::wstring locator_mismatch_root=unique_root(L"locator_mismatch");
    std::wstring locator_mismatch_path;
    SnapshotDescriptor locator_mismatch=artifact_descriptor;
    ++locator_mismatch.provenance.source_generation;
    CHECK("locator publish reopens artifact and rejects descriptor mismatch", have_artifact &&
        fastfs::view_generation::publish_generation_artifact(locator_mismatch_root,artifact_descriptor,artifact_bytes,&locator_mismatch_path,&error) &&
        !fastfs::view_generation::publish_current_locator(locator_mismatch_root,locator_mismatch,&error));
}
void test_expected_locator_revoke() {
    const std::wstring root=unique_root(L"locator_expected");
    SnapshotDescriptor first=descriptor(), second=descriptor();
    fill_id(&second.generation_id,101); fill_id(&second.snapshot_id,133);
    std::vector<uint8_t> first_bytes,second_bytes; SnapshotDescriptor first_verified,second_verified;
    std::wstring first_path,second_path; std::string error; bool revoked=true;
    const bool first_ok=fastfs::view_generation::encode_artifact(first,entries(),&first_bytes,&first_verified,&error) &&
        fastfs::view_generation::publish_generation_artifact(root,first_verified,first_bytes,&first_path,&error) &&
        fastfs::view_generation::publish_current_locator(root,first_verified,&error);
    const bool second_ok=fastfs::view_generation::encode_artifact(second,entries(),&second_bytes,&second_verified,&error) &&
        fastfs::view_generation::publish_generation_artifact(root,second_verified,second_bytes,&second_path,&error) &&
        fastfs::view_generation::publish_current_locator(root,second_verified,&error);
    Artifact reopened;
    const std::wstring locator=root+L"\\views\\"+fastfs::view_generation::runtime_id_hex(first_verified.view_id)+L"\\current.vgp";
    CHECK("old expected revoke cannot withdraw newer locator or artifact", first_ok && second_ok &&
        fastfs::view_generation::revoke_current_locator_if_matches(root,first_verified,&revoked,&error) && !revoked &&
        GetFileAttributesW(locator.c_str()) != INVALID_FILE_ATTRIBUTES &&
        fastfs::view_generation::open_verified_artifact(first_path,&reopened,&error));
    revoked=false;
    CHECK("matching revoke deletes only the opened locator handle", second_ok &&
        fastfs::view_generation::revoke_current_locator_if_matches(root,second_verified,&revoked,&error) && revoked &&
        GetFileAttributesW(locator.c_str()) == INVALID_FILE_ATTRIBUTES &&
        fastfs::view_generation::open_verified_artifact(second_path,&reopened,&error));
}
void test_concurrent_build_serialization() {
    auto source=std::make_shared<Source>(); source->build_delay_ms=80;
    ViewGenerationProvider provider(source,unique_root(L"serialized"),incremental_rng());
    std::string left_error,right_error;
    Status left=Status::IoError,right=Status::IoError;
    std::thread first([&]{ left=provider.build(&left_error); });
    std::thread second([&]{ right=provider.build(&right_error); });
    first.join(); second.join();
    ViewGenerationProvider::Lease lease;
    CHECK("concurrent builds are serialized before source snapshot", left==Status::Ok && right==Status::Ok && source->maximum_active_builds.load()==1);
    CHECK("serialized builds leave the newest completed source generation current", provider.pin_current(&lease,nullptr)==Status::Ok && lease.descriptor().provenance.source_generation==101);
}
void test_rebuild_failure_retires_current() {
    auto source=std::make_shared<Source>();
    // view=1, first generation=2/snapshot=3；下一次 generation 再用 2，使
    // no-replace final publication 失败，验证旧 current 不会继续接受新 pin。
    ViewGenerationProvider provider(source,unique_root(L"retire"),sequence_rng({1,2,3,2,4}));
    std::string error; ViewGenerationProvider::Lease old, fresh;
    const bool first=provider.build(&error)==Status::Ok && provider.pin_current(&old,&error)==Status::Ok;
    const bool failed_publish=provider.build(&error)==Status::IoError;
    Artifact artifact;
    CHECK("failed rebuild retires prior current but keeps old lease readable", first && failed_publish && provider.pin_current(&fresh,&error)==Status::AccessDenied && old.open_verified(&artifact,&error));
}
int child_verify(const std::wstring &root,const std::wstring &view,const std::wstring &generation) { const std::wstring path=root+L"\\views\\"+view+L"\\generations\\"+generation+L".vgs"; Artifact artifact; return fastfs::view_generation::open_verified_artifact(path,&artifact,nullptr) ? 0 : 2; }
void test_child_reopen(const char *program) {
    auto source=std::make_shared<Source>(); const std::wstring root=unique_root(L"child"); ViewGenerationProvider provider(source,root,incremental_rng()); std::string error; ViewGenerationProvider::Lease lease;
    if(provider.build(&error)!=Status::Ok || provider.pin_current(&lease,&error)!=Status::Ok){CHECK("prepare child reopen",false);return;} const auto &d=lease.descriptor(); const std::string command="\""+std::string(program)+"\" --child \""+narrow(root)+"\" "+narrow(fastfs::view_generation::runtime_id_hex(d.view_id))+" "+narrow(fastfs::view_generation::runtime_id_hex(d.generation_id)); std::vector<char> mutable_command(command.begin(),command.end()); mutable_command.push_back('\0'); STARTUPINFOA startup{};startup.cb=sizeof(startup);PROCESS_INFORMATION process{}; bool started=CreateProcessA(nullptr,mutable_command.data(),nullptr,nullptr,FALSE,0,nullptr,nullptr,&startup,&process)!=FALSE;DWORD code=1;if(started){WaitForSingleObject(process.hProcess,30000);GetExitCodeProcess(process.hProcess,&code);CloseHandle(process.hThread);CloseHandle(process.hProcess);} CHECK("child process reopens and verifies IDs",started&&code==0);
}
} // namespace

int main(int argc,char **argv) {
    if(argc==5 && std::string(argv[1])=="--child") return child_verify(widen(argv[2]),widen(argv[3]),widen(argv[4]));
    std::printf("==== FA10D readonly ViewGeneration ====" "\n");
    test_codec(); test_rejections(); test_corruption(); test_provider(); test_rng_and_publish_failure(); test_expected_locator_revoke(); test_concurrent_build_serialization(); test_rebuild_failure_retires_current(); test_child_reopen(argv[0]);
    std::printf("==== ViewGeneration: %d/%d passed ====\n",total-failed,total); return failed ? 1 : 0;
}
