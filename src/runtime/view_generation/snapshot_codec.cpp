#include "runtime/view_generation/snapshot_codec.h"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cstring>
#include <limits>

namespace fastfs::view_generation {
namespace {

constexpr uint8_t kMagic[] = {'F','A','1','0','D','V','1',0};
constexpr uint32_t kVersion = 1;
constexpr size_t kHeaderSize = 312;
constexpr size_t kArtifactDigestOffset = 264;
constexpr size_t kArtifactDigestSize = 32;
constexpr uint64_t kMinimumEntryBytes = 4 + 12 + 5 * 8 + 4 + 8 + 4 + 32 + 8;

void set_error(std::string *error, const char *message) {
    if (error) *error = message;
}
bool add(uint64_t a, uint64_t b, uint64_t *out) {
    if (b > std::numeric_limits<uint64_t>::max() - a) return false;
    *out = a + b; return true;
}
bool range(uint64_t offset, uint64_t count, uint64_t size) {
    return offset <= size && count <= size - offset;
}
void u32(std::vector<uint8_t> *out, uint32_t v) {
    for (unsigned i = 0; i != 4; ++i) out->push_back((uint8_t)(v >> (8 * i)));
}
void u64(std::vector<uint8_t> *out, uint64_t v) {
    for (unsigned i = 0; i != 8; ++i) out->push_back((uint8_t)(v >> (8 * i)));
}
uint32_t r32(const uint8_t *p) {
    uint32_t v = 0; for (unsigned i = 0; i != 4; ++i) v |= (uint32_t)p[i] << (8 * i); return v;
}
uint64_t r64(const uint8_t *p) {
    uint64_t v = 0; for (unsigned i = 0; i != 8; ++i) v |= (uint64_t)p[i] << (8 * i); return v;
}
void put32(std::vector<uint8_t> *out, size_t at, uint32_t v) {
    for (unsigned i = 0; i != 4; ++i) (*out)[at + i] = (uint8_t)(v >> (8 * i));
}
void put64(std::vector<uint8_t> *out, size_t at, uint64_t v) {
    for (unsigned i = 0; i != 8; ++i) (*out)[at + i] = (uint8_t)(v >> (8 * i));
}
bool equal_ordinal(const std::wstring &a, const std::wstring &b) {
    return a.size() <= INT_MAX && b.size() <= INT_MAX &&
        CompareStringOrdinal(a.data(), (int)a.size(), b.data(), (int)b.size(), TRUE) == CSTR_EQUAL;
}
bool less_ordinal(const std::wstring &a, const std::wstring &b) {
    return a.size() <= INT_MAX && b.size() <= INT_MAX &&
        CompareStringOrdinal(a.data(), (int)a.size(), b.data(), (int)b.size(), TRUE) == CSTR_LESS_THAN;
}
bool valid_path(const std::wstring &path) {
    if (path.empty()) return true;
    if (path.front() == L'\\' || path.front() == L'/' || path.back() == L'\\' || path.back() == L'/') return false;
    size_t start = 0;
    while (start < path.size()) {
        const size_t end = path.find(L'\\', start);
        const size_t stop = end == std::wstring::npos ? path.size() : end;
        if (stop == start) return false;
        const std::wstring part = path.substr(start, stop - start);
        if (part == L"." || part == L".." || part.find(L'/') != std::wstring::npos || part.find(L'\0') != std::wstring::npos) return false;
        if (end == std::wstring::npos) break;
        start = end + 1;
    }
    return true;
}
std::wstring parent(const std::wstring &path) {
    const size_t at = path.rfind(L'\\');
    return at == std::wstring::npos ? L"" : path.substr(0, at);
}
bool semantic_ok(const ViewEntry &e) {
    if (e.completeness != DirectoryCompleteness::Complete) return false;
    switch (e.kind) {
    case ViewEntryKind::Directory: return e.stat.is_directory && e.content_id.empty();
    case ViewEntryKind::ImmutableFile: return !e.stat.is_directory && !e.content_id.empty() && !e.opaque;
    case ViewEntryKind::Tombstone:
        return !e.stat.is_directory && e.content_id.empty() && !e.opaque && e.stat.file_size == 0 && e.stat.alloc_size == 0 && e.stat.creation_time == 0 && e.stat.last_access_time == 0 && e.stat.last_write_time == 0 && e.stat.attributes == 0 && e.stat.index_number == 0;
    case ViewEntryKind::Passthrough: return false;
    }
    return false;
}
void append_entry(std::vector<uint8_t> *out, const ViewEntry &e) {
    u32(out, (uint32_t)e.relative_path.size());
    for (wchar_t c : e.relative_path) u32(out, (uint16_t)c);
    u32(out, (uint32_t)e.kind); u32(out, (uint32_t)e.completeness); u32(out, e.opaque ? 1 : 0);
    u64(out, e.stat.file_size); u64(out, e.stat.alloc_size); u64(out, e.stat.creation_time); u64(out, e.stat.last_access_time); u64(out, e.stat.last_write_time); u32(out, e.stat.attributes); u64(out, e.stat.index_number); u32(out, e.stat.is_directory ? 1 : 0);
    out->insert(out->end(), e.content_id.bytes.begin(), e.content_id.bytes.end());
    u64(out, e.source_revision);
}
bool parse_entry(const uint8_t *data, uint64_t size, uint64_t *at, ViewEntry *e) {
    if (!range(*at, 4, size)) return false;
    uint32_t chars = r32(data + *at); *at += 4;
    uint64_t bytes = (uint64_t)chars * 4;
    if (!range(*at, bytes, size) || chars > INT_MAX) return false;
    e->relative_path.clear(); e->relative_path.reserve(chars);
    for (uint32_t i=0;i<chars;++i) { uint32_t c=r32(data+*at+i*4); if (c > 0xffff || c == 0) return false; e->relative_path.push_back((wchar_t)c); }
    *at += bytes;
    // kind/completeness/opaque + 五个 u64 + attributes + index + is_directory
    // + ContentId + source_revision；先覆盖后续每一项读取，不能依赖 struct 布局。
    if (!range(*at, 12 + 5 * 8 + 4 + 8 + 4 + 32 + 8, size)) return false;
    uint32_t kind=r32(data+*at); *at+=4; uint32_t complete=r32(data+*at); *at+=4; uint32_t opaque=r32(data+*at); *at+=4;
    if (kind > (uint32_t)ViewEntryKind::Tombstone || complete > (uint32_t)DirectoryCompleteness::Complete || opaque > 1) return false;
    e->kind=(ViewEntryKind)kind; e->completeness=(DirectoryCompleteness)complete; e->opaque=opaque != 0;
    e->stat.file_size=r64(data+*at); *at+=8; e->stat.alloc_size=r64(data+*at); *at+=8; e->stat.creation_time=r64(data+*at); *at+=8; e->stat.last_access_time=r64(data+*at); *at+=8; e->stat.last_write_time=r64(data+*at); *at+=8; e->stat.attributes=r32(data+*at); *at+=4; e->stat.index_number=r64(data+*at); *at+=8; uint32_t dir=r32(data+*at); *at+=4; if (dir > 1) return false; e->stat.is_directory=dir != 0;
    std::memcpy(e->content_id.bytes.data(), data+*at, 32); *at+=32;
    e->source_revision=r64(data+*at); *at+=8; return true;
}
void append_descriptor_prefix(std::vector<uint8_t> *out, const SnapshotDescriptor &d) {
    out->insert(out->end(), std::begin(kMagic), std::end(kMagic)); u32(out, kVersion); u32(out, (uint32_t)kHeaderSize);
    u64(out, 0); u64(out, (uint64_t)kHeaderSize); u64(out, d.payload_size); u64(out, d.entry_count); u64(out, d.provenance.source_generation);
    out->insert(out->end(), d.view_id.bytes, d.view_id.bytes + 16); out->insert(out->end(), d.generation_id.bytes, d.generation_id.bytes + 16); out->insert(out->end(), d.snapshot_id.bytes, d.snapshot_id.bytes + 16);
    out->insert(out->end(), d.provenance.source_digest.begin(), d.provenance.source_digest.end()); out->insert(out->end(), d.provenance.backend_digest.begin(), d.provenance.backend_digest.end()); out->insert(out->end(), d.provenance.layer_digest.begin(), d.provenance.layer_digest.end()); out->insert(out->end(), d.provenance.policy_digest.begin(), d.provenance.policy_digest.end()); out->insert(out->end(), d.manifest_digest.begin(), d.manifest_digest.end());
    out->insert(out->end(), 32, 0); u32(out, d.provenance.schema_version); out->insert(out->end(), 12, 0);
}
bool ids_ok(const SnapshotDescriptor &d) {
    return fastfs_runtime_id_is_valid(&d.view_id) && fastfs_runtime_id_is_valid(&d.generation_id) && fastfs_runtime_id_is_valid(&d.snapshot_id) && !fastfs_runtime_id_is_zero(&d.view_id) && !fastfs_runtime_id_is_zero(&d.generation_id) && !fastfs_runtime_id_is_zero(&d.snapshot_id);
}
} // namespace

bool sha256(const uint8_t *data, size_t size, Sha256 *output, std::string *error) {
    if (!output || (!data && size != 0) || size > ULONG_MAX) { set_error(error, "SHA-256 input is invalid"); return false; }
    BCRYPT_ALG_HANDLE alg = nullptr; BCRYPT_HASH_HANDLE hash = nullptr; bool ok = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0;
    if (ok) ok = BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) == 0;
    if (ok && size) ok = BCryptHashData(hash, const_cast<PUCHAR>(data), (ULONG)size, 0) == 0;
    if (ok) ok = BCryptFinishHash(hash, output->data(), (ULONG)output->size(), 0) == 0;
    if (hash) BCryptDestroyHash(hash); if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    if (!ok) set_error(error, "BCrypt SHA-256 failed"); return ok;
}

bool canonicalize_entries(const std::vector<ViewEntry> &input, std::vector<ViewEntry> *output, std::string *error) {
    if (!output || input.empty()) { set_error(error, "snapshot entries are empty"); return false; }
    *output = input;
    for (const auto &e : *output) if (e.relative_path.size() > INT_MAX || !valid_path(e.relative_path) || !semantic_ok(e)) { set_error(error, "entry path or semantics is invalid"); return false; }
    std::sort(output->begin(), output->end(), [](const ViewEntry &a, const ViewEntry &b) { return less_ordinal(a.relative_path, b.relative_path); });
    if (output->front().relative_path.empty() == false) { set_error(error, "root entry is missing"); return false; }
    size_t roots=0;
    for (size_t i=0;i<output->size();++i) {
        const auto &e=(*output)[i]; if (e.relative_path.empty()) { ++roots; if (e.kind != ViewEntryKind::Directory || e.completeness != DirectoryCompleteness::Complete) { set_error(error,"root is not complete directory"); return false; } }
        if (i && equal_ordinal((*output)[i-1].relative_path,e.relative_path)) { set_error(error,"duplicate ordinal path"); return false; }
        if (!e.relative_path.empty()) { auto it=std::lower_bound(output->begin(), output->end(), parent(e.relative_path), [](const ViewEntry &x,const std::wstring &p){return less_ordinal(x.relative_path,p);}); if (it==output->end() || !equal_ordinal(it->relative_path,parent(e.relative_path)) || it->kind != ViewEntryKind::Directory) { set_error(error,"parent directory is missing"); return false; } }
    }
    if (roots != 1) { set_error(error,"root is not unique"); return false; } return true;
}

bool encode_artifact(const SnapshotDescriptor &input, const std::vector<ViewEntry> &input_entries, std::vector<uint8_t> *output, SnapshotDescriptor *verified, std::string *error) {
    if (!output || !ids_ok(input) || !input.provenance.valid()) { set_error(error,"descriptor IDs or provenance are invalid"); return false; }
    std::vector<ViewEntry> entries; if (!canonicalize_entries(input_entries,&entries,error)) return false;
    std::vector<uint8_t> payload; for (const auto &e:entries) append_entry(&payload,e);
    SnapshotDescriptor d=input; d.schema_version=kVersion; d.entry_count=entries.size(); d.payload_size=payload.size();
    std::vector<uint8_t> semantic; u32(&semantic,d.schema_version); u32(&semantic,d.provenance.schema_version); u64(&semantic,d.provenance.source_generation); semantic.insert(semantic.end(),d.provenance.source_digest.begin(),d.provenance.source_digest.end()); semantic.insert(semantic.end(),d.provenance.backend_digest.begin(),d.provenance.backend_digest.end()); semantic.insert(semantic.end(),d.provenance.layer_digest.begin(),d.provenance.layer_digest.end()); semantic.insert(semantic.end(),d.provenance.policy_digest.begin(),d.provenance.policy_digest.end()); semantic.insert(semantic.end(),payload.begin(),payload.end());
    if (!sha256(semantic.data(),semantic.size(),&d.manifest_digest,error)) return false;
    output->clear(); output->reserve(kHeaderSize+payload.size()); append_descriptor_prefix(output,d); output->insert(output->end(),payload.begin(),payload.end()); put64(output,16,output->size());
    std::vector<uint8_t> hashable=*output;
    if (hashable.size() < kArtifactDigestOffset + kArtifactDigestSize) {
        set_error(error, "artifact header is truncated"); return false;
    }
    for (size_t i = kArtifactDigestOffset;
         i != kArtifactDigestOffset + kArtifactDigestSize; ++i) hashable[i] = 0;
    if (!sha256(hashable.data(),hashable.size(),&d.artifact_digest,error)) return false;
    std::copy(d.artifact_digest.begin(),d.artifact_digest.end(),output->begin()+kArtifactDigestOffset);
    if (verified) *verified=d; return true;
}

bool decode_artifact(const void *raw, size_t size, Artifact *output, std::string *error) {
    if (!raw || !output || size < kHeaderSize) { set_error(error,"artifact is truncated"); return false; }
    const auto *data=static_cast<const uint8_t *>(raw); if (std::memcmp(data,kMagic,sizeof(kMagic)) != 0 || r32(data+8)!=kVersion || r32(data+12)!=kHeaderSize || r64(data+16)!=size || r64(data+24)!=kHeaderSize) { set_error(error,"artifact header is invalid"); return false; }
    if (r32(data + 296) != ViewSnapshotProvenance::kSchemaVersion) { set_error(error,"provenance schema is invalid"); return false; }
    for (size_t i=300;i<312;++i) if(data[i] != 0) { set_error(error,"artifact reserved bytes are nonzero"); return false; }
    const uint64_t payload_size=r64(data+32), count=r64(data+40); if (!range(kHeaderSize,payload_size,size) || kHeaderSize+payload_size != size) { set_error(error,"artifact extent is invalid"); return false; }
    Artifact parsed{}; parsed.descriptor.schema_version=kVersion; parsed.descriptor.payload_size=payload_size; parsed.descriptor.entry_count=count; parsed.descriptor.provenance.schema_version=r32(data+296); parsed.descriptor.provenance.source_generation=r64(data+48);
    fastfs_runtime_id_init(&parsed.descriptor.view_id); fastfs_runtime_id_init(&parsed.descriptor.generation_id); fastfs_runtime_id_init(&parsed.descriptor.snapshot_id); std::memcpy(parsed.descriptor.view_id.bytes,data+56,16); std::memcpy(parsed.descriptor.generation_id.bytes,data+72,16); std::memcpy(parsed.descriptor.snapshot_id.bytes,data+88,16);
    std::memcpy(parsed.descriptor.provenance.source_digest.data(),data+104,32); std::memcpy(parsed.descriptor.provenance.backend_digest.data(),data+136,32); std::memcpy(parsed.descriptor.provenance.layer_digest.data(),data+168,32); std::memcpy(parsed.descriptor.provenance.policy_digest.data(),data+200,32); std::memcpy(parsed.descriptor.manifest_digest.data(),data+232,32); std::memcpy(parsed.descriptor.artifact_digest.data(),data+264,32);
    if (!ids_ok(parsed.descriptor) || !parsed.descriptor.provenance.valid()) { set_error(error,"artifact IDs or provenance are invalid"); return false; }
    std::vector<uint8_t> hashable(data,data+size);
    for (size_t i = kArtifactDigestOffset;
         i != kArtifactDigestOffset + kArtifactDigestSize; ++i) hashable[i] = 0;
    Sha256 digest{};
    if (!sha256(hashable.data(),hashable.size(),&digest,error) || digest != parsed.descriptor.artifact_digest) { set_error(error,"artifact digest mismatches"); return false; }
    // 每一条至少包含空路径长度字段和完整固定 semantic fields。摘要正确的
    // 恶意 count 也必须在 reserve 前被 payload 物理上界拒绝，不能抛 bad_alloc。
    if (count > SIZE_MAX || count > payload_size / kMinimumEntryBytes) {
        set_error(error,"entry count is too large for payload"); return false;
    }
    uint64_t at=kHeaderSize; parsed.entries.reserve((size_t)count);
    for (uint64_t i=0;i<count;++i) { ViewEntry e; if (!parse_entry(data,size,&at,&e)) { set_error(error,"entry extent is invalid"); return false; } parsed.entries.push_back(std::move(e)); }
    if (at != size) { set_error(error,"artifact has trailing payload"); return false; }
    std::vector<ViewEntry> canonical; if (!canonicalize_entries(parsed.entries,&canonical,error) || canonical.size()!=parsed.entries.size()) return false;
    for(size_t i=0;i<canonical.size();++i) if (!equal_ordinal(canonical[i].relative_path,parsed.entries[i].relative_path)) { set_error(error,"entries are not canonical order"); return false; }
    std::vector<uint8_t> semantic; u32(&semantic,parsed.descriptor.schema_version); u32(&semantic,parsed.descriptor.provenance.schema_version); u64(&semantic,parsed.descriptor.provenance.source_generation); semantic.insert(semantic.end(),parsed.descriptor.provenance.source_digest.begin(),parsed.descriptor.provenance.source_digest.end()); semantic.insert(semantic.end(),parsed.descriptor.provenance.backend_digest.begin(),parsed.descriptor.provenance.backend_digest.end()); semantic.insert(semantic.end(),parsed.descriptor.provenance.layer_digest.begin(),parsed.descriptor.provenance.layer_digest.end()); semantic.insert(semantic.end(),parsed.descriptor.provenance.policy_digest.begin(),parsed.descriptor.provenance.policy_digest.end()); semantic.insert(semantic.end(),data+kHeaderSize,data+size);
    if (!sha256(semantic.data(),semantic.size(),&digest,error) || digest != parsed.descriptor.manifest_digest) { set_error(error,"manifest digest mismatches"); return false; }
    *output=std::move(parsed); return true;
}

std::wstring runtime_id_hex(const fastfs_runtime_id &id) { static constexpr wchar_t digits[]=L"0123456789abcdef"; if (!fastfs_runtime_id_is_valid(&id)) return {}; std::wstring out; out.reserve(32); for(uint8_t b:id.bytes){out.push_back(digits[b>>4]);out.push_back(digits[b&15]);} return out; }

} // namespace fastfs::view_generation
