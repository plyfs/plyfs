// FA07.23：纯内存合成专项；不读写 .fpm/.fmo、不创建进程、Service 或挂载。
#include "runtime/service/bound_mount_operation_codec.h"
#include "runtime/service/persistent_mount_operation_codec.h"
#include "fixtures/fastfs_operation_golden.h"
#include <bcrypt.h>
#include <sddl.h>
#include <cstdio>
#include <cstring>
#include <functional>
#include <type_traits>

namespace fs = fastfs::service;
namespace legacy = fs::operation_codec;
static_assert(!std::is_convertible_v<fs::BoundMountOperation, fs::PersistentMountOperationRecord>);
static_assert(!std::is_invocable_v<decltype(&legacy::encode_operation_record), const fs::BoundMountOperation &, std::vector<uint8_t> *>);
namespace {
int passed = 0, failed = 0;
constexpr fs::BoundMountOperationCodecOptions enabled{true};
constexpr fs::BoundMountDefinitionCodecOptions definition_enabled{true};
void check(const char *name, bool ok) { std::printf("%s %s\n", ok ? "PASS" : "FAIL", name); ok ? ++passed : ++failed; }
fastfs_runtime_id id(uint8_t n) { fastfs_runtime_id out; fastfs_runtime_id_init(&out); out.bytes[0] = n; return out; }
std::vector<uint8_t> sid(const wchar_t *text) {
    PSID p = nullptr; if (!ConvertStringSidToSidW(text, &p)) return {};
    const auto *b = static_cast<uint8_t *>(p); std::vector<uint8_t> out(b, b + GetLengthSid(p)); LocalFree(p); return out;
}
std::vector<uint8_t> unhex(const char *text) {
    std::vector<uint8_t> out;
    auto digit = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    for (size_t i = 0; text[i]; i += 2) out.push_back((digit(text[i]) << 4) | digit(text[i + 1])); return out;
}
void put(std::vector<uint8_t> &b, size_t at, uint64_t n, size_t width = 4) {
    for (size_t i = 0; i < width; ++i) b[at + i] = static_cast<uint8_t>(n >> (i * 8));
}
uint32_t u32(const std::vector<uint8_t> &b, size_t at) {
    uint32_t n = 0; for (unsigned i = 0; i < 4; ++i) n |= uint32_t(b[at + i]) << (i * 8); return n;
}
bool rehash(std::vector<uint8_t> &bytes, size_t start = 0, size_t size = 0) {
    if (!size) size = bytes.size() - start;
    BCRYPT_ALG_HANDLE algorithm = nullptr; BCRYPT_HASH_HANDLE hash = nullptr;
    const bool ok = size >= 32 && BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) == 0 &&
        BCryptHashData(hash, bytes.data() + start, size - 32, 0) == 0 &&
        BCryptFinishHash(hash, bytes.data() + start + size - 32, 32, 0) == 0;
    if (hash) BCryptDestroyHash(hash); if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0); return ok;
}
fs::BoundMountOperation sample() {
    fs::BoundMountOperation v; auto &r = v.operation; auto &d = r.target_definition; auto &b = v.binding;
    r.request_key.client_id = id(1); r.request_key.request_id = id(2);
    r.record_revision = 10; r.service_epoch = 11; r.expected_catalog_revision = 6;
    r.owner_disposition = fs::PersistentMountOwnerDisposition::NoOwner;
    d.mount_id = id(9); d.revision = 7; d.frontend = FASTFS_FRONTEND_PROJFS;
    d.requested_budget_bytes = 4096; d.source = "D:\\source.zip";
    fastfs_mount_directory_identity_v1_init(&d.directory_identity);
    d.directory_identity.volume_serial = 7; d.directory_identity.file_id[0] = 5;
    b.installation_config_id = id(120); b.bootstrap_id = id(121); b.mount_id = d.mount_id;
    b.installation_parent = L"D:\\carrier"; b.anchor = b.installation_parent + L"\\v2";
    b.user_sid = L"S-1-5-21-1-2-3-1001"; b.provider_sid = L"S-1-5-80-1-2-3-4-5";
    b.leaf_path = b.anchor + L"\\" + b.user_sid + L"\\mounts\\09000000000000000000000000000000";
    d.mount_point.assign(b.leaf_path.begin(), b.leaf_path.end());
    uint8_t n = 1;
    for (auto *o : {&b.parent_identity, &b.anchor_identity, &b.user_identity, &b.mounts_identity, &b.leaf_identity}) {
        o->volume_serial = 7; o->file_id[0] = n++;
    }
    auto &f = v.user_facts; f.accepted_service_epoch = 11; f.manager_id[0] = 120; f.manager_pid = 77; f.manager_creation_time = 88;
    f.logon_luid_low = 1; f.logon_luid_high = 2; f.session_id = 3; f.integrity_rid = 0x2000;
    f.user_sid = sid(L"S-1-5-21-1-2-3-1001"); f.logon_sid = sid(L"S-1-5-5-1-2"); r.subject_sid = f.user_sid;
    fs::persistent_mount_worker_id(d.mount_id, &r.worker_id);
    fs::compute_bound_mount_operation_intent_digest(v, &r.intent_digest, enabled); return v;
}
bool cleared(const fs::BoundMountOperation &v) {
    return v.operation.subject_sid.empty() && fastfs_runtime_id_is_zero(&v.operation.target_definition.mount_id) &&
        v.binding.leaf_path.empty() && v.user_facts.manager_pid == 0 && v.user_facts.user_sid.empty();
}
void reject(const char *name, const std::vector<uint8_t> &b) {
    auto out = sample(); check(name, !fs::decode_bound_mount_operation(b, &out, enabled) && cleared(out));
}
void refresh(fs::BoundMountOperation &v) { fs::compute_bound_mount_operation_intent_digest(v, &v.operation.intent_digest, enabled); }
void legacy_compatibility() {
    const char *fixtures[]{golden::legacy1, golden::legacy2, golden::legacy3, golden::legacy4, golden::legacy5,
        golden::legacy6, golden::legacy7, golden::legacy8, golden::legacy9};
    const char *canonical[]{golden::canonical1, golden::canonical2, golden::canonical3, golden::legacy4,
        golden::legacy5, golden::legacy6, golden::legacy7, golden::legacy8, golden::legacy9};
    for (int i = 0; i < 9; ++i) {
        const auto bytes = unhex(fixtures[i]); fs::PersistentMountOperationRecord r; std::vector<uint8_t> again;
        check("legacy v1..v9 独立黄金输入可解码", legacy::decode_operation_record(bytes, &r));
        check("legacy 原 canonical 编码黄金字节保持", legacy::encode_operation_record(r, &again) && again == unhex(canonical[i]));
        reject("bound 新入口拒绝旧 envelope", bytes);
    }
}
void facts_codec() {
    auto f = sample().user_facts; std::vector<uint8_t> bytes{1}; fs::UserAdmissionFacts out = f;
    check("来源事实默认关闭", !fs::encode_user_admission_facts(f, &bytes) && bytes.empty());
    check("来源事实独立黄金布局", fs::encode_user_admission_facts(f, &bytes, enabled) && bytes == unhex(golden::facts));
    check("来源事实默认关闭读取清空", !fs::decode_user_admission_facts(bytes, &out) && out.user_sid.empty() && !out.manager_pid);
    check("来源事实完整往返", fs::decode_user_admission_facts(bytes, &out, enabled) &&
        fs::encode_user_admission_facts(out, &bytes, enabled) && bytes == unhex(golden::facts));
    f.session_id = f.logon_luid_low = f.logon_luid_high = 0;
    check("session/LUID 零值沿用 PeerIdentity 形状", fs::validate_user_admission_facts(f) &&
        fs::encode_user_admission_facts(f, &bytes, enabled) && fs::decode_user_admission_facts(bytes, &out, enabled));
    using Change = std::function<void(fs::UserAdmissionFacts &)>;
    const std::pair<const char *, Change> cases[]{
        {"facts schema 未知", [](auto &f) { f.schema_version = 2; }},
        {"facts 原 epoch 缺失", [](auto &f) { f.accepted_service_epoch = 0; }},
        {"facts Manager ID 缺失", [](auto &f) { f.manager_id.fill(0); }},
        {"facts PID 缺失", [](auto &f) { f.manager_pid = 0; }},
        {"facts creation-time 缺失", [](auto &f) { f.manager_creation_time = 0; }},
        {"facts integrity 缺失", [](auto &f) { f.integrity_rid = 0; }},
        {"facts 短 SID", [](auto &f) { f.user_sid = {1}; }},
        {"facts SID count 超出 buffer", [](auto &f) { f.user_sid[1] = 15; }},
        {"facts SID 超过 68", [](auto &f) { f.user_sid.resize(69); }},
        {"facts Logon SID 角色不对", [](auto &f) { f.logon_sid = f.user_sid; }},
    };
    for (const auto &c : cases) { auto bad = sample().user_facts; c.second(bad); bytes = {1};
        check(c.first, !fs::validate_user_admission_facts(bad) && !fs::encode_user_admission_facts(bad, &bytes, enabled) && bytes.empty()); }
    for (size_t at : {size_t(4), size_t(60), size_t(64), size_t(68)}) {
        bytes = unhex(golden::facts); put(bytes, at, UINT32_MAX); out = sample().user_facts;
        check("facts 长度/reserved 畸形拒绝且清空", !fs::decode_user_admission_facts(bytes, &out, enabled) && out.user_sid.empty());
    }
    for (size_t size : {size_t(0), size_t(71), size_t(119), size_t(208), size_t(209)}) {
        bytes = unhex(golden::facts); bytes.resize(size); if (size >= 8) put(bytes, 4, size);
        check("facts 截断/尾部/208 边界拒绝", !fs::decode_user_admission_facts(bytes, &out, enabled));
    }
    f = sample().user_facts; f.user_sid = sid(L"S-1-5-21-1-2-3-4-5-6-7-8-9-10-11-12-13-14");
    check("user SID 正好 68 字节可往返", f.user_sid.size() == 68 && fs::encode_user_admission_facts(f, &bytes, enabled) &&
        fs::decode_user_admission_facts(bytes, &out, enabled) && out.user_sid == f.user_sid);
}
void roundtrip(fs::BoundMountOperation v, const char *label) {
    std::vector<uint8_t> bytes, again; fs::BoundMountOperation out;
    check(label, fs::validate_bound_mount_operation(v) && fs::encode_bound_mount_operation(v, &bytes, enabled) &&
        fs::decode_bound_mount_operation(bytes, &out, enabled) && fs::encode_bound_mount_operation(out, &again, enabled) &&
        again == bytes && out.binding == v.binding && out.user_facts.user_sid == v.user_facts.user_sid);
}
void lifecycles() {
    using Phase = fs::PersistentMountOperationPhase; using Protocol = fs::PersistentMountLaunchProtocol;
    const std::string pipe = "\\\\.\\pipe\\fastfs-mount-" + std::string(32, '0');
    for (auto phase : {Phase::Accepted, Phase::LaunchArmed, Phase::WorkerIdentified, Phase::CatalogCommitted, Phase::Ready,
                      Phase::Cancelled, Phase::Removing, Phase::Removed, Phase::WorkerStartArmed}) {
        auto v = sample(); auto &r = v.operation; r.phase = phase;
        if (phase != Phase::Accepted && phase != Phase::Cancelled) { r.launch_attempts = 1; r.worker_control_pipe = pipe; r.launch_protocol = Protocol::LegacyUnpinned; }
        if (phase != Phase::Accepted && phase != Phase::Cancelled && phase != Phase::LaunchArmed) { r.worker_pid = 101; r.worker_creation_time = 102; }
        if (phase == Phase::CatalogCommitted || phase == Phase::Ready || phase == Phase::Removing || phase == Phase::Removed) r.committed_catalog_revision = 7;
        if (phase == Phase::WorkerStartArmed) r.launch_protocol = Protocol::JobPinnedGateV1;
        roundtrip(v, "既有九种 phase 规则完整 v10 往返");
    }
    for (bool scoped : {false, true}) {
        auto v = sample(); auto &r = v.operation; r.target_definition.lifetime = fs::MountLifetime::Temporary;
        r.target_definition.maximum_recovery_attempts = 1; r.target_definition.requested_budget_bytes = 0;
        r.target_definition.revision = 1; r.expected_catalog_revision = 0; r.phase = Phase::Removed;
        r.launch_protocol = scoped ? Protocol::TemporaryJobScopedV1 : Protocol::LegacyUnpinned;
        r.launch_attempts = 1; r.worker_control_pipe = pipe;
        if (scoped) { r.launcher_pid = 201; r.launcher_creation_time = 202; }
        else { r.worker_pid = 101; r.worker_creation_time = 102; }
        refresh(v); roundtrip(v, "Temporary 未提交 Removed 保留 commit=0 与 launcher 事实");
    }
    auto v = sample(); auto &r = v.operation; r.phase = Phase::LaunchArmed; r.launch_attempts = 2;
    r.launch_protocol = Protocol::LegacyUnpinned; r.worker_control_pipe = pipe;
    const fs::PersistentMountRetryAudit a{1, 5, 8, 9, 6, 91, 92, 7}; r.retry_history.assign(8, a);
    roundtrip(v, "retry 正好八项往返"); r.retry_history.push_back(a);
    std::vector<uint8_t> bytes{1}; check("retry 九项拒绝且清空", !fs::encode_bound_mount_operation(v, &bytes, enabled) && bytes.empty());
}
void binding_and_intent() {
    auto v = sample(); std::vector<uint8_t> bytes{1}; auto out = sample();
    check("operation 默认关闭编码", !fs::encode_bound_mount_operation(v, &bytes) && bytes.empty());
    check("operation 独立黄金字节", fs::encode_bound_mount_operation(v, &bytes, enabled) && bytes == unhex(golden::bound));
    check("operation 固定头与总量公式", u32(bytes, 8) == 10 && u32(bytes, 12) == bytes.size() && u32(bytes, 224) == 0 &&
        bytes.size() == 276 + u32(bytes, 228) + u32(bytes, 232) + u32(bytes, 236) + u32(bytes, 240));
    check("operation 默认关闭解码清空", !fs::decode_bound_mount_operation(bytes, &out) && cleared(out));
    fs::PersistentMountOperationRecord old;
    check("旧 operation reader 直接拒绝 v10", !legacy::decode_operation_record(bytes, &old));
    check("空输出指针拒绝", !fs::encode_bound_mount_operation(v, nullptr, enabled) &&
        !fs::decode_bound_mount_operation(bytes, nullptr, enabled) && !fs::encode_user_admission_facts(v.user_facts, nullptr, enabled) &&
        !fs::decode_user_admission_facts({}, nullptr, enabled) && !fs::compute_bound_mount_operation_intent_digest(v, nullptr, enabled));
    std::array<uint8_t, 32> hash = v.operation.intent_digest;
    check("意图计算默认关闭且清空", !fs::compute_bound_mount_operation_intent_digest(v, &hash) && hash == std::array<uint8_t, 32>{});
    using Change = std::function<void(fs::BoundMountOperation &)>;
    const std::pair<const char *, Change> cases[]{
        {"facts/user 与 subject 不同", [](auto &v) { v.user_facts.user_sid.back() ^= 1; }},
        {"binding/user 与 subject 不同", [](auto &v) { v.user_facts.user_sid.back() ^= 1; v.operation.subject_sid = v.user_facts.user_sid; refresh(v); }},
        {"binding bootstrap 改变不能复用旧意图", [](auto &v) { v.binding.bootstrap_id.bytes[1] ^= 1; }},
        {"leaf identity 一致改变仍须新意图", [](auto &v) { v.binding.leaf_identity.file_id[1] = 8; v.operation.target_definition.directory_identity.file_id[1] = 8; }},
        {"key 改变不能复用旧意图", [](auto &v) { v.operation.request_key.request_id.bytes[1] ^= 1; }},
        {"worker ID 不匹配", [](auto &v) { v.operation.worker_id = id(3); }},
        {"target revision 不连续", [](auto &v) { ++v.operation.target_definition.revision; refresh(v); }},
        {"Accepted 带 worker PID", [](auto &v) { v.operation.worker_pid = 101; }},
        {"phase 未知", [](auto &v) { v.operation.phase = fs::PersistentMountOperationPhase(10); }},
        {"启动协议混搭", [](auto &v) { v.operation.launch_protocol = fs::PersistentMountLaunchProtocol::JobPinnedGateV1; }},
        {"launcher 混搭", [](auto &v) { v.operation.launcher_pid = 201; }},
        {"owner 与 nonshared 混搭", [](auto &v) { v.operation.owner_disposition = fs::PersistentMountOwnerDisposition::OwnerPinRequired; }},
        {"shared grant 不支持", [](auto &v) { v.operation.shared_grant_id = id(3); v.operation.shared_grant_revision = 1; }},
        {"shared grant 结构头非法", [](auto &v) { v.operation.shared_grant_id.struct_size = 0; }},
        {"intent 损坏", [](auto &v) { v.operation.intent_digest[0] ^= 1; }},
    };
    for (const auto &c : cases) { auto bad = sample(); c.second(bad); bytes = {1};
        check(c.first, !fs::validate_bound_mount_operation(bad) && !fs::encode_bound_mount_operation(bad, &bytes, enabled) && bytes.empty()); }
    v = sample(); const auto original = v.operation.intent_digest;
    ++v.user_facts.accepted_service_epoch; ++v.user_facts.manager_pid; ++v.operation.service_epoch;
    check("历史来源/当前 epoch 不加入意图，也不建立认证", fs::compute_bound_mount_operation_intent_digest(v, &hash, enabled) && hash == original);
    v = sample(); v.operation.target_definition.source = "D:\\" + std::string(32765, 'a');
    v.operation.target_definition.upper_path = "D:\\" + std::string(32765, 'b'); refresh(v);
    roundtrip(v, "双 32KiB 路径完整容器往返");
}
void malformed_wire() {
    const auto good = unhex(golden::bound); const size_t d = 244 + u32(good, 228), facts = d + u32(good, 232);
    using Change = std::function<void(std::vector<uint8_t> &)>;
    const std::pair<const char *, Change> cases[]{
        {"magic 错误", [](auto &b) { b[0] ^= 1; }},
        {"未知 operation schema", [](auto &b) { put(b, 8, 11); }},
        {"total 不同", [](auto &b) { put(b, 12, b.size() - 1); }},
        {"record revision zero", [](auto &b) { put(b, 16, 0, 8); }},
        {"service epoch zero", [](auto &b) { put(b, 24, 0, 8); }},
        {"key ID header 错误", [](auto &b) { put(b, 32, 0); }},
        {"未知 phase", [](auto &b) { put(b, 148, 10); }},
        {"retry count overflow", [](auto &b) { put(b, 224, UINT32_MAX); }},
        {"retry count 与 payload 不同", [](auto &b) { put(b, 224, 8); }},
        {"subject length overflow", [](auto &b) { put(b, 228, UINT32_MAX); }},
        {"definition length overflow", [](auto &b) { put(b, 232, UINT32_MAX); }},
        {"pipe length overflow", [](auto &b) { put(b, 236, 257); }},
        {"facts length overflow", [](auto &b) { put(b, 240, 209); }},
        {"facts absent", [](auto &b) { put(b, 240, 0); }},
        {"subject SID count 超出缓冲区", [](auto &b) { b[245] = 15; }},
        {"v4 binding 损坏", [=](auto &b) { b[d + u32(b, 232) - 33] ^= 1; rehash(b, d, u32(b, 232)); }},
        {"facts 未知版本", [=](auto &b) { put(b, facts, 2); }},
        {"facts reserved 非零", [=](auto &b) { put(b, facts + 68, 1); }},
        {"facts 用户 SID 与 subject 不同", [=](auto &b) { b[facts + 72 + 27] ^= 1; }},
        {"记录未知尾部", [](auto &b) { b.insert(b.end() - 32, 1); put(b, 12, b.size()); }},
    };
    for (const auto &c : cases) { auto b = good; c.second(b); check("变异重签摘要成功", rehash(b)); reject(c.first, b); }
    auto b = good; b.back() ^= 1; reject("外层摘要损坏", b);
    for (size_t size : {size_t(0), size_t(275), size_t(276), good.size() - 1, fs::kBoundMountOperationMaxBytes, fs::kBoundMountOperationMaxBytes + 1}) {
        b = good; b.resize(size); if (size >= 32) { put(b, 12, size); rehash(b); } reject("截断/畸形128KiB边界及超限", b);
    }
    std::vector<uint8_t> db; const auto v = sample();
    fs::encode_persistent_mount_definition(v.operation.target_definition, &db);
    b = good; b.erase(b.begin() + d, b.begin() + facts); b.insert(b.begin() + d, db.begin(), db.end());
    put(b, 232, db.size()); put(b, 12, b.size()); rehash(b); reject("v10 不能嵌入 legacy definition", b);
    fs::encode_bound_mount_definition({v.operation.target_definition, v.binding}, &db, definition_enabled);
    b = unhex(golden::legacy4); const size_t old_d = 192 + u32(b, 180), old_end = old_d + u32(b, 184);
    b.erase(b.begin() + old_d, b.begin() + old_end); b.insert(b.begin() + old_d, db.begin(), db.end());
    put(b, 184, db.size()); put(b, 12, b.size()); rehash(b); fs::PersistentMountOperationRecord old;
    check("旧 envelope 嵌入 v4 必须拒绝", !legacy::decode_operation_record(b, &old));
}
}
int main() {
    legacy_compatibility(); facts_codec(); lifecycles(); binding_and_intent(); malformed_wire();
    std::printf("%d PASS / %d FAIL / 0 SKIP\n", passed, failed); return failed ? 1 : 0;
}
