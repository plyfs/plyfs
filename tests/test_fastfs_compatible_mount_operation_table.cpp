// FA07.24：纯内存黄金输入；无文件、进程、Service、挂载或认证上下文。
#include "runtime/service/compatible_mount_operation_table.h"
#include "runtime/service/persistent_mount_operation_codec.h"
#include "fixtures/fastfs_operation_golden.h"
#include <bcrypt.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <type_traits>

namespace fs = fastfs::service;
namespace old = fs::operation_codec;
using Bytes = std::vector<uint8_t>;
using Records = std::vector<Bytes>;
using Table = fs::CompatibleMountOperationTable;
static_assert(!std::is_convertible_v<fs::CompatibleMountOperation, fs::PersistentMountOperationRecord>);
static_assert(!std::is_convertible_v<fs::BoundMountOperation, fs::LegacyMountOperation>);
namespace {
constexpr fs::CompatibleMountOperationTableOptions enabled{true};
constexpr fs::BoundMountOperationCodecOptions bound_enabled{true};
int passed = 0, failed = 0;
void check(const char *name, bool ok) {
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", name); ok ? ++passed : ++failed;
}
void require(bool ok) {
    if (!ok) { check("专项 fixture 构造有效", false); std::exit(1); }
}
Bytes unhex(const char *text) {
    Bytes out;
    auto digit = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    for (size_t i = 0; text[i]; i += 2) out.push_back((digit(text[i]) << 4) | digit(text[i + 1]));
    return out;
}
uint32_t u32(const Bytes &b, size_t at) {
    uint32_t n = 0; for (unsigned i = 0; i < 4; ++i) n |= uint32_t(b.at(at + i)) << (8 * i); return n;
}
void put(Bytes &b, size_t at, uint32_t n) {
    for (unsigned i = 0; i < 4; ++i) b.at(at + i) = uint8_t(n >> (8 * i));
}
void rehash(Bytes &b) {
    BCRYPT_ALG_HANDLE algorithm = nullptr; BCRYPT_HASH_HANDLE hash = nullptr;
    const bool ok = b.size() >= 32 &&
        BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) == 0 &&
        BCryptHashData(hash, b.data(), b.size() - 32, 0) == 0 &&
        BCryptFinishHash(hash, b.data() + b.size() - 32, 32, 0) == 0;
    if (hash) BCryptDestroyHash(hash); if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    require(ok);
}
Bytes retag(Bytes bytes, uint8_t client, uint8_t request, uint32_t client_size = 24, uint32_t request_size = 24) {
    fs::PersistentMountOperationRecord r;
    require(old::decode_operation_record(bytes, &r));
    r.request_key.client_id.bytes[0] = client; r.request_key.request_id.bytes[0] = request;
    r.request_key.client_id.struct_size = client_size; r.request_key.request_id.struct_size = request_size;
    Bytes definition;
    require(fs::encode_persistent_mount_definition(old::digest_canonical_definition(r.target_definition), &definition) &&
        old::compute_operation_intent_digest(r.request_key, r.subject_sid, r.expected_catalog_revision, definition, &r.intent_digest));
    std::memcpy(bytes.data() + 32, &r.request_key.client_id, 24);
    std::memcpy(bytes.data() + 56, &r.request_key.request_id, 24);
    std::memcpy(bytes.data() + 80, r.intent_digest.data(), 32);
    rehash(bytes); require(old::decode_operation_record(bytes, &r)); return bytes;
}
fs::BoundMountOperation bound() {
    fs::BoundMountOperation v;
    require(fs::decode_bound_mount_operation(unhex(golden::bound), &v, bound_enabled)); return v;
}
Bytes encode(fs::BoundMountOperation v) {
    Bytes bytes;
    require(fs::compute_bound_mount_operation_intent_digest(v, &v.operation.intent_digest, bound_enabled) &&
        fs::encode_bound_mount_operation(v, &bytes, bound_enabled)); return bytes;
}
// 所有字段经现有 canonical encoder 比较；同时比较 legacy 原 envelope 版本。
Records snapshot(const Table &table) {
    Records result;
    for (const auto &entry : table) {
        Bytes bytes;
        std::visit([&](const auto &v) {
            if constexpr (std::is_same_v<std::decay_t<decltype(v)>, fs::LegacyMountOperation>) {
                require(old::encode_operation_record(v.operation, &bytes));
                bytes.insert(bytes.begin(), 4, 0); put(bytes, 0, v.schema_version);
            } else {
                require(fs::encode_bound_mount_operation(v, &bytes, bound_enabled));
                bytes.insert(bytes.begin(), 4, 0); put(bytes, 0, 10);
            }
        }, entry);
        result.push_back(std::move(bytes));
    }
    return result;
}
Table seed() {
    Table out;
    require(fs::read_compatible_mount_operation_table(
        {retag(unhex(golden::legacy4), 5, 6), unhex(golden::bound)}, &out, enabled)); return out;
}
void reject(const char *name, const Records &input) {
    const auto original = input; auto out = seed(); const auto before = snapshot(out);
    check(name, !fs::read_compatible_mount_operation_table(input, &out, enabled) &&
        snapshot(out) == before && input == original);
}
size_t lengths(const Bytes &bytes) {
    const auto v = u32(bytes, 8);
    if (v == 10) return 228 + size_t(u32(bytes, 224)) * 56;
    size_t at = 172 + (v >= 3 ? 4 : 0) + (v >= 4 ? 4 : 0) + (v == 9 ? 32 : 0) + (v == 8 ? 12 : 0);
    if (v == 6 || v == 9) at += 4 + size_t(u32(bytes, at)) * 56;
    return at;
}
Bytes definition(const Bytes &bytes) {
    const size_t at = lengths(bytes), start = at + (u32(bytes, 8) == 10 ? 16 : 12) + u32(bytes, at);
    return Bytes(bytes.begin() + start, bytes.begin() + start + u32(bytes, at + 4));
}
Bytes replace_definition(Bytes bytes, const Bytes &replacement) {
    const size_t at = lengths(bytes), start = at + (u32(bytes, 8) == 10 ? 16 : 12) + u32(bytes, at);
    bytes.erase(bytes.begin() + start, bytes.begin() + start + u32(bytes, at + 4));
    bytes.insert(bytes.begin() + start, replacement.begin(), replacement.end());
    put(bytes, at + 4, replacement.size()); put(bytes, 12, bytes.size()); rehash(bytes); return bytes;
}
void valid_tables() {
    auto out = seed(); const auto before = snapshot(out);
    check("默认关闭保留原表", !fs::read_compatible_mount_operation_table({}, &out) && snapshot(out) == before);
    check("null 输出拒绝", !fs::read_compatible_mount_operation_table({}, nullptr, enabled));
    check("显式启用空表可替换旧表", fs::read_compatible_mount_operation_table({}, &out, enabled) && out.empty());
    const char *fixtures[]{golden::legacy1, golden::legacy2, golden::legacy3, golden::legacy4, golden::legacy5,
        golden::legacy6, golden::legacy7, golden::legacy8, golden::legacy9};
    const char *canonical[]{golden::canonical1, golden::canonical2, golden::canonical3, golden::legacy4,
        golden::legacy5, golden::legacy6, golden::legacy7, golden::legacy8, golden::legacy9};
    Records mixed{unhex(golden::bound)};
    for (size_t i = 0; i < 9; ++i) {
        const Records input{unhex(fixtures[i])}; const auto original = input;
        const bool ok = fs::read_compatible_mount_operation_table(input, &out, enabled) && out.size() == 1 &&
            std::holds_alternative<fs::LegacyMountOperation>(out[0]);
        Bytes again;
        check("v1..v9 原版本及完整 legacy 黄金对象保留", ok &&
            std::get<fs::LegacyMountOperation>(out[0]).schema_version == i + 1 &&
            old::encode_operation_record(std::get<fs::LegacyMountOperation>(out[0]).operation, &again) &&
            again == unhex(canonical[i]) && input == original);
        mixed.push_back(retag(input[0], uint8_t(10 - i), 2));
    }
    const auto original = mixed;
    check("v1..v10 合法混合输入整体读取且不改输入", fs::read_compatible_mount_operation_table(mixed, &out, enabled) &&
        out.size() == 10 && mixed == original);
    bool sorted = out.size() == 10 && std::holds_alternative<fs::BoundMountOperation>(out[0]);
    for (size_t i = 1; sorted && i < out.size(); ++i)
        sorted = std::get<fs::LegacyMountOperation>(out[i]).operation.request_key.client_id.bytes[0] == i + 1;
    check("跨两种完整类型按 client ID 排序", sorted);
    Bytes again;
    check("bound binding/facts/全部字段完整保留", std::holds_alternative<fs::BoundMountOperation>(out[0]) &&
        fs::encode_bound_mount_operation(std::get<fs::BoundMountOperation>(out[0]), &again, bound_enabled) && again == unhex(golden::bound));
    std::reverse(mixed.begin(), mixed.end()); const auto sorted_before = snapshot(out);
    check("输入排列不影响整表结果", fs::read_compatible_mount_operation_table(mixed, &out, enabled) && snapshot(out) == sorted_before);
    check("兼容 ABI 头不改变同 client 的 request ID 排序", fs::read_compatible_mount_operation_table(
        {retag(unhex(golden::legacy4), 1, 9), unhex(golden::bound), retag(unhex(golden::legacy4), 1, 1, 32, 28)}, &out, enabled) &&
        std::get<fs::LegacyMountOperation>(out[0]).operation.request_key.request_id.bytes[0] == 1 &&
        std::holds_alternative<fs::BoundMountOperation>(out[1]) &&
        std::get<fs::LegacyMountOperation>(out[2]).operation.request_key.request_id.bytes[0] == 9);
    // 上面的混合表含同 mount ID 的多个 active/终态；reader 不取代 accept 的冲突判定。
    for (auto phase : {fs::PersistentMountOperationPhase::Cancelled, fs::PersistentMountOperationPhase::Removed}) {
        auto v = bound(); auto &r = v.operation; r.phase = phase;
        if (phase == fs::PersistentMountOperationPhase::Removed) {
            r.launch_attempts = 1; r.launch_protocol = fs::PersistentMountLaunchProtocol::LegacyUnpinned;
            r.worker_control_pipe = "\\\\.\\pipe\\fastfs-mount-" + std::string(32, '0');
            r.worker_pid = 101; r.worker_creation_time = 102; r.committed_catalog_revision = 7;
        }
        const auto bytes = encode(v);
        check("bound 终态仍保留完整 binding/facts", fs::read_compatible_mount_operation_table({bytes}, &out, enabled) &&
            std::holds_alternative<fs::BoundMountOperation>(out[0]) &&
            fs::encode_bound_mount_operation(std::get<fs::BoundMountOperation>(out[0]), &again, bound_enabled) && again == bytes);
        auto unknown = bytes; put(unknown, 8, 11); rehash(unknown);
        reject("终态不豁免未知版本整表拒绝", {unhex(golden::legacy4), unknown});
    }
    Records full;
    for (size_t i = 0; i < fs::kCompatibleMountOperationTableMaxRecords; ++i)
        full.push_back(retag(unhex(golden::legacy4), uint8_t(128 - i), 2));
    check("128 条预算边界完整成功", fs::kCompatibleMountOperationTableMaxRecords == 128 &&
        fs::read_compatible_mount_operation_table(full, &out, enabled) && out.size() == 128);
    full.push_back(unhex(golden::bound)); reject("129 条整表拒绝并保留原表", full);
}
void invalid_tables() {
    const auto legacy = unhex(golden::legacy4), fresh = unhex(golden::bound);
    reject("相同 legacy key 重复拒绝", {legacy, legacy});
    reject("兼容 ABI 扩展头不能绕过重复 key 拒绝", {legacy, retag(legacy, 1, 2, 32, 28)});
    reject("相同 bound key 重复拒绝", {fresh, fresh});
    reject("跨 legacy/bound 同 key 拒绝", {legacy, fresh});
    auto v = bound(); v.binding.bootstrap_id.bytes[1] ^= 1;
    reject("同 key 不同完整 binding 拒绝", {fresh, encode(v)});
    v = bound(); v.operation.phase = fs::PersistentMountOperationPhase::Cancelled;
    reject("终态同 key 也不能合并", {unhex(golden::legacy2), encode(v)});
    for (uint32_t version : {0u, 11u, UINT32_MAX}) {
        auto bad = fresh; put(bad, 8, version); rehash(bad);
        for (size_t position = 0; position < 3; ++position) {
            Records input{legacy, retag(legacy, 3, 4)}; input.insert(input.begin() + position, bad);
            reject("首/中/尾未知版本均不交付部分表", input);
        }
        Table empty;
        check("未知项不是成功空表", !fs::read_compatible_mount_operation_table({bad}, &empty, enabled) && empty.empty());
    }
    for (size_t size : {size_t(0), size_t(8), size_t(11), size_t(15), size_t(47), size_t(151), size_t(171), size_t(179), size_t(191), fresh.size() - 1}) {
        auto bad = fresh; bad.resize(size); reject("截断字节不能交付部分表", {legacy, bad});
    }
    auto bad = fresh; bad[0] ^= 1; rehash(bad); reject("错误 magic 整表拒绝", {bad});
    bad = fresh; bad.back() ^= 1; reject("损坏 digest 整表拒绝", {legacy, bad});
    bad = fresh; put(bad, 12, bad.size() - 1); rehash(bad); reject("错误 total 整表拒绝", {bad});
    bad = fresh; put(bad, 148, 10); rehash(bad); reject("未知 phase 整表拒绝", {bad});
    bad = fresh; put(bad, 240, 0); rehash(bad); reject("缺少来源事实整表拒绝", {bad});
    bad = fresh; bad.push_back(0); put(bad, 12, bad.size()); rehash(bad); reject("额外尾部整表拒绝", {bad});
    reject("超过单条 128 KiB 预算拒绝", {Bytes(fs::kBoundMountOperationMaxBytes + 1)});
    reject("旧 envelope 搭新 definition 拒绝", {replace_definition(legacy, definition(fresh))});
    reject("新 envelope 搭旧 definition 拒绝", {replace_definition(fresh, definition(legacy))});
    for (const char *fixture : {golden::legacy1, golden::legacy2, golden::legacy3, golden::legacy4, golden::legacy5,
                               golden::legacy6, golden::legacy7, golden::legacy8, golden::legacy9}) {
        const auto original = unhex(fixture); const size_t at = lengths(original), start = at + 12;
        for (size_t size : {size_t(0), size_t(1), size_t(7), size_t(8), size_t(69)}) {
            bad = original; bad.erase(bad.begin() + start, bad.begin() + start + u32(bad, at));
            Bytes sid(size, 0); if (size) sid[0] = SID_REVISION; if (size > 1) sid[1] = 15;
            bad.insert(bad.begin() + start, sid.begin(), sid.end()); put(bad, at, size);
            put(bad, 12, bad.size()); rehash(bad);
            reject("v1..v9 畸形 SID 在 OS helper 前拒绝", {bad});
        }
    }
    Records too_many(129); reject("超预算不把损坏空项当空表", too_many);
}
} // namespace
int main() {
    valid_tables(); invalid_tables();
    std::printf("%d PASS / %d FAIL / 0 SKIP\n", passed, failed); return failed ? 1 : 0;
}
