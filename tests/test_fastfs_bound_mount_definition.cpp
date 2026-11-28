// FA07.22：全部为合成字节与内存对象；不创建目录、catalog、进程、Service 或挂载。
#include "runtime/service/bound_mount_definition_codec.h"
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <functional>
#include <type_traits>

namespace fs = fastfs::service;
namespace fm = fastfs::manager;
static_assert(!std::is_convertible_v<fs::BoundMountDefinition, fs::PersistentMountDefinition>);
static_assert(!std::is_invocable_v<decltype(&fs::encode_persistent_mount_definition),
    const fs::BoundMountDefinition &, std::vector<uint8_t> *>);
namespace {
int passed = 0, failed = 0;
const fs::BoundMountDefinitionCodecOptions enabled{true};
void check(const char *name, bool ok) {
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", name); ok ? ++passed : ++failed;
}
fastfs_runtime_id id(uint8_t n) {
    fastfs_runtime_id value; fastfs_runtime_id_init(&value); value.bytes[0] = n; return value;
}
std::string utf8(const std::wstring &value) {
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), value.size(), nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};
    std::string out(size, 0);
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), value.size(), out.data(), size, nullptr, nullptr);
    return out;
}
void paths(fs::BoundMountDefinition &v) {
    auto &b = v.binding;
    b.anchor = b.installation_parent + L"\\v2";
    b.leaf_path = b.anchor + L"\\" + b.user_sid + L"\\mounts\\09000000000000000000000000000000";
    v.definition.mount_point = utf8(b.leaf_path);
}
fs::BoundMountDefinition sample() {
    fs::BoundMountDefinition v;
    auto &d = v.definition; auto &b = v.binding;
    d.mount_id = id(9); d.revision = 7; d.frontend = FASTFS_FRONTEND_PROJFS;
    d.requested_budget_bytes = 4096; d.source = "D:\\source.zip";
    fastfs_mount_directory_identity_v1_init(&d.directory_identity);
    d.directory_identity.volume_serial = 7; d.directory_identity.file_id[0] = 5;
    b.installation_config_id = id(120); b.bootstrap_id = id(121); b.mount_id = d.mount_id;
    b.installation_parent = L"D:\\carrier"; b.user_sid = L"S-1-5-21-1-2-3-1001";
    b.provider_sid = L"S-1-5-80-1-2-3-4-5"; // 仅合成形状，不证明实际 provider。
    uint8_t n = 1;
    for (auto *o : {&b.parent_identity, &b.anchor_identity, &b.user_identity, &b.mounts_identity, &b.leaf_identity}) {
        o->volume_serial = 7; o->file_id[0] = n++;
    }
    paths(v); return v;
}
uint32_t u32(const std::vector<uint8_t> &b, size_t p) {
    uint32_t n = 0; for (unsigned i = 0; i < 4; ++i) n |= uint32_t(b[p + i]) << (8 * i); return n;
}
void put(std::vector<uint8_t> &b, size_t p, uint32_t n) {
    for (unsigned i = 0; i < 4; ++i) b[p + i] = static_cast<uint8_t>(n >> (8 * i));
}
bool rehash(std::vector<uint8_t> &b) {
    BCRYPT_ALG_HANDLE algorithm = nullptr; BCRYPT_HASH_HANDLE hash = nullptr;
    const bool ok = b.size() >= 32 &&
        BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) == 0 &&
        BCryptHashData(hash, b.data(), static_cast<ULONG>(b.size() - 32), 0) == 0 &&
        BCryptFinishHash(hash, b.data() + b.size() - 32, 32, 0) == 0;
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    return ok;
}
std::string hex(const uint8_t *b, size_t size) {
    const char *digits = "0123456789abcdef"; std::string out;
    for (size_t i = 0; i < size; ++i) { out += digits[b[i] >> 4]; out += digits[b[i] & 15]; } return out;
}
bool cleared(const fs::BoundMountDefinition &v) {
    return fastfs_runtime_id_is_zero(&v.definition.mount_id) && v.definition.source.empty() &&
        v.binding.leaf_path.empty() && v.binding.leaf_identity.volume_serial == 0;
}
void reject(const char *name, const std::vector<uint8_t> &bytes) {
    auto out = sample(); check(name, !fs::decode_bound_mount_definition(bytes, &out, enabled) && cleared(out));
}
void legacy_golden() {
    // 独立 Python struct('<...') + hashlib 按冻结布局产生的内容摘要；不调用被测 encoder 生成期望值。
    const char *digests[] = {
        "f861d2a6ee10e43ae30adc2bd6cd029410c930d26aece5f0500def1329110e9c",
        "ad86ba4baa2733f6776a7cd3d344f777bfae61b06dd0e93f3145ad02afa55274",
        "059f56c5eeafd52d3a7f3852f5ebd13cbd9617b1ca62471163134fc3b092a2fb",
        "cc45b3c8da92ab148415d959777995b2065fb7f900749f248fa8160cf307f95b"};
    const size_t sizes[]{231, 235, 263, 263};
    const uint32_t versions[]{1, 2, 3, 3};
    for (int i = 0; i < 4; ++i) {
        auto d = sample().definition; d.mount_point = "D:\\carrier";
        if (i < 2) fastfs_mount_directory_identity_v1_clear(&d.directory_identity);
        if (i % 2) { d.lifetime = fs::MountLifetime::Temporary; d.maximum_recovery_attempts = 1; }
        std::vector<uint8_t> bytes, again; fs::PersistentMountDefinition out;
        const bool ok = fs::encode_persistent_mount_definition(d, &bytes);
        check("legacy v1/v2/v3 固定长度、版本与独立黄金摘要", ok && bytes.size() == sizes[i] &&
            u32(bytes, 8) == versions[i] && hex(bytes.data() + bytes.size() - 32, 32) == digests[i]);
        check("legacy 解码再编码逐字节不变", ok && fs::decode_persistent_mount_definition(bytes, &out) &&
            fs::encode_persistent_mount_definition(out, &again) && again == bytes);
        reject("新入口不接收 legacy，失败清空", bytes);
    }
}
void roundtrip() {
    auto v = sample(); std::vector<uint8_t> bytes{1}; auto out = sample();
    check("默认关闭编码并清空输出", !fs::encode_bound_mount_definition(v, &bytes) && bytes.empty());
    check("空输出指针拒绝", !fs::encode_bound_mount_definition(v, nullptr, enabled) &&
        !fs::decode_bound_mount_definition({}, nullptr, enabled));
    for (int temporary = 0; temporary < 2; ++temporary) {
        if (temporary) { v.definition.lifetime = fs::MountLifetime::Temporary; v.definition.maximum_recovery_attempts = 1; }
        check("完整只读 v4 编码", fs::validate_bound_mount_definition(v) && fs::encode_bound_mount_definition(v, &bytes, enabled));
        if (bytes.empty()) continue;
        std::vector<uint8_t> binding; fm::encode_carrier_binding(v.binding, &binding);
        const size_t identity = 180 + v.definition.source.size() + v.definition.mount_point.size();
        const size_t length = identity + 28;
        check("v4 固定字段偏移、长度与完整 binding 字节", u32(bytes, 8) == 4 && u32(bytes, 12) == bytes.size() &&
            u32(bytes, 24) == sizeof(fastfs_runtime_id) && u32(bytes, 176) == uint32_t(v.definition.lifetime) &&
            u32(bytes, identity) == 1 && u32(bytes, length) == binding.size() &&
            bytes.size() == 244 + v.definition.source.size() + v.definition.mount_point.size() + binding.size() &&
            std::equal(binding.begin(), binding.end(), bytes.begin() + length + 4));
        check("默认关闭解码并清空输出", !fs::decode_bound_mount_definition(bytes, &out) && cleared(out));
        check("完整 binding 往返与 canonical 字节不变", fs::decode_bound_mount_definition(bytes, &out, enabled) &&
            out.binding == v.binding && out.definition.lifetime == v.definition.lifetime);
        std::vector<uint8_t> again, old_input, old_output;
        check("全部旧字段往返保持且不改输入", fs::encode_persistent_mount_definition(v.definition, &old_input) &&
            fs::encode_persistent_mount_definition(out.definition, &old_output) && old_input == old_output &&
            fs::encode_bound_mount_definition(out, &again, enabled) && again == bytes);
        fs::PersistentMountDefinition legacy;
        check("SUBMIT 共用旧 decoder 拒绝 v4", !fs::decode_persistent_mount_definition(bytes, &legacy) &&
            fastfs_runtime_id_is_zero(&legacy.mount_id));
    }
}
void object_rejections() {
    using Change = std::function<void(fs::BoundMountDefinition &)>;
    const std::pair<const char *, Change> cases[]{
        {"mount ID 不同", [](auto &v) { v.definition.mount_id = id(10); }},
        {"mount 路径不同", [](auto &v) { v.definition.mount_point += "x"; }},
        {"mount 路径别名", [](auto &v) { v.definition.mount_point[0] = 'd'; }},
        {"leaf serial 不同", [](auto &v) { ++v.definition.directory_identity.volume_serial; }},
        {"leaf FileId 不同", [](auto &v) { ++v.definition.directory_identity.file_id[0]; }},
        {"identity absent", [](auto &v) { fastfs_mount_directory_identity_v1_clear(&v.definition.directory_identity); }},
        {"identity 未知版本", [](auto &v) { ++v.definition.directory_identity.identity_version; }},
        {"binding 未知版本", [](auto &v) { ++v.binding.schema_version; }},
        {"config ID absent", [](auto &v) { v.binding.installation_config_id = {}; }},
        {"bootstrap ID absent", [](auto &v) { v.binding.bootstrap_id = {}; }},
        {"用户冒用 provider SID", [](auto &v) { v.binding.user_sid = v.binding.provider_sid; paths(v); }},
        {"用户使用 SYSTEM SID", [](auto &v) { v.binding.user_sid = L"S-1-5-18"; paths(v); }},
        {"provider 使用用户 SID", [](auto &v) { v.binding.provider_sid = v.binding.user_sid; }},
        {"只读标志 absent", [](auto &v) { v.definition.flags = 0; }},
        {"COW", [](auto &v) { v.definition.flags |= FASTFS_MOUNT_FLAG_COPY_ON_WRITE; }},
        {"shared", [](auto &v) { v.definition.shared_base_section = true; }},
        {"nonshared descriptor", [](auto &v) { v.definition.shared_object_descriptor = {1}; }},
        {"revision zero", [](auto &v) { v.definition.revision = 0; }},
        {"source 相对路径", [](auto &v) { v.definition.source = "source.zip"; }},
        {"source 非法 UTF8", [](auto &v) { v.definition.source += char(0xff); }},
        {"source 内嵌 NUL", [](auto &v) { v.definition.source += '\0'; }},
        {"source 32KiB+1", [](auto &v) { v.definition.source = "D:\\" + std::string(32766, 'a'); }},
        {"Temporary 多次恢复", [](auto &v) { v.definition.lifetime = fs::MountLifetime::Temporary; }},
    };
    for (const auto &c : cases) {
        auto v = sample(); c.second(v); std::vector<uint8_t> out{1};
        check(c.first, !fs::validate_bound_mount_definition(v) && !fs::encode_bound_mount_definition(v, &out, enabled) && out.empty());
    }
    auto v = sample(); v.definition.shared_object_descriptor = {1};
    check("alias 输出不能先清空非法 descriptor 再通过校验", !fs::encode_bound_mount_definition(v,
        &v.definition.shared_object_descriptor, enabled) && v.definition.shared_object_descriptor.empty());
}
void wire_rejections() {
    const auto v = sample(); std::vector<uint8_t> good;
    if (!fs::encode_bound_mount_definition(v, &good, enabled)) { check("wire fixture 编码", false); return; }
    const size_t identity = 180 + v.definition.source.size() + v.definition.mount_point.size();
    const size_t length = identity + 28, binding = length + 4;
    using Change = std::function<void(std::vector<uint8_t> &)>;
    const std::pair<const char *, Change> cases[]{
        {"magic 覆盖摘要", [](auto &b) { b[0] ^= 1; }},
        {"未知 definition 版本", [](auto &b) { put(b, 8, 5); }},
        {"total 不同", [](auto &b) { put(b, 12, b.size() - 1); }},
        {"ID 结构头非法", [](auto &b) { put(b, 24, 0); }},
        {"lifetime 未知", [](auto &b) { put(b, 176, 3); }},
        {"source length zero", [](auto &b) { put(b, 88, 0); }},
        {"source length overflow", [](auto &b) { put(b, 88, UINT32_MAX); }},
        {"mount length overflow", [](auto &b) { put(b, 92, UINT32_MAX); }},
        {"upper length overflow", [](auto &b) { put(b, 96, UINT32_MAX); }},
        {"descriptor length overflow", [](auto &b) { put(b, 100, UINT32_MAX); }},
        {"source 非法 UTF8 字节", [](auto &b) { b[180] = 0xff; }},
        {"source 内嵌 NUL 字节", [](auto &b) { b[183] = 0; }},
        {"identity version 非法", [=](auto &b) { put(b, identity, 99); }},
        {"identity 与 binding FileId 不同", [=](auto &b) { b[identity + 12] ^= 1; }},
        {"binding length zero", [=](auto &b) { put(b, length, 0); }},
        {"binding length 12KiB+1", [=](auto &b) { put(b, length, fm::kCarrierBindingMaxBytes + 1); }},
        {"binding length 与余数不同", [=](auto &b) { put(b, length, u32(b, length) - 1); }},
        {"binding schema 非法", [=](auto &b) { put(b, binding, 99); }},
        {"binding mount ID 不同", [=](auto &b) { b[binding + 48] ^= 1; }},
        {"binding 未知尾部", [=](auto &b) {
            b.insert(b.end() - 32, 1); put(b, length, u32(b, length) + 1); put(b, 12, b.size()); }},
        {"记录未知尾部", [](auto &b) { b.insert(b.end() - 32, 1); put(b, 12, b.size()); }},
    };
    for (const auto &c : cases) {
        auto b = good; c.second(b); check("变异重新计算摘要成功", rehash(b)); reject(c.first, b);
    }
    auto b = good; b.back() ^= 1; reject("摘要损坏", b);
    b = good; b[16] ^= 1; reject("未重签内容损坏", b);
    for (size_t count : {size_t(0), size_t(8), size_t(243), good.size() - 1}) {
        b.assign(good.begin(), good.begin() + count); reject("截断记录", b);
    }
    for (size_t count : {fs::kBoundMountDefinitionMaxBytes, fs::kBoundMountDefinitionMaxBytes + 1}) {
        b = good; b.resize(count, 0); put(b, 12, b.size()); rehash(b); reject("128KiB 边界/超限畸形记录", b);
    }
}
void budgets() {
    auto v = sample(); std::vector<uint8_t> bytes;
    v.definition.source = "D:\\" + std::string(32765, 'a');
    check("source 正好 32KiB 可编码", fs::encode_bound_mount_definition(v, &bytes, enabled));
    bool found = false;
    for (const auto *rid : {L"1", L"11", L"111"}) {
        v = sample(); v.binding.user_sid = std::wstring(L"S-1-5-21-1-2-3-") + rid; paths(v);
        std::vector<uint8_t> b; if (!fm::encode_carrier_binding(v.binding, &b)) continue;
        const auto missing = fm::kCarrierBindingMaxBytes - b.size();
        if (missing % 3) continue; // parent 在 P/A/leaf 中各出现一次。
        v.binding.installation_parent += std::wstring(missing / 3, L'a'); paths(v); found = true;
        check("binding 正好 12KiB 完整编码", fm::encode_carrier_binding(v.binding, &b) &&
            b.size() == fm::kCarrierBindingMaxBytes && fs::encode_bound_mount_definition(v, &bytes, enabled));
        fs::BoundMountDefinition out;
        check("12KiB binding 往返", fs::decode_bound_mount_definition(bytes, &out, enabled) && out.binding == v.binding);
        v.binding.provider_sid += L"0"; // 合法 SID，增加一个字节，精确跨越 binding 总量上限。
        check("binding 正好 12KiB+1 拒绝且清空", fm::validate_carrier_binding(v.binding) &&
            !fs::encode_bound_mount_definition(v, &bytes, enabled) && bytes.empty());
        break;
    }
    check("找到精确 binding 上限合成向量", found);
}
}
int main() {
    legacy_golden(); roundtrip(); object_rejections(); wire_rejections(); budgets();
    std::printf("%d PASS / %d FAIL / 0 SKIP\n", passed, failed); return failed ? 1 : 0;
}
