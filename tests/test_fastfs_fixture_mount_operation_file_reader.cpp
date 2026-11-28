// FA07.25：仅本次 build-tree 唯一根内的合成文件/ACL，保留全部现场，无提权或清理。
#include "runtime/service/fixture_mount_operation_file_reader.h"
#include "runtime/service/persistent_mount_operation_codec.h"
#include "fixtures/fastfs_operation_golden.h"
#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>
#include <winioctl.h>
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <type_traits>

namespace fs = fastfs::service;
namespace old = fs::operation_codec;
using Bytes = std::vector<uint8_t>;
using Table = fs::CompatibleMountOperationTable;
using Reader = fs::FixtureMountOperationFileReader;
namespace {
constexpr fs::FixtureMountOperationFileReaderOptions enabled{true};
constexpr fs::BoundMountOperationCodecOptions bound_enabled{true};
constexpr wchar_t key12[] = L"b18790af37170d934874c131acc0a95241bed954f1e5eaec040e2fac1baaf411.fmo";
constexpr wchar_t key34[] = L"c64311665e0a25a56b483069074ce4f3a9be7baf555328b20c03319a97f99001.fmo";
int passed = 0, failed = 0;
std::wstring run, owner_text;
Bytes owner;
std::vector<std::pair<std::wstring, Bytes>> written;
void check(const char *name, bool ok) { std::printf("%s %s\n", ok ? "PASS" : "FAIL", name); ok ? ++passed : ++failed; }
void require(bool ok) {
    if (!ok) { std::printf("Win32=%lu\n", GetLastError()); check("Fixture 初始化或构造有效", false); std::exit(1); }
}
std::string utf8(const std::wstring &text) {
    const int size = WideCharToMultiByte(CP_UTF8, 0, text.data(), int(text.size()), nullptr, 0, nullptr, nullptr);
    std::string out(size, '\0'); WideCharToMultiByte(CP_UTF8, 0, text.data(), int(text.size()), out.data(), size, nullptr, nullptr); return out;
}
// 所有测试写入 API 均先核对此绝对路径，不复用已有 run，不允许越过它。
void owned(const std::wstring &path) {
    wchar_t absolute[MAX_PATH]{};
    const DWORD size = GetFullPathNameW(path.c_str(), MAX_PATH, absolute, nullptr);
    require(size && size < MAX_PATH && path == absolute &&
        (path == run || (path.size() > run.size() && path.compare(0, run.size() + 1, run + L"\\") == 0)));
}
std::wstring policy(bool world = false) {
    return L"O:" + owner_text + L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + owner_text + L")" +
        (world ? L"(A;OICI;GR;;;WD)" : L"");
}
struct Security final {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
    explicit Security(bool world = false) {
        require(ConvertStringSecurityDescriptorToSecurityDescriptorW(policy(world).c_str(), SDDL_REVISION_1, &descriptor, nullptr));
        attributes.lpSecurityDescriptor = descriptor;
    }
    ~Security() { LocalFree(descriptor); }
};
void mkdir(const std::wstring &path, bool world = false) {
    owned(path); Security security(world);
    require(CreateDirectoryW(path.c_str(), &security.attributes));
}
std::wstring root(const wchar_t *name, bool world = false) {
    const auto path = run + L"\\" + name; mkdir(path, world); return path;
}
void set_acl(const std::wstring &path, bool world) {
    owned(path); Security security(world);
    // SetNamedSecurityInfo 会规范化普通文件的 OI/CI；此 Fixture 需恢复创建时的确切 ACL。
    HANDLE file = CreateFileW(path.c_str(), WRITE_DAC, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    require(file != INVALID_HANDLE_VALUE);
    const bool ok = SetKernelObjectSecurity(file,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, security.descriptor);
    CloseHandle(file); require(ok);
}
void save(const std::wstring &path, const Bytes &bytes, bool world = false) {
    owned(path); Security security(world);
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, &security.attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    require(file != INVALID_HANDLE_VALUE); DWORD count = 0;
    const bool ok = WriteFile(file, bytes.data(), DWORD(bytes.size()), &count, nullptr) && count == bytes.size();
    CloseHandle(file); require(ok); written.emplace_back(path, bytes);
}
Bytes load(const std::wstring &path) {
    owned(path); HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    require(file != INVALID_HANDLE_VALUE); LARGE_INTEGER size{}; require(GetFileSizeEx(file, &size));
    Bytes bytes(size_t(size.QuadPart)); DWORD count = 0;
    const bool ok = ReadFile(file, bytes.data(), DWORD(bytes.size()), &count, nullptr) && count == bytes.size();
    CloseHandle(file); require(ok); return bytes;
}
Bytes unhex(const char *text) {
    Bytes out; auto digit = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    for (size_t i = 0; text[i]; i += 2) out.push_back((digit(text[i]) << 4) | digit(text[i + 1])); return out;
}
Bytes digest(const Bytes &bytes) {
    Bytes result(32); BCRYPT_ALG_HANDLE algorithm = nullptr; BCRYPT_HASH_HANDLE hash = nullptr;
    const bool ok = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) == 0 &&
        BCryptHashData(hash, const_cast<PUCHAR>(bytes.data()), DWORD(bytes.size()), 0) == 0 &&
        BCryptFinishHash(hash, result.data(), DWORD(result.size()), 0) == 0;
    if (hash) BCryptDestroyHash(hash); if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0); require(ok); return result;
}
std::wstring filename(uint8_t client, uint8_t request) {
    const char domain[] = "FastFS.MountOperation.Key.v1";
    Bytes data(domain, domain + sizeof(domain)); data.resize(sizeof(domain) + 32);
    data[sizeof(domain)] = client; data[sizeof(domain) + 16] = request;
    const auto hash = digest(data); const wchar_t *digits = L"0123456789abcdef"; std::wstring result;
    for (auto byte : hash) { result += digits[byte >> 4]; result += digits[byte & 15]; } return result + L".fmo";
}
Bytes legacy(uint8_t client, uint8_t request) {
    fs::PersistentMountOperationRecord v; require(old::decode_operation_record(unhex(golden::legacy4), &v));
    v.request_key.client_id.bytes[0] = client; v.request_key.request_id.bytes[0] = request;
    Bytes definition, bytes;
    require(fs::encode_persistent_mount_definition(old::digest_canonical_definition(v.target_definition), &definition) &&
        old::compute_operation_intent_digest(v.request_key, v.subject_sid, v.expected_catalog_revision, definition, &v.intent_digest) &&
        old::encode_operation_record(v, &bytes)); return bytes;
}
Table seed() {
    Table out; require(fs::read_compatible_mount_operation_table({unhex(golden::bound)}, &out, {true})); return out;
}
Bytes snapshot(const Table &table) {
    Bytes out;
    for (const auto &entry : table) std::visit([&](const auto &v) {
        Bytes bytes;
        if constexpr (std::is_same_v<std::decay_t<decltype(v)>, fs::LegacyMountOperation>) {
            require(old::encode_operation_record(v.operation, &bytes)); out.push_back(uint8_t(v.schema_version));
        } else { require(fs::encode_bound_mount_operation(v, &bytes, bound_enabled)); out.push_back(10); }
        const uint32_t size = uint32_t(bytes.size());
        for (unsigned i = 0; i < 4; ++i) out.push_back(uint8_t(size >> (8 * i)));
        out.insert(out.end(), bytes.begin(), bytes.end());
    }, entry); return out;
}
void reject(const char *name, Reader &reader) {
    auto out = seed(); const auto before = snapshot(out);
    check(name, !reader.read(&out) && snapshot(out) == before);
}
void reject_root(const char *name, const std::wstring &path) {
    check(name, !Reader::open_existing(path, owner, enabled));
}
std::unique_ptr<Reader> open(const std::wstring &path) {
    auto reader = Reader::open_existing(path, owner, enabled); require(bool(reader)); return reader;
}
bool sharing_blocks(const std::wstring &path, DWORD access, bool is_directory = false) {
    owned(path);
    HANDLE file = CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | (is_directory ? FILE_FLAG_BACKUP_SEMANTICS : 0), nullptr);
    const DWORD error = GetLastError(); if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    return file == INVALID_HANDLE_VALUE && error == ERROR_SHARING_VIOLATION;
}
void junction(const std::wstring &path, const std::wstring &target) {
    owned(path); owned(target); mkdir(path);
    const std::wstring substitute = L"\\??\\" + target;
    const USHORT a = USHORT(substitute.size() * 2), b = USHORT(target.size() * 2);
    struct Header { DWORD tag; USHORT length, reserved, sub_offset, sub_length, print_offset, print_length; };
    static_assert(sizeof(Header) == 16);
    const Header header{IO_REPARSE_TAG_MOUNT_POINT, USHORT(8 + a + b + 4), 0, 0, a, USHORT(a + 2), b};
    Bytes data(8 + header.length, 0); std::memcpy(data.data(), &header, sizeof(header));
    std::memcpy(data.data() + sizeof(header), substitute.data(), a);
    std::memcpy(data.data() + sizeof(header) + a + 2, target.data(), b);
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    require(file != INVALID_HANDLE_VALUE); DWORD count = 0;
    const bool ok = DeviceIoControl(file, FSCTL_SET_REPARSE_POINT, data.data(), DWORD(data.size()), nullptr, 0, &count, nullptr);
    CloseHandle(file); require(ok);
}
void initialize() {
    HANDLE token = nullptr; require(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)); DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed); require(needed > 0); Bytes info(needed);
    require(GetTokenInformation(token, TokenUser, info.data(), needed, &needed)); CloseHandle(token);
    PSID sid = reinterpret_cast<const TOKEN_USER *>(info.data())->User.Sid;
    owner.assign(static_cast<uint8_t *>(sid), static_cast<uint8_t *>(sid) + GetLengthSid(sid));
    LPWSTR text = nullptr; require(ConvertSidToStringSidW(sid, &text)); owner_text = text; LocalFree(text);
    wchar_t executable[MAX_PATH]{}; const DWORD size = GetModuleFileNameW(nullptr, executable, MAX_PATH);
    require(size && size < MAX_PATH); std::wstring base(executable, size); base.resize(base.find_last_of(L'\\'));
    run = base + L"\\FA07.25-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    mkdir(run); std::printf("FIXTURE_ROOT %s\n", utf8(run).c_str());
}
void positives() {
    check("独立 hashlib 黄金文件名", filename(1, 2) == key12 && filename(3, 4) == key34);
    const auto missing = run + L"\\missing";
    check("默认关闭不创建根", !Reader::open_existing(missing, owner) && GetFileAttributesW(missing.c_str()) == INVALID_FILE_ATTRIBUTES);
    reject_root("缺失根拒绝且不创建", missing);
    check("缺失根仍不存在", GetFileAttributesW(missing.c_str()) == INVALID_FILE_ATTRIBUTES);
    reject_root("相对路径拒绝", L"relative"); reject_root("父级分量拒绝", run + L"\\..\\other");
    const auto empty = root(L"empty");
    check("短 SID 在 OS helper 前拒绝", !Reader::open_existing(empty, {1}, enabled));
    auto reader = open(empty); auto out = seed();
    check("空的受保护根成功替换旧表", reader->read(&out) && out.empty());
    check("null 输出拒绝", !reader->read(nullptr));
    check("存活 root pin 拒绝 DELETE 打开", sharing_blocks(empty, DELETE, true));
    check("存活 root pin 拒绝写打开", sharing_blocks(empty, GENERIC_WRITE, true));
    reader.reset(); check("析构释放 root pin", !sharing_blocks(empty, DELETE, true));
    const auto mixed = root(L"mixed"); save(mixed + L"\\" + key12, unhex(golden::bound)); save(mixed + L"\\" + key34, legacy(3, 4));
    save(mixed + L"\\ignored.txt", {1, 2, 3}); reader = open(mixed);
    check("legacy/bound 混合文件完整读取排序", reader->read(&out) && out.size() == 2 &&
        std::holds_alternative<fs::BoundMountOperation>(out[0]) && std::holds_alternative<fs::LegacyMountOperation>(out[1]));
    Bytes bytes;
    check("bound binding/facts 完整黄金保持", fs::encode_bound_mount_operation(std::get<fs::BoundMountOperation>(out[0]), &bytes, bound_enabled) && bytes == unhex(golden::bound));
    const auto before = snapshot(out); check("同 reader 可重新只读读取", reader->read(&out) && snapshot(out) == before);
    struct Probe { std::wstring file; bool write = false, remove = false; } probe{mixed + L"\\" + key12};
    auto observer = [](void *context) { auto &p = *static_cast<Probe *>(context); p.write = sharing_blocks(p.file, GENERIC_WRITE); p.remove = sharing_blocks(p.file, DELETE); };
    check("整表交付前原文件 HANDLE 阻止写与 DELETE", reader->read(&out, observer, &probe) && probe.write && probe.remove);
    check("read 完成释放文件 snapshot pin", !sharing_blocks(probe.file, GENERIC_WRITE));
    HANDLE busy = CreateFileW(probe.file.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    require(busy != INVALID_HANDLE_VALUE); reject("已有 writer 导致整表失败并保留原输出", *reader); CloseHandle(busy);
    const char *old_fixtures[]{golden::legacy1, golden::legacy7, golden::legacy9};
    for (int i = 0; i < 3; ++i) {
        const auto path = root((L"legacy-" + std::to_wstring(i)).c_str()); save(path + L"\\" + key12, unhex(old_fixtures[i]));
        auto r = open(path); check("旧初版/Removed/shared 记录保持原语义", r->read(&out) && out.size() == 1 && std::holds_alternative<fs::LegacyMountOperation>(out[0]));
    }
    auto v = std::get<fs::BoundMountOperation>(seed()[0]); v.operation.phase = fs::PersistentMountOperationPhase::Cancelled;
    require(fs::encode_bound_mount_operation(v, &bytes, bound_enabled)); const auto terminal = root(L"terminal"); save(terminal + L"\\" + key12, bytes);
    auto terminal_reader = open(terminal);
    check("bound Cancelled 文件仍保留完整绑定及来源", terminal_reader->read(&out) &&
        fs::encode_bound_mount_operation(std::get<fs::BoundMountOperation>(out[0]), &bytes, bound_enabled) && bytes == load(terminal + L"\\" + key12));
    const auto full = root(L"full");
    for (unsigned i = 1; i <= 128; ++i) save(full + L"\\" + filename(uint8_t(i), 2), legacy(uint8_t(i), 2));
    auto full_reader = open(full); check("128 个普通受保护文件完整成功", full_reader->read(&out) && out.size() == 128);
    save(full + L"\\" + filename(129, 2), legacy(129, 2)); reject("129 个文件整体拒绝", *full_reader);
}
void negatives() {
    const auto loose = root(L"loose", true); reject_root("root 多余 Everyone ACE 拒绝", loose);
    const auto parent = root(L"loose-parent", true), child = parent + L"\\child"; mkdir(child); reject_root("不受保护策略父目录拒绝", child);
    const auto swapped = root(L"swapped"); save(swapped + L"\\" + key12, legacy(3, 4)); save(swapped + L"\\" + key34, unhex(golden::bound));
    auto r = open(swapped); reject("两条合法记录互换文件名仍整表拒绝", *r);
    const auto wrong = root(L"wrong-name"); save(wrong + L"\\unknown.fmo", unhex(golden::bound)); r = open(wrong); reject("非法 fmo 文件名整表拒绝", *r);
    const auto acl = root(L"file-acl"); save(acl + L"\\" + key12, unhex(golden::bound), true); r = open(acl); reject("文件多余 Everyone ACE 整表拒绝", *r);
    for (int mode = 0; mode < 4; ++mode) {
        const auto path = root((L"bad-" + std::to_wstring(mode)).c_str()); Bytes bad = unhex(golden::bound);
        if (mode == 0) bad.clear(); if (mode == 1) bad.resize(40); if (mode == 2) bad.back() ^= 1;
        if (mode == 3) bad.resize(fs::kBoundMountOperationMaxBytes + 1);
        save(path + L"\\" + key12, bad); save(path + L"\\" + key34, legacy(3, 4)); r = open(path);
        reject("空/截断/摘要损坏/超长文件不交付部分表", *r);
    }
    const auto unknown = root(L"unknown"); auto bad = unhex(golden::bound); bad[8] = 11;
    const auto hash = digest(Bytes(bad.begin(), bad.end() - 32)); std::copy(hash.begin(), hash.end(), bad.end() - 32);
    save(unknown + L"\\" + key12, bad); r = open(unknown); reject("完整重签未知版本不是空表", *r);
    const auto dir = root(L"directory-entry"); mkdir(dir + L"\\" + key12); r = open(dir); reject("fmo 名目录整表拒绝", *r);
    const auto links = root(L"hardlink"); const auto original = links + L"\\original.bin", alias = links + L"\\" + key12;
    save(original, unhex(golden::bound)); owned(alias); require(CreateHardLinkW(alias.c_str(), original.c_str(), nullptr));
    r = open(links); reject("多 hardlink 文件整表拒绝", *r);
    const auto target = root(L"junction-target"), redirected = run + L"\\junction-root";
    junction(redirected, target); reject_root("root junction 拒绝", redirected);
    const auto leaf = target + L"\\leaf"; mkdir(leaf); reject_root("祖先 junction 拒绝", redirected + L"\\leaf");
    const auto reparse = root(L"reparse-entry"); junction(reparse + L"\\" + key12, target); r = open(reparse); reject("fmo reparse 项拒绝", *r);
    const auto drift = root(L"drift"); save(drift + L"\\" + key12, unhex(golden::bound)); r = open(drift);
    auto out = seed(); const auto before = snapshot(out);
    auto mutate = [](void *p) { set_acl(*static_cast<std::wstring *>(p), true); };
    auto drift_file = drift + L"\\" + key12;
    check("snapshot 后文件 ACL 漂移阻断交付", !r->read(&out, mutate, &drift_file) && snapshot(out) == before);
    set_acl(drift_file, false);
    check("snapshot 后 root ACL 漂移阻断交付", !r->read(&out, mutate, const_cast<std::wstring *>(&drift)) && snapshot(out) == before);
    set_acl(drift, false);
    check("拒绝未修补 ACL，Fixture 自行恢复后可读", r->read(&out));
}
} // namespace
int main() {
    initialize(); positives(); negatives();
    bool preserved = true;
    for (const auto &entry : written) preserved = preserved && load(entry.first) == entry.second;
    check("全部合成文件字节保留，无删除/改名/修复", preserved);
    std::printf("FIXTURE_FILES %zu\n%d PASS / %d FAIL / 0 SKIP\n", written.size(), passed, failed);
    return failed ? 1 : 0;
}
