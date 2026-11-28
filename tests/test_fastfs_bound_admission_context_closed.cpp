#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
#error "production closed BoundAdmissionContext test must not define FASTFS_CARRIER_BOOTSTRAP_FIXTURE"
#endif

#include "runtime/service/bound_admission_context.h"
#include "runtime/contracts/mount_directory_identity.h"
#include "fixtures/fastfs_peer_capture_fixture.h"

#include <sddl.h>

#include <cstdio>
#include <cstring>
#include <type_traits>

using namespace fastfs::service;
using namespace fastfs::manager;
using namespace fastfs::test::peer_capture_fixture;

static_assert(!std::is_default_constructible_v<BoundAdmissionContext>);
static_assert(!std::is_copy_constructible_v<BoundAdmissionContext>);
static_assert(!std::is_move_constructible_v<BoundAdmissionContext>);
static_assert(!std::is_constructible_v<BoundAdmissionContext, UserAdmissionFacts>);

namespace {
unsigned passes = 0, failures = 0;

void check(bool value, const char *name)
{
    std::printf("%s %s\n", value ? "PASS" : "FAIL", name);
    value ? ++passes : ++failures;
}

bool no_token()
{
    Handle token;
    return !OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token.value) &&
           GetLastError() == ERROR_NO_TOKEN;
}

bool stage(const BoundAdmissionContextFailure &failure, const char *name)
{
    return failure.error != ERROR_SUCCESS && std::strcmp(failure.stage, name) == 0;
}

SecurityId sec_id(uint8_t b)
{
    SecurityId id{};
    id[0] = b;
    return id;
}

fastfs_runtime_id rt_id(uint8_t b)
{
    fastfs_runtime_id id{};
    fastfs_runtime_id_init(&id);
    id.bytes[0] = b;
    return id;
}

fastfs_request_key make_key(unsigned n)
{
    fastfs_request_key k{};
    k.struct_size = sizeof(k);
    k.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&k.client_id);
    k.client_id.bytes[0] = 7;
    k.request_id = k.client_id;
    k.request_id.bytes[0] = static_cast<uint8_t>(n);
    return k;
}

std::string utf8(const std::wstring &value)
{
    const int size = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()),
        nullptr, 0, nullptr, nullptr);
    must(size > 0, "utf8");
    std::string out(static_cast<size_t>(size), '\0');
    must(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                             static_cast<int>(value.size()), out.data(), size,
                             nullptr, nullptr) == size,
         "utf8 write");
    return out;
}

std::wstring sid_text(const std::vector<uint8_t> &sid_bytes)
{
    LPWSTR text = nullptr;
    must(ConvertSidToStringSidW(const_cast<uint8_t *>(sid_bytes.data()), &text) && text != nullptr,
         "sid text");
    std::wstring result(text);
    LocalFree(text);
    return result;
}

void run()
{
    wchar_t cwd[32768]{};
    const DWORD cwd_len = GetCurrentDirectoryW(32768, cwd);
    must(cwd_len != 0 && cwd_len < 32768, "cwd");
    const std::wstring work(cwd, cwd_len);
    must(work.find(L"\\test-work\\test_fastfs_bound_admission_context_closed") != std::wstring::npos,
         "isolated working directory");

    auto root = create_source_read_fixture_root(work, {true});
    must(root != nullptr, "create unique source root");
    const std::wstring source_path = root->path() + L"\\source.bin";
    {
        Handle f{CreateFileW(source_path.c_str(), FILE_WRITE_DATA,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
        must(f.value != INVALID_HANDLE_VALUE, "create source file");
        DWORD w = 0;
        const char data[] = "FA07.35 closed test";
        must(WriteFile(f.value, data, sizeof(data), &w, nullptr) && w == sizeof(data), "write source");
    }

    Fixture fixture(L"fa0735");
    fixture.start(L"hold");
    PeerIdentity actual;
    must(capture_process_identity_from_handle(fixture.child.value, &actual), "capture child");
    const std::wstring user_sid_str = sid_text(actual.user_sid);

    const std::wstring pid_tag = L"\\m" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                                 std::to_wstring(GetTickCount64() % 100000);
    const std::wstring carrier_base = work + pid_tag;
    const std::wstring inst_parent = carrier_base + L"\\FastFS-MountCarriers";
    const std::wstring anchor_dir = inst_parent + L"\\v2";
    const std::wstring user_dir = anchor_dir + L"\\" + user_sid_str;
    const std::wstring mounts_dir = user_dir + L"\\mounts";
    const std::wstring leaf_dir = mounts_dir + L"\\09000000000000000000000000000000";
    for (const auto &d : {carrier_base, inst_parent, anchor_dir, user_dir, mounts_dir, leaf_dir}) {
        must(CreateDirectoryW(d.c_str(), nullptr), "create local isolated mount hierarchy");
    }
    fastfs_mount_directory_identity_v1 leaf_id{};
    must(fastfs::contracts::capture_mount_directory_identity(leaf_dir, &leaf_id, nullptr),
         "capture leaf identity");

    auto registry = std::make_shared<ServiceSecurityRegistry>();
    RegistrationChallenge challenge;
    RegistrationLease lease;
    must(registry->begin_registration(sec_id(1), RegistrationRole::Manager, actual, &challenge) &&
         registry->complete_registration(challenge, actual, &lease),
         "register in-memory peer");

    BoundMountDefinition def;
    def.definition.mount_id = rt_id(9);
    def.definition.revision = 1;
    def.definition.frontend = FASTFS_FRONTEND_PROJFS;
    def.definition.source = utf8(source_path);
    def.definition.directory_identity = leaf_id;
    def.binding.installation_config_id = rt_id(10);
    def.binding.bootstrap_id = rt_id(11);
    def.binding.mount_id = def.definition.mount_id;
    def.binding.installation_parent = inst_parent;
    def.binding.anchor = anchor_dir;
    def.binding.user_sid = user_sid_str;
    def.binding.provider_sid = L"S-1-5-80-1-2-3-4-5";
    def.binding.leaf_path = leaf_dir;
    def.definition.mount_point = utf8(def.binding.leaf_path);
    uint8_t idx = 1;
    for (auto *o : {&def.binding.parent_identity, &def.binding.anchor_identity,
                    &def.binding.user_identity, &def.binding.mounts_identity}) {
        o->volume_serial = 7;
        o->file_id[0] = idx++;
    }
    def.binding.leaf_identity.volume_serial = leaf_id.volume_serial;
    std::memcpy(def.binding.leaf_identity.file_id.data(), leaf_id.file_id, 16);
    // 让 stage 2 的 mount-open / WRITE_DAC / FileIdInfo 真正通过，迫使流程进入阶段 3 生产 CarrierBindingAudit::open。
    std::vector<uint8_t> def_bytes;
    must(encode_bound_mount_definition(def, &def_bytes, {true}), "encode v4");

    BoundAdmissionContextInput in;
    in.pipe = fixture.server.value;
    in.root = root.get();
    in.leaf = L"source.bin";
    in.request_key = make_key(1);
    in.definition_bytes = def_bytes;
    in.lease = lease;
    in.expected_manager_id = sec_id(1);
    in.expected_epoch = registry->service_epoch();

    BoundAdmissionContextFailure failure;
    BoundAdmissionContextRegistry disabled(registry);
    check(!disabled.admit(in, &failure) && stage(failure, "disabled"),
          "production bound admission registry defaults off");

    BoundAdmissionContextRegistry prod(registry, {true});
    check(!prod.admit(in, &failure) && failure.error != ERROR_SUCCESS &&
          stage(failure, "carrier-binding-audit") &&
          !failure.detail.empty() && no_token(),
          "non-Service process enters stage 3 and fails production CarrierBindingAudit");

    check(!prod.admit(in, &failure) && stage(failure, "carrier-binding-audit") && no_token(),
          "retrying rejected request_key repeats stage 3 denial cleanly");
    check(!prod.is_current(make_key(1), {}, &failure) && stage(failure, "admission-input"),
          "null owner handle guard returns admission-input cleanly");
    must(fixture.finish(), "child exits cleanly");
    check(no_token(), "original thread identity preserved");
}
} // namespace

int main(int argc, char **argv)
{
    if (argc == 4 && std::strcmp(argv[1], "--fixture-peer") == 0) return child_main(argv[2], argv[3]);
    if (argc != 1) return 2;
    try { run(); }
    catch (const std::exception &error) {
        std::printf("FATAL %s\n", error.what());
        ++failures;
    }
    std::printf("%u PASS / %u FAIL / 0 SKIP\n", passes, failures);
    return failures ? 1 : 0;
}
