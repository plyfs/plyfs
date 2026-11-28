/**
 * FA06.11 §6.1：挂载点目录 identity 合同专项。
 *
 * 只在当前令牌与一个唯一临时目录下运行：捕获 128-bit identity、拒绝 reparse、
 * 比对被替换的目录、plan/definition 编码往返与旧 schema 的显式拒绝。
 * 不连接 SCM/固定 pipe，不创建共享对象，不触碰固定 FastFS 实例。
 */
#include "runtime/contracts/mount_directory_identity.h"
#include "runtime/service/persistent_mount_catalog.h"
#include "runtime/worker/mount_plan_codec.h"

#include <windows.h>

#include <cstdio>
#include <string>
#include <vector>

namespace {

unsigned passed = 0;
unsigned failed = 0;

void check(const char *label, bool ok)
{
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", label);
    ok ? ++passed : ++failed;
}

std::wstring unique_root()
{
    wchar_t buffer[MAX_PATH]{};
    DWORD length = GetTempPathW(MAX_PATH, buffer);
    if (length == 0 || length >= MAX_PATH) return {};
    std::wstring path(buffer, length);
    path += L"fastfs-identity-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
            std::to_wstring(GetTickCount64());
    return path;
}

bool make_directory(const std::wstring &path)
{
    return CreateDirectoryW(path.c_str(), nullptr) != FALSE;
}

void remove_directory(const std::wstring &path)
{
    RemoveDirectoryW(path.c_str());
}

bool make_plan(fastfs::worker::MountWorkerPlan *plan,
               const std::wstring &source,
               const std::wstring &mount_point)
{
    if (plan == nullptr) return false;
    *plan = fastfs::worker::MountWorkerPlan{};
    plan->request_key.struct_size =
        static_cast<uint32_t>(sizeof(plan->request_key));
    plan->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&plan->request_key.client_id);
    fastfs_runtime_id_init(&plan->request_key.request_id);
    fastfs_runtime_id_init(&plan->worker_id);
    fastfs_runtime_id_init(&plan->mount_id);
    for (size_t index = 0; index < sizeof(plan->worker_id.bytes); ++index) {
        plan->request_key.client_id.bytes[index] =
            static_cast<uint8_t>(index + 1);
        plan->request_key.request_id.bytes[index] =
            static_cast<uint8_t>(index + 40);
        plan->worker_id.bytes[index] = static_cast<uint8_t>(index + 70);
        plan->mount_id.bytes[index] = static_cast<uint8_t>(index + 100);
    }
    plan->frontend = FASTFS_FRONTEND_AUTO;
    plan->flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    plan->exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    const int source_length =
        WideCharToMultiByte(CP_UTF8, 0, source.c_str(), -1, nullptr, 0, nullptr, nullptr);
    const int mount_length =
        WideCharToMultiByte(CP_UTF8, 0, mount_point.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (source_length <= 0 || mount_length <= 0) return false;
    std::vector<char> source_bytes(static_cast<size_t>(source_length));
    std::vector<char> mount_bytes(static_cast<size_t>(mount_length));
    WideCharToMultiByte(CP_UTF8, 0, source.c_str(), -1, source_bytes.data(),
                        source_length, nullptr, nullptr);
    WideCharToMultiByte(CP_UTF8, 0, mount_point.c_str(), -1, mount_bytes.data(),
                        mount_length, nullptr, nullptr);
    plan->source.assign(source_bytes.data());
    plan->mount_point.assign(mount_bytes.data());
    return true;
}

} // namespace

int main()
{
    const std::wstring root = unique_root();
    if (root.empty() || !make_directory(root)) {
        std::printf("FAIL 建立唯一临时目录\n");
        return 1;
    }
    const std::wstring mount_point = root + L"\\mount";
    const std::wstring source = root + L"\\source";
    const std::wstring replaced = root + L"\\replaced";
    const std::wstring junction = root + L"\\junction";
    make_directory(mount_point);
    make_directory(source);
    make_directory(replaced);
    /* junction 目标目录：用于验证 reparse 一律拒绝。 */
    if (!CreateSymbolicLinkW(junction.c_str(), source.c_str(), SYMBOLIC_LINK_FLAG_DIRECTORY)) {
        /* 无开发者模式时符号链接不可用；该项降级为 SKIP 事实。 */
    }

    /* 1. 捕获：128-bit FileIdInfo 形状，volume serial 非零、file id 非零。 */
    fastfs_mount_directory_identity_v1 captured{};
    std::string error;
    const bool captured_ok = fastfs::contracts::capture_mount_directory_identity(
        mount_point, &captured, &error);
    check("捕获目录 identity（volume serial + 128-bit file id）", captured_ok);
    check("捕获到的 identity 通过合同校验",
          fastfs_mount_directory_identity_v1_is_valid(&captured));
    check("捕获到的 identity 不是 absent 形状",
          !fastfs_mount_directory_identity_v1_is_absent(&captured));
    check("捕获不会写入 absent 之外的形状",
          captured.struct_size == sizeof(fastfs_mount_directory_identity_v1) &&
              captured.identity_version ==
                  FASTFS_MOUNT_DIRECTORY_IDENTITY_VERSION_V1);

    /* 2. 同一目录重复捕获得到同一 identity（可重复、可比较）。 */
    fastfs_mount_directory_identity_v1 again{};
    check("重复捕获得到同一 identity",
          fastfs::contracts::capture_mount_directory_identity(
              mount_point, &again, &error) &&
              fastfs_mount_directory_identity_v1_equal(&captured, &again));

    /* 3. 不同目录的 identity 不相等。 */
    fastfs_mount_directory_identity_v1 other{};
    check("不同目录的 identity 不相等",
          fastfs::contracts::capture_mount_directory_identity(
              source, &other, &error) &&
              !fastfs_mount_directory_identity_v1_equal(&captured, &other));

    /* 4. 目录被替换：旧 identity 比对失败。 */
    check("目录被替换后 identity 比对失败",
          !fastfs::contracts::verify_mount_directory_identity(
              replaced, captured, &error));
    check("比对失败原因可诊断", !error.empty());

    /* 5. 没有 identity 事实时显式拒绝，不当作校验通过。 */
    fastfs_mount_directory_identity_v1 absent{};
    fastfs_mount_directory_identity_v1_clear(&absent);
    check("缺少 identity 时显式拒绝",
          !fastfs::contracts::verify_mount_directory_identity(
              mount_point, absent, &error));

    /* 6. 目录不存在时捕获失败（不猜 identity）。 */
    fastfs_mount_directory_identity_v1 missing{};
    check("目录不存在时捕获失败",
          !fastfs::contracts::capture_mount_directory_identity(
              root + L"\\not-there", &missing, &error));

    /* 7. reparse 挂载点一律拒绝。 */
    if (GetFileAttributesW(junction.c_str()) != INVALID_FILE_ATTRIBUTES) {
        fastfs_mount_directory_identity_v1 reparse{};
        check("reparse 挂载点被拒绝",
              !fastfs::contracts::capture_mount_directory_identity(
                  junction, &reparse, &error));
    } else {
        std::printf("SKIP reparse 挂载点（当前令牌不能创建符号链接）\n");
    }

    /* 8. 正确 identity 的比对通过。 */
    check("identity 一致时比对通过",
          fastfs::contracts::verify_mount_directory_identity(
              mount_point, captured, &error));

    /* 9. definition 编码往返：带 identity 走 v3。 */
    fastfs::service::PersistentMountDefinition definition{};
    fastfs_runtime_id_init(&definition.mount_id);
    for (size_t index = 0; index < sizeof(definition.mount_id.bytes); ++index) {
        definition.mount_id.bytes[index] = static_cast<uint8_t>(index + 11);
    }
    definition.revision = 1;
    definition.frontend = FASTFS_FRONTEND_AUTO;
    definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    definition.maximum_recovery_attempts = 1;
    definition.source = "C:\\FastFS-identity\\source";
    definition.mount_point = "C:\\FastFS-identity\\mount";
    definition.directory_identity = captured;
    check("定义携带 identity", fastfs::service::persistent_mount_definition_has_directory_identity(
                                   definition));
    {
        std::string definition_error;
        const bool definition_valid =
            fastfs::service::validate_persistent_mount_definition(definition,
                                                                   &definition_error);
        if (!definition_valid) {
            std::printf("     definition invalid: %s\n", definition_error.c_str());
        }
        check("带 identity 的定义仍通过定义校验", definition_valid);
    }
    std::vector<uint8_t> encoded;
    const bool encoded_ok = fastfs::service::encode_persistent_mount_definition(
        definition, &encoded);
    check("带 identity 的定义编码成功", encoded_ok);
    check("带 identity 的定义使用 v3 版本字节", encoded_ok && encoded.size() > 8 &&
                                                      encoded[8] == 3);
    fastfs::service::PersistentMountDefinition decoded{};
    check("带 identity 的定义可解码并保持 identity",
          fastfs::service::decode_persistent_mount_definition(encoded, &decoded) &&
              fastfs_mount_directory_identity_v1_equal(
                  &decoded.directory_identity, &captured));

    /* 10. legacy 定义（无 identity）解码后显式为 absent。 */
    fastfs::service::PersistentMountDefinition legacy = definition;
    fastfs_mount_directory_identity_v1_clear(&legacy.directory_identity);
    std::vector<uint8_t> legacy_bytes;
    const bool legacy_encoded =
        fastfs::service::encode_persistent_mount_definition(legacy, &legacy_bytes);
    check("legacy 定义仍按 v1 编码", legacy_encoded && legacy_bytes.size() > 8 &&
                                         legacy_bytes[8] == 1);
    fastfs::service::PersistentMountDefinition legacy_decoded{};
    check("legacy 定义解码后 identity 为 absent",
          fastfs::service::decode_persistent_mount_definition(
              legacy_bytes, &legacy_decoded) &&
              fastfs_mount_directory_identity_v1_is_absent(
                  &legacy_decoded.directory_identity));

    /* 11. Worker plan 编码往返携带 identity。 */
    fastfs::worker::MountWorkerPlan plan{};
    check("构造测试 plan", make_plan(&plan, source, mount_point));
    plan.directory_identity = captured;
    std::vector<uint8_t> plan_bytes;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string plan_error;
    const bool plan_encoded = fastfs::worker::encode_mount_worker_plan(
        plan, &plan_bytes, &status, &plan_error);
    check("带 identity 的 plan 编码成功", plan_encoded);
    check("plan schema 升级到 identity 版本",
          plan_encoded && plan_bytes.size() >= sizeof(fastfs_mount_plan_file_header) &&
              reinterpret_cast<const fastfs_mount_plan_file_header *>(
                  plan_bytes.data())
                      ->schema_version == FASTFS_MOUNT_PLAN_SCHEMA_VERSION);
    fastfs::worker::MountWorkerPlan parsed{};
    {
        /* 直接解码字节，避免依赖文件系统路径。 */
        fastfs::worker::MountWorkerPlan decoded_plan{};
        fastfs_status_t decode_status = FASTFS_STATUS_INTERNAL;
        std::string decode_error;
        const std::wstring plan_path = root + L"\\plan.bin";
        check("plan 写入磁盘",
              fastfs::worker::write_mount_worker_plan(plan_path, plan,
                                                      &decode_status, &decode_error));
        check("plan 读回后 identity 一致",
              fastfs::worker::read_mount_worker_plan(plan_path, &decoded_plan,
                                                     &decode_status, &decode_error) &&
                  fastfs_mount_directory_identity_v1_equal(
                      &decoded_plan.directory_identity, &captured));
        DeleteFileW(plan_path.c_str());
    }

    /* 12. 旧 schema 的 plan 文件被显式拒绝（不静默降级为不校验）。 */
    {
        const std::wstring legacy_plan_path = root + L"\\legacy-plan.bin";
        HANDLE file = CreateFileW(legacy_plan_path.c_str(), GENERIC_WRITE, 0,
                                  nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                                  nullptr);
        if (file != INVALID_HANDLE_VALUE) {
            fastfs_mount_plan_file_header header{};
            header.struct_size = static_cast<uint32_t>(sizeof(header));
            header.abi_version = FASTFS_CONTRACT_ABI_VERSION;
            header.magic = FASTFS_MOUNT_PLAN_MAGIC;
            header.schema_version = FASTFS_MOUNT_PLAN_SCHEMA_VERSION_LEGACY;
            header.payload_size = 0;
            DWORD written = 0;
            WriteFile(file, &header, sizeof(header), &written, nullptr);
            CloseHandle(file);
            fastfs::worker::MountWorkerPlan legacy_plan{};
            fastfs_status_t legacy_status = FASTFS_STATUS_OK;
            std::string legacy_error;
            const bool read_ok = fastfs::worker::read_mount_worker_plan(
                legacy_plan_path, &legacy_plan, &legacy_status, &legacy_error);
            check("旧 schema plan 被显式拒绝",
                  !read_ok && legacy_status != FASTFS_STATUS_OK);
            DeleteFileW(legacy_plan_path.c_str());
        }
    }

    remove_directory(replaced);
    remove_directory(source);
    remove_directory(mount_point);
    remove_directory(junction);
    remove_directory(root);

    std::printf("==== FA06.11 identity contract: %u/%u PASS ====\n", passed,
                passed + failed);
    return failed ? 1 : 0;
}
