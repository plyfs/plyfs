/**
 * FA03B 固定 Service pipe ACL/创建参数专项。
 *
 * 只在内存中构造 descriptor，不安装 SCM 服务、不改系统服务配置，也不连接真实
 * 用户会话。Authenticated Users ACE 只证明连接层可达；真正授权仍由 pipe
 * impersonation 和 exact peer 检查负责。
 */

#include "runtime/service/service_pipe_security.h"
#include "runtime/service/service_protocol.h"

#include <windows.h>

#include <array>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

int g_tests = 0;
int g_failures = 0;

#define CHECK(name, expression) do {                                      \
    ++g_tests;                                                            \
    if (expression) {                                                     \
        std::printf("  PASS: %s\n", name);                              \
    } else {                                                              \
        std::printf("  FAIL: %s\n", name);                              \
        ++g_failures;                                                     \
    }                                                                     \
} while (0)

bool make_well_known_sid(WELL_KNOWN_SID_TYPE type,
                         std::vector<uint8_t> *out)
{
    if (out == nullptr) return false;
    DWORD length = 0;
    CreateWellKnownSid(type, nullptr, nullptr, &length);
    if (length == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        return false;
    }
    out->assign(length, 0);
    return CreateWellKnownSid(type,
                              nullptr,
                              out->data(),
                              &length) != FALSE &&
           IsValidSid(out->data()) != FALSE;
}

bool dacl_contains_sid(PACL dacl,
                       PSID expected,
                       ACCESS_MASK *out_mask)
{
    if (out_mask != nullptr) *out_mask = 0;
    if (dacl == nullptr || expected == nullptr || !IsValidSid(expected)) {
        return false;
    }
    ACL_SIZE_INFORMATION information{};
    if (GetAclInformation(dacl,
                          &information,
                          sizeof(information),
                          AclSizeInformation) == FALSE) {
        return false;
    }
    for (DWORD index = 0; index < information.AceCount; ++index) {
        LPVOID raw = nullptr;
        if (GetAce(dacl, index, &raw) == FALSE || raw == nullptr) continue;
        auto *header = static_cast<ACE_HEADER *>(raw);
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) continue;
        auto *ace = static_cast<ACCESS_ALLOWED_ACE *>(raw);
        PSID actual = reinterpret_cast<PSID>(&ace->SidStart);
        if (EqualSid(actual, expected) != FALSE) {
            if (out_mask != nullptr) *out_mask = ace->Mask;
            return true;
        }
    }
    return false;
}

} // namespace

int main()
{
    using fastfs::service::ServicePipeSecurityDescriptor;
    std::printf("==== FA03B FastFS Service pipe security ====\n");

    ServicePipeSecurityDescriptor security;
    const bool built = security.build();
    CHECK("动态 Service pipe descriptor 构造成功", built && security.ready());
    if (!built) {
        std::printf("  descriptor build error: %lu\n",
                    static_cast<unsigned long>(security.last_error()));
        std::printf("==== FA03B pipe security: %d/%d passed ====\n",
                    g_tests - g_failures, g_tests);
        return 1;
    }
    CHECK("descriptor 暴露完整 SECURITY_ATTRIBUTES",
          security.attributes() != nullptr &&
          security.attributes()->nLength == sizeof(SECURITY_ATTRIBUTES) &&
          security.attributes()->lpSecurityDescriptor == security.descriptor() &&
          security.attributes()->bInheritHandle == FALSE);

    BOOL dacl_present = FALSE;
    BOOL dacl_defaulted = TRUE;
    PACL dacl = nullptr;
    CHECK("DACL 非空且非默认继承",
          security.descriptor() != nullptr &&
          GetSecurityDescriptorDacl(security.descriptor(),
                                    &dacl_present,
                                    &dacl,
                                    &dacl_defaulted) != FALSE &&
          dacl_present != FALSE && dacl != nullptr &&
          dacl_defaulted == FALSE);

    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    CHECK("DACL 被显式保护，拒绝未预期继承",
          GetSecurityDescriptorControl(security.descriptor(),
                                       &control,
                                       &revision) != FALSE &&
          (control & SE_DACL_PROTECTED) != 0);

    std::vector<uint8_t> local_system;
    std::vector<uint8_t> local_service;
    std::vector<uint8_t> authenticated_users;
    CHECK("系统 well-known SID 可构造",
          make_well_known_sid(WinLocalSystemSid, &local_system));
    CHECK("LocalService well-known SID 可构造",
          make_well_known_sid(WinLocalServiceSid, &local_service));
    CHECK("Authenticated Users SID 可构造",
          make_well_known_sid(WinAuthenticatedUserSid, &authenticated_users));
    CHECK("Service SID 由系统 API 动态派生且有效",
          !security.service_sid().empty() &&
          IsValidSid(const_cast<uint8_t *>(security.service_sid().data())) != FALSE);
    std::vector<uint8_t> independently_derived_service_sid;
    DWORD service_sid_error = ERROR_SUCCESS;
    CHECK("section handoff 使用同一固定 FastFS Service SID 派生结果",
          fastfs::service::derive_fastfs_service_sid(
              &independently_derived_service_sid, &service_sid_error) &&
          independently_derived_service_sid == security.service_sid());

    ACCESS_MASK system_mask = 0;
    ACCESS_MASK local_service_mask = 0;
    ACCESS_MASK service_mask = 0;
    ACCESS_MASK user_mask = 0;
    CHECK("DACL 包含 LocalSystem 完整控制 ACE",
          dacl_contains_sid(dacl,
                            local_system.data(),
                            &system_mask) &&
          (system_mask & GENERIC_ALL) == GENERIC_ALL);
    CHECK("DACL 包含 LocalService 完整控制 ACE",
          dacl_contains_sid(dacl,
                            local_service.data(),
                            &local_service_mask) &&
          (local_service_mask & GENERIC_ALL) == GENERIC_ALL);
    CHECK("DACL 包含 FastFS Service SID 完整控制 ACE",
          dacl_contains_sid(dacl,
                            const_cast<uint8_t *>(security.service_sid().data()),
                            &service_mask) &&
          (service_mask & GENERIC_ALL) == GENERIC_ALL);
    CHECK("DACL 包含 Authenticated Users 连接 ACE 而非完全控制",
          dacl_contains_sid(dacl,
                            authenticated_users.data(),
                            &user_mask) &&
          (user_mask & (GENERIC_READ | GENERIC_WRITE)) ==
              (GENERIC_READ | GENERIC_WRITE) &&
          (user_mask & GENERIC_ALL) != GENERIC_ALL);

    CHECK("固定 pipe 保留 overlapped/本地拒绝远程参数",
          (fastfs::service::k_service_pipe_open_mode & FILE_FLAG_OVERLAPPED) != 0 &&
          (fastfs::service::k_service_pipe_mode & PIPE_REJECT_REMOTE_CLIENTS) != 0 &&
          (fastfs::service::k_service_pipe_mode & PIPE_TYPE_MESSAGE) == 0);

    fastfs_service_store_open_section_request open_request;
    fastfs_service_store_open_section_request_init(&open_request);
    open_request.identity.client_id.bytes[0] = 1;
    open_request.identity.registration_token.bytes[0] = 2;
    open_request.identity.cache_domain_id.bytes[0] = 3;
    open_request.identity.service_epoch = 1;
    open_request.view_id.bytes[0] = 4;
    open_request.generation_id.bytes[0] = 5;
    CHECK("STORE_OPEN_SECTION 只接受完整 Worker 身份和非零 view/generation",
          fastfs_service_store_open_section_request_is_valid(&open_request));
    fastfs_service_store_open_section_request manager_open = open_request;
    manager_open.identity.role = FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER;
    CHECK("STORE_OPEN_SECTION 拒绝 Manager registration",
          !fastfs_service_store_open_section_request_is_valid(&manager_open));
    fastfs_service_store_open_section_request missing_generation = open_request;
    fastfs_runtime_id_init(&missing_generation.generation_id);
    CHECK("STORE_OPEN_SECTION 拒绝缺失 generation",
          !fastfs_service_store_open_section_request_is_valid(
              &missing_generation));

    fastfs_service_store_open_section_reply open_reply;
    fastfs_service_store_open_section_reply_init(&open_reply);
    open_reply.service_epoch = 1;
    open_reply.section_size = 64;
    open_reply.descriptor.offset = sizeof(open_reply);
    open_reply.descriptor.size = 32;
    const char section_name[] =
        "Local\\FastFS.Test.Section.v1.0123456789abcdef0123456789abcdef";
    std::memcpy(open_reply.section_name, section_name, sizeof(section_name));
    CHECK("STORE_OPEN_SECTION reply 接受 bounded Local 测试 section 和 descriptor span",
          fastfs_service_store_open_section_reply_is_valid(
              &open_reply, sizeof(open_reply) + open_reply.descriptor.size));
    const char global_test_section_name[] =
        "Global\\FastFS.Test.Section.v1.0123456789abcdef0123456789abcdef";
    fastfs_service_store_open_section_reply global_test_reply = open_reply;
    std::memset(global_test_reply.section_name, 0,
                sizeof(global_test_reply.section_name));
    std::memcpy(global_test_reply.section_name, global_test_section_name,
                sizeof(global_test_section_name));
    CHECK("STORE_OPEN_SECTION reply 接受跨 Session 的 bounded Global 测试 section",
          fastfs_service_store_open_section_reply_is_valid(
              &global_test_reply,
              sizeof(global_test_reply) + global_test_reply.descriptor.size));
    fastfs_service_store_open_section_reply forged_name = open_reply;
    forged_name.section_name[0] = 'X';
    CHECK("STORE_OPEN_SECTION reply 拒绝非 FastFS namespace",
          !fastfs_service_store_open_section_reply_is_valid(
              &forged_name,
              sizeof(forged_name) + forged_name.descriptor.size));
    fastfs_service_store_open_section_reply bad_span = open_reply;
    bad_span.descriptor.offset = sizeof(bad_span) - 1;
    CHECK("STORE_OPEN_SECTION reply 拒绝越界 descriptor offset",
          !fastfs_service_store_open_section_reply_is_valid(
              &bad_span, sizeof(bad_span) + bad_span.descriptor.size));

    fastfs_service_store_close_section_request close_request;
    fastfs_service_store_close_section_request_init(&close_request);
    close_request.identity = open_request.identity;
    close_request.view_id = open_request.view_id;
    close_request.generation_id = open_request.generation_id;
    CHECK("STORE_CLOSE_SECTION 以同一 Worker/view/generation 定址",
          fastfs_service_store_close_section_request_is_valid(&close_request));

    fastfs_service_store_reconcile_view_request reconcile_view;
    fastfs_service_store_reconcile_view_request_init(&reconcile_view);
    reconcile_view.identity = open_request.identity;
    reconcile_view.view_id = open_request.view_id;
    reconcile_view.generation_id = open_request.generation_id;
    CHECK("STORE_RECONCILE_VIEW 仅携带 authenticated Worker 与 view/generation",
          fastfs_service_store_reconcile_view_request_is_valid(&reconcile_view));
    fastfs_service_store_reconcile_view_request manager_reconcile_view =
        reconcile_view;
    manager_reconcile_view.identity.role = FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER;
    CHECK("STORE_RECONCILE_VIEW 拒绝 Manager registration",
          !fastfs_service_store_reconcile_view_request_is_valid(
              &manager_reconcile_view));
    fastfs_service_store_reconcile_view_request same_id_view = reconcile_view;
    same_id_view.generation_id = same_id_view.view_id;
    CHECK("STORE_RECONCILE_VIEW 拒绝 view 与 generation 复用同一 ID",
          !fastfs_service_store_reconcile_view_request_is_valid(&same_id_view));

    fastfs_service_store_pin_view_request pin_view;
    fastfs_service_store_pin_view_request_init(&pin_view);
    pin_view.identity = open_request.identity;
    pin_view.view_id = open_request.view_id;
    pin_view.generation_id = open_request.generation_id;
    pin_view.pin_request_id.bytes[0] = 6;
    pin_view.unpin_request_id.bytes[0] = 7;
    pin_view.holder_id.bytes[0] = 8;
    pin_view.descriptor.offset = sizeof(pin_view);
    pin_view.descriptor.size = 24;
    const uint64_t pin_view_payload_size = sizeof(pin_view) + 24;
    CHECK("STORE_PIN_VIEW 接受 Worker 的独立 owner/request identity 与 descriptor span",
          fastfs_service_store_pin_view_request_is_valid(
              &pin_view, pin_view_payload_size));
    fastfs_service_store_pin_view_request manager_pin_view = pin_view;
    manager_pin_view.identity.role = FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER;
    CHECK("STORE_PIN_VIEW 拒绝 Manager registration",
          !fastfs_service_store_pin_view_request_is_valid(
              &manager_pin_view, pin_view_payload_size));
    fastfs_service_store_pin_view_request reused_request = pin_view;
    reused_request.unpin_request_id = reused_request.pin_request_id;
    CHECK("STORE_PIN_VIEW 拒绝复用 PIN/UNPIN request identity",
          !fastfs_service_store_pin_view_request_is_valid(
              &reused_request, pin_view_payload_size));
    fastfs_service_store_pin_view_request bad_descriptor = pin_view;
    bad_descriptor.descriptor.offset = sizeof(pin_view) - 1;
    CHECK("STORE_PIN_VIEW 拒绝落在 fixed header 内的 descriptor span",
          !fastfs_service_store_pin_view_request_is_valid(
              &bad_descriptor, pin_view_payload_size));
    fastfs_service_store_unpin_view_request unpin_view;
    fastfs_service_store_unpin_view_request_init(&unpin_view);
    unpin_view.identity = open_request.identity;
    unpin_view.view_id = open_request.view_id;
    unpin_view.generation_id = open_request.generation_id;
    CHECK("STORE_UNPIN_VIEW 仅以认证 Worker/view/generation 定址",
          fastfs_service_store_unpin_view_request_is_valid(&unpin_view));
    fastfs_service_store_unpin_view_request missing_unpin_generation = unpin_view;
    fastfs_runtime_id_init(&missing_unpin_generation.generation_id);
    CHECK("STORE_UNPIN_VIEW 拒绝缺失 generation",
          !fastfs_service_store_unpin_view_request_is_valid(
              &missing_unpin_generation));

    std::printf("==== FA03B pipe security: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
