/*
 * FA10 durable operation wire: pure, side-effect-free validation of additive
 * persistent MOUNT/STATUS/CANCEL/REMOVE contracts. No ServiceHost, Worker or SCM.
 */

#include "runtime/service/service_protocol.h"
#include "runtime/service/machine_shared_view_contract.h"

#include <cstdint>
#include <cstdio>
#include <cstring>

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

void set_id(fastfs_runtime_id *value, uint8_t seed)
{
    fastfs_runtime_id_init(value);
    for (size_t i = 0; i < sizeof(value->bytes); ++i) {
        value->bytes[i] = static_cast<uint8_t>(seed + i * 13U);
    }
    value->bytes[0] = seed == 0 ? 1 : seed;
}

void set_request_key(fastfs_request_key *value,
                     uint8_t client_seed,
                     uint8_t request_seed)
{
    std::memset(value, 0, sizeof(*value));
    value->struct_size = static_cast<uint32_t>(sizeof(*value));
    value->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    set_id(&value->client_id, client_seed);
    set_id(&value->request_id, request_seed);
}

fastfs_service_persistent_mount_operation_submit_request valid_submit()
{
    fastfs_service_persistent_mount_operation_submit_request value{};
    fastfs_service_persistent_mount_operation_submit_request_init(&value);
    set_id(&value.manager_id, 0x11);
    value.service_epoch = 7;
    set_id(&value.registration_token, 0x22);
    /* The durable caller key intentionally differs from this Manager lease ID. */
    set_request_key(&value.request_key, 0x33, 0x44);
    value.expected_catalog_revision = 0;
    value.definition.offset = sizeof(value);
    value.definition.size = 12;
    return value;
}

fastfs_machine_shared_prepare_request valid_shared_prepare()
{
    fastfs_machine_shared_prepare_request value{};
    fastfs_machine_shared_prepare_request_init(&value);
    set_request_key(&value.request_key, 0x12, 0x23);
    set_id(&value.mount_id, 0x34);
    set_id(&value.view_id, 0x45);
    set_id(&value.generation_id, 0x56);
    value.source_path.offset = sizeof(value);
    value.source_path.size = 16;
    value.mount_root.offset = value.source_path.offset + value.source_path.size;
    value.mount_root.size = 20;
    return value;
}

fastfs_machine_shared_attach_request valid_shared_attach()
{
    fastfs_machine_shared_attach_request value{};
    fastfs_machine_shared_attach_request_init(&value);
    set_request_key(&value.request_key, 0x67, 0x78);
    set_id(&value.grant_id, 0x89);
    value.grant_revision = 3;
    set_id(&value.mount_id, 0x9a);
    set_id(&value.view_id, 0xab);
    set_id(&value.generation_id, 0xbc);
    set_id(&value.worker_id, 0xcd);
    value.service_epoch = 11;
    set_id(&value.registration_token, 0xde);
    return value;
}

int run_tests()
{
    CHECK("Service protocol stays v5 and IDs are additive",
          FASTFS_SERVICE_PROTOCOL_VERSION == 5 &&
          FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_SUBMIT == 36 &&
          FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_STATUS == 37 &&
          FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_CANCEL == 38 &&
          FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_REMOVE == 39 &&
          FASTFS_SERVICE_MESSAGE_MACHINE_SHARED_PREPARE == 40 &&
          FASTFS_SERVICE_MESSAGE_MACHINE_SHARED_ATTACH == 41 &&
          FASTFS_SERVICE_MESSAGE_MACHINE_SHARED_ADMISSION_PREPARE == 42 &&
          FASTFS_SERVICE_MESSAGE_MACHINE_SHARED_ADMISSION_ATTACH == 43);
    CHECK("SHARE-167 admission capability 默认不公告但保留受支持位",
          (FASTFS_SERVICE_CAPABILITIES &
           FASTFS_SERVICE_CAP_MACHINE_SHARED_READONLY_V1) == 0 &&
          (FASTFS_SERVICE_SUPPORTED_CAPABILITIES &
           FASTFS_SERVICE_CAP_MACHINE_SHARED_READONLY_V1) != 0);
    CHECK("受限 operation capability 已公告且与数据面分离",
          (FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_V1 &
           FASTFS_SERVICE_CAPABILITIES) != 0 &&
          FASTFS_SERVICE_CAPABILITIES == (FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_V1 |
              FASTFS_SERVICE_CAP_TEMPORARY_MOUNT_OPERATION_V1 |
              FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_TERMINAL_V1) &&
           fastfs_capabilities_satisfy(
              FASTFS_SERVICE_CAPABILITIES,
              FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_V1,
              nullptr));

    auto submit = valid_submit();
    const uint64_t submit_payload_size = sizeof(submit) + submit.definition.size;
    CHECK("valid durable submit request accepts a caller-stable key",
          fastfs_service_persistent_mount_operation_submit_request_is_valid(
              &submit, submit_payload_size));

    auto invalid_submit = submit;
    invalid_submit.schema_version++;
    CHECK("unknown operation schema is rejected",
          !fastfs_service_persistent_mount_operation_submit_request_is_valid(
              &invalid_submit, submit_payload_size));
    invalid_submit = submit;
    invalid_submit.reserved = 1;
    CHECK("nonzero submit reserved field is rejected",
          !fastfs_service_persistent_mount_operation_submit_request_is_valid(
              &invalid_submit, submit_payload_size));
    invalid_submit = submit;
    invalid_submit.manager_id.bytes[0] = 0;
    std::memset(invalid_submit.manager_id.bytes + 1, 0,
                sizeof(invalid_submit.manager_id.bytes) - 1);
    CHECK("zero Manager ID is rejected",
          !fastfs_service_persistent_mount_operation_submit_request_is_valid(
              &invalid_submit, submit_payload_size));
    invalid_submit = submit;
    invalid_submit.service_epoch = 0;
    CHECK("zero Service epoch is rejected",
          !fastfs_service_persistent_mount_operation_submit_request_is_valid(
              &invalid_submit, submit_payload_size));
    invalid_submit = submit;
    invalid_submit.registration_token.bytes[0] = 0;
    std::memset(invalid_submit.registration_token.bytes + 1, 0,
                sizeof(invalid_submit.registration_token.bytes) - 1);
    CHECK("zero registration token is rejected",
          !fastfs_service_persistent_mount_operation_submit_request_is_valid(
              &invalid_submit, submit_payload_size));
    invalid_submit = submit;
    invalid_submit.expected_catalog_revision = UINT64_MAX;
    CHECK("revision that cannot be incremented is rejected",
          !fastfs_service_persistent_mount_operation_submit_request_is_valid(
              &invalid_submit, submit_payload_size));
    invalid_submit = submit;
    invalid_submit.definition.size = 0;
    CHECK("empty canonical definition is rejected",
          !fastfs_service_persistent_mount_operation_submit_request_is_valid(
              &invalid_submit, submit_payload_size));
    invalid_submit = submit;
    invalid_submit.definition.offset = submit_payload_size;
    CHECK("definition span outside payload is rejected",
          !fastfs_service_persistent_mount_operation_submit_request_is_valid(
              &invalid_submit, submit_payload_size));
    invalid_submit = submit;
    invalid_submit.definition.size =
        FASTFS_SERVICE_PERSISTENT_MOUNT_DEFINITION_MAX_BYTES + 1;
    CHECK("oversized definition is rejected",
          !fastfs_service_persistent_mount_operation_submit_request_is_valid(
              &invalid_submit,
              sizeof(invalid_submit) + invalid_submit.definition.size));
    CHECK("truncated submit payload is rejected",
          !fastfs_service_persistent_mount_operation_submit_request_is_valid(
              &submit, submit_payload_size - 1));

    fastfs_service_persistent_mount_operation_status_request status{};
    fastfs_service_persistent_mount_operation_status_request_init(&status);
    set_id(&status.manager_id, 0x51);
    status.service_epoch = 8;
    set_id(&status.registration_token, 0x62);
    set_request_key(&status.request_key, 0x73, 0x84);
    CHECK("valid caller-key-only STATUS request is accepted",
          fastfs_service_persistent_mount_operation_status_request_is_valid(
              &status));
    auto invalid_status = status;
    invalid_status.schema_version++;
    CHECK("unknown STATUS schema is rejected",
          !fastfs_service_persistent_mount_operation_status_request_is_valid(
              &invalid_status));
    invalid_status = status;
    invalid_status.reserved = 1;
    CHECK("nonzero STATUS reserved field is rejected",
          !fastfs_service_persistent_mount_operation_status_request_is_valid(
              &invalid_status));
    invalid_status = status;
    invalid_status.service_epoch = 0;
    CHECK("STATUS requires a live Service epoch lease proof",
          !fastfs_service_persistent_mount_operation_status_request_is_valid(
              &invalid_status));
    invalid_status = status;
    std::memset(&invalid_status.request_key, 0,
                sizeof(invalid_status.request_key));
    CHECK("STATUS rejects a zero operation key",
          !fastfs_service_persistent_mount_operation_status_request_is_valid(
              &invalid_status));

    fastfs_service_persistent_mount_operation_cancel_request cancel{};
    fastfs_service_persistent_mount_operation_cancel_request_init(&cancel);
    set_id(&cancel.manager_id, 0x51);
    cancel.service_epoch = 8;
    set_id(&cancel.registration_token, 0x62);
    set_request_key(&cancel.request_key, 0x73, 0x84);
    CHECK("valid authenticated Accepted-only CANCEL request is accepted",
          fastfs_service_persistent_mount_operation_cancel_request_is_valid(
              &cancel));
    auto invalid_cancel = cancel;
    invalid_cancel.schema_version++;
    CHECK("unknown CANCEL schema is rejected",
          !fastfs_service_persistent_mount_operation_cancel_request_is_valid(
              &invalid_cancel));
    invalid_cancel = cancel;
    invalid_cancel.reserved = 1;
    CHECK("nonzero CANCEL reserved field is rejected",
          !fastfs_service_persistent_mount_operation_cancel_request_is_valid(
              &invalid_cancel));
    invalid_cancel = cancel;
    invalid_cancel.service_epoch = 0;
    CHECK("CANCEL requires an active Service epoch lease proof",
          !fastfs_service_persistent_mount_operation_cancel_request_is_valid(
              &invalid_cancel));
    invalid_cancel = cancel;
    std::memset(&invalid_cancel.request_key, 0,
                sizeof(invalid_cancel.request_key));
    CHECK("CANCEL rejects a zero operation key",
          !fastfs_service_persistent_mount_operation_cancel_request_is_valid(
              &invalid_cancel));

    fastfs_service_persistent_mount_operation_remove_request remove{};
    fastfs_service_persistent_mount_operation_remove_request_init(&remove);
    set_id(&remove.manager_id, 0x51);
    remove.service_epoch = 8;
    set_id(&remove.registration_token, 0x62);
    set_request_key(&remove.request_key, 0x73, 0x84);
    CHECK("valid authenticated operation-key REMOVE request is accepted",
          fastfs_service_persistent_mount_operation_remove_request_is_valid(
              &remove));
    auto invalid_remove = remove;
    invalid_remove.schema_version++;
    CHECK("unknown REMOVE schema is rejected",
          !fastfs_service_persistent_mount_operation_remove_request_is_valid(
              &invalid_remove));
    invalid_remove = remove;
    invalid_remove.reserved = 1;
    CHECK("nonzero REMOVE reserved field is rejected",
          !fastfs_service_persistent_mount_operation_remove_request_is_valid(
              &invalid_remove));
    invalid_remove = remove;
    invalid_remove.service_epoch = 0;
    CHECK("REMOVE requires an active Service epoch lease proof",
          !fastfs_service_persistent_mount_operation_remove_request_is_valid(
              &invalid_remove));
    invalid_remove = remove;
    std::memset(&invalid_remove.request_key, 0,
                sizeof(invalid_remove.request_key));
    CHECK("REMOVE rejects a zero operation key",
          !fastfs_service_persistent_mount_operation_remove_request_is_valid(
              &invalid_remove));

    fastfs_service_persistent_mount_operation_reply reply{};
    fastfs_service_persistent_mount_operation_reply_init(&reply);
    reply.operation_state = FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED;
    reply.service_epoch = 9;
    reply.journal_revision = 1;
    reply.target_revision = 1;
    set_request_key(&reply.request_key, 0x95, 0xa6);
    set_id(&reply.mount_id, 0xb7);
    CHECK("accepted reply carries only bounded operation identity/state",
          fastfs_service_persistent_mount_operation_reply_is_valid(&reply));
    reply.operation_state = FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY;
    CHECK("READY is a valid state only in the common minimal reply shape",
          fastfs_service_persistent_mount_operation_reply_is_valid(&reply));
    reply.operation_state = FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_RECOVERY_PENDING;
    CHECK("recovery-pending status is representable",
          fastfs_service_persistent_mount_operation_reply_is_valid(&reply));
    reply.operation_state = FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED;
    CHECK("durable CANCELLED state is representable",
          fastfs_service_persistent_mount_operation_reply_is_valid(&reply));
    reply.operation_state = FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVING;
    CHECK("durable REMOVING state is representable",
          fastfs_service_persistent_mount_operation_reply_is_valid(&reply));
    reply.operation_state = FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED;
    CHECK("durable REMOVED state is representable",
          fastfs_service_persistent_mount_operation_reply_is_valid(&reply));
    reply.operation_state = FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_FAILED;
    CHECK("临时精确死亡的 FAILED 投影保留 operation identity",
          fastfs_service_persistent_mount_operation_reply_is_valid(&reply));
    reply.operation_state = 99;
    CHECK("unknown operation state is rejected",
          !fastfs_service_persistent_mount_operation_reply_is_valid(&reply));

    fastfs_service_persistent_mount_operation_reply_init(&reply);
    reply.status = FASTFS_STATUS_NOT_FOUND;
    CHECK("NOT_FOUND response carries no operation or subject data",
          fastfs_service_persistent_mount_operation_reply_is_valid(&reply));
    reply.service_epoch = 9;
    CHECK("error response with distinguishing record data is rejected",
          !fastfs_service_persistent_mount_operation_reply_is_valid(&reply));

    CHECK("SHARE-152 prepare contract is versioned and readonly",
          FASTFS_MACHINE_SHARED_VIEW_CONTRACT_VERSION == 1 &&
              FASTFS_MACHINE_SHARED_VIEW_FLAG_READ_ONLY == 1);
    auto shared_prepare = valid_shared_prepare();
    const uint64_t shared_prepare_payload_size =
        sizeof(shared_prepare) + shared_prepare.source_path.size +
        shared_prepare.mount_root.size;
    CHECK("valid shared prepare request accepts bounded source span",
          fastfs_machine_shared_prepare_request_is_valid(
              &shared_prepare, shared_prepare_payload_size));
    auto invalid_shared_prepare = shared_prepare;
    invalid_shared_prepare.contract_version++;
    CHECK("unknown shared prepare contract is rejected",
          !fastfs_machine_shared_prepare_request_is_valid(
              &invalid_shared_prepare, shared_prepare_payload_size));
    invalid_shared_prepare = shared_prepare;
    invalid_shared_prepare.flags = 0;
    CHECK("shared prepare cannot drop readonly flag",
          !fastfs_machine_shared_prepare_request_is_valid(
              &invalid_shared_prepare, shared_prepare_payload_size));
    invalid_shared_prepare = shared_prepare;
    invalid_shared_prepare.source_path.offset = shared_prepare_payload_size;
    CHECK("shared prepare rejects source span outside payload",
          !fastfs_machine_shared_prepare_request_is_valid(
              &invalid_shared_prepare, shared_prepare_payload_size));
    invalid_shared_prepare = shared_prepare;
    invalid_shared_prepare.view_id = invalid_shared_prepare.generation_id;
    CHECK("shared prepare rejects view/generation aliasing",
          !fastfs_machine_shared_prepare_request_is_valid(
              &invalid_shared_prepare, shared_prepare_payload_size));
    invalid_shared_prepare = shared_prepare;
    invalid_shared_prepare.source_path.size =
        FASTFS_MACHINE_SHARED_SOURCE_PATH_MAX_BYTES + 1;
    CHECK("shared prepare rejects oversized source path",
          !fastfs_machine_shared_prepare_request_is_valid(
              &invalid_shared_prepare,
                  sizeof(invalid_shared_prepare) +
                  invalid_shared_prepare.source_path.size));

    auto shared_prepare_wire =
        fastfs_service_machine_shared_prepare_request{};
    fastfs_service_machine_shared_prepare_request_init(&shared_prepare_wire);
    set_id(&shared_prepare_wire.manager_id, 0x31);
    shared_prepare_wire.service_epoch = 17;
    set_id(&shared_prepare_wire.registration_token, 0x32);
    shared_prepare_wire.prepare = shared_prepare;
    shared_prepare_wire.prepare.request_key.client_id =
        shared_prepare_wire.manager_id;
    shared_prepare_wire.prepare.source_path.offset =
        sizeof(shared_prepare_wire);
    shared_prepare_wire.prepare.mount_root.offset =
        shared_prepare_wire.prepare.source_path.offset +
        shared_prepare_wire.prepare.source_path.size;
    const uint64_t shared_prepare_wire_payload_size =
        sizeof(shared_prepare_wire) +
        shared_prepare_wire.prepare.source_path.size +
        shared_prepare_wire.prepare.mount_root.size;
    CHECK("authenticated machine prepare wrapper binds Manager identity",
          fastfs_service_machine_shared_prepare_request_is_valid(
              &shared_prepare_wire, shared_prepare_wire_payload_size));
    auto invalid_shared_prepare_wire = shared_prepare_wire;
    invalid_shared_prepare_wire.prepare.request_key.client_id.bytes[0] ^= 0x7f;
    CHECK("machine prepare wrapper rejects a mismatched inner caller key",
          !fastfs_service_machine_shared_prepare_request_is_valid(
              &invalid_shared_prepare_wire, shared_prepare_wire_payload_size));
    invalid_shared_prepare_wire = shared_prepare_wire;
    invalid_shared_prepare_wire.prepare.mount_root.offset =
        sizeof(invalid_shared_prepare_wire) - 1;
    CHECK("machine prepare wrapper rejects a span into its auth header",
          !fastfs_service_machine_shared_prepare_request_is_valid(
              &invalid_shared_prepare_wire, shared_prepare_wire_payload_size));

    fastfs_machine_shared_prepare_reply shared_prepare_reply{};
    fastfs_machine_shared_prepare_reply_init(&shared_prepare_reply);
    shared_prepare_reply.grant_revision = 1;
    set_id(&shared_prepare_reply.grant_id, 0xef);
    set_id(&shared_prepare_reply.mount_id, 0xf1);
    set_id(&shared_prepare_reply.view_id, 0xf2);
    set_id(&shared_prepare_reply.generation_id, 0xf3);
    CHECK("successful shared prepare reply exposes only grant/view identity",
          fastfs_machine_shared_prepare_reply_is_valid(&shared_prepare_reply));
    shared_prepare_reply.status = FASTFS_STATUS_ACCESS_DENIED;
    CHECK("failed shared prepare reply clears grant identity",
          false == fastfs_machine_shared_prepare_reply_is_valid(
              &shared_prepare_reply));
    fastfs_machine_shared_prepare_reply_init(&shared_prepare_reply);
    shared_prepare_reply.status = FASTFS_STATUS_ACCESS_DENIED;
    CHECK("clean failed shared prepare reply is valid without grant data",
          fastfs_machine_shared_prepare_reply_is_valid(&shared_prepare_reply));

    auto shared_attach = valid_shared_attach();
    CHECK("valid shared attach requires grant revision and registration proof",
          fastfs_machine_shared_attach_request_is_valid(&shared_attach));
    auto invalid_shared_attach = shared_attach;
    invalid_shared_attach.grant_revision = 0;
    CHECK("shared attach rejects zero grant revision",
          !fastfs_machine_shared_attach_request_is_valid(&invalid_shared_attach));
    invalid_shared_attach = shared_attach;
    invalid_shared_attach.registration_token.bytes[0] = 0;
    std::memset(invalid_shared_attach.registration_token.bytes + 1, 0,
                sizeof(invalid_shared_attach.registration_token.bytes) - 1);
    CHECK("shared attach rejects missing registration token",
          !fastfs_machine_shared_attach_request_is_valid(&invalid_shared_attach));
    invalid_shared_attach = shared_attach;
    invalid_shared_attach.flags = 0;
    CHECK("shared attach cannot request writable view",
          !fastfs_machine_shared_attach_request_is_valid(&invalid_shared_attach));
    invalid_shared_attach = shared_attach;
    invalid_shared_attach.service_epoch = 0;
    CHECK("shared attach requires nonzero Service epoch",
          !fastfs_machine_shared_attach_request_is_valid(&invalid_shared_attach));

    return g_failures == 0 ? 0 : 1;
}

} // namespace

int main()
{
    const int result = run_tests();
    std::printf("==== FA10 persistent operation wire: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return result;
}
