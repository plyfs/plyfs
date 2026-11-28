/** SHARE-17：仅在明确新建的隔离 run-dir 验证持久 owner 记录。 */
#include "runtime/resources/shared_content_store/owner_pin_journal.h"

#include <windows.h>

#include <cstdio>
#include <cwchar>
#include <string>

namespace sc = fastfs::shared_content_store;

namespace {
void make_id(fastfs_runtime_id *output, uint8_t seed) {
    fastfs_runtime_id_init(output);
    for (size_t i = 0; i < sizeof(output->bytes); ++i)
        output->bytes[i] = static_cast<uint8_t>(seed + i + 1);
}
sc::OwnerPinIntent make_intent(uint8_t seed) {
    sc::OwnerPinIntent intent;
    make_id(&intent.client_id, 1);
    make_id(&intent.view_id, seed);
    make_id(&intent.pin_request_id, seed + 1);
    make_id(&intent.unpin_request_id, seed + 2);
    make_id(&intent.holder_id, seed + 3);
    make_id(&intent.generation_id, seed + 4);
    make_id(&intent.descriptor.cache_domain_id, 7);
    intent.descriptor.object_domain = sc::ObjectDomain::RawFile;
    intent.descriptor.producer = "fa10.share17/test";
    intent.descriptor.reader_compat_version = 1;
    intent.descriptor.logical_size = 5;
    intent.descriptor.stored_size = 5;
    const char bytes[] = "image";
    sc::compute_object_digest(sc::ObjectDomain::RawFile, bytes, 5,
                              &intent.descriptor.object_digest);
    intent.worker_identity.user_sid = {
        1, 4, 0, 0, 0, 0, 0, 5,
        21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0};
    intent.worker_identity.logon_sid = {
        1, 3, 0, 0, 0, 0, 0, 5, 5, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0};
    intent.worker_identity.logon_session_low = 2;
    intent.worker_identity.session_id = 1;
    intent.worker_identity.integrity_rid = 0x2000;
    intent.worker_identity.process_id = 7001;
    intent.worker_identity.process_creation_time = 9001001;
    intent.worker_identity.image_path = L"C:\\FA10-test\\worker.exe";
    return intent;
}
sc::PinLease proof_for(const sc::OwnerPinIntent &intent) {
    sc::PinLease lease;
    make_id(&lease.pin_id, 55);
    lease.request_key.client_id = intent.client_id;
    lease.request_key.request_id = intent.pin_request_id;
    lease.descriptor = intent.descriptor;
    lease.holder_id = intent.holder_id;
    lease.generation_id = intent.generation_id;
    lease.service_epoch = 21;
    lease.fencing_revision = 22;
    return lease;
}
std::wstring exact_path(const std::wstring &root, const fastfs_runtime_id &view) {
    static const wchar_t hex[] = L"0123456789abcdef";
    std::wstring result = root + L"\\";
    for (uint8_t byte : view.bytes) {
        result.push_back(hex[byte >> 4]);
        result.push_back(hex[byte & 15]);
    }
    return result + L".pin-journal-v2";
}
bool run(const std::wstring &root) {
    if (!CreateDirectoryW(root.c_str(), nullptr)) return false;
    auto intent = make_intent(30);
    sc::OwnerPinJournal journal(root, intent.view_id);
    sc::OwnerPinRecord read{};
    std::string error;
    if (!journal.load(&read, &error) || read.phase != sc::OwnerPinPhase::Missing ||
        !journal.persist_intent(intent, &error) ||
        !journal.persist_intent(intent, &error)) return false;
    sc::OwnerPinIntent wrong = intent;
    make_id(&wrong.pin_request_id, 77);
    if (journal.persist_intent(wrong, &error) ||
        !journal.load(&read, &error) || read.phase != sc::OwnerPinPhase::Intent ||
        !fastfs_runtime_id_equal(&read.intent.pin_request_id,
                                 &intent.pin_request_id)) return false;
    auto proof = proof_for(intent);
    if (!journal.persist_proof(intent, proof, &error) ||
        !journal.persist_proof(intent, proof, &error) ||
        !journal.load(&read, &error) || read.phase != sc::OwnerPinPhase::Proof ||
        !fastfs_runtime_id_equal(&read.proof.pin_id, &proof.pin_id) ||
        !read.intent.worker_identity.matches(intent.worker_identity) ||
        read.intent.worker_identity.process_id !=
            intent.worker_identity.process_id) return false;
    sc::OwnerPinIntent other_peer = intent;
    ++other_peer.worker_identity.process_creation_time;
    if (journal.persist_intent(other_peer, &error)) return false;
    std::printf("PASS: exact captured Worker identity survives journal reopen and cannot be substituted\n");
    sc::PinLease wrong_proof = proof;
    make_id(&wrong_proof.pin_id, 78);
    if (journal.persist_proof(intent, wrong_proof, &error)) return false;
    proof.state = sc::PinState::Released;
    if (!journal.persist_released(intent, proof, &error) ||
        !journal.persist_released(intent, proof, &error) ||
        !journal.load(&read, &error) || read.phase != sc::OwnerPinPhase::Released)
        return false;
    std::printf("PASS: intent/proof/released survive reopen; replay exact only\n");

    intent = make_intent(220);
    intent.worker_identity = sc::OwnerPinPeerIdentity{};
    sc::OwnerPinJournal standalone(root, intent.view_id);
    const auto standalone_proof = proof_for(intent);
    if (!intent.valid() || !standalone.persist_intent(intent, &error) ||
        !standalone.persist_proof(intent, standalone_proof, &error) ||
        !standalone.load(&read, &error) ||
        read.phase != sc::OwnerPinPhase::Proof ||
        !read.intent.worker_identity.empty()) return false;
    std::printf("PASS: isolated non-Service journal keeps the optional peer identity absent\n");

    // 另一条刚创建的 view 人工模拟写入崩溃；不碰任何已有用户文件。
    intent = make_intent(101);
    sc::OwnerPinJournal torn(root, intent.view_id);
    if (!torn.persist_intent(intent, &error)) return false;
    const std::wstring path = exact_path(root, intent.view_id);
    HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA, 0, nullptr,
                              OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    const char partial = 'x';
    DWORD written = 0;
    const bool appended = WriteFile(file, &partial, 1, &written, nullptr) &&
                          written == 1 && FlushFileBuffers(file);
    CloseHandle(file);
    if (!appended || torn.load(&read, &error) ||
        read.phase != sc::OwnerPinPhase::Uncertain ||
        torn.persist_proof(intent, proof_for(intent), &error)) return false;
    std::printf("PASS: partial tail is uncertain, no implicit proof or GC\n");

    // 第三份精确文件只在本次隔离目录创建硬链接；防止根外别名改写日志。
    intent = make_intent(170);
    sc::OwnerPinJournal linked(root, intent.view_id);
    const std::wstring original = exact_path(root, intent.view_id);
    const std::wstring alias = original + L".link-test";
    if (!linked.persist_intent(intent, &error) ||
        !CreateHardLinkW(alias.c_str(), original.c_str(), nullptr) ||
        linked.load(&read, &error) || read.phase != sc::OwnerPinPhase::Uncertain ||
        linked.persist_proof(intent, proof_for(intent), &error)) return false;
    std::printf("PASS: hard-linked journal is uncertain; no proof or GC\n");

    intent = make_intent(180);
    sc::OwnerPinJournal rotating(root, intent.view_id);
    const sc::PinLease initial = proof_for(intent);
    sc::PinLease second = initial;
    second.service_epoch = initial.service_epoch + 1;
    second.fencing_revision = initial.fencing_revision + 1;
    sc::PinLease third = second;
    third.service_epoch = second.service_epoch + 1;
    third.fencing_revision = second.fencing_revision + 1;
    sc::PinLease stale_release = initial;
    stale_release.state = sc::PinState::Released;
    if (!rotating.persist_intent(intent, &error) ||
        !rotating.persist_proof(intent, initial, &error) ||
        !rotating.persist_reconciled_proof(intent, initial, second, &error) ||
        !rotating.persist_reconciled_proof(intent, initial, second, &error) ||
        rotating.persist_released(intent, stale_release, &error) ||
        !rotating.load(&read, &error) ||
        read.proof.service_epoch != second.service_epoch) return false;
    const std::wstring rotating_path = exact_path(root, intent.view_id);
    HANDLE blocker = CreateFileW(rotating_path.c_str(), GENERIC_READ,
        FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (blocker == INVALID_HANDLE_VALUE) return false;
    const bool refused_write =
        !rotating.persist_reconciled_proof(intent, second, third, &error);
    CloseHandle(blocker);
    if (!refused_write || !rotating.load(&read, &error) ||
        read.phase != sc::OwnerPinPhase::Proof ||
        read.proof.service_epoch != second.service_epoch ||
        !rotating.persist_reconciled_proof(intent, second, third, &error) ||
        !rotating.load(&read, &error) ||
        read.phase != sc::OwnerPinPhase::Proof ||
        read.proof.service_epoch != third.service_epoch ||
        read.proof.fencing_revision != third.fencing_revision) return false;
    sc::PinLease wrong_refresh = third;
    wrong_refresh.pin_id = make_intent(181).view_id;
    if (rotating.persist_reconciled_proof(intent, second, wrong_refresh, &error))
        return false;
    sc::PinLease fourth = third;
    fourth.service_epoch = third.service_epoch + 1;
    fourth.fencing_revision = third.fencing_revision + 1;
    if (!rotating.persist_reconcile_pending(intent, third, &error) ||
        !rotating.persist_reconcile_pending(intent, third, &error) ||
        !rotating.load(&read, &error) ||
        read.phase != sc::OwnerPinPhase::ReconcilePending ||
        read.proof.fencing_revision != third.fencing_revision) return false;
    sc::PinLease premature_release = third;
    premature_release.state = sc::PinState::Released;
    if (rotating.persist_released(intent, premature_release, &error) ||
        !rotating.persist_reconciled_proof(intent, third, fourth, &error) ||
        !rotating.load(&read, &error) || read.phase != sc::OwnerPinPhase::Proof ||
        read.proof.service_epoch != fourth.service_epoch) return false;
    fourth.state = sc::PinState::Released;
    if (!rotating.persist_released(intent, fourth, &error) ||
        !rotating.load(&read, &error) ||
        read.phase != sc::OwnerPinPhase::Released ||
        read.proof.service_epoch != fourth.service_epoch) return false;
    std::printf("PASS: pending reconcile survives reopen; UNPIN is blocked until proof advances\n");
    return true;
}
} // namespace

int wmain(int argc, wchar_t **argv) {
    if (argc != 3 ||
        (wcscmp(argv[1], L"--run-dir") && wcscmp(argv[1], L"--run-root")) ||
        wcslen(argv[2]) < 4 || argv[2][1] != L':') return 2;
    std::wstring run_dir = argv[2];
    if (wcscmp(argv[1], L"--run-root") == 0) {
        const DWORD attributes = GetFileAttributesW(argv[2]);
        if (attributes == INVALID_FILE_ATTRIBUTES ||
            (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return 2;
        run_dir += L"\\owner-pin-journal-" +
            std::to_wstring(GetCurrentProcessId()) + L"-" +
            std::to_wstring(GetTickCount64());
    }
    const bool ok = run(run_dir);
    std::wprintf(L"journal run-dir retained: %ls\n", run_dir.c_str());
    return ok ? 0 : 1;
}
