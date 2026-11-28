/**
 * FA05-I02B-6E-P0.7/P0.8 Service generation authority contract 专项。
 *
 * 只覆盖 bounded manifest、原子 revision fencing、Service restart rebind、lease
 * 生命周期和 ambiguity fail-closed；不启动 Service、不接入 wire、不删除 artifact。
 */

#include "runtime/service/service_generation_authority.h"

#include <windows.h>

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

fastfs_runtime_id make_id(uint8_t seed)
{
    fastfs_runtime_id result;
    fastfs_runtime_id_init(&result);
    for (size_t index = 0; index != sizeof(result.bytes); ++index) {
        result.bytes[index] = static_cast<uint8_t>(seed + index + 1);
    }
    return result;
}

fastfs::service::GenerationAuthorityManifest make_manifest(
    uint8_t generation_seed,
    uint64_t revision,
    uint64_t service_epoch,
    uint8_t owner_seed,
    fastfs_runtime_id parent = {})
{
    using namespace fastfs::service;
    GenerationAuthorityManifest result;
    result.mount_id = make_id(10);
    result.view_id = make_id(30);
    result.current_generation_id = make_id(generation_seed);
    result.parent_generation_id = parent;
    result.revision = revision;
    result.service_epoch = service_epoch;
    result.owner_lease_id = make_id(owner_seed);
    result.state = GenerationAuthorityState::Active;
    for (size_t index = 0; index != result.artifact_digest.size(); ++index) {
        result.artifact_digest[index] =
            static_cast<uint8_t>(generation_seed + index + 3);
    }
    return result;
}

std::wstring test_root()
{
    return L"p0.7-authority-" + std::to_wstring(GetCurrentProcessId()) +
           L"-" + std::to_wstring(GetTickCount64());
}

bool make_directory(const std::wstring &path)
{
    return CreateDirectoryW(path.c_str(), nullptr) != FALSE ||
           GetLastError() == ERROR_ALREADY_EXISTS;
}

bool overwrite_bytes(const std::wstring &path,
                     const std::vector<uint8_t> &bytes)
{
    HANDLE file = CreateFileW(path.c_str(),
                              GENERIC_WRITE,
                              0,
                              nullptr,
                              CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool ok = WriteFile(file,
                              bytes.data(),
                              static_cast<DWORD>(bytes.size()),
                              &written,
                              nullptr) != FALSE &&
                   written == bytes.size();
    CloseHandle(file);
    return ok;
}

} // namespace

int main()
{
    using namespace fastfs::service;
    std::printf("==== FA05-I02B-6E-P0.7/P0.8 Service generation authority ====\n");

    GenerationAuthorityManifest published;
    published.mount_id = make_id(10);
    published.view_id = make_id(30);
    published.current_generation_id = make_id(50);
    published.revision = 1;
    published.state = GenerationAuthorityState::Published;
    for (size_t index = 0; index != published.artifact_digest.size(); ++index) {
        published.artifact_digest[index] = static_cast<uint8_t>(index + 7);
    }
    std::vector<uint8_t> encoded;
    GenerationAuthorityManifest decoded;
    CHECK("published manifest 可通过 bounded validation",
          published.is_valid() &&
          encode_generation_authority_manifest(published, &encoded) &&
          encoded.size() == kGenerationAuthorityManifestEncodedSize &&
          decode_generation_authority_manifest(encoded.data(),
                                               encoded.size(),
                                               &decoded) &&
          generation_authority_manifest_equal(published, decoded));

    std::vector<uint8_t> corrupt = encoded;
    corrupt[0] ^= 0x01;
    CHECK("magic 损坏被拒绝",
          !decode_generation_authority_manifest(corrupt.data(),
                                                corrupt.size(),
                                                &decoded));
    std::vector<uint8_t> digest_corrupt = encoded;
    digest_corrupt[48] ^= 0x01;
    CHECK("合法字段被篡改时 manifest digest 校验失败",
          !decode_generation_authority_manifest(digest_corrupt.data(),
                                                digest_corrupt.size(),
                                                &decoded));
    CHECK("截断和追加数据均被拒绝",
          !decode_generation_authority_manifest(encoded.data(),
                                                encoded.size() - 1,
                                                &decoded) &&
          !decode_generation_authority_manifest(encoded.data(),
                                                encoded.size() + 1,
                                                &decoded));

    const std::wstring root = test_root();
    const std::wstring manifest_path = root + L"\\authority.manifest";
    CHECK("隔离测试目录创建成功", make_directory(root));
    CHECK("初次 manifest 原子发布成功",
          publish_generation_authority_manifest(manifest_path,
                                                published,
                                                0,
                                                0));
    CHECK("manifest 可从磁盘重开且内容一致",
          read_generation_authority_manifest(manifest_path, &decoded) &&
          generation_authority_manifest_equal(published, decoded));

    GenerationAuthorityManifest published_next = published;
    published_next.revision = 2;
    CHECK("旧 expected revision 被拒绝且不覆盖现有 record",
          !publish_generation_authority_manifest(manifest_path,
                                                 published_next,
                                                 0,
                                                 0) &&
          read_generation_authority_manifest(manifest_path, &decoded) &&
          generation_authority_manifest_equal(published, decoded));
    CHECK("截断磁盘 record 读取失败",
          overwrite_bytes(manifest_path,
                          std::vector<uint8_t>(encoded.begin(), encoded.begin() + 8)) &&
          !read_generation_authority_manifest(manifest_path, &decoded));
    std::vector<uint8_t> oversized = encoded;
    oversized.push_back(0);
    const std::wstring oversized_manifest_path = root + L"\\oversized.manifest";
    CHECK("超过 bounded max 的磁盘 record 在分配前被拒绝",
          overwrite_bytes(oversized_manifest_path, oversized) &&
          !read_generation_authority_manifest(oversized_manifest_path, &decoded));
    const std::wstring active_manifest_path = root + L"\\active.manifest";

    const uint64_t epoch = 41;
    GenerationAuthorityManifest active = make_manifest(50, 1, epoch, 90);
    GenerationAuthorityKey key{active.mount_id, active.view_id};
    CHECK("active manifest 绑定当前 Service epoch 后可原子发布",
          publish_generation_authority_manifest(active_manifest_path,
                                                active,
                                                0,
                                                epoch));
    VerifiedGenerationAuthorityRecord verified_active;
    CHECK("磁盘 current record 通过 verified load 且内容一致",
          read_verified_generation_authority_manifest(active_manifest_path,
                                                       &verified_active) &&
          verified_active.is_verified() &&
          generation_authority_manifest_equal(active,
                                              verified_active.manifest()));
    ServiceGenerationAuthorityRegistry restored_registry(42);
    GenerationAuthorityLease restored_consumer;
    CHECK("普通内存 manifest 不得伪装成 persisted restore",
          !restored_registry.restore_persisted(active));
    CHECK("verified restore 后未 rebind 前不能 acquire",
          restored_registry.restore_verified_persisted(verified_active) &&
          !restored_registry.acquire_current_lease(key, &restored_consumer));
    GenerationAuthorityManifest rebound_from_disk = active;
    rebound_from_disk.revision = 2;
    rebound_from_disk.service_epoch = 42;
    rebound_from_disk.owner_lease_id = make_id(92);
    CHECK("持久候选以新 epoch + revision 显式 rebind",
          restored_registry.rebind_current(rebound_from_disk, 1) &&
          restored_registry.acquire_current_lease(key, &restored_consumer));

    ServiceGenerationAuthorityRegistry registry(epoch);
    CHECK("Service registry 初次 current publish 成功",
          registry.publish_initial(active, 0));
    GenerationAuthorityLease consumer;
    CHECK("current generation 可获取 lease",
          registry.acquire_current_lease(key, &consumer) &&
          consumer.is_valid() &&
          consumer.service_epoch == epoch &&
          consumer.fencing_revision == 1);

    GenerationAuthorityManifest wrong_parent =
        make_manifest(60, 2, epoch, 91, make_id(99));
    GenerationAuthorityLease next_owner;
    CHECK("错误 parent 的 successor 被 fencing 拒绝",
          !registry.supersede(
              GenerationAuthorityLease{active.mount_id,
                                       active.view_id,
                                       active.current_generation_id,
                                       active.owner_lease_id,
                                       epoch,
                                       1},
              wrong_parent,
              &next_owner));

    GenerationAuthorityManifest successor =
        make_manifest(60, 2, epoch, 91, active.current_generation_id);
    GenerationAuthorityLease owner;
    CHECK("同 epoch successor 发布成功并替换 owner",
          registry.supersede(
              GenerationAuthorityLease{active.mount_id,
                                       active.view_id,
                                       active.current_generation_id,
                                       active.owner_lease_id,
                                       epoch,
                                       1},
              successor,
              &owner) &&
          owner.is_valid() &&
          registry.is_lease_active(owner));
    CHECK("旧 owner 被 fencing，旧 generation 仍受 consumer lease 保护",
          !registry.is_lease_active(
              GenerationAuthorityLease{active.mount_id,
                                       active.view_id,
                                       active.current_generation_id,
                                       active.owner_lease_id,
                                       epoch,
                                       1}) &&
          !registry.locally_reclaimable(key,
                                        active.current_generation_id));
    CHECK("release consumer 后只得到本地 reclaimable 事实",
          registry.release_lease(consumer) &&
          registry.locally_reclaimable(key, active.current_generation_id));

    CHECK("Service restart 使旧 owner/consumer lease 失效",
          registry.restart(42) &&
          !registry.is_lease_active(owner) &&
          !registry.acquire_current_lease(key, &consumer));
    GenerationAuthorityManifest stale_rebind = successor;
    stale_rebind.revision = 3;
    stale_rebind.service_epoch = 41;
    stale_rebind.owner_lease_id = make_id(92);
    CHECK("旧 epoch rebind 被拒绝",
          !registry.rebind_current(stale_rebind, 2));
    GenerationAuthorityManifest rebound = successor;
    rebound.revision = 3;
    rebound.service_epoch = 42;
    rebound.owner_lease_id = make_id(92);
    CHECK("新 epoch + 新 revision rebind 成功",
          registry.rebind_current(rebound, 2) &&
          registry.current_manifest(key, &decoded) &&
          generation_authority_manifest_equal(rebound, decoded));
    GenerationAuthorityLease rebound_owner{
        rebound.mount_id,
        rebound.view_id,
        rebound.current_generation_id,
        rebound.owner_lease_id,
        rebound.service_epoch,
        rebound.revision};
    CHECK("第二代 successor 仍可使用新 owner 继续发布",
          registry.supersede(
              rebound_owner,
              GenerationAuthorityManifest{
                  rebound.schema_version,
                  rebound.mount_id,
                  rebound.view_id,
                  make_id(70),
                  rebound.current_generation_id,
                  4,
                  42,
                  make_id(93),
                  GenerationAuthorityState::Active,
                  rebound.artifact_digest,
                  {}},
              &next_owner));

    GenerationAuthorityManifest candidate_a = rebound;
    GenerationAuthorityManifest candidate_b = rebound;
    candidate_b.current_generation_id = make_id(70);
    candidate_b.parent_generation_id = rebound.current_generation_id;
    candidate_b.revision = 4;
    candidate_b.owner_lease_id = make_id(93);
    bool ambiguous = false;
    CHECK("多个合法但不同 generation 候选 fail-closed 为 ambiguity",
          !choose_unique_generation_authority_candidate(
              std::vector<GenerationAuthorityManifest>{candidate_a,
                                                       candidate_b},
              &decoded,
              &ambiguous) &&
          ambiguous);
    CHECK("完全相同候选可唯一去重，不按 ID/时间排序",
          choose_unique_generation_authority_candidate(
              std::vector<GenerationAuthorityManifest>{rebound, rebound},
              &decoded,
              &ambiguous) &&
          !ambiguous &&
          generation_authority_manifest_equal(rebound, decoded));
    GenerationAuthorityManifest fenced_current;
    const fastfs_runtime_id expected_fenced_generation = make_id(70);
    CHECK("registry fence 清除 lease/解除 binding 但保留 current 候选",
          registry.fence() &&
          !registry.ready() &&
          !registry.is_lease_active(next_owner) &&
          registry.current_manifest(key, &fenced_current) &&
          fastfs_runtime_id_equal(&fenced_current.current_generation_id,
                                  &expected_fenced_generation));
    CHECK("重复 registry fence 幂等",
          registry.fence() && !registry.ready() &&
          registry.current_manifest(key, &fenced_current));

    const std::wstring commit_manifest_path = root + L"\\commit-current.manifest";
    const uint64_t commit_epoch = 51;
    GenerationAuthorityManifest commit_manifest =
        make_manifest(80, 1, commit_epoch, 110);
    GenerationAuthorityKey commit_key{
        commit_manifest.mount_id, commit_manifest.view_id};
    ServiceGenerationAuthorityRegistry commit_registry(commit_epoch);
    CHECK("commit persisted current 首次提交同时绑定 registry",
          commit_registry.commit_persisted_current(commit_manifest_path,
                                                    commit_manifest,
                                                    0,
                                                    commit_epoch));
    VerifiedGenerationAuthorityRecord verified_commit;
    GenerationAuthorityManifest committed_current;
    CHECK("commit 后磁盘 record 可 verified load 且 current 一致",
          read_verified_generation_authority_manifest(commit_manifest_path,
                                                       &verified_commit) &&
          commit_registry.current_manifest(commit_key, &committed_current) &&
          generation_authority_manifest_equal(commit_manifest,
                                              verified_commit.manifest()) &&
          generation_authority_manifest_equal(commit_manifest,
                                              committed_current));
    const std::wstring locked_commit_path =
        root + L"\\locked-commit.manifest";
    const std::wstring locked_commit_lock_path = locked_commit_path + L".lock";
    HANDLE held_publish_lock = CreateFileW(
        locked_commit_lock_path.c_str(),
        GENERIC_READ | GENERIC_WRITE | DELETE,
        0,
        nullptr,
        CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE,
        nullptr);
    ServiceGenerationAuthorityRegistry locked_registry(commit_epoch);
    GenerationAuthorityManifest locked_current;
    const bool lock_conflict_rejected =
        held_publish_lock != INVALID_HANDLE_VALUE &&
        !locked_registry.commit_persisted_current(locked_commit_path,
                                                   commit_manifest,
                                                   0,
                                                   commit_epoch) &&
        !locked_registry.current_manifest(commit_key, &locked_current);
    CHECK("path-scoped lock 冲突 fail-closed 且不留下 registry current",
          lock_conflict_rejected);
    if (held_publish_lock != INVALID_HANDLE_VALUE) CloseHandle(held_publish_lock);
    GenerationAuthorityManifest bound_candidate = commit_manifest;
    bound_candidate.revision = 2;
    bound_candidate.current_generation_id = make_id(81);
    bound_candidate.parent_generation_id = commit_manifest.current_generation_id;
    bound_candidate.owner_lease_id = make_id(111);
    CHECK("已绑定 current 不得绕过 owner fencing 直接持久提交",
          !commit_registry.commit_persisted_current(commit_manifest_path,
                                                     bound_candidate,
                                                     1,
                                                     commit_epoch) &&
          commit_registry.current_manifest(commit_key, &committed_current) &&
          generation_authority_manifest_equal(commit_manifest,
                                              committed_current));

    std::printf("==== FA05-I02B-6E-P0.9 verified persisted authority: %d/%d passed ====\n",
                g_tests - g_failures,
                g_tests);
    return g_failures == 0 ? 0 : 1;
}
