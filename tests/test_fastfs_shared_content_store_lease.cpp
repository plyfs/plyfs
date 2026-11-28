/**
 * @file test_fastfs_shared_content_store_lease.cpp
 *
 * FA10A.3：builder lease、pin/unpin 和 Service epoch 恢复协议单测。
 * 本测试只覆盖独立内存控制面骨架，不启动真实 Service/pipe，也不证明跨进程持久化。
 */
#include "runtime/resources/shared_content_store/reservation_index_adapter.h"

#include <cstdio>
#include <limits>
#include <string>

using fastfs::shared_content_store::BuildKey;
using fastfs::shared_content_store::BuildLookupState;
using fastfs::shared_content_store::ObjectDescriptor;
using fastfs::shared_content_store::ObjectDomain;
using fastfs::shared_content_store::PinState;
using fastfs::shared_content_store::ReservationDisposition;
using fastfs::shared_content_store::ReservationIndexAdapter;
using fastfs::shared_content_store::ReservationRequestKey;

namespace {

int total = 0;
int failed = 0;

#define CHECK(name, expression)                                                   \
    do {                                                                          \
        ++total;                                                                  \
        if (expression)                                                           \
            std::printf("  PASS: %s\n", name);                                  \
        else {                                                                    \
            ++failed;                                                             \
            std::printf("  FAIL: %s\n", name);                                  \
        }                                                                         \
    } while (0)

void fill_id(fastfs_runtime_id *id, uint8_t seed) {
    fastfs_runtime_id_init(id);
    for (size_t i = 0; i != sizeof(id->bytes); ++i)
        id->bytes[i] = static_cast<uint8_t>(seed + i);
}

ReservationRequestKey make_request(uint8_t client_seed, uint8_t request_seed) {
    ReservationRequestKey request;
    fill_id(&request.client_id, client_seed);
    fill_id(&request.request_id, request_seed);
    return request;
}

BuildKey make_key(uint8_t selector_seed) {
    BuildKey key;
    fill_id(&key.cache_domain_id, 0x40);
    key.object_domain = ObjectDomain::DecodedFile;
    key.producer = "fa10a.lease.test/v1";
    key.reader_compat_version = 10;
    key.source_identity = {0x10, selector_seed, 0x20};
    key.logical_selector = "entry/" + std::to_string(selector_seed) + ".bin";
    for (size_t i = 0; i != key.options_digest.size(); ++i)
        key.options_digest[i] = static_cast<uint8_t>(0x70 + i);
    key.logical_size = 11;
    return key;
}

ObjectDescriptor make_descriptor(const BuildKey &key) {
    const std::string payload = "hello world";
    ObjectDescriptor descriptor;
    descriptor.cache_domain_id = key.cache_domain_id;
    descriptor.object_domain = key.object_domain;
    descriptor.logical_size = key.logical_size;
    descriptor.stored_size = payload.size();
    descriptor.producer = key.producer;
    descriptor.reader_compat_version = key.reader_compat_version;
    std::string error;
    if (!fastfs::shared_content_store::compute_object_digest(
            key.object_domain, payload.data(), payload.size(),
            &descriptor.object_digest, &error))
        std::printf("    descriptor fixture error: %s\n", error.c_str());
    return descriptor;
}

void test_builder_lease_lifecycle() {
    ReservationIndexAdapter adapter(501);
    const BuildKey key = make_key(1);
    const ReservationRequestKey owner = make_request(1, 2);
    const ObjectDescriptor descriptor = make_descriptor(key);
    std::string error;
    const auto reservation = adapter.reserve(owner, key, &error);
    const auto acquired = adapter.acquire_builder_lease(
        reservation.reservation_id, owner, key, 1000, 100, &error);
    CHECK("builder lease is acquired for the reservation",
          reservation.disposition == ReservationDisposition::Build &&
              acquired.accepted && acquired.lease.valid() &&
              acquired.lease.service_epoch == 501 &&
              acquired.lease.deadline_unix_ms == 1100 &&
              acquired.lease.fencing_revision != 0);

    const auto replay = adapter.acquire_builder_lease(
        reservation.reservation_id, owner, key, 1050, 500, &error);
    CHECK("repeated acquire returns the same active lease",
          replay.accepted && replay.lease.lease_id.bytes[0] ==
                                 acquired.lease.lease_id.bytes[0] &&
              replay.lease.deadline_unix_ms == 1100);

    fastfs::shared_content_store::BuilderLease renewed;
    CHECK("active builder lease can be renewed before expiry",
          adapter.renew_builder_lease(acquired.lease, key, 1050, 200,
                                       &renewed, &error) &&
              renewed.deadline_unix_ms == 1250 &&
              renewed.fencing_revision != acquired.lease.fencing_revision);
    auto stale_revision_builder = acquired.lease;
    stale_revision_builder.deadline_unix_ms = renewed.deadline_unix_ms;
    CHECK("renewing immediately fences the old builder proof",
          !adapter.commit(stale_revision_builder, key, 1051, descriptor,
                          &error));
    CHECK("expired builder lease cannot be renewed",
          !adapter.renew_builder_lease(renewed, key, 1250, 100, nullptr,
                                       &error));
    CHECK("expired builder lease cannot commit",
          !adapter.commit(renewed, key, 1250, descriptor, &error));

    CHECK("restart increments the Service epoch",
          adapter.restart(502, &error) && adapter.service_epoch() == 502);
    const auto blocked = adapter.acquire_builder_lease(
        reservation.reservation_id, owner, key, 2000, 100, &error);
    CHECK("restart does not silently take over a builder lease",
          !blocked.accepted && blocked.status == FASTFS_STATUS_BUSY);
    const auto reregistered = adapter.reregister_builder_lease(
        renewed, owner, key, 2000, 100, &error);
    CHECK("builder explicitly re-registers after restart",
          reregistered.accepted && reregistered.lease.service_epoch == 502 &&
              reregistered.lease.fencing_revision != renewed.fencing_revision &&
              !fastfs_runtime_id_equal(&reregistered.lease.lease_id,
                                       &renewed.lease_id));
    CHECK("old epoch builder lease remains stale",
          !adapter.commit(renewed, key, 2001, descriptor, &error));
    CHECK("re-registered builder lease can commit",
          adapter.commit(reregistered.lease, key, 2001, descriptor, &error));
    CHECK("committed BuildKey remains visible after lease completion",
          adapter.lookup(key, &error).state == BuildLookupState::Committed);
}

void test_pin_lifecycle_and_restart() {
    ReservationIndexAdapter adapter(601);
    const BuildKey key = make_key(2);
    const ReservationRequestKey owner = make_request(11, 12);
    const ObjectDescriptor descriptor = make_descriptor(key);
    std::string error;
    const auto reservation = adapter.reserve(owner, key, &error);
    const auto builder = adapter.acquire_builder_lease(
        reservation.reservation_id, owner, key, 1000, 100, &error);
    CHECK("pin fixture commits a verified descriptor",
          builder.accepted && adapter.commit(builder.lease, key, 1001,
                                             descriptor, &error));

    const ReservationRequestKey pin_request = make_request(21, 22);
    fastfs_runtime_id holder;
    fastfs_runtime_id generation;
    fastfs_runtime_id other_holder;
    fill_id(&holder, 0x30);
    fill_id(&generation, 0x40);
    fill_id(&other_holder, 0x50);
    const auto pinned = adapter.pin(pin_request, descriptor, holder, generation,
                                    &error);
    CHECK("committed descriptor can establish an active pin root",
              pinned.accepted && pinned.lease.valid() &&
              pinned.lease.state == PinState::Active &&
              pinned.lease.service_epoch == 601 &&
              pinned.lease.fencing_revision != 0);
    CHECK("Service recognizes only the exact current active pin proof",
          adapter.is_active_pin(pinned.lease));
    auto forged_pin = pinned.lease;
    ++forged_pin.fencing_revision;
    CHECK("forged pin revision cannot authorize a section handoff",
          !adapter.is_active_pin(forged_pin));
    const auto pin_replay = adapter.pin(pin_request, descriptor, holder,
                                        generation, &error);
    CHECK("same pin request is idempotent",
          pin_replay.accepted &&
              fastfs_runtime_id_equal(&pin_replay.lease.pin_id,
                                      &pinned.lease.pin_id));
    const auto pin_conflict = adapter.pin(pin_request, descriptor, other_holder,
                                          generation, &error);
    CHECK("pin request reuse with another holder is rejected",
          !pin_conflict.accepted && pin_conflict.status == FASTFS_STATUS_PROTOCOL);

    CHECK("restart keeps the active pin as recovery-pending",
          adapter.restart(602, &error) &&
              !adapter.is_active_pin(pinned.lease));
    const auto pin_blocked = adapter.pin(pin_request, descriptor, holder,
                                         generation, &error);
    CHECK("recovery-pending pin is not silently reactivated by replay",
          !pin_blocked.accepted && pin_blocked.status == FASTFS_STATUS_BUSY);
    const ReservationRequestKey unpin_request = make_request(31, 32);
    CHECK("stale pin lease cannot unpin across a restart",
          !adapter.unpin(pinned.lease, unpin_request, &error));
    const auto recovered = adapter.reregister_pin(pinned.lease, &error);
    CHECK("pin explicitly re-registers after restart",
          recovered.accepted && recovered.lease.state == PinState::Active &&
              recovered.lease.service_epoch == 602 &&
              recovered.lease.fencing_revision != pinned.lease.fencing_revision &&
              fastfs_runtime_id_equal(&recovered.lease.pin_id,
                                      &pinned.lease.pin_id) &&
              adapter.is_active_pin(recovered.lease));
    CHECK("re-registering immediately fences the old pin proof",
          [&]() {
              auto stale_revision_pin = pinned.lease;
              stale_revision_pin.service_epoch = recovered.lease.service_epoch;
              return !adapter.unpin(stale_revision_pin, unpin_request, &error);
          }());
    CHECK("active pin can be unpinned",
          adapter.unpin(recovered.lease, unpin_request, &error) &&
              !adapter.is_active_pin(recovered.lease));
    CHECK("exact durable Released proof requires its original unpin request",
          adapter.is_durably_released_pin(recovered.lease, unpin_request));
    ReservationRequestKey wrong_unpin_request = make_request(31, 33);
    CHECK("different unpin request cannot prove the pin was released",
          !adapter.is_durably_released_pin(recovered.lease,
                                          wrong_unpin_request));
    ReservationRequestKey wrong_unpin_client = make_request(61, 32);
    CHECK("same request ID under another client cannot prove durable release",
          !adapter.is_durably_released_pin(recovered.lease,
                                          wrong_unpin_client));
    auto forged_released_proof = recovered.lease;
    ++forged_released_proof.fencing_revision;
    CHECK("forged fencing revision cannot prove durable release",
          !adapter.is_durably_released_pin(forged_released_proof,
                                          unpin_request));
    CHECK("repeated unpin request is idempotent",
          adapter.unpin(recovered.lease, unpin_request, &error));
    const auto released_replay = adapter.pin(pin_request, descriptor, holder,
                                             generation, &error);
    CHECK("released pin request cannot create a second active root",
          !released_replay.accepted && released_replay.status == FASTFS_STATUS_BUSY);

    const ReservationRequestKey journaled_request = make_request(23, 24);
    const auto journaled = adapter.pin(journaled_request, descriptor, holder,
                                       generation, &error);
    CHECK("owner-journal recovery fixture creates a second pin",
          journaled.accepted && journaled.lease.state == PinState::Active);
    CHECK("first owner-journal reconcile rotates the Store pin",
          adapter.restart(603, &error));
    const auto first_reconcile =
        adapter.reconcile_journaled_pin(journaled.lease, &error);
    CHECK("durable owner proof recovers the exact pending pin",
          first_reconcile.accepted &&
              first_reconcile.lease.service_epoch == 603 &&
              first_reconcile.lease.fencing_revision >
                  journaled.lease.fencing_revision);
    const auto same_epoch_retry =
        adapter.reconcile_journaled_pin(journaled.lease, &error);
    CHECK("lost reconcile reply is idempotent within the epoch",
          same_epoch_retry.accepted &&
              same_epoch_retry.lease.fencing_revision ==
                  first_reconcile.lease.fencing_revision);
    CHECK("second Service restart retains the exact owner pin for recovery",
          adapter.restart(604, &error));
    const auto repeated_reconcile =
        adapter.reconcile_journaled_pin(journaled.lease, &error);
    CHECK("original durable owner intent survives an unjournaled rotation",
          repeated_reconcile.accepted &&
              repeated_reconcile.lease.service_epoch == 604 &&
              repeated_reconcile.lease.fencing_revision >
                  first_reconcile.lease.fencing_revision);
    CHECK("generic stale re-register cannot bypass the view owner journal",
          !adapter.reregister_pin(journaled.lease, &error).accepted);
    const ReservationRequestKey journaled_unpin = make_request(33, 34);
    CHECK("latest owner proof remains releasable after repeated recovery",
          adapter.unpin(repeated_reconcile.lease, journaled_unpin, &error));
}

void test_invalid_lease_inputs() {
    ReservationIndexAdapter adapter(701);
    const BuildKey key = make_key(3);
    const ReservationRequestKey request = make_request(41, 42);
    std::string error;
    fastfs_runtime_id invalid_id;
    fastfs_runtime_id_init(&invalid_id);
    const auto invalid = adapter.acquire_builder_lease(
        invalid_id, request, key, 1000, 100, &error);
    CHECK("invalid reservation ID is rejected before state lookup",
          !invalid.accepted && invalid.status == FASTFS_STATUS_INVALID_ARGUMENT);
    const auto reservation = adapter.reserve(request, key, &error);
    const auto overflow = adapter.acquire_builder_lease(
        reservation.reservation_id, request, key,
        std::numeric_limits<uint64_t>::max(), 1, &error);
    CHECK("overflowing lease deadline is rejected",
          !overflow.accepted && overflow.status == FASTFS_STATUS_INVALID_ARGUMENT);
    CHECK("Service epoch cannot move backwards or repeat",
          !adapter.restart(701, &error) && !adapter.restart(700, &error));
}

} // namespace

int main() {
    std::printf("FA10A.3 SharedContentStore lease/pin tests\n");
    test_builder_lease_lifecycle();
    test_pin_lifecycle_and_restart();
    test_invalid_lease_inputs();
    std::printf("Summary: %d total, %d failed\n", total, failed);
    return failed == 0 ? 0 : 1;
}
