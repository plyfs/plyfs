/**
 * @file test_fastfs_shared_content_store_adapter.cpp
 *
 * FA10A.2：BuildKey reservation/index adapter 的兼容性协议单测。
 * 本测试不启动 Service/pipe，也不把内存状态机通过为真实 Service E2E。
 */
#include "runtime/resources/shared_content_store/reservation_index_adapter.h"

#include <array>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>

using fastfs::shared_content_store::BuildKey;
using fastfs::shared_content_store::BuildLookupState;
using fastfs::shared_content_store::BuilderLease;
using fastfs::shared_content_store::MaintenanceDisposition;
using fastfs::shared_content_store::MaintenancePlanRequest;
using fastfs::shared_content_store::MaintenanceReportEntry;
using fastfs::shared_content_store::MaintenanceReportRequest;
using fastfs::shared_content_store::ObjectDescriptor;
using fastfs::shared_content_store::ObjectDomain;
using fastfs::shared_content_store::ReservationDisposition;
using fastfs::shared_content_store::ReservationIndexAdapter;
using fastfs::shared_content_store::ReservationRequestKey;
using fastfs::shared_content_store::ReservationResult;

namespace {

int total = 0;
int failed = 0;

#define CHECK(name, expression)                                                   \
    do {                                                                          \
        ++total;                                                                 \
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

BuildKey make_key(uint8_t selector_seed = 1) {
    BuildKey key;
    fill_id(&key.cache_domain_id, 0x40);
    key.object_domain = ObjectDomain::DecodedFile;
    key.producer = "fa10a.adapter.test/v1";
    key.reader_compat_version = 9;
    key.source_identity = {0x01, 0x02, selector_seed, 0xa0};
    key.logical_selector = "entry/" + std::to_string(selector_seed) + ".bin";
    for (size_t i = 0; i != key.options_digest.size(); ++i)
        key.options_digest[i] = static_cast<uint8_t>(0x50 + i);
    key.logical_size = 11;
    return key;
}

ObjectDescriptor make_descriptor(const BuildKey &key,
                                 const char *payload,
                                 size_t size) {
    ObjectDescriptor descriptor;
    descriptor.cache_domain_id = key.cache_domain_id;
    descriptor.object_domain = key.object_domain;
    descriptor.logical_size = key.logical_size;
    descriptor.stored_size = size;
    descriptor.producer = key.producer;
    descriptor.reader_compat_version = key.reader_compat_version;
    std::string error;
    if (!fastfs::shared_content_store::compute_object_digest(
            key.object_domain, payload, size, &descriptor.object_digest, &error))
        std::printf("    descriptor fixture error: %s\n", error.c_str());
    return descriptor;
}

void test_single_flight_and_idempotency() {
    ReservationIndexAdapter adapter(77);
    const BuildKey key = make_key();
    const ReservationRequestKey owner = make_request(1, 2);
    const ReservationRequestKey waiter = make_request(3, 4);
    const std::string payload = "hello world";
    const ObjectDescriptor descriptor =
        make_descriptor(key, payload.data(), payload.size());
    std::string error;

    const auto first = adapter.reserve(owner, key, &error);
    CHECK("first BuildKey reservation selects one builder",
          first.accepted && first.status == FASTFS_STATUS_OK &&
              first.disposition == ReservationDisposition::Build);
    const auto replay = adapter.reserve(owner, key, &error);
    CHECK("same request key replay is idempotent",
          replay.accepted && replay.disposition == ReservationDisposition::Build &&
              replay.reservation_id.bytes[0] == first.reservation_id.bytes[0]);
    const auto waiting = adapter.reserve(waiter, key, &error);
    CHECK("different request on active BuildKey becomes waiter",
          waiting.accepted && waiting.disposition == ReservationDisposition::Wait &&
              waiting.reservation_id.bytes[0] == first.reservation_id.bytes[0]);

    const auto building = adapter.lookup(key, &error);
    CHECK("lookup exposes active build without reading object data",
          building.status == FASTFS_STATUS_OK &&
              building.state == BuildLookupState::Building &&
              !building.has_descriptor);
    BuildKey conflicting_key = make_key(2);
    const auto conflicting = adapter.reserve(owner, conflicting_key, &error);
    CHECK("same request key with different BuildKey is rejected",
          !conflicting.accepted && conflicting.status == FASTFS_STATUS_PROTOCOL);

    const auto first_lease = adapter.acquire_builder_lease(
        first.reservation_id, owner, key, 1000, 100, &error);
    CHECK("builder reservation obtains a lease",
          first_lease.accepted && first_lease.status == FASTFS_STATUS_OK &&
              first_lease.lease.valid());
    CHECK("builder commit accepts only descriptor compatible with BuildKey",
          adapter.commit(first_lease.lease, key, 1001, descriptor, &error));
    const auto existing = adapter.reserve(waiter, key, &error);
    CHECK("committed BuildKey returns existing descriptor",
          existing.accepted && existing.disposition == ReservationDisposition::Existing &&
              existing.has_descriptor && existing.descriptor == descriptor);
    const auto committed = adapter.lookup(key, &error);
    CHECK("lookup returns committed descriptor",
          committed.status == FASTFS_STATUS_OK &&
              committed.state == BuildLookupState::Committed &&
              committed.has_descriptor && committed.descriptor == descriptor);
    CHECK("committed reservation cannot be committed a second time",
          !adapter.commit(first_lease.lease, key, 1001, descriptor, &error));
}

void test_descriptor_conflict_and_abort() {
    ReservationIndexAdapter adapter(88);
    const BuildKey key = make_key(7);
    const ReservationRequestKey owner = make_request(11, 12);
    const ReservationRequestKey waiter = make_request(13, 14);
    const std::string payload = "hello world";
    const ObjectDescriptor descriptor =
        make_descriptor(key, payload.data(), payload.size());
    std::string error;
    const auto first = adapter.reserve(owner, key, &error);
    CHECK("descriptor conflict fixture reserves",
          first.disposition == ReservationDisposition::Build);
    const auto first_lease = adapter.acquire_builder_lease(
        first.reservation_id, owner, key, 1000, 100, &error);
    CHECK("descriptor conflict fixture obtains builder lease",
          first_lease.accepted);

    ObjectDescriptor incompatible = descriptor;
    incompatible.producer = "other-producer/v1";
    CHECK("incompatible producer cannot be committed",
          !adapter.commit(first_lease.lease, key, 1001, incompatible, &error));
    CHECK("failed incompatible commit leaves builder reservation active",
          adapter.lookup(key, &error).state == BuildLookupState::Building);
    BuilderLease waiter_lease = first_lease.lease;
    waiter_lease.request_key = waiter;
    CHECK("waiter cannot commit builder reservation",
          !adapter.commit(waiter_lease, key, 1001, descriptor, &error));

    CHECK("builder abort removes active BuildKey and waiters",
          adapter.abort(first_lease.lease, key, 1001, &error) &&
              adapter.lookup(key, &error).status == FASTFS_STATUS_NOT_FOUND);
    const auto retry = adapter.reserve(owner, key, &error);
    CHECK("aborted BuildKey can select a fresh builder",
          retry.accepted && retry.disposition == ReservationDisposition::Build &&
              !fastfs_runtime_id_equal(&retry.reservation_id,
                                       &first.reservation_id));
    const auto retry_lease = adapter.acquire_builder_lease(
        retry.reservation_id, owner, key, 1000, 100, &error);
    BuilderLease retry_waiter_lease = retry_lease.lease;
    retry_waiter_lease.request_key = waiter;
    CHECK("waiter cannot abort another builder reservation",
          !adapter.abort(retry_waiter_lease, key, 1001, &error));
    CHECK("fresh builder obtains a fresh lease",
          retry_lease.accepted &&
              !fastfs_runtime_id_equal(&retry_lease.lease.lease_id,
                                       &first_lease.lease.lease_id));
    CHECK("fresh builder can abort its own retry",
          adapter.abort(retry_lease.lease, key, 1001, &error));
}

void test_same_digest_across_build_keys() {
    ReservationIndexAdapter adapter(99);
    const std::string payload = "hello world";
    const BuildKey first_key = make_key(20);
    const BuildKey second_key = make_key(21);
    const ObjectDescriptor first_descriptor =
        make_descriptor(first_key, payload.data(), payload.size());
    const ObjectDescriptor second_descriptor = first_descriptor;
    const ReservationRequestKey first_request = make_request(21, 22);
    const ReservationRequestKey second_request = make_request(23, 24);
    std::string error;

    const auto first = adapter.reserve(first_request, first_key, &error);
    CHECK("first key for shared digest selects builder",
          first.disposition == ReservationDisposition::Build);
    const auto first_lease = adapter.acquire_builder_lease(
        first.reservation_id, first_request, first_key, 1000, 100, &error);
    CHECK("first key commits shared digest descriptor",
          first_lease.accepted &&
              adapter.commit(first_lease.lease, first_key, 1001,
                             first_descriptor, &error));
    const auto second = adapter.reserve(second_request, second_key, &error);
    CHECK("different BuildKey is independently single-flight",
          second.accepted && second.disposition == ReservationDisposition::Build);
    const auto second_lease = adapter.acquire_builder_lease(
        second.reservation_id, second_request, second_key, 1000, 100, &error);
    CHECK("same digest with compatible descriptor is indexed once",
          second_lease.accepted &&
              adapter.commit(second_lease.lease, second_key, 1001,
                             second_descriptor, &error));

    const auto second_existing = adapter.reserve(make_request(25, 26), second_key,
                                                 &error);
    CHECK("second BuildKey then returns its committed descriptor",
          second_existing.disposition == ReservationDisposition::Existing &&
              second_existing.descriptor == first_descriptor);

    const auto collision_key = make_key(22);
    const auto collision_request = make_request(27, 28);
    const auto collision = adapter.reserve(collision_request, collision_key, &error);
    const auto collision_lease = adapter.acquire_builder_lease(
        collision.reservation_id, collision_request, collision_key, 1000, 100,
        &error);
    ObjectDescriptor metadata_collision = first_descriptor;
    metadata_collision.source_generation_hint = {0x01, 0x02};
    CHECK("same digest with incompatible descriptor metadata is rejected",
          collision.disposition == ReservationDisposition::Build &&
              !adapter.commit(collision_lease.lease, collision_key, 1001,
                              metadata_collision, &error) &&
              adapter.abort(collision_lease.lease, collision_key, 1001, &error));
}

void test_concurrent_reserve() {
    ReservationIndexAdapter adapter(101);
    const BuildKey key = make_key(30);
    constexpr size_t kRequests = 8;
    std::vector<ReservationRequestKey> requests;
    std::vector<ReservationResult> results;
    requests.reserve(kRequests);
    results.resize(kRequests);
    for (size_t i = 0; i != kRequests; ++i)
        requests.push_back(make_request(static_cast<uint8_t>(40 + i),
                                        static_cast<uint8_t>(60 + i)));
    std::vector<std::thread> threads;
    for (size_t i = 0; i != kRequests; ++i) {
        threads.emplace_back([&, i] { results[i] = adapter.reserve(requests[i], key); });
    }
    for (auto &thread : threads) thread.join();

    size_t builders = 0;
    size_t waiters = 0;
    size_t builder_index = 0;
    for (size_t i = 0; i != results.size(); ++i) {
        if (results[i].disposition == ReservationDisposition::Build) {
            ++builders;
            builder_index = i;
        } else if (results[i].disposition == ReservationDisposition::Wait) {
            ++waiters;
        }
    }
    CHECK("concurrent same BuildKey has exactly one builder",
          builders == 1 && waiters == kRequests - 1);

    const std::string payload = "hello world";
    const ObjectDescriptor descriptor =
        make_descriptor(key, payload.data(), payload.size());
    const auto builder_lease = adapter.acquire_builder_lease(
        results[builder_index].reservation_id, requests[builder_index], key,
        1000, 100, nullptr);
    CHECK("concurrent builder can commit after waiters observe it",
          builder_lease.accepted &&
              adapter.commit(builder_lease.lease, key, 1001, descriptor));
    CHECK("concurrent lookup observes one committed result",
          adapter.lookup(key).state == BuildLookupState::Committed);
}

void test_invalid_inputs() {
    ReservationIndexAdapter adapter;
    BuildKey key = make_key(40);
    ReservationRequestKey invalid_request;
    std::string error;
    const auto invalid = adapter.reserve(invalid_request, key, &error);
    CHECK("invalid request identity is rejected", !invalid.accepted &&
                                                   invalid.status ==
                                                       FASTFS_STATUS_INVALID_ARGUMENT);
    key.options_digest.fill(0);
    const auto invalid_key = adapter.reserve(make_request(50, 51), key, &error);
    CHECK("invalid BuildKey is rejected", !invalid_key.accepted &&
                                             invalid_key.status ==
                                                 FASTFS_STATUS_INVALID_ARGUMENT);
}

void test_service_owned_maintenance_authority() {
    ReservationIndexAdapter adapter(200);
    const BuildKey key_one = make_key(60);
    const BuildKey key_two = make_key(61);
    const BuildKey key_three = make_key(62);
    const BuildKey key_unknown = make_key(63);
    const ReservationRequestKey owner_one = make_request(70, 71);
    const ReservationRequestKey owner_two = make_request(72, 73);
    const ReservationRequestKey owner_three = make_request(74, 75);
    const std::string payload_one = "onepayload1";
    const std::string payload_two = "twopayload2";
    const std::string payload_three = "payload-xyz";
    const std::string payload_unknown = "unknownxxxx";
    const ObjectDescriptor descriptor_one =
        make_descriptor(key_one, payload_one.data(), payload_one.size());
    const ObjectDescriptor descriptor_two =
        make_descriptor(key_two, payload_two.data(), payload_two.size());
    const ObjectDescriptor descriptor_three =
        make_descriptor(key_three, payload_three.data(), payload_three.size());
    const ObjectDescriptor descriptor_unknown =
        make_descriptor(key_unknown, payload_unknown.data(), payload_unknown.size());
    std::string error;

    auto publish = [&](const BuildKey &key,
                       const ReservationRequestKey &owner,
                       const ObjectDescriptor &descriptor) {
        const auto reservation = adapter.reserve(owner, key, &error);
        const auto lease = adapter.acquire_builder_lease(
            reservation.reservation_id, owner, key, 1000, 1000, &error);
        return reservation.accepted && lease.accepted &&
            adapter.commit(lease.lease, key, 1001, descriptor, &error);
    };
    CHECK("maintenance authority fixture commits three distinct objects",
          publish(key_one, owner_one, descriptor_one) &&
              publish(key_two, owner_two, descriptor_two) &&
              publish(key_three, owner_three, descriptor_three));

    const ReservationRequestKey pin_request = make_request(76, 77);
    fastfs_runtime_id holder;
    fastfs_runtime_id generation;
    fill_id(&holder, 78);
    fill_id(&generation, 79);
    const auto pin = adapter.pin(pin_request, descriptor_one, holder,
                                 generation, &error);
    CHECK("maintenance authority fixture pins one object",
          pin.accepted && pin.lease.state ==
              fastfs::shared_content_store::PinState::Active);

    MaintenancePlanRequest request;
    request.request_key = make_request(80, 81);
    request.cache_domain_id = key_one.cache_domain_id;
    request.service_epoch = 200;
    request.now_unix_ms = 2000;
    request.max_object_candidates = 8;
    request.max_retained_roots = 8;
    request.object_candidates = {descriptor_one, descriptor_two,
                                 descriptor_three, descriptor_unknown};
    request.retained_objects = {descriptor_three};
    const auto plan = adapter.create_maintenance_plan(request, &error);
    CHECK("Service plan carries current epoch and a fencing revision",
          plan.accepted && plan.status == FASTFS_STATUS_OK &&
              plan.plan.service_epoch == 200 &&
              plan.plan.fencing_revision != 0);
    CHECK("pinned and Worker-projected roots are retained",
          plan.plan.retained_objects.size() == 2 &&
              plan.plan.retained_objects[0] == descriptor_three &&
              plan.plan.retained_objects[1] == descriptor_one);
    CHECK("only the known unprotected descriptor becomes a candidate",
          plan.plan.object_candidates.size() == 1 &&
              plan.plan.object_candidates[0] == descriptor_two);
    CHECK("unknown descriptor cannot become a deletion candidate",
          plan.plan.deferred_objects.size() == 1 &&
              plan.plan.deferred_objects[0] == descriptor_unknown);

    const auto replay = adapter.create_maintenance_plan(request, &error);
    CHECK("same maintenance plan request replays byte-equivalent authority state",
          replay.accepted && replay.plan.fencing_revision ==
              plan.plan.fencing_revision &&
              replay.plan.object_candidates == plan.plan.object_candidates &&
              replay.plan.retained_objects == plan.plan.retained_objects &&
              replay.plan.deferred_objects == plan.plan.deferred_objects);

    MaintenanceReportRequest incomplete;
    incomplete.request_key = make_request(80, 82);
    incomplete.plan_request_key = request.request_key;
    incomplete.cache_domain_id = request.cache_domain_id;
    incomplete.service_epoch = 200;
    incomplete.plan_fencing_revision = plan.plan.fencing_revision;
    const auto incomplete_result = adapter.report_maintenance(incomplete, &error);
    CHECK("incomplete maintenance report is not accepted",
          !incomplete_result.accepted &&
              incomplete_result.status == FASTFS_STATUS_BUSY);

    MaintenanceReportRequest invalid_authority_outcome = incomplete;
    invalid_authority_outcome.request_key = make_request(80, 86);
    invalid_authority_outcome.entries = {
        MaintenanceReportEntry{
            descriptor_two, MaintenanceDisposition::Removed},
        MaintenanceReportEntry{
            descriptor_unknown, MaintenanceDisposition::Removed}};
    const auto invalid_authority_result =
        adapter.report_maintenance(invalid_authority_outcome, &error);
    CHECK("authority-deferred descriptor cannot be reported as removed",
          !invalid_authority_result.accepted &&
              invalid_authority_result.status == FASTFS_STATUS_PROTOCOL);

    MaintenanceReportRequest report = incomplete;
    report.entries = {MaintenanceReportEntry{
        descriptor_two, MaintenanceDisposition::Removed},
        MaintenanceReportEntry{
            descriptor_unknown, MaintenanceDisposition::Deferred}};
    const auto reported = adapter.report_maintenance(report, &error);
    CHECK("complete maintenance report is accepted with exact fencing",
          reported.accepted && reported.status == FASTFS_STATUS_OK &&
              reported.object_candidates == 2 && reported.objects_removed == 1 &&
              reported.object_deferred == 1);
    const auto report_replay = adapter.report_maintenance(report, &error);
    CHECK("same maintenance report request is idempotent",
          report_replay.accepted &&
              report_replay.objects_removed == reported.objects_removed &&
              report_replay.plan_fencing_revision ==
                  reported.plan_fencing_revision);

    const auto completed_plan_replay =
        adapter.create_maintenance_plan(request, &error);
    CHECK("completed maintenance plan request replays without new fencing",
          completed_plan_replay.accepted &&
              completed_plan_replay.plan.fencing_revision ==
                  plan.plan.fencing_revision &&
              completed_plan_replay.plan.object_candidates ==
                  plan.plan.object_candidates &&
              completed_plan_replay.plan.retained_objects ==
                  plan.plan.retained_objects &&
              completed_plan_replay.plan.deferred_objects ==
                  plan.plan.deferred_objects);

    MaintenanceReportRequest second_report = report;
    second_report.request_key = make_request(80, 87);
    const auto second_report_result =
        adapter.report_maintenance(second_report, &error);
    CHECK("a completed maintenance plan rejects a second report request",
          !second_report_result.accepted &&
              second_report_result.status == FASTFS_STATUS_BUSY);

    MaintenanceReportRequest conflicting_report = report;
    conflicting_report.entries[0].disposition = MaintenanceDisposition::Deferred;
    const auto conflict = adapter.report_maintenance(conflicting_report, &error);
    CHECK("report request key reuse with another outcome is rejected",
          !conflict.accepted && conflict.status == FASTFS_STATUS_PROTOCOL);

    MaintenancePlanRequest stale = request;
    stale.request_key = make_request(80, 83);
    stale.service_epoch = 201;
    const auto stale_plan = adapter.create_maintenance_plan(stale, &error);
    CHECK("stale maintenance plan epoch is rejected",
          !stale_plan.accepted && stale_plan.status == FASTFS_STATUS_ACCESS_DENIED);

    MaintenancePlanRequest over_bound = request;
    over_bound.request_key = make_request(80, 84);
    over_bound.max_object_candidates = 2;
    const auto over_bound_plan = adapter.create_maintenance_plan(over_bound, &error);
    CHECK("maintenance request cannot exceed its declared candidate bound",
          !over_bound_plan.accepted &&
              over_bound_plan.status == FASTFS_STATUS_INVALID_ARGUMENT);

    CHECK("restart invalidates in-memory maintenance plan proofs",
          adapter.restart(201, &error));
    MaintenanceReportRequest expired_report = report;
    expired_report.request_key = make_request(80, 85);
    expired_report.service_epoch = 201;
    const auto expired = adapter.report_maintenance(expired_report, &error);
    CHECK("report for an old-epoch plan is fail-closed",
          !expired.accepted && expired.status == FASTFS_STATUS_NOT_FOUND);
}

void test_repeated_maintenance_lifecycle_gate() {
    ReservationIndexAdapter adapter(300);
    const BuildKey key = make_key(100);
    const ReservationRequestKey owner = make_request(101, 102);
    const ObjectDescriptor descriptor =
        make_descriptor(key, "repeat-0000", 11);
    std::string error;

    const auto reservation = adapter.reserve(owner, key, &error);
    const auto lease = reservation.accepted
        ? adapter.acquire_builder_lease(reservation.reservation_id, owner,
                                        key, 1000, 1000, &error)
        : fastfs::shared_content_store::LeaseResult{};
    CHECK("repeated lifecycle fixture obtains a builder lease",
          reservation.accepted && lease.accepted);
    CHECK("repeated lifecycle fixture commits its descriptor",
          lease.accepted && adapter.commit(lease.lease, key, 1001,
                                           descriptor, &error));

    uint64_t previous_fencing_revision = 0;
    for (uint8_t cycle = 0; cycle != 4; ++cycle) {
        MaintenancePlanRequest plan_request;
        plan_request.request_key =
            make_request(110, static_cast<uint8_t>(120 + cycle));
        plan_request.cache_domain_id = key.cache_domain_id;
        plan_request.service_epoch = 300;
        plan_request.now_unix_ms = 2000 + cycle;
        plan_request.max_object_candidates = 4;
        plan_request.max_retained_roots = 4;
        plan_request.object_candidates = {descriptor};

        const auto plan = adapter.create_maintenance_plan(plan_request, &error);
        CHECK("repeated lifecycle plan is accepted with an exact candidate",
              plan.accepted && plan.status == FASTFS_STATUS_OK &&
                  plan.plan.object_candidates.size() == 1 &&
                  plan.plan.deferred_objects.empty() &&
                  plan.plan.fencing_revision > previous_fencing_revision);

        MaintenanceReportRequest report_request;
        report_request.request_key =
            make_request(110, static_cast<uint8_t>(140 + cycle));
        report_request.plan_request_key = plan_request.request_key;
        report_request.cache_domain_id = key.cache_domain_id;
        report_request.service_epoch = 300;
        report_request.plan_fencing_revision = plan.plan.fencing_revision;
        report_request.entries = {
            MaintenanceReportEntry{descriptor, MaintenanceDisposition::Removed}};
        const auto report = adapter.report_maintenance(report_request, &error);
        CHECK("repeated lifecycle report completes exactly once",
              report.accepted && report.status == FASTFS_STATUS_OK &&
                  report.object_candidates == 1 &&
                  report.objects_removed == 1 && report.object_deferred == 0);

        const auto plan_replay =
            adapter.create_maintenance_plan(plan_request, &error);
        const auto report_replay =
            adapter.report_maintenance(report_request, &error);
        CHECK("completed repeated lifecycle plan replays without new fencing",
              plan_replay.accepted &&
                  plan_replay.plan.fencing_revision ==
                      plan.plan.fencing_revision &&
                  plan_replay.plan.object_candidates ==
                      plan.plan.object_candidates);
        CHECK("completed repeated lifecycle report replays its result",
              report_replay.accepted &&
                  report_replay.plan_fencing_revision ==
                      report.plan_fencing_revision &&
                  report_replay.objects_removed == report.objects_removed);

        MaintenanceReportRequest second_report = report_request;
        second_report.request_key =
            make_request(110, static_cast<uint8_t>(160 + cycle));
        const auto second_report_result =
            adapter.report_maintenance(second_report, &error);
        CHECK("repeated lifecycle rejects a second report request",
              !second_report_result.accepted &&
                  second_report_result.status == FASTFS_STATUS_BUSY);
        previous_fencing_revision = plan.plan.fencing_revision;
    }

    CHECK("repeated lifecycle restart advances the Service epoch",
          adapter.restart(301, &error));

    MaintenancePlanRequest new_epoch_plan;
    new_epoch_plan.request_key = make_request(110, 180);
    new_epoch_plan.cache_domain_id = key.cache_domain_id;
    new_epoch_plan.service_epoch = 301;
    new_epoch_plan.now_unix_ms = 3000;
    new_epoch_plan.max_object_candidates = 4;
    new_epoch_plan.max_retained_roots = 4;
    new_epoch_plan.object_candidates = {descriptor};
    const auto new_plan =
        adapter.create_maintenance_plan(new_epoch_plan, &error);
    CHECK("new Service epoch accepts a fresh maintenance plan",
          new_plan.accepted && new_plan.status == FASTFS_STATUS_OK &&
              new_plan.plan.fencing_revision > previous_fencing_revision);

    MaintenanceReportRequest reused_report_request;
    reused_report_request.request_key = make_request(110, 140);
    reused_report_request.plan_request_key = new_epoch_plan.request_key;
    reused_report_request.cache_domain_id = key.cache_domain_id;
    reused_report_request.service_epoch = 301;
    reused_report_request.plan_fencing_revision =
        new_plan.plan.fencing_revision;
    reused_report_request.entries = {
        MaintenanceReportEntry{descriptor, MaintenanceDisposition::Removed}};
    const auto reused_report =
        adapter.report_maintenance(reused_report_request, &error);
    CHECK("old report request key cannot be reused in a new epoch",
          !reused_report.accepted &&
              reused_report.status == FASTFS_STATUS_PROTOCOL);

    MaintenanceReportRequest new_epoch_report = reused_report_request;
    new_epoch_report.request_key = make_request(110, 181);
    const auto accepted_new_epoch_report =
        adapter.report_maintenance(new_epoch_report, &error);
    CHECK("new Service epoch accepts a fresh report request",
          accepted_new_epoch_report.accepted &&
              accepted_new_epoch_report.status == FASTFS_STATUS_OK &&
              accepted_new_epoch_report.objects_removed == 1);
}

} // namespace

int main() {
    std::printf("FA10A.2 ReservationIndexAdapter compatibility tests\n");
    test_single_flight_and_idempotency();
    test_descriptor_conflict_and_abort();
    test_same_digest_across_build_keys();
    test_concurrent_reserve();
    test_invalid_inputs();
    test_service_owned_maintenance_authority();
    test_repeated_maintenance_lifecycle_gate();
    std::printf("Summary: %d total, %d failed\n", total, failed);
    return failed == 0 ? 0 : 1;
}
