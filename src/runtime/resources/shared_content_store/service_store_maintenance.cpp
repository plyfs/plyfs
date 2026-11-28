/**
 * @file service_store_maintenance.cpp
 *
 * FA10A：Service-owned maintenance plan/report 与本地 Store 精确执行结果的编排。
 */
#include "runtime/resources/shared_content_store/service_store_maintenance.h"

#include <algorithm>

namespace fastfs::shared_content_store {
namespace {

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? "" : message;
}

bool same_id(const fastfs_runtime_id &left, const fastfs_runtime_id &right)
{
    return fastfs_runtime_id_equal(&left, &right) != 0;
}

} // namespace

bool execute_service_store_maintenance(
    Store *store,
    ServiceStoreClient *client,
    const fastfs_runtime_id &plan_request_id,
    const fastfs_runtime_id &report_request_id,
    const ServiceStoreMaintenanceOptions &options,
    const std::vector<ObjectDescriptor> &object_candidates,
    const std::vector<ObjectDescriptor> &retained_objects,
    ServiceStoreMaintenanceExecution *output,
    std::string *error)
{
    if (output == nullptr) {
        set_error(error, "maintenance execution output is null");
        return false;
    }
    *output = ServiceStoreMaintenanceExecution{};
    if (error != nullptr) error->clear();
    if (store == nullptr || client == nullptr || !client->is_open() ||
        !fastfs_runtime_id_is_valid(&plan_request_id) ||
        !fastfs_runtime_id_is_valid(&report_request_id) ||
        options.now_unix_ms == 0 || options.staging_timeout_ms == 0 ||
        options.max_staging_entries == 0 ||
        options.max_staging_entries > 4096 ||
        options.max_object_candidates == 0 ||
        options.max_object_candidates >
            FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS ||
        options.max_retained_roots == 0 ||
        options.max_retained_roots > FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS ||
        object_candidates.size() > options.max_object_candidates ||
        retained_objects.size() > options.max_retained_roots ||
        !same_id(store->cache_domain_id(), client->identity().cache_domain_id)) {
        set_error(error, "maintenance execution input or Store domain is invalid");
        return false;
    }

    if (!client->maintenance_plan(
            plan_request_id, options.now_unix_ms,
            options.max_object_candidates, options.max_retained_roots,
            object_candidates, retained_objects, &output->plan, error))
        return false;
    if (output->plan.status != FASTFS_STATUS_OK)
        return true;

    MaintenanceRequest local_request;
    local_request.now_unix_ms = options.now_unix_ms;
    local_request.staging_timeout_ms = options.staging_timeout_ms;
    local_request.max_staging_entries = options.max_staging_entries;
    local_request.max_object_candidates = options.max_object_candidates;
    local_request.max_retained_roots = options.max_retained_roots;
    local_request.object_candidates = output->plan.plan.object_candidates;
    local_request.retained_objects = output->plan.plan.retained_objects;
    const fastfs_status_t local_status = store->maintenance_gc(
        local_request, &output->store_report, error);
    if (local_status != FASTFS_STATUS_OK)
        return false;

    if (output->store_report.object_results.size() !=
            output->plan.plan.object_candidates.size() ||
        output->store_report.object_candidates !=
            output->plan.plan.object_candidates.size()) {
        set_error(error, "Store maintenance result does not cover the Service plan");
        return false;
    }

    std::vector<MaintenanceReportEntry> entries;
    try {
        entries.reserve(output->plan.plan.object_candidates.size() +
                        output->plan.plan.deferred_objects.size());
        for (size_t index = 0;
             index != output->plan.plan.object_candidates.size(); ++index) {
            const MaintenanceObjectResult &local_result =
                output->store_report.object_results[index];
            if (local_result.descriptor !=
                output->plan.plan.object_candidates[index]) {
                set_error(error, "Store maintenance result descriptor mismatches the plan");
                return false;
            }
            const MaintenanceDisposition disposition =
                local_result.disposition == MaintenanceObjectDisposition::Removed
                    ? MaintenanceDisposition::Removed
                    : MaintenanceDisposition::Deferred;
            entries.push_back(
                MaintenanceReportEntry{local_result.descriptor, disposition});
        }
        for (const ObjectDescriptor &descriptor :
             output->plan.plan.deferred_objects) {
            entries.push_back(
                MaintenanceReportEntry{descriptor, MaintenanceDisposition::Deferred});
        }
    } catch (...) {
        set_error(error, "cannot allocate maintenance report entries");
        return false;
    }

    if (!client->maintenance_report(report_request_id, output->plan.plan,
                                    entries, &output->service_report, error))
        return false;
    return true;
}

} // namespace fastfs::shared_content_store
