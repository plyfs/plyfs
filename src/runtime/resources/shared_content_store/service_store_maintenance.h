/**
 * @file service_store_maintenance.h
 *
 * FA10A：把 Service maintenance authority、用户态 Store 执行和逐对象回报
 * 连接成一个有界的 Worker-side 编排步骤。
 */
#pragma once

#include "runtime/resources/shared_content_store/service_store_client.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace fastfs::shared_content_store {

struct ServiceStoreMaintenanceOptions final {
    uint64_t now_unix_ms = 0;
    uint64_t staging_timeout_ms = 0;
    size_t max_staging_entries = 64;
    size_t max_object_candidates = 64;
    size_t max_retained_roots = 256;
};

struct ServiceStoreMaintenanceExecution final {
    ServiceStoreMaintenancePlanResult plan;
    MaintenanceReport store_report;
    ServiceStoreMaintenanceReportResult service_report;
};

/**
 * 执行一次 plan -> 本地 Store maintenance -> report。
 *
 * Service 只提供删除候选和保护根；对象字节、路径解析和实际删除始终由当前
 * Worker 的 Store token 完成。Service plan 中已经判定为 deferred 的 descriptor
 * 不会交给 Store 删除，但仍必须随同本地结果逐项回报。返回 false 只表示本地
 * 参数/Store/client 传输或完整性错误；Service 的业务拒绝通过 output 中的 status
 * 返回，便于调用方保留 epoch/fencing 诊断。
 */
bool execute_service_store_maintenance(
    Store *store,
    ServiceStoreClient *client,
    const fastfs_runtime_id &plan_request_id,
    const fastfs_runtime_id &report_request_id,
    const ServiceStoreMaintenanceOptions &options,
    const std::vector<ObjectDescriptor> &object_candidates,
    const std::vector<ObjectDescriptor> &retained_objects,
    ServiceStoreMaintenanceExecution *output,
    std::string *error = nullptr);

} // namespace fastfs::shared_content_store
