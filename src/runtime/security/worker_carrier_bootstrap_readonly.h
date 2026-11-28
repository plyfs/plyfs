#pragma once

#include "carrier_bootstrap.h"

#include <memory>
#include <string>
#include <vector>

namespace fastfs::service {
class VerifiedCarrierUserFacts;
} // namespace fastfs::service

namespace fastfs::security {

// FA07.38：Worker 侧只读载体 bootstrap 适配器。
// 无 install / prepare / CreateDirectory / .partial 写入 / ACL 修改 / impersonation，
// 且不接受 SID 字符串、POD、verified 布尔值或用户 token HANDLE；
// 仅消费在线核验通过的 service::VerifiedCarrierUserFacts，并始终保留既有 pin。
class WorkerCarrierBootstrapReadonly final {
public:
    WorkerCarrierBootstrapReadonly();
    ~WorkerCarrierBootstrapReadonly();

    WorkerCarrierBootstrapReadonly(const WorkerCarrierBootstrapReadonly &) = delete;
    WorkerCarrierBootstrapReadonly &operator=(const WorkerCarrierBootstrapReadonly &) = delete;

    bool open_service(std::string *error = nullptr);
    bool read_verified_user(
        service::VerifiedCarrierUserFacts &verified_facts,
        std::vector<CarrierBootstrapRecord> *out,
        std::string *error = nullptr);

    bool installation_record(CarrierBootstrapRecord *out) const;
    void reset() noexcept;

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    bool open_fixture(const std::wstring &root, std::string *error = nullptr);
    bool read_verified_user_fixture(
        service::VerifiedCarrierUserFacts &verified_facts,
        std::vector<CarrierBootstrapRecord> *out,
        std::string *error = nullptr);
#endif

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace fastfs::security
