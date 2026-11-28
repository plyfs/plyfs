#pragma once
#include "../service/carrier_broker_codec.h"
#include <memory>

namespace fastfs::manager {
struct CarrierBrokerOptions final {
    bool enabled = false;
    uint32_t timeout_ms = 3000;
};

// 独立候选会话；没有 Host/default route 调用方，也不创建 leaf/操作。
// 单线程使用；P/记录/目录、server process 和同一 pipe 持有到 reset/destruction。
class ManagerCarrierBroker final {
public:
    ManagerCarrierBroker();
    ~ManagerCarrierBroker();
    ManagerCarrierBroker(const ManagerCarrierBroker &) = delete;
    ManagerCarrierBroker &operator=(const ManagerCarrierBroker &) = delete;
    bool open(const fastfs_manager_id &, const CarrierBrokerOptions & = {},
        fastfs_status_t *status = nullptr, std::string *error = nullptr);
    bool prepare(fastfs_status_t *status = nullptr, std::string *error = nullptr);
    // 本地对象/记录与端点存活复核；不替代下次 wire 的当前 epoch 认证。
    bool revalidate(std::string *error = nullptr);
    const service::CarrierBrokerResult *prepared() const noexcept;
    void reset() noexcept;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    bool open_fixture(const std::wstring &root, const std::wstring &pipe, HANDLE expected_server_process,
        const fastfs_manager_id &, const CarrierBrokerOptions &,
        fastfs_status_t *status = nullptr, std::string *error = nullptr);
    // 只在普通 test server 上验证生产拒绝；不调用 SCM/生产 root。
    static bool reject_fixture_as_production_endpoint(HANDLE pipe);
#endif
private:
    struct State;
    std::unique_ptr<State> state_;
};
} // namespace fastfs::manager
