#pragma once
#include "manager_carrier_broker.h"
#include "manager_carrier_binding.h"
#include "manager_instance.h"

namespace fastfs::manager {
// 独立内存预留事实，不可隐式交给旧 journal/restore。Fixture domain 必须保留。
struct CarrierLeafLeaseSnapshot final {
    security::CarrierBootstrapDomain domain = security::CarrierBootstrapDomain::Production;
    fastfs_request_key request_key{};
    CarrierBinding binding;
};

// 显式入口，独占已打开的 broker；无 Host/default route，不接受自报路径/validated 位。
// 仅 Reserved 基础：无发布、恢复、挂载、释放或删除。析构关闭 pin，目录始终保留。
// 方法内部串行；转入所有权后调用者不得再使用 broker 的借用指针。
class ManagerCarrierLeafLeases final {
public:
    ManagerCarrierLeafLeases(UserSessionIdentity, std::unique_ptr<ManagerCarrierBroker>,
        size_t capacity = FASTFS_MANAGER_MAX_MOUNTS);
    ~ManagerCarrierLeafLeases();
    ManagerCarrierLeafLeases(const ManagerCarrierLeafLeases &) = delete;
    ManagerCarrierLeafLeases &operator=(const ManagerCarrierLeafLeases &) = delete;
    fastfs_status_t reserve(const fastfs_mount_id &, const fastfs_request_key &,
        const std::vector<std::wstring> &excluded_paths, CarrierLeafLeaseSnapshot *out,
        bool *replayed, std::string *error = nullptr);
    fastfs_status_t revalidate(const fastfs_mount_id &, const fastfs_request_key &, std::string *error = nullptr);
    bool release(const fastfs_mount_id &, const fastfs_request_key &,
                 bool remove_directory = false, std::string *error = nullptr);
    // 诊断快照不是复核；失败后仍保留先前预留和 pin，不从快照恢复。
    fastfs_status_t snapshot(const fastfs_mount_id &, const fastfs_request_key &, CarrierLeafLeaseSnapshot *out) const;
    size_t size() const;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    static std::unique_ptr<ManagerCarrierLeafLeases> fixture(UserSessionIdentity,
        std::unique_ptr<ManagerCarrierBroker>, size_t capacity = FASTFS_MANAGER_MAX_MOUNTS);
    void fixture_stop_after_create_once();
#endif
private:
    struct State;
    std::unique_ptr<State> state_;
};
} // namespace fastfs::manager
