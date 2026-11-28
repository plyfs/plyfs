#pragma once

#include "carrier_bootstrap.h"
#include <memory>

namespace fastfs::security {

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
enum class CarrierBootstrapFixtureStop { None, AfterDirectory, BeforeRecordRename };
#endif

// FA07.17 broker 默认关闭。生产工厂没有 path/provider/config 参数；信任来源是固定 Known Folder
// 路径、实际 owner/DACL 和独立机器记录。对象持有完整目录链及记录文件 pin。
class CarrierBootstrapNative final {
public:
    CarrierBootstrapNative();
    ~CarrierBootstrapNative();
    CarrierBootstrapNative(const CarrierBootstrapNative &) = delete;
    CarrierBootstrapNative &operator=(const CarrierBootstrapNative &) = delete;
    bool install(std::string *error = nullptr);       // 非 impersonating 管理员；仅 P
    bool open_reader(std::string *error = nullptr);   // 不创建任何对象
    bool open_service(std::string *error = nullptr);  // 实际 LocalService/固定 Service SID
    bool installation_record(CarrierBootstrapRecord *out) const;
    // token 必须由上层从已认证 OS peer 捕获；本层仅查询 TokenUser，不认证 pipe/epoch。
    // reader 不允许 prepare；返回完整 P/A/U/M，失败输出为空，保留已有对象/记录。
    bool read_user(HANDLE authenticated_token, std::vector<CarrierBootstrapRecord> *out, std::string *error = nullptr);
    bool prepare_user(HANDLE authenticated_token, std::vector<CarrierBootstrapRecord> *out, std::string *error = nullptr);

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    // 仅测试变体导出；root 由测试限定在唯一 build-tree，必须已存在且具有私有用户策略。
    // 所有记录使用 Fixture domain、当前用户 owner；不能进入生产工厂或 prepare/read 入口。
    bool install_fixture(const std::wstring &root, CarrierBootstrapFixtureStop stop = CarrierBootstrapFixtureStop::None,
                         std::string *error = nullptr);
    bool open_fixture(const std::wstring &root, std::string *error = nullptr);
    bool prepare_fixture(HANDLE token, std::vector<CarrierBootstrapRecord> *out,
                         CarrierBootstrapFixtureStop stop = CarrierBootstrapFixtureStop::None, std::string *error = nullptr);
    bool read_fixture(HANDLE token, std::vector<CarrierBootstrapRecord> *out, std::string *error = nullptr);
#endif
private:
    struct State;
    std::unique_ptr<State> state_;
};
} // namespace fastfs::security
