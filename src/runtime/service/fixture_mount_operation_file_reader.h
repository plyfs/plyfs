#pragma once

#include "compatible_mount_operation_table.h"
#include <memory>

namespace fastfs::service {

struct FixtureMountOperationFileReaderOptions final {
    bool enabled = false;
};

// 仅供显式 Fixture 域验证只读文件边界；owner SID 来自 fixture 调用方，不是生产身份来源。
// 不创建目录、不改 ACL、不选默认根，不提供 Service authority 或可序列化的可信上下文。
class FixtureMountOperationFileReader final {
public:
    static std::unique_ptr<FixtureMountOperationFileReader> open_existing(
        const std::wstring &root, const std::vector<uint8_t> &fixture_owner_sid,
        FixtureMountOperationFileReaderOptions options = {});
    ~FixtureMountOperationFileReader();
    FixtureMountOperationFileReader(const FixtureMountOperationFileReader &) = delete;
    FixtureMountOperationFileReader &operator=(const FixtureMountOperationFileReader &) = delete;

    // factory 至析构持有父链/root pin。read 持有全部记录的读 pin 至校验/交付结束。
    // observer 是本 Fixture 入口的确定性验证点；失败保留 out，空根才成功交付空表。
    // 不声明并发新增文件下的全目录原子快照；没有产品单写者锁或恢复安装。
    bool read(CompatibleMountOperationTable *out,
              void (*after_snapshots_read)(void *) = nullptr, void *context = nullptr) const;
private:
    struct Impl;
    explicit FixtureMountOperationFileReader(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

} // namespace fastfs::service
