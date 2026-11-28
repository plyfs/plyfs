#pragma once

#include "projfs_min.h"
#include "../../vfsbridge/view_mutation.h"
#include <mutex>

namespace fastfs::projfs {

// SL-4.3：只接 notification 的完成观察，不接读取、水合或 lower watcher。
// prepare/close/析构由外部所有者串行调用；替换或关闭前先停止旧代生产者。
// 订阅及消费者生命周期遵循 ViewMutationDispatcher 合同。
class ProjFsMutationBridge final {
public:
    ~ProjFsMutationBridge();
    void prepare();
    std::shared_ptr<ViewMutationSource> source() const;
    void close();

    // 路径由 callback 按同一虚拟根转为相对路径，不依赖旧 ViewSource 规范化。
    void notify(PRJ_NOTIFICATION notification, bool directory,
                const std::wstring &path, const std::wstring &destination);

private:
    mutable std::mutex mutex_;
    std::shared_ptr<ViewMutationDispatcher> source_;
};

} // namespace fastfs::projfs
