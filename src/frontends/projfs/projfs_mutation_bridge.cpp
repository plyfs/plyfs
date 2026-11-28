#include "projfs_mutation_bridge.h"

namespace fastfs::projfs {

ProjFsMutationBridge::~ProjFsMutationBridge() { close(); }

void ProjFsMutationBridge::prepare() {
    close();
    auto next = std::make_shared<ViewMutationDispatcher>();
    std::lock_guard<std::mutex> lock(mutex_);
    source_ = std::move(next);
}

std::shared_ptr<ViewMutationSource> ProjFsMutationBridge::source() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return source_;
}

void ProjFsMutationBridge::close() {
    std::shared_ptr<ViewMutationDispatcher> old;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        old = std::move(source_);
    }
    // 不持 getter 锁通知消费者；source_unavailable 可以查询当前能力。
    if (old) old->close();
}

void ProjFsMutationBridge::notify(PRJ_NOTIFICATION notification, bool directory,
                                 const std::wstring &path,
                                 const std::wstring &destination) {
    ViewMutationKind kind;
    switch (notification) {
    case PRJ_NOTIFICATION_NEW_FILE_CREATED:
    case PRJ_NOTIFICATION_FILE_OVERWRITTEN:
    case PRJ_NOTIFICATION_FILE_HANDLE_CLOSED_FILE_MODIFIED:
        kind = ViewMutationKind::Changed;
        break;
    case PRJ_NOTIFICATION_FILE_HANDLE_CLOSED_FILE_DELETED:
        kind = ViewMutationKind::Deleted;
        break;
    case PRJ_NOTIFICATION_FILE_RENAMED:
        if (destination.empty()) return; // 不伪造完整改名或成功删除。
        kind = ViewMutationKind::Renamed;
        break;
    default:
        return; // PRE、读观察及未支持通知不代表修改完成。
    }
    std::shared_ptr<ViewMutationDispatcher> current;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        current = source_;
    }
    if (!current) return;
    const auto scope = directory ? ViewMutationScope::Subtree : ViewMutationScope::Path;
    ViewMutation mutation{kind, scope, path};
    if (kind == ViewMutationKind::Renamed) {
        mutation.destination_scope = scope;
        mutation.destination_path = destination;
    }
    current->publish(mutation);
}

} // namespace fastfs::projfs
