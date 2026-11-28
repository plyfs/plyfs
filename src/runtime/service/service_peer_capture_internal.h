// 仅候选库内部具体适配；没有可由调用者注入的 callback 或裸句柄公开工厂。
#ifndef FASTFS_SERVICE_PEER_CAPTURE_INTERNAL_H
#define FASTFS_SERVICE_PEER_CAPTURE_INTERNAL_H
#include "service_peer_capture.h"
#include <utility>
#include <vector>

namespace fastfs::service {
class SourceReadFixtureRoot;
}

namespace fastfs::service::detail {
struct SourceRegistration final {
    SourceRegistration(std::shared_ptr<const ServiceSecurityRegistry> value,
        const RegistrationLease &copy, const SecurityId &id, uint64_t expected_epoch)
        : registry(std::move(value)), lease(copy), manager_id(id), epoch(expected_epoch) {}
    const std::shared_ptr<const ServiceSecurityRegistry> registry;
    const RegistrationLease lease;
    const SecurityId manager_id;
    const uint64_t epoch;
};
struct SourceReadWindow final {
    std::wstring root_path, source_path;
    HANDLE original_root = nullptr; // 借用自唯一新根工厂，仅在本次调用中使用。
    FILE_ID_INFO root_identity{}, source_identity{};
    HANDLE root_pin = nullptr, source_pin = nullptr;
    std::unique_ptr<const SourceRegistration> registration;
    std::vector<uint8_t> expected_user_sid;
    bool check_readonly_mount = false;
    std::wstring mount_path;
    FILE_ID_INFO expected_mount_identity{};
    HANDLE mount_pin = nullptr;
    ~SourceReadWindow();
    SourceReadWindow() = default;
    SourceReadWindow(const SourceReadWindow &) = delete;
    SourceReadWindow &operator=(const SourceReadWindow &) = delete;
};
bool validate_source_leaf_shape(const std::wstring &leaf);
bool prepare_source_read_window(const SourceReadFixtureRoot &root, const std::wstring &leaf,
    std::unique_ptr<const SourceRegistration> registration, std::vector<uint8_t> expected_user_sid,
    SourceReadWindow &window, ServicePeerCaptureFailure *failure);
bool prepare_production_source_read_window(const std::wstring &source_path,
    std::unique_ptr<const SourceRegistration> registration, std::vector<uint8_t> expected_user_sid,
    SourceReadWindow &window, ServicePeerCaptureFailure *failure);
bool configure_readonly_mount_window(const std::wstring &mount_path,
    const FILE_ID_INFO &expected_mount_identity, SourceReadWindow &window,
    ServicePeerCaptureFailure *failure);
bool revalidate_source_read_pins(const SourceReadWindow &window) noexcept;
bool source_registration_current(const SourceReadWindow &, const PeerIdentity &);
bool authorize_source_read(SourceReadWindow &, const PeerIdentity &, ServicePeerCaptureFailure *);
class PeerCaptureAccess final {
public:
    static std::unique_ptr<CapturedManagerPeer> run(HANDLE,
        const ServicePeerCaptureOptions &, SourceReadWindow *, ServicePeerCaptureFailure *) noexcept;
};
} // namespace fastfs::service::detail
#endif
