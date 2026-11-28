#ifndef FASTFS_SERVICE_SOURCE_READ_CAPTURE_H
#define FASTFS_SERVICE_SOURCE_READ_CAPTURE_H

#include "service_peer_capture.h"
#include <array>

namespace fastfs::service {
namespace detail { class SourceReadCaptureAccess; }

struct SourceReadCaptureOptions final { bool enabled = false; };
struct SourceObjectIdentity final {
    uint64_t volume_serial = 0;
    std::array<uint8_t, 16> file_id{};
};
class SourceReadFixtureRoot;
class CapturedSourceRead;

// 只创建唯一新根，不导入既有目录、裸句柄或持久身份；失败也保留现场，不删除。
std::unique_ptr<SourceReadFixtureRoot> create_source_read_fixture_root(
    const std::wstring &existing_fixture_parent, SourceReadCaptureOptions options = {},
    ServicePeerCaptureFailure *failure = nullptr) noexcept;
// 同 FA07.26 的 pipe 独占/排空前提，只接受该工厂根下的单个普通文件 leaf。
// 不证明 Manager registration、owner、完整授权或 BoundAdmissionContext。
std::unique_ptr<CapturedSourceRead> capture_source_read(
    HANDLE pipe, const SourceReadFixtureRoot &root, const std::wstring &leaf,
    SourceReadCaptureOptions options = {}, ServicePeerCaptureFailure *failure = nullptr) noexcept;

class SourceReadFixtureRoot final {
public:
    ~SourceReadFixtureRoot();
    SourceReadFixtureRoot(const SourceReadFixtureRoot &) = delete;
    SourceReadFixtureRoot &operator=(const SourceReadFixtureRoot &) = delete;
    const std::wstring &path() const noexcept;
private:
    friend class detail::SourceReadCaptureAccess;
    struct Impl;
    explicit SourceReadFixtureRoot(std::unique_ptr<Impl>) noexcept;
    std::unique_ptr<Impl> impl_;
    friend std::unique_ptr<SourceReadFixtureRoot> create_source_read_fixture_root(
        const std::wstring &, SourceReadCaptureOptions, ServicePeerCaptureFailure *) noexcept;
    friend std::unique_ptr<CapturedSourceRead> capture_source_read(
        HANDLE, const SourceReadFixtureRoot &, const std::wstring &,
        SourceReadCaptureOptions, ServicePeerCaptureFailure *) noexcept;
};

class CapturedSourceRead final {
public:
    ~CapturedSourceRead();
    CapturedSourceRead(const CapturedSourceRead &) = delete;
    CapturedSourceRead &operator=(const CapturedSourceRead &) = delete;
    const PeerIdentity &peer_identity() const noexcept;
    const SourceObjectIdentity &source_identity() const noexcept;
    // 全部为借用句柄，不得关闭；query token 不可再用于模拟。无 peer 取出/重配接口。
    HANDLE query_token() const noexcept;
    HANDLE process_handle() const noexcept;
    HANDLE root_metadata_pin() const noexcept;
    HANDLE source_metadata_pin() const noexcept;
    // 单线程使用；原 pin + 当前路径的有界观察。失败永久失效且关闭本次自有句柄。
    // 不重新授权用户读取，不保证内容/ACL/名字不变，不能据此按路径执行后续数据打开。
    bool is_current() noexcept;
private:
    friend class detail::SourceReadCaptureAccess;
    struct Impl;
    explicit CapturedSourceRead(std::unique_ptr<Impl>) noexcept;
    std::unique_ptr<Impl> impl_;
    friend std::unique_ptr<CapturedSourceRead> capture_source_read(
        HANDLE, const SourceReadFixtureRoot &, const std::wstring &,
        SourceReadCaptureOptions, ServicePeerCaptureFailure *) noexcept;
};

} // namespace fastfs::service
#endif
