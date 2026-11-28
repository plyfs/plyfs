/**
 * @file service_worker_bundle_trust.h
 *
 * Service-owned Worker 与其可加载安装闭包的受信句柄集合。
 */

#ifndef FASTFS_SERVICE_WORKER_BUNDLE_TRUST_H
#define FASTFS_SERVICE_WORKER_BUNDLE_TRUST_H

#include <windows.h>

#include <cstdint>
#include <string>
#include <vector>

namespace fastfs::service {

class TrustedWorkerBundleBuilder;

class TrustedWorkerBundle final {
public:
    TrustedWorkerBundle() = default;
    ~TrustedWorkerBundle();

    TrustedWorkerBundle(const TrustedWorkerBundle &) = delete;
    TrustedWorkerBundle &operator=(const TrustedWorkerBundle &) = delete;
    TrustedWorkerBundle(TrustedWorkerBundle &&other) noexcept;
    TrustedWorkerBundle &operator=(TrustedWorkerBundle &&other) noexcept;

    bool valid() const noexcept;
    const std::wstring &service_image_path() const noexcept
    {
        return service_image_path_;
    }
    const std::wstring &worker_image_path() const noexcept
    {
        return worker_image_path_;
    }
    size_t retained_handle_count() const noexcept
    {
        return retained_handles_.size();
    }

private:
    friend class TrustedWorkerBundleBuilder;
    friend bool verify_service_worker_bundle(
        const std::wstring &, const std::wstring &,
        TrustedWorkerBundle *, DWORD *);
#if defined(FASTFS_TEST_WORKER_BUNDLE_TRUST)
    friend bool verify_service_worker_bundle_for_test(
        const std::wstring &, const std::wstring &,
        const std::vector<uint8_t> &, TrustedWorkerBundle *, DWORD *);
#endif
    void reset() noexcept;

    std::wstring service_image_path_;
    std::wstring worker_image_path_;
    std::vector<HANDLE> retained_handles_;
};

/*
 * 从固定 Service/Worker 镜像路径构造并保留可信 bundle。
 * 生产调用方不得传入来自 Manager/wire 的可执行文件路径。
 */
bool verify_service_worker_bundle(const std::wstring &service_image_path,
                                  const std::wstring &worker_image_path,
                                  TrustedWorkerBundle *out,
                                  DWORD *error = nullptr);

#if defined(FASTFS_TEST_WORKER_BUNDLE_TRUST)
/* 仅隔离测试：把测试用户 SID 加入可信主体，以构造可写入的正例 fixture。 */
bool verify_service_worker_bundle_for_test(
    const std::wstring &service_image_path,
    const std::wstring &worker_image_path,
    const std::vector<uint8_t> &test_owner_sid,
    TrustedWorkerBundle *out,
    DWORD *error = nullptr);

bool worker_image_descriptor_is_safe_for_test(
    PSECURITY_DESCRIPTOR descriptor,
    bool is_directory,
    bool is_bundle_directory,
    const std::vector<uint8_t> &test_owner_sid);
#endif

} // namespace fastfs::service

#endif /* FASTFS_SERVICE_WORKER_BUNDLE_TRUST_H */
