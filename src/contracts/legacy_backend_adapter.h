/**
 * @file legacy_backend_adapter.h
 *
 * FA02A 过渡适配器：把当前 Windows C++ Backend v2 包装成
 * fastfs_backend_api_v1。该头文件属于 C++ 内部实现，不是 portable C ABI 的一部分。
 *
 * 所有权：构造函数接管传入的 Backend；调用 api().release 后 Backend 被释放，
 * adapter 对象本身仍由 C++ 调用方负责销毁。release 后继续调用其他操作会返回
 * INVALID_ARGUMENT，不会访问已释放的 Backend。
 */

#ifndef FASTFS_LEGACY_BACKEND_ADAPTER_H
#define FASTFS_LEGACY_BACKEND_ADAPTER_H

#include "fastfs_contract.h"
#include "../vfsbridge/backend.h"

#include <memory>

namespace fastfs {

class LegacyBackendAdapter final {
public:
    explicit LegacyBackendAdapter(std::unique_ptr<Backend> backend);
    ~LegacyBackendAdapter();

    LegacyBackendAdapter(const LegacyBackendAdapter &) = delete;
    LegacyBackendAdapter &operator=(const LegacyBackendAdapter &) = delete;

    LegacyBackendAdapter(LegacyBackendAdapter &&) = delete;
    LegacyBackendAdapter &operator=(LegacyBackendAdapter &&) = delete;

    /** 返回稳定到本对象销毁前的操作表副本。 */
    const fastfs_backend_api_v1 &api() const noexcept { return api_; }

private:
    static fastfs_status_t FASTFS_CONTRACT_CALL stat(
        fastfs_handle_t instance,
        fastfs_utf8_span path,
        fastfs_file_info *out_info,
        fastfs_error *error) noexcept;
    static fastfs_status_t FASTFS_CONTRACT_CALL open(
        fastfs_handle_t instance,
        fastfs_utf8_span path,
        uint64_t open_flags,
        fastfs_handle_t *out_file,
        fastfs_error *error) noexcept;
    static fastfs_status_t FASTFS_CONTRACT_CALL create(
        fastfs_handle_t instance,
        fastfs_utf8_span path,
        uint64_t create_flags,
        fastfs_handle_t *out_file,
        fastfs_error *error) noexcept;
    static fastfs_status_t FASTFS_CONTRACT_CALL read(
        fastfs_handle_t instance,
        fastfs_handle_t file,
        uint64_t offset,
        fastfs_buffer *buffer,
        fastfs_error *error) noexcept;
    static fastfs_status_t FASTFS_CONTRACT_CALL write(
        fastfs_handle_t instance,
        fastfs_handle_t file,
        uint64_t offset,
        const uint8_t *data,
        uint64_t size,
        uint64_t *bytes_written,
        fastfs_error *error) noexcept;
    static fastfs_status_t FASTFS_CONTRACT_CALL readdir(
        fastfs_handle_t instance,
        fastfs_utf8_span path,
        fastfs_dir_entry_callback callback,
        fastfs_user_data_t callback_data,
        fastfs_error *error) noexcept;
    static fastfs_status_t FASTFS_CONTRACT_CALL close(
        fastfs_handle_t instance,
        fastfs_handle_t file,
        fastfs_error *error) noexcept;
    static fastfs_status_t FASTFS_CONTRACT_CALL release(
        fastfs_handle_t instance,
        fastfs_error *error) noexcept;

    static LegacyBackendAdapter *from_handle(fastfs_handle_t instance) noexcept;

    std::unique_ptr<Backend> backend_;
    fastfs_backend_api_v1 api_{};
};

} // namespace fastfs

#endif /* FASTFS_LEGACY_BACKEND_ADAPTER_H */
