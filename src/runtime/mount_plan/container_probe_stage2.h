/**
 * @file container_probe_stage2.h
 *
 * Stage 2 块容器级联解包（Sparse -> VHDX/QCOW2/VHD/DMG）与加密卷头探测（LUKS2/BitLocker）
 * 公共内部实现，供 format_probe 与 container_inspect 共同使用（ARCH-02）。
 */

#ifndef FASTFS_CONTAINER_PROBE_STAGE2_H
#define FASTFS_CONTAINER_PROBE_STAGE2_H

#include "backends/common/block_image_port.h"

#include <memory>
#include <string>
#include <vector>

namespace fastfs::mount_plan {

/// 轻量非所有权只读借用适配器，用于分区切片探测时复用主 BlockImagePort。
class BorrowedPort final : public unionfs_backends::BlockImagePort {
public:
    explicit BorrowedPort(unionfs_backends::BlockImagePort *p) noexcept : p_(p) {}

    bool is_open() const noexcept override { return p_ != nullptr && p_->is_open(); }
    bool is_readonly() const noexcept override { return true; }
    uint64_t size() const noexcept override { return p_ != nullptr ? p_->size() : 0; }
    bool pread(void *buf, size_t sz, uint64_t off) override
    {
        return p_ != nullptr && p_->pread(buf, sz, off);
    }
    bool pwrite(const void *, size_t, uint64_t) override { return false; }
    bool flush() override { return true; }

private:
    unionfs_backends::BlockImagePort *p_ = nullptr;
};

enum class EncryptedContainerKind : uint8_t {
    None = 0,
    Luks2 = 1,
    BitLocker = 2,
};

/// 判断路径是否为远程网络块/归档 URL（http(s)://, s3://, dav(s)://, webdav(s)://, ftp(s)://，大小写无关）。
bool is_http_spec(const std::wstring &path) noexcept;

/// 打开远程网络块端口（支持 http(s)://, s3://, dav(s)://, webdav(s)://, ftp(s)://）。
std::unique_ptr<unionfs_backends::BlockImagePort> open_remote_network_block_port(
    const std::wstring &url,
    std::string *error_out);

/// 依次解包 Stage 2 块容器：Android Sparse -> VHDX / QCOW2 / Dynamic VHD / Fixed VHD / UDIF DMG。
/// 成功时就地更新 *port_io 并追加解包容器名至 *containers_out；失败时写入 "<error_prefix>: ..."。
bool unwrap_stage2_block_containers(
    std::unique_ptr<unionfs_backends::BlockImagePort> *port_io,
    std::vector<std::string> *containers_out,
    const char *error_prefix,
    std::string *error_out);

/// 仅检查加密容器头魔数（LUKS2 / BitLocker），零口令留存。
EncryptedContainerKind detect_encrypted_container_kind(
    unionfs_backends::BlockImagePort *port);

} // namespace fastfs::mount_plan

#endif /* FASTFS_CONTAINER_PROBE_STAGE2_H */
