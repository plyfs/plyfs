/**
 * @file container_probe_stage2.cpp
 *
 * Stage 2 块容器级联解包与加密卷头探测公共实现（ARCH-02）。
 */

#include "container_probe_stage2.h"

#include "backends/common/android_container.h"
#include "backends/common/dmg_container.h"
#include "backends/common/encrypted_container.h"
#include "backends/common/ftp_range_port.h"
#include "backends/common/http_range_port.h"
#include "backends/common/network_url_auth.h"
#include "backends/common/partition_container.h"
#include "backends/common/virtual_disk_container.h"

#include <cwchar>

namespace fastfs::mount_plan {
namespace {

using unionfs_backends::BitLockerBlockImagePort;
using unionfs_backends::DmgBlockImagePort;
using unionfs_backends::DynamicVhdBlockImagePort;
using unionfs_backends::FixedVhdBlockImagePort;
using unionfs_backends::Luks2BlockImagePort;
using unionfs_backends::Qcow2BlockImagePort;
using unionfs_backends::SeekableZstdBlockImagePort;
using unionfs_backends::SparseBlockImagePort;
using unionfs_backends::VhdxBlockImagePort;

void set_prefixed_error(std::string *error_out,
                        const char *prefix,
                        const char *detail)
{
    if (error_out == nullptr) return;
    if (prefix != nullptr && prefix[0] != '\0') {
        *error_out = std::string(prefix) + ": " + detail;
    } else {
        *error_out = detail;
    }
}

} // namespace

bool is_http_spec(const std::wstring &path) noexcept
{
    return (path.size() >= 7 && _wcsnicmp(path.c_str(), L"http://", 7) == 0) ||
           (path.size() >= 8 && _wcsnicmp(path.c_str(), L"https://", 8) == 0) ||
           (path.size() >= 5 && _wcsnicmp(path.c_str(), L"s3://", 5) == 0) ||
           (path.size() >= 6 && _wcsnicmp(path.c_str(), L"dav://", 6) == 0) ||
           (path.size() >= 7 && _wcsnicmp(path.c_str(), L"davs://", 7) == 0) ||
           (path.size() >= 9 && _wcsnicmp(path.c_str(), L"webdav://", 9) == 0) ||
           (path.size() >= 10 && _wcsnicmp(path.c_str(), L"webdavs://", 10) == 0) ||
           (path.size() >= 6 && _wcsnicmp(path.c_str(), L"ftp://", 6) == 0) ||
           (path.size() >= 7 && _wcsnicmp(path.c_str(), L"ftps://", 7) == 0);
}

std::unique_ptr<unionfs_backends::BlockImagePort> open_remote_network_block_port(
    const std::wstring &url,
    std::string *error_out)
{
    auto http_opts = unionfs_backends::HttpRangeBlockImagePort::default_options_from_env();
    if (unionfs_backends::is_ftp_url(url)) {
        auto ftp_port = std::make_unique<unionfs_backends::FtpRangeBlockImagePort>(url, http_opts);
        if (!ftp_port->is_open()) {
            if (error_out) {
                *error_out = ftp_port->last_error().empty()
                    ? "FTP endpoint unreachable or SIZE/REST unsupported"
                    : ftp_port->last_error();
            }
            return nullptr;
        }
        return ftp_port;
    }
    std::wstring resolved_url;
    std::string resolve_err;
    if (!unionfs_backends::resolve_http_family_url(url, &resolved_url, &http_opts, &resolve_err)) {
        if (error_out) {
            *error_out = resolve_err.empty() ? "invalid remote URL" : resolve_err;
        }
        return nullptr;
    }
    auto http_port = std::make_unique<unionfs_backends::HttpRangeBlockImagePort>(resolved_url, http_opts);
    if (!http_port->is_open()) {
        if (error_out) {
            *error_out = http_port->last_error().empty()
                ? "HTTP endpoint unreachable or Range unsupported"
                : http_port->last_error();
        }
        return nullptr;
    }
    return http_port;
}

bool unwrap_stage2_block_containers(
    std::unique_ptr<unionfs_backends::BlockImagePort> *port_io,
    std::vector<std::string> *containers_out,
    const char *error_prefix,
    std::string *error_out)
{
    if (port_io == nullptr || !(*port_io)) {
        set_prefixed_error(error_out, error_prefix, "null block image port");
        return false;
    }
    auto &port = *port_io;

    if (SparseBlockImagePort::is_sparse_image(port.get())) {
        auto sparse = std::make_unique<SparseBlockImagePort>(std::move(port));
        if (!sparse->is_open()) {
            set_prefixed_error(error_out, error_prefix, "invalid Android sparse container");
            return false;
        }
        port = std::move(sparse);
        if (containers_out != nullptr) containers_out->push_back("sparse");
    }

    if (SeekableZstdBlockImagePort::is_seekable_zstd(port.get())) {
        auto sz = std::make_unique<SeekableZstdBlockImagePort>(std::move(port));
        if (!sz->is_open()) {
            set_prefixed_error(error_out, error_prefix, "invalid Seekable Zstd container");
            return false;
        }
        port = std::move(sz);
        if (containers_out != nullptr) containers_out->push_back("seekable-zstd");
    }

    if (VhdxBlockImagePort::is_vhdx(port.get())) {
        auto vhdx = std::make_unique<VhdxBlockImagePort>(std::move(port));
        if (!vhdx->is_open()) {
            set_prefixed_error(error_out, error_prefix, "invalid VHDX container");
            return false;
        }
        port = std::move(vhdx);
        if (containers_out != nullptr) containers_out->push_back("vhdx");
    } else if (Qcow2BlockImagePort::is_qcow2(port.get())) {
        auto qcow2 = std::make_unique<Qcow2BlockImagePort>(std::move(port));
        if (!qcow2->is_open()) {
            set_prefixed_error(error_out, error_prefix, "invalid QCOW2 container");
            return false;
        }
        port = std::move(qcow2);
        if (containers_out != nullptr) containers_out->push_back("qcow2");
    } else if (DynamicVhdBlockImagePort::is_dynamic_vhd(port.get())) {
        auto dvhd = std::make_unique<DynamicVhdBlockImagePort>(std::move(port));
        if (!dvhd->is_open()) {
            set_prefixed_error(error_out, error_prefix, "invalid dynamic VHD container");
            return false;
        }
        port = std::move(dvhd);
        if (containers_out != nullptr) containers_out->push_back("vhd-dynamic");
    } else if (FixedVhdBlockImagePort::is_fixed_vhd(port.get())) {
        auto vhd = std::make_unique<FixedVhdBlockImagePort>(std::move(port));
        if (!vhd->is_open()) {
            set_prefixed_error(error_out, error_prefix, "invalid fixed VHD container");
            return false;
        }
        port = std::move(vhd);
        if (containers_out != nullptr) containers_out->push_back("vhd-fixed");
    } else if (DmgBlockImagePort::is_dmg(port.get())) {
        auto dmg = std::make_unique<DmgBlockImagePort>(std::move(port));
        if (!dmg->is_open()) {
            set_prefixed_error(error_out, error_prefix, "invalid UDIF DMG container");
            return false;
        }
        port = std::move(dmg);
        if (containers_out != nullptr) containers_out->push_back("dmg");
    }

    return true;
}

EncryptedContainerKind detect_encrypted_container_kind(
    unionfs_backends::BlockImagePort *port)
{
    if (port == nullptr || !port->is_open()) {
        return EncryptedContainerKind::None;
    }
    if (Luks2BlockImagePort::is_luks2(port)) {
        return EncryptedContainerKind::Luks2;
    }
    if (BitLockerBlockImagePort::is_bitlocker(port)) {
        return EncryptedContainerKind::BitLocker;
    }
    return EncryptedContainerKind::None;
}

} // namespace fastfs::mount_plan
