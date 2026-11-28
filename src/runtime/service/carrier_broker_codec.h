#pragma once
#include "carrier_broker_protocol.h"
#include "../security/carrier_bootstrap.h"

namespace fastfs::service {
struct CarrierBrokerClient final {
    fastfs_service_carrier_peer peer{};
    std::wstring user_sid; // 必须独立来自 OS；不是从响应提取的 expected 值。
};
struct CarrierBrokerResult final {
    fastfs_service_carrier_prepare_reply header{};
    std::vector<security::CarrierBootstrapRecord> records;
};
// 编解码只做绑定/结构核对，不认证 endpoint、pipe peer 或机器记录 authority。
bool encode_carrier_prepare_reply(const fastfs_service_carrier_prepare_request &, const CarrierBrokerClient &,
    fastfs_status_t, const std::vector<security::CarrierBootstrapRecord> &, std::vector<uint8_t> *out);
bool decode_carrier_prepare_reply(const fastfs_service_carrier_prepare_request &, const CarrierBrokerClient &expected,
    const std::vector<uint8_t> &, CarrierBrokerResult *out);
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
bool encode_carrier_prepare_fixture_reply(const fastfs_service_carrier_prepare_request &, const CarrierBrokerClient &,
    fastfs_status_t, const std::vector<security::CarrierBootstrapRecord> &, std::vector<uint8_t> *out);
bool decode_carrier_prepare_fixture_reply(const fastfs_service_carrier_prepare_request &, const CarrierBrokerClient &,
    const std::vector<uint8_t> &, CarrierBrokerResult *out);
#endif
} // namespace fastfs::service
