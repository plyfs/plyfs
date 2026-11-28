#include "carrier_broker_codec.h"
#include <cstring>

namespace fastfs::service {
namespace {
using security::CarrierBootstrapDomain;
using security::CarrierBootstrapRecord;
bool chain_valid(CarrierBootstrapDomain domain, const CarrierBrokerClient &client, const std::vector<CarrierBootstrapRecord> &records) {
    if (records.size() != 4 || client.user_sid.empty()) return false;
    for (size_t i = 0; i < 4; ++i) {
        if (records[i].domain != domain || static_cast<uint32_t>(records[i].layer) != i + 1 ||
            (i && !security::carrier_bootstrap_parent_matches(records[i], records[i - 1])) ||
            (i >= 2 && records[i].user_sid != client.user_sid)) return false;
    }
    return true;
}
bool encode(CarrierBootstrapDomain domain, const fastfs_service_carrier_prepare_request &request, const CarrierBrokerClient &client,
    fastfs_status_t status, const std::vector<CarrierBootstrapRecord> &records, std::vector<uint8_t> *out) {
    if (!out) return false; out->clear();
    fastfs_service_carrier_prepare_reply reply; fastfs_service_carrier_prepare_reply_init(&reply); reply.status = status;
    std::vector<uint8_t> payload(sizeof(reply), 0);
    if (status == FASTFS_STATUS_OK) {
        if (!fastfs_service_carrier_prepare_request_is_valid(&request, sizeof(request)) || !chain_valid(domain, client, records)) return false;
        reply.manager_id = request.manager_id; reply.registration_token = request.registration_token;
        reply.prepare_id = request.prepare_id; reply.service_epoch = request.service_epoch; reply.peer = client.peer; reply.record_count = 4;
        for (size_t i = 0; i < 4; ++i) {
            std::vector<uint8_t> bytes;
            if (!security::encode_carrier_bootstrap_record(records[i], &bytes)) return false;
            fastfs_wire_span_init(&reply.records[i], payload.size(), bytes.size());
            payload.insert(payload.end(), bytes.begin(), bytes.end());
        }
    } else if (!records.empty()) return false;
    if (!fastfs_service_carrier_prepare_reply_is_valid(&reply, payload.size())) return false;
    std::memcpy(payload.data(), &reply, sizeof(reply)); *out = std::move(payload); return true;
}
bool decode(CarrierBootstrapDomain domain, const fastfs_service_carrier_prepare_request &request, const CarrierBrokerClient &client,
    const std::vector<uint8_t> &bytes, CarrierBrokerResult *out) {
    if (!out) return false; *out = {};
    if (bytes.size() < sizeof(fastfs_service_carrier_prepare_reply)) return false;
    CarrierBrokerResult result; std::memcpy(&result.header, bytes.data(), sizeof(result.header)); const auto &h = result.header;
    if (!fastfs_service_carrier_prepare_reply_is_valid(&h, bytes.size())) return false;
    if (h.status == FASTFS_STATUS_OK) {
        if (!fastfs_service_carrier_prepare_request_is_valid(&request, sizeof(request)) || h.service_epoch != request.service_epoch ||
            !fastfs_runtime_id_equal(&h.manager_id, &request.manager_id) || !fastfs_runtime_id_equal(&h.registration_token, &request.registration_token) ||
            !fastfs_runtime_id_equal(&h.prepare_id, &request.prepare_id) || std::memcmp(&h.peer, &client.peer, sizeof(h.peer))) return false;
        for (const auto &span : h.records) {
            const std::vector<uint8_t> record(bytes.begin() + span.offset, bytes.begin() + span.offset + span.size); CarrierBootstrapRecord decoded;
            if (!security::decode_carrier_bootstrap_record(domain, record, &decoded)) return false;
            result.records.push_back(std::move(decoded));
        }
        if (!chain_valid(domain, client, result.records)) return false;
    }
    *out = std::move(result); return true;
}
}
bool encode_carrier_prepare_reply(const fastfs_service_carrier_prepare_request &r, const CarrierBrokerClient &c,
    fastfs_status_t s, const std::vector<CarrierBootstrapRecord> &records, std::vector<uint8_t> *out) {
    return encode(CarrierBootstrapDomain::Production, r, c, s, records, out);
}
bool decode_carrier_prepare_reply(const fastfs_service_carrier_prepare_request &r, const CarrierBrokerClient &c,
    const std::vector<uint8_t> &bytes, CarrierBrokerResult *out) {
    return decode(CarrierBootstrapDomain::Production, r, c, bytes, out);
}
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
bool encode_carrier_prepare_fixture_reply(const fastfs_service_carrier_prepare_request &r, const CarrierBrokerClient &c,
    fastfs_status_t s, const std::vector<CarrierBootstrapRecord> &records, std::vector<uint8_t> *out) {
    return encode(CarrierBootstrapDomain::Fixture, r, c, s, records, out);
}
bool decode_carrier_prepare_fixture_reply(const fastfs_service_carrier_prepare_request &r, const CarrierBrokerClient &c,
    const std::vector<uint8_t> &bytes, CarrierBrokerResult *out) {
    return decode(CarrierBootstrapDomain::Fixture, r, c, bytes, out);
}
#endif
} // namespace fastfs::service
