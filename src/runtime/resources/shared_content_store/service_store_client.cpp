#include "runtime/resources/shared_content_store/service_store_client.h"

#include <bcrypt.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <utility>

namespace fastfs::shared_content_store {
namespace {

#if defined(FASTFS_TEST_DROP_PIN_REPLY)
thread_local bool test_drop_pin_reply_once = false;
#endif

void set_result(fastfs_status_t status,
                const char *message,
                fastfs_status_t *out_status,
                std::string *error)
{
    if (out_status != nullptr) *out_status = status;
    if (error != nullptr) *error = message == nullptr ? std::string() : message;
}

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? std::string() : message;
}

bool write_all(HANDLE pipe, const void *data, size_t size)
{
    if (pipe == INVALID_HANDLE_VALUE || (data == nullptr && size != 0)) return false;
    const auto *bytes = static_cast<const uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD written = 0;
        if (WriteFile(pipe, bytes + offset, requested, &written, nullptr) == FALSE ||
            written == 0) return false;
        offset += written;
    }
    return true;
}

bool read_all(HANDLE pipe, void *data, size_t size)
{
    if (pipe == INVALID_HANDLE_VALUE || (data == nullptr && size != 0)) return false;
    auto *bytes = static_cast<uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD received = 0;
        if (ReadFile(pipe, bytes + offset, requested, &received, nullptr) == FALSE ||
            received == 0) return false;
        offset += received;
    }
    return true;
}

bool random_id(fastfs_runtime_id *output)
{
    if (output == nullptr) return false;
    fastfs_runtime_id_init(output);
    return BCryptGenRandom(nullptr,
                           output->bytes,
                           static_cast<ULONG>(sizeof(output->bytes)),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 &&
           !fastfs_runtime_id_is_zero(output);
}

bool connect_pipe_with_timeout(const std::wstring &name,
                               uint32_t timeout_ms,
                               HANDLE *output)
{
    if (output == nullptr || name.empty() || timeout_ms == 0) return false;
    *output = INVALID_HANDLE_VALUE;
    const ULONGLONG start = GetTickCount64();
    const ULONGLONG deadline =
        start > std::numeric_limits<ULONGLONG>::max() - timeout_ms
            ? std::numeric_limits<ULONGLONG>::max()
            : start + timeout_ms;
    for (;;) {
        HANDLE pipe = CreateFileW(name.c_str(),
                                  GENERIC_READ | GENERIC_WRITE,
                                  0,
                                  nullptr,
                                  OPEN_EXISTING,
                                  SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
                                  nullptr);
        if (pipe != INVALID_HANDLE_VALUE) {
            DWORD mode = PIPE_READMODE_BYTE;
            if (SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr) == FALSE) {
                CloseHandle(pipe);
                return false;
            }
            *output = pipe;
            return true;
        }

        const DWORD detail = GetLastError();
        if (detail != ERROR_FILE_NOT_FOUND && detail != ERROR_PIPE_BUSY) return false;
        if (detail == ERROR_PIPE_BUSY) WaitNamedPipeW(name.c_str(), 50);
        if (GetTickCount64() >= deadline) return false;
        Sleep(25);
    }
}

bool response_header_is_valid(const fastfs_ipc_frame_header &header,
                              uint32_t message_type,
                              const fastfs_request_id &request_id)
{
    return header.message_type == message_type &&
           (header.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) != 0 &&
           (header.flags & FASTFS_IPC_FRAME_FLAG_REQUEST) == 0 &&
           fastfs_runtime_id_equal(&request_id, &header.request_id) &&
           fastfs_ipc_frame_is_valid(
               &header,
               sizeof(header) + header.payload_size,
               FASTFS_SERVICE_MAX_PAYLOAD);
}

bool request_id_is_valid(const fastfs_runtime_id &request_id)
{
    return fastfs_runtime_id_is_valid(&request_id) &&
           !fastfs_runtime_id_is_zero(&request_id);
}

bool section_name_to_wide(const char *value, std::wstring *output)
{
    if (value == nullptr || output == nullptr ||
        !fastfs_service_store_section_name_is_valid(value)) return false;
    try {
        output->clear();
        for (const unsigned char ch : std::string(value)) {
            if (ch > 0x7f) return false;
            output->push_back(static_cast<wchar_t>(ch));
        }
    } catch (...) {
        return false;
    }
    return true;
}

BuilderLease builder_lease_from_wire(
    const fastfs_service_store_builder_lease &wire)
{
    BuilderLease lease;
    lease.lease_id = wire.lease_id;
    lease.reservation_id = wire.reservation_id;
    lease.request_key.client_id = wire.request_key.client_id;
    lease.request_key.request_id = wire.request_key.request_id;
    lease.service_epoch = wire.service_epoch;
    lease.deadline_unix_ms = wire.deadline_unix_ms;
    lease.fencing_revision = wire.fencing_revision;
    return lease;
}

void builder_lease_to_wire(
    const BuilderLease &lease,
    fastfs_service_store_builder_lease *wire)
{
    if (wire == nullptr) return;
    fastfs_service_store_builder_lease_init(wire);
    wire->lease_id = lease.lease_id;
    wire->reservation_id = lease.reservation_id;
    wire->request_key.client_id = lease.request_key.client_id;
    wire->request_key.request_id = lease.request_key.request_id;
    wire->service_epoch = lease.service_epoch;
    wire->deadline_unix_ms = lease.deadline_unix_ms;
    wire->fencing_revision = lease.fencing_revision;
}

bool ids_equal(const fastfs_runtime_id &left,
               const fastfs_runtime_id &right)
{
    return fastfs_runtime_id_equal(&left, &right) != 0;
}

bool append_maintenance_descriptors(
    const std::vector<ObjectDescriptor> &descriptors,
    size_t header_size,
    fastfs_wire_span *span,
    std::vector<uint8_t> *payload,
    size_t max_count)
{
    if (span == nullptr || payload == nullptr ||
        descriptors.size() > max_count ||
        descriptors.size() > FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS ||
        header_size > FASTFS_SERVICE_MAX_PAYLOAD) return false;
    if (descriptors.empty()) {
        fastfs_wire_span_init(span, header_size, 0);
        return true;
    }
    const size_t begin = payload->size();
    const size_t entries_size = descriptors.size() *
        sizeof(fastfs_service_store_maintenance_descriptor);
    if (begin > FASTFS_SERVICE_MAX_PAYLOAD ||
        entries_size > FASTFS_SERVICE_MAX_PAYLOAD - begin) return false;
    try {
        payload->resize(begin + entries_size);
    } catch (...) {
        return false;
    }
    for (size_t index = 0; index != descriptors.size(); ++index) {
        fastfs_service_store_maintenance_descriptor entry;
        fastfs_service_store_maintenance_descriptor_init(&entry);
        std::memcpy(payload->data() + begin + index * sizeof(entry),
                    &entry, sizeof(entry));
    }
    for (size_t index = 0; index != descriptors.size(); ++index) {
        std::vector<uint8_t> encoded;
        if (!encode_object_descriptor(descriptors[index], &encoded, nullptr) ||
            encoded.empty() ||
            encoded.size() > FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES ||
            payload->size() > FASTFS_SERVICE_MAX_PAYLOAD - encoded.size()) {
            return false;
        }
        const uint64_t descriptor_offset = payload->size();
        try {
            payload->insert(payload->end(), encoded.begin(), encoded.end());
        } catch (...) {
            return false;
        }
        fastfs_service_store_maintenance_descriptor entry;
        fastfs_service_store_maintenance_descriptor_init(&entry);
        fastfs_wire_span_init(&entry.descriptor,
                              descriptor_offset, encoded.size());
        std::memcpy(payload->data() + begin + index * sizeof(entry),
                    &entry, sizeof(entry));
    }
    fastfs_wire_span_init(span, begin, entries_size);
    return true;
}

bool append_maintenance_report_entries(
    const std::vector<MaintenanceReportEntry> &entries,
    size_t header_size,
    fastfs_wire_span *span,
    std::vector<uint8_t> *payload)
{
    if (span == nullptr || payload == nullptr ||
        entries.size() > FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS ||
        header_size > FASTFS_SERVICE_MAX_PAYLOAD) return false;
    if (entries.empty()) {
        fastfs_wire_span_init(span, header_size, 0);
        return true;
    }
    const size_t begin = payload->size();
    const size_t entries_size = entries.size() *
        sizeof(fastfs_service_store_maintenance_report_entry);
    if (begin > FASTFS_SERVICE_MAX_PAYLOAD ||
        entries_size > FASTFS_SERVICE_MAX_PAYLOAD - begin) return false;
    try {
        payload->resize(begin + entries_size);
    } catch (...) {
        return false;
    }
    for (size_t index = 0; index != entries.size(); ++index) {
        fastfs_service_store_maintenance_report_entry entry;
        fastfs_service_store_maintenance_report_entry_init(&entry);
        entry.disposition = entries[index].disposition ==
                MaintenanceDisposition::Removed
            ? FASTFS_SERVICE_STORE_MAINTENANCE_REMOVED
            : FASTFS_SERVICE_STORE_MAINTENANCE_DEFERRED;
        std::memcpy(payload->data() + begin + index * sizeof(entry),
                    &entry, sizeof(entry));
    }
    for (size_t index = 0; index != entries.size(); ++index) {
        std::vector<uint8_t> encoded;
        if (!encode_object_descriptor(entries[index].descriptor, &encoded, nullptr) ||
            encoded.empty() ||
            encoded.size() > FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES ||
            payload->size() > FASTFS_SERVICE_MAX_PAYLOAD - encoded.size()) {
            return false;
        }
        const uint64_t descriptor_offset = payload->size();
        try {
            payload->insert(payload->end(), encoded.begin(), encoded.end());
        } catch (...) {
            return false;
        }
        fastfs_service_store_maintenance_report_entry entry;
        fastfs_service_store_maintenance_report_entry_init(&entry);
        entry.disposition = entries[index].disposition ==
                MaintenanceDisposition::Removed
            ? FASTFS_SERVICE_STORE_MAINTENANCE_REMOVED
            : FASTFS_SERVICE_STORE_MAINTENANCE_DEFERRED;
        fastfs_wire_span_init(&entry.descriptor,
                              descriptor_offset, encoded.size());
        std::memcpy(payload->data() + begin + index * sizeof(entry),
                    &entry, sizeof(entry));
    }
    fastfs_wire_span_init(span, begin, entries_size);
    return true;
}

bool decode_maintenance_descriptor_array(
    const std::vector<uint8_t> &payload,
    const fastfs_wire_span &array_span,
    const fastfs_runtime_id &cache_domain_id,
    std::vector<ObjectDescriptor> *output)
{
    if (output == nullptr ||
        !fastfs_service_store_maintenance_array_is_valid(
            &array_span, payload.size()) || array_span.offset > SIZE_MAX ||
        array_span.size > SIZE_MAX) return false;
    output->clear();
    const size_t count = static_cast<size_t>(
        array_span.size / sizeof(fastfs_service_store_maintenance_descriptor));
    try {
        output->reserve(count);
    } catch (...) {
        return false;
    }
    const size_t begin = static_cast<size_t>(array_span.offset);
    const uint64_t array_end = array_span.offset + array_span.size;
    for (size_t index = 0; index != count; ++index) {
        fastfs_service_store_maintenance_descriptor entry;
        std::memcpy(&entry,
                    payload.data() + begin + index * sizeof(entry),
                    sizeof(entry));
        if (!fastfs_service_store_maintenance_descriptor_is_valid(
                &entry, payload.size()) || entry.descriptor.offset < array_end)
            return false;
        const uint8_t *bytes = fastfs_wire_span_data(
            payload.data(), payload.size(), &entry.descriptor);
        ObjectDescriptor descriptor;
        std::vector<uint8_t> canonical;
        if (bytes == nullptr ||
            !decode_object_descriptor(bytes,
                                      static_cast<size_t>(entry.descriptor.size),
                                      &descriptor, nullptr) ||
            !encode_object_descriptor(descriptor, &canonical, nullptr) ||
            canonical.size() != entry.descriptor.size ||
            std::memcmp(canonical.data(), bytes, canonical.size()) != 0 ||
            !ids_equal(descriptor.cache_domain_id, cache_domain_id)) return false;
        output->push_back(std::move(descriptor));
    }
    return true;
}

bool decode_maintenance_report_entries(
    const std::vector<uint8_t> &payload,
    const fastfs_wire_span &array_span,
    const fastfs_runtime_id &cache_domain_id,
    std::vector<MaintenanceReportEntry> *output)
{
    if (output == nullptr ||
        !fastfs_wire_span_is_valid(&array_span, payload.size()) ||
        array_span.offset > SIZE_MAX || array_span.size > SIZE_MAX ||
        array_span.size % sizeof(fastfs_service_store_maintenance_report_entry) != 0 ||
        array_span.size / sizeof(fastfs_service_store_maintenance_report_entry) >
            FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS) return false;
    output->clear();
    const size_t count = static_cast<size_t>(
        array_span.size / sizeof(fastfs_service_store_maintenance_report_entry));
    try {
        output->reserve(count);
    } catch (...) {
        return false;
    }
    const size_t begin = static_cast<size_t>(array_span.offset);
    const uint64_t array_end = array_span.offset + array_span.size;
    for (size_t index = 0; index != count; ++index) {
        fastfs_service_store_maintenance_report_entry entry;
        std::memcpy(&entry,
                    payload.data() + begin + index * sizeof(entry),
                    sizeof(entry));
        if (!fastfs_service_store_maintenance_report_entry_is_valid(
                &entry, payload.size()) || entry.descriptor.offset < array_end)
            return false;
        const uint8_t *bytes = fastfs_wire_span_data(
            payload.data(), payload.size(), &entry.descriptor);
        ObjectDescriptor descriptor;
        std::vector<uint8_t> canonical;
        if (bytes == nullptr ||
            !decode_object_descriptor(bytes,
                                      static_cast<size_t>(entry.descriptor.size),
                                      &descriptor, nullptr) ||
            !encode_object_descriptor(descriptor, &canonical, nullptr) ||
            canonical.size() != entry.descriptor.size ||
            std::memcmp(canonical.data(), bytes, canonical.size()) != 0 ||
            !ids_equal(descriptor.cache_domain_id, cache_domain_id)) return false;
        MaintenanceReportEntry decoded;
        decoded.descriptor = std::move(descriptor);
        decoded.disposition = entry.disposition ==
                FASTFS_SERVICE_STORE_MAINTENANCE_REMOVED
            ? MaintenanceDisposition::Removed
            : MaintenanceDisposition::Deferred;
        output->push_back(std::move(decoded));
    }
    return true;
}

} // namespace

ServiceStoreClientOptions::ServiceStoreClientOptions()
    : service_pipe_name(FASTFS_SERVICE_PIPE_NAME)
{
    fastfs_runtime_id_init(&client_id);
    fastfs_runtime_id_init(&cache_domain_id);
}

ServiceStoreSectionResult::~ServiceStoreSectionResult()
{
    if (section != INVALID_HANDLE_VALUE && section != nullptr)
        CloseHandle(section);
}

ServiceStoreSectionResult::ServiceStoreSectionResult(
    ServiceStoreSectionResult &&other) noexcept
    : status(other.status), service_epoch(other.service_epoch),
      descriptor(std::move(other.descriptor)),
      section_name(std::move(other.section_name)), section(other.section)
{
    other.section = INVALID_HANDLE_VALUE;
}

ServiceStoreSectionResult &ServiceStoreSectionResult::operator=(
    ServiceStoreSectionResult &&other) noexcept
{
    if (this == &other) return *this;
    if (section != INVALID_HANDLE_VALUE && section != nullptr)
        CloseHandle(section);
    status = other.status;
    service_epoch = other.service_epoch;
    descriptor = std::move(other.descriptor);
    section_name = std::move(other.section_name);
    section = other.section;
    other.section = INVALID_HANDLE_VALUE;
    return *this;
}

#if defined(FASTFS_TEST_DROP_PIN_REPLY)
void set_test_drop_pin_reply_once(bool enabled) {
    test_drop_pin_reply_once = enabled;
}
#endif

ServiceStoreClient::ServiceStoreClient(
    HANDLE pipe,
    fastfs_service_store_identity identity)
    : pipe_(pipe), identity_(identity)
{
}

ServiceStoreClient::~ServiceStoreClient()
{
    std::lock_guard<std::mutex> lock(mutex_);
    invalidate_locked();
}

std::unique_ptr<ServiceStoreClient> ServiceStoreClient::open(
    const ServiceStoreClientOptions &options,
    fastfs_status_t *status,
    std::string *error)
{
    return open_registration(options, nullptr, status, error);
}

std::unique_ptr<ServiceStoreClient> ServiceStoreClient::reconnect(
    const ServiceStoreClientOptions &options,
    const fastfs_service_store_identity &previous_identity,
    fastfs_status_t *status,
    std::string *error)
{
    if (!fastfs_service_store_identity_is_valid(&previous_identity) ||
        !fastfs_runtime_id_equal(&previous_identity.client_id, &options.client_id) ||
        !fastfs_runtime_id_equal(&previous_identity.cache_domain_id,
                                 &options.cache_domain_id)) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "Store reconnect identity differs from the registered domain",
                   status, error);
        return nullptr;
    }
    return open_registration(options, &previous_identity, status, error);
}

std::unique_ptr<ServiceStoreClient>
ServiceStoreClient::attach_worker_registration(
    const ServiceStoreClientOptions &options,
    const fastfs_service_store_identity &identity,
    fastfs_status_t *status,
    std::string *error)
{
    if (options.service_pipe_name.empty() || options.timeout_ms == 0 ||
        !fastfs_service_store_identity_is_valid(&identity) ||
        !fastfs_runtime_id_is_valid(&options.client_id) ||
        fastfs_runtime_id_is_zero(&options.client_id) ||
        !fastfs_runtime_id_is_valid(&options.cache_domain_id) ||
        fastfs_runtime_id_is_zero(&options.cache_domain_id) ||
        !ids_equal(options.client_id, identity.client_id) ||
        !ids_equal(options.cache_domain_id, identity.cache_domain_id)) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "existing Worker registration does not match Store options",
                   status, error);
        return nullptr;
    }
    HANDLE pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(options.service_pipe_name,
                                   options.timeout_ms, &pipe)) {
        set_result(FASTFS_STATUS_IO,
                   "FastFS Service pipe unavailable for Worker attach",
                   status, error);
        return nullptr;
    }
    try {
        std::unique_ptr<ServiceStoreClient> result(
            new ServiceStoreClient(pipe, identity));
        set_result(FASTFS_STATUS_OK, "", status, error);
        return result;
    } catch (...) {
        CloseHandle(pipe);
        set_result(FASTFS_STATUS_OUT_OF_MEMORY,
                   "cannot allocate attached Worker Store client",
                   status, error);
        return nullptr;
    }
}

bool ServiceStoreClient::refresh_worker_registration(
    const fastfs_service_store_identity &identity,
    std::string *error)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (pipe_ == INVALID_HANDLE_VALUE ||
        !fastfs_service_store_identity_is_valid(&identity) ||
        identity.service_epoch != identity_.service_epoch ||
        !ids_equal(identity.client_id, identity_.client_id) ||
        !ids_equal(identity.cache_domain_id, identity_.cache_domain_id)) {
        set_error(error, "Worker registration refresh changed domain or Service epoch");
        return false;
    }
    identity_ = identity;
    if (error != nullptr) error->clear();
    return true;
}

std::unique_ptr<ServiceStoreClient> ServiceStoreClient::open_registration(
    const ServiceStoreClientOptions &options,
    const fastfs_service_store_identity *previous_identity,
    fastfs_status_t *status,
    std::string *error)
{
    if (options.service_pipe_name.empty() || options.timeout_ms == 0 ||
        !fastfs_runtime_id_is_valid(&options.client_id) ||
        fastfs_runtime_id_is_zero(&options.client_id) ||
        !fastfs_runtime_id_is_valid(&options.cache_domain_id) ||
        fastfs_runtime_id_is_zero(&options.cache_domain_id)) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "invalid Store client options", status, error);
        return nullptr;
    }

    HANDLE pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(options.service_pipe_name,
                                   options.timeout_ms,
                                   &pipe)) {
        set_result(FASTFS_STATUS_IO,
                   "FastFS Service pipe unavailable", status, error);
        return nullptr;
    }

    auto fail_registration = [&](fastfs_status_t result,
                                 const char *message) {
        CloseHandle(pipe);
        set_result(result, message, status, error);
        return std::unique_ptr<ServiceStoreClient>();
    };

    auto transact_registration = [&](uint32_t message_type,
                                     const void *request, size_t request_size,
                                     fastfs_service_registration_reply *reply) {
        if (reply == nullptr || request == nullptr || request_size == 0 ||
            request_size > FASTFS_SERVICE_MAX_PAYLOAD) return false;
        fastfs_ipc_frame_header frame;
        fastfs_ipc_frame_header_init(&frame);
        frame.message_type = message_type;
        frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
        frame.payload_size = request_size;
        if (!random_id(&frame.request_id) ||
            !write_all(pipe, &frame, sizeof(frame)) ||
            !write_all(pipe, request, request_size)) return false;

        fastfs_ipc_frame_header response{};
        if (!read_all(pipe, &response, sizeof(response)) ||
            !response_header_is_valid(response, message_type, frame.request_id) ||
            response.payload_size != sizeof(*reply)) return false;
        std::vector<uint8_t> payload;
        try {
            payload.resize(static_cast<size_t>(response.payload_size));
        } catch (...) {
            return false;
        }
        if (!read_all(pipe, payload.data(), payload.size())) return false;
        std::memcpy(reply, payload.data(), sizeof(*reply));
        return fastfs_service_registration_reply_is_valid(reply) != 0;
    };

    fastfs_service_registration_request begin;
    fastfs_service_registration_request_init(&begin);
    begin.role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    begin.client_id = options.client_id;
    fastfs_service_registration_reply challenge;
    fastfs_service_registration_reply_init(&challenge);
    bool challenge_wire = false;
    if (previous_identity) {
        fastfs_service_worker_reconnect_request reconnect_request;
        fastfs_service_worker_reconnect_request_init(&reconnect_request);
        reconnect_request.client_id = options.client_id;
        reconnect_request.service_epoch = previous_identity->service_epoch;
        reconnect_request.previous_registration_token =
            previous_identity->registration_token;
        challenge_wire = fastfs_service_worker_reconnect_request_is_valid(
                &reconnect_request) &&
            transact_registration(FASTFS_SERVICE_MESSAGE_RECONNECT_WORKER,
                                  &reconnect_request, sizeof(reconnect_request),
                                  &challenge);
    } else {
        challenge_wire = transact_registration(
            FASTFS_SERVICE_MESSAGE_REGISTER_WORKER, &begin, sizeof(begin),
            &challenge);
    }
    if (!challenge_wire) {
        return fail_registration(FASTFS_STATUS_PROTOCOL,
                                 "Worker registration challenge wire invalid");
    }
    if (challenge.status != FASTFS_STATUS_OK ||
        challenge.role != FASTFS_SERVICE_REGISTRATION_ROLE_WORKER ||
        challenge.service_epoch == 0 ||
        (previous_identity &&
         challenge.service_epoch != previous_identity->service_epoch) ||
        !fastfs_runtime_id_equal(&challenge.client_id, &options.client_id) ||
        fastfs_runtime_id_is_zero(&challenge.challenge) ||
        !fastfs_runtime_id_is_zero(&challenge.registration_token)) {
        const fastfs_status_t result = challenge.status == FASTFS_STATUS_OK
            ? FASTFS_STATUS_ACCESS_DENIED : challenge.status;
        return fail_registration(result, "Worker registration challenge rejected");
    }

    fastfs_service_registration_request complete;
    fastfs_service_registration_request_init(&complete);
    complete.role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    complete.client_id = options.client_id;
    complete.service_epoch = challenge.service_epoch;
    complete.challenge = challenge.challenge;
    fastfs_service_registration_reply lease;
    fastfs_service_registration_reply_init(&lease);
    if (!transact_registration(FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION,
                               &complete, sizeof(complete),
                               &lease)) {
        return fail_registration(FASTFS_STATUS_PROTOCOL,
                                 "Worker registration lease wire invalid");
    }
    if (lease.status != FASTFS_STATUS_OK ||
        lease.role != FASTFS_SERVICE_REGISTRATION_ROLE_WORKER ||
        lease.service_epoch != challenge.service_epoch ||
        !fastfs_runtime_id_equal(&lease.client_id, &options.client_id) ||
        fastfs_runtime_id_is_zero(&lease.registration_token) ||
        !fastfs_runtime_id_is_zero(&lease.challenge)) {
        const fastfs_status_t result = lease.status == FASTFS_STATUS_OK
            ? FASTFS_STATUS_ACCESS_DENIED : lease.status;
        return fail_registration(result, "Worker registration lease rejected");
    }

    fastfs_service_store_identity identity;
    fastfs_service_store_identity_init(&identity);
    identity.client_id = options.client_id;
    identity.service_epoch = lease.service_epoch;
    identity.registration_token = lease.registration_token;
    identity.cache_domain_id = options.cache_domain_id;
    if (!fastfs_service_store_identity_is_valid(&identity)) {
        return fail_registration(FASTFS_STATUS_PROTOCOL,
                                 "Store client identity construction failed");
    }

    std::unique_ptr<ServiceStoreClient> result;
    try {
        result.reset(new ServiceStoreClient(pipe, identity));
    } catch (...) {
        CloseHandle(pipe);
        set_result(FASTFS_STATUS_OUT_OF_MEMORY,
                   "cannot allocate Store client", status, error);
        return nullptr;
    }
    set_result(FASTFS_STATUS_OK, "", status, error);
    return result;
}

bool ServiceStoreClient::is_open() const noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    return pipe_ != INVALID_HANDLE_VALUE;
}

void ServiceStoreClient::invalidate_locked() noexcept
{
    if (pipe_ != INVALID_HANDLE_VALUE) {
        CloseHandle(pipe_);
        pipe_ = INVALID_HANDLE_VALUE;
    }
}

bool ServiceStoreClient::transact_locked(
    uint32_t message_type,
    const std::vector<uint8_t> &request_payload,
    size_t expected_response_size,
    std::vector<uint8_t> *response_payload,
    std::string *error)
{
    if (response_payload == nullptr ||
        expected_response_size > FASTFS_SERVICE_MAX_PAYLOAD ||
        request_payload.size() > FASTFS_SERVICE_MAX_PAYLOAD ||
        pipe_ == INVALID_HANDLE_VALUE) {
        set_error(error, "Store client transaction input or state invalid");
        return false;
    }

    fastfs_ipc_frame_header request;
    fastfs_ipc_frame_header_init(&request);
    request.message_type = message_type;
    request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request.payload_size = request_payload.size();
    if (!random_id(&request.request_id) ||
        !write_all(pipe_, &request, sizeof(request)) ||
        !write_all(pipe_, request_payload.data(), request_payload.size())) {
        invalidate_locked();
        set_error(error, "Store client request write failed");
        return false;
    }

    fastfs_ipc_frame_header response{};
    if (!read_all(pipe_, &response, sizeof(response)) ||
        !response_header_is_valid(response, message_type, request.request_id) ||
        (expected_response_size != 0 &&
         response.payload_size != expected_response_size)) {
        invalidate_locked();
        set_error(error, "Store client response frame invalid");
        return false;
    }
    try {
        response_payload->resize(static_cast<size_t>(response.payload_size));
    } catch (...) {
        invalidate_locked();
        set_error(error, "cannot allocate Store client response");
        return false;
    }
    if (!read_all(pipe_, response_payload->data(), response_payload->size())) {
        invalidate_locked();
        set_error(error, "Store client response read failed");
        return false;
    }
    return true;
}

bool ServiceStoreClient::make_store_request(
    uint32_t message_type,
    const BuildKey &key,
    const fastfs_runtime_id &request_id,
    std::vector<uint8_t> *payload,
    std::string *error) const
{
    if (payload == nullptr ||
        (message_type != FASTFS_SERVICE_MESSAGE_STORE_RESERVE &&
         message_type != FASTFS_SERVICE_MESSAGE_STORE_LOOKUP) ||
        !request_id_is_valid(request_id)) {
        set_error(error, "invalid Store request input");
        return false;
    }
    std::string validation_error;
    if (!key.valid(&validation_error)) {
        if (error != nullptr) *error = validation_error;
        return false;
    }
    if (!fastfs_runtime_id_equal(&key.cache_domain_id,
                                 &identity_.cache_domain_id)) {
        set_error(error, "BuildKey cache domain does not match Store client");
        return false;
    }

    std::vector<uint8_t> encoded;
    try {
        if (!encode_build_key(key, &encoded, error) || encoded.empty() ||
            encoded.size() > FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES ||
            encoded.size() > FASTFS_SERVICE_MAX_PAYLOAD - sizeof(
                fastfs_service_store_reserve_request)) {
            if (error != nullptr && error->empty())
                *error = "canonical BuildKey is too large";
            return false;
        }
    } catch (...) {
        set_error(error, "cannot allocate canonical BuildKey");
        return false;
    }

    fastfs_service_store_reserve_request request;
    if (message_type == FASTFS_SERVICE_MESSAGE_STORE_LOOKUP)
        fastfs_service_store_lookup_request_init(&request);
    else
        fastfs_service_store_reserve_request_init(&request);
    request.identity = identity_;
    request.request_key.client_id = identity_.client_id;
    request.request_key.request_id = request_id;
    request.build_key.offset = sizeof(request);
    request.build_key.size = encoded.size();
    try {
        payload->resize(sizeof(request) + encoded.size());
    } catch (...) {
        set_error(error, "cannot allocate Store request payload");
        return false;
    }
    std::memcpy(payload->data(), &request, sizeof(request));
    std::memcpy(payload->data() + sizeof(request), encoded.data(), encoded.size());

    const bool valid = message_type == FASTFS_SERVICE_MESSAGE_STORE_LOOKUP
        ? fastfs_service_store_lookup_request_is_valid(&request, payload->size())
        : fastfs_service_store_reserve_request_is_valid(&request, payload->size());
    if (!valid) {
        payload->clear();
        set_error(error, "constructed Store request failed local validation");
        return false;
    }
    return true;
}

bool ServiceStoreClient::make_build_key_payload(
    const BuildKey &key,
    size_t header_size,
    fastfs_wire_span *span,
    std::vector<uint8_t> *payload_tail,
    std::string *error) const
{
    if (span == nullptr || payload_tail == nullptr ||
        header_size > FASTFS_SERVICE_MAX_PAYLOAD) {
        set_error(error, "invalid BuildKey payload output");
        return false;
    }
    std::string validation_error;
    if (!key.valid(&validation_error)) {
        if (error != nullptr) *error = validation_error;
        return false;
    }
    if (!ids_equal(key.cache_domain_id, identity_.cache_domain_id)) {
        set_error(error, "BuildKey cache domain does not match Store client");
        return false;
    }

    std::vector<uint8_t> encoded;
    try {
        if (!encode_build_key(key, &encoded, error) || encoded.empty() ||
            encoded.size() > FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES ||
            encoded.size() > FASTFS_SERVICE_MAX_PAYLOAD - header_size) {
            if (error != nullptr && error->empty())
                *error = "canonical BuildKey is too large";
            return false;
        }
        fastfs_wire_span_init(span, header_size, encoded.size());
        *payload_tail = std::move(encoded);
    } catch (...) {
        set_error(error, "cannot allocate canonical BuildKey payload");
        return false;
    }
    return true;
}

bool ServiceStoreClient::make_descriptor_payload(
    const ObjectDescriptor &descriptor,
    size_t header_size,
    fastfs_wire_span *span,
    std::vector<uint8_t> *payload_tail,
    std::string *error) const
{
    if (span == nullptr || payload_tail == nullptr ||
        header_size > FASTFS_SERVICE_MAX_PAYLOAD) {
        set_error(error, "invalid descriptor payload output");
        return false;
    }
    std::string validation_error;
    if (!descriptor.valid(&validation_error)) {
        if (error != nullptr) *error = validation_error;
        return false;
    }
    if (!ids_equal(descriptor.cache_domain_id, identity_.cache_domain_id)) {
        set_error(error, "descriptor cache domain does not match Store client");
        return false;
    }

    std::vector<uint8_t> encoded;
    try {
        if (!encode_object_descriptor(descriptor, &encoded, error) ||
            encoded.empty() ||
            encoded.size() > FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES ||
            encoded.size() > FASTFS_SERVICE_MAX_PAYLOAD - header_size) {
            if (error != nullptr && error->empty())
                *error = "canonical descriptor is too large";
            return false;
        }
        fastfs_wire_span_init(span, header_size, encoded.size());
        *payload_tail = std::move(encoded);
    } catch (...) {
        set_error(error, "cannot allocate canonical descriptor payload");
        return false;
    }
    return true;
}

bool ServiceStoreClient::decode_builder_reply(
    const std::vector<uint8_t> &response,
    const BuilderLease *expected_old,
    const fastfs_runtime_id *expected_reservation,
    const fastfs_runtime_id *expected_request_id,
    bool require_new_proof,
    ServiceStoreBuilderLeaseResult *output,
    std::string *error)
{
    if (output == nullptr || response.size() !=
            sizeof(fastfs_service_store_builder_lease_reply)) {
        invalidate_locked();
        set_error(error, "Store builder lease reply size invalid");
        return false;
    }
    fastfs_service_store_builder_lease_reply reply;
    std::memcpy(&reply, response.data(), sizeof(reply));
    if (!fastfs_service_store_builder_lease_reply_is_valid(&reply)) {
        invalidate_locked();
        set_error(error, "Store builder lease reply payload invalid");
        return false;
    }
    output->status = reply.status;
    output->service_epoch = reply.service_epoch;
    if (reply.status != FASTFS_STATUS_OK) return true;

    const BuilderLease lease = builder_lease_from_wire(reply.lease);
    if (reply.service_epoch != identity_.service_epoch ||
        lease.service_epoch != identity_.service_epoch || !lease.valid() ||
        (expected_reservation != nullptr &&
         !ids_equal(lease.reservation_id, *expected_reservation)) ||
        (expected_request_id != nullptr &&
         !ids_equal(lease.request_key.client_id, identity_.client_id)) ||
        (expected_request_id != nullptr &&
         !ids_equal(lease.request_key.request_id, *expected_request_id)) ||
        (expected_old != nullptr &&
         !ids_equal(lease.reservation_id, expected_old->reservation_id)) ||
        (expected_old != nullptr &&
         !ids_equal(lease.request_key.client_id,
                    expected_old->request_key.client_id)) ||
        (expected_old != nullptr &&
         !ids_equal(lease.request_key.request_id,
                    expected_old->request_key.request_id)) ||
        (expected_old != nullptr && require_new_proof &&
         lease.fencing_revision <= expected_old->fencing_revision)) {
        invalidate_locked();
        set_error(error, "Store builder lease reply semantic validation failed");
        return false;
    }
    output->lease = lease;
    return true;
}

bool ServiceStoreClient::decode_operation_reply(
    const std::vector<uint8_t> &response,
    const fastfs_runtime_id &expected_reservation,
    ServiceStoreOperationResult *output,
    std::string *error)
{
    if (output == nullptr || response.size() !=
            sizeof(fastfs_service_store_operation_reply)) {
        invalidate_locked();
        set_error(error, "Store operation reply size invalid");
        return false;
    }
    fastfs_service_store_operation_reply reply;
    std::memcpy(&reply, response.data(), sizeof(reply));
    if (!fastfs_service_store_operation_reply_is_valid(&reply)) {
        invalidate_locked();
        set_error(error, "Store operation reply payload invalid");
        return false;
    }
    output->status = reply.status;
    output->service_epoch = reply.service_epoch;
    output->reservation_id = reply.reservation_id;
    if (reply.status != FASTFS_STATUS_OK) return true;
    if (reply.service_epoch != identity_.service_epoch ||
        !ids_equal(reply.reservation_id, expected_reservation)) {
        invalidate_locked();
        set_error(error, "Store operation reply semantic validation failed");
        return false;
    }
    return true;
}

bool ServiceStoreClient::decode_pin_reply(
    const std::vector<uint8_t> &response,
    const PinLease &request_lease,
    bool require_same_pin,
    bool require_new_proof,
    ServiceStorePinResult *output,
    std::string *error)
{
    if (output == nullptr || response.size() !=
            sizeof(fastfs_service_store_pin_reply)) {
        invalidate_locked();
        set_error(error, "Store pin reply size invalid");
        return false;
    }
    fastfs_service_store_pin_reply reply;
    std::memcpy(&reply, response.data(), sizeof(reply));
    if (!fastfs_service_store_pin_reply_is_valid(&reply)) {
        invalidate_locked();
        set_error(error, "Store pin reply payload invalid");
        return false;
    }
    output->status = reply.status;
    if (reply.status != FASTFS_STATUS_OK) return true;

    const bool same_holder = ids_equal(reply.holder_id, request_lease.holder_id);
    const bool same_generation =
        ids_equal(reply.generation_id, request_lease.generation_id);
    const bool same_pin = ids_equal(reply.pin_id, request_lease.pin_id);
    if (reply.service_epoch != identity_.service_epoch ||
        (reply.state != FASTFS_SERVICE_STORE_PIN_ACTIVE &&
         reply.state != FASTFS_SERVICE_STORE_PIN_RELEASED) ||
        !same_holder || !same_generation ||
        (require_same_pin && !same_pin) ||
        (require_new_proof &&
         reply.fencing_revision <= request_lease.fencing_revision)) {
        invalidate_locked();
        set_error(error, "Store pin reply semantic validation failed");
        return false;
    }
    PinLease lease = request_lease;
    lease.pin_id = reply.pin_id;
    lease.service_epoch = reply.service_epoch;
    lease.fencing_revision = reply.fencing_revision;
    lease.state = static_cast<PinState>(reply.state);
    if (!lease.valid()) {
        invalidate_locked();
        set_error(error, "Store pin reply lease validation failed");
        return false;
    }
    output->lease = std::move(lease);
    return true;
}

bool ServiceStoreClient::reserve(const BuildKey &key,
                                 const fastfs_runtime_id &request_id,
                                 ServiceStoreReserveResult *output,
                                 std::string *error)
{
    if (output == nullptr) {
        set_error(error, "reserve output is null");
        return false;
    }
    *output = ServiceStoreReserveResult{};
    fastfs_runtime_id_init(&output->reservation_id);
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<uint8_t> request;
    if (!make_store_request(FASTFS_SERVICE_MESSAGE_STORE_RESERVE,
                            key, request_id, &request, error)) return false;
    std::vector<uint8_t> response;
    if (!transact_locked(FASTFS_SERVICE_MESSAGE_STORE_RESERVE,
                         request,
                         sizeof(fastfs_service_store_reserve_reply),
                         &response,
                         error)) return false;
    fastfs_service_store_reserve_reply reply;
    std::memcpy(&reply, response.data(), sizeof(reply));
    if (!fastfs_service_store_reserve_reply_is_valid(&reply)) {
        invalidate_locked();
        set_error(error, "Store reserve reply payload invalid");
        return false;
    }
    output->status = reply.status;
    output->disposition = static_cast<ReservationDisposition>(reply.disposition);
    output->service_epoch = reply.service_epoch;
    output->reservation_id = reply.reservation_id;
    if (reply.status == FASTFS_STATUS_OK &&
        (reply.service_epoch == 0 ||
         reply.disposition == FASTFS_SERVICE_STORE_DISPOSITION_REJECTED ||
         fastfs_runtime_id_is_zero(&reply.reservation_id))) {
        invalidate_locked();
        set_error(error, "Store reserve reply semantic validation failed");
        return false;
    }
    return true;
}

bool ServiceStoreClient::lookup(const BuildKey &key,
                                const fastfs_runtime_id &request_id,
                                ServiceStoreLookupResult *output,
                                std::string *error)
{
    if (output == nullptr) {
        set_error(error, "lookup output is null");
        return false;
    }
    *output = ServiceStoreLookupResult{};
    fastfs_runtime_id_init(&output->reservation_id);
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<uint8_t> request;
    if (!make_store_request(FASTFS_SERVICE_MESSAGE_STORE_LOOKUP,
                            key, request_id, &request, error)) return false;
    std::vector<uint8_t> response;
    if (!transact_locked(FASTFS_SERVICE_MESSAGE_STORE_LOOKUP,
                         request,
                         sizeof(fastfs_service_store_lookup_reply),
                         &response,
                         error)) return false;
    fastfs_service_store_lookup_reply reply;
    std::memcpy(&reply, response.data(), sizeof(reply));
    if (!fastfs_service_store_lookup_reply_is_valid(&reply)) {
        invalidate_locked();
        set_error(error, "Store lookup reply payload invalid");
        return false;
    }
    output->status = reply.status;
    output->state = static_cast<BuildLookupState>(reply.state);
    output->service_epoch = reply.service_epoch;
    output->reservation_id = reply.reservation_id;
    if (reply.status == FASTFS_STATUS_OK &&
        (reply.service_epoch == 0 || reply.state == 0 ||
         fastfs_runtime_id_is_zero(&reply.reservation_id))) {
        invalidate_locked();
        set_error(error, "Store lookup reply semantic validation failed");
        return false;
    }
    if (reply.status == FASTFS_STATUS_NOT_FOUND && reply.state != 0) {
        invalidate_locked();
        set_error(error, "Store lookup not-found reply is inconsistent");
        return false;
    }
    return true;
}

bool ServiceStoreClient::acquire_builder(
    const fastfs_runtime_id &reservation_id,
    const BuildKey &key,
    const fastfs_runtime_id &request_id,
    uint64_t now_unix_ms,
    uint64_t lease_duration_ms,
    ServiceStoreBuilderLeaseResult *output,
    std::string *error)
{
    if (output == nullptr) {
        set_error(error, "acquire_builder output is null");
        return false;
    }
    *output = ServiceStoreBuilderLeaseResult{};
    std::lock_guard<std::mutex> lock(mutex_);
    if (!request_id_is_valid(reservation_id) || !request_id_is_valid(request_id) ||
        now_unix_ms == 0 || lease_duration_ms == 0) {
        set_error(error, "invalid builder acquire input");
        return false;
    }

    fastfs_service_store_acquire_builder_request request;
    fastfs_service_store_acquire_builder_request_init(&request);
    request.identity = identity_;
    request.request_key.client_id = identity_.client_id;
    request.request_key.request_id = request_id;
    request.reservation_id = reservation_id;
    request.now_unix_ms = now_unix_ms;
    request.lease_duration_ms = lease_duration_ms;
    std::vector<uint8_t> key_tail;
    if (!make_build_key_payload(key,
                                sizeof(request),
                                &request.build_key,
                                &key_tail,
                                error)) return false;

    std::vector<uint8_t> payload;
    try {
        payload.resize(sizeof(request) + key_tail.size());
    } catch (...) {
        set_error(error, "cannot allocate builder acquire payload");
        return false;
    }
    std::memcpy(payload.data(), &request, sizeof(request));
    std::memcpy(payload.data() + sizeof(request),
                key_tail.data(),
                key_tail.size());
    if (!fastfs_service_store_acquire_builder_request_is_valid(
            &request, payload.size())) {
        set_error(error, "constructed builder acquire request failed local validation");
        return false;
    }

    std::vector<uint8_t> response;
    if (!transact_locked(FASTFS_SERVICE_MESSAGE_STORE_ACQUIRE_BUILDER,
                         payload,
                         sizeof(fastfs_service_store_builder_lease_reply),
                         &response,
                         error)) return false;
    return decode_builder_reply(response,
                                nullptr,
                                &reservation_id,
                                &request_id,
                                false,
                                output,
                                error);
}

bool ServiceStoreClient::renew_builder(
    const BuilderLease &lease,
    const BuildKey &key,
    uint64_t now_unix_ms,
    uint64_t lease_duration_ms,
    ServiceStoreBuilderLeaseResult *output,
    std::string *error)
{
    if (output == nullptr) {
        set_error(error, "renew_builder output is null");
        return false;
    }
    *output = ServiceStoreBuilderLeaseResult{};
    std::lock_guard<std::mutex> lock(mutex_);
    if (!lease.valid() || lease.service_epoch != identity_.service_epoch ||
        !ids_equal(lease.request_key.client_id, identity_.client_id) ||
        now_unix_ms == 0 || lease_duration_ms == 0) {
        set_error(error, "invalid builder renew input");
        return false;
    }

    fastfs_service_store_renew_builder_request request;
    fastfs_service_store_renew_builder_request_init(&request);
    request.identity = identity_;
    builder_lease_to_wire(lease, &request.lease);
    request.now_unix_ms = now_unix_ms;
    request.lease_duration_ms = lease_duration_ms;
    std::vector<uint8_t> key_tail;
    if (!make_build_key_payload(key,
                                sizeof(request),
                                &request.build_key,
                                &key_tail,
                                error)) return false;

    std::vector<uint8_t> payload;
    try {
        payload.resize(sizeof(request) + key_tail.size());
    } catch (...) {
        set_error(error, "cannot allocate builder renew payload");
        return false;
    }
    std::memcpy(payload.data(), &request, sizeof(request));
    std::memcpy(payload.data() + sizeof(request),
                key_tail.data(),
                key_tail.size());
    if (!fastfs_service_store_renew_builder_request_is_valid(
            &request, payload.size())) {
        set_error(error, "constructed builder renew request failed local validation");
        return false;
    }

    std::vector<uint8_t> response;
    if (!transact_locked(FASTFS_SERVICE_MESSAGE_STORE_RENEW_BUILDER,
                         payload,
                         sizeof(fastfs_service_store_builder_lease_reply),
                         &response,
                         error)) return false;
    if (!decode_builder_reply(response,
                              &lease,
                              &lease.reservation_id,
                              &lease.request_key.request_id,
                              true,
                              output,
                              error)) return false;
    if (output->status == FASTFS_STATUS_OK &&
        !ids_equal(output->lease.lease_id, lease.lease_id)) {
        invalidate_locked();
        set_error(error, "renewed builder lease identity changed");
        return false;
    }
    return true;
}

bool ServiceStoreClient::commit(
    const BuilderLease &lease,
    const BuildKey &key,
    uint64_t now_unix_ms,
    const ObjectDescriptor &descriptor,
    ServiceStoreOperationResult *output,
    std::string *error)
{
    if (output == nullptr) {
        set_error(error, "commit output is null");
        return false;
    }
    *output = ServiceStoreOperationResult{};
    std::lock_guard<std::mutex> lock(mutex_);
    if (!lease.valid() || lease.service_epoch != identity_.service_epoch ||
        !ids_equal(lease.request_key.client_id, identity_.client_id) ||
        now_unix_ms == 0) {
        set_error(error, "invalid Store commit lease input");
        return false;
    }

    fastfs_service_store_commit_request request;
    fastfs_service_store_commit_request_init(&request);
    request.identity = identity_;
    builder_lease_to_wire(lease, &request.lease);
    request.now_unix_ms = now_unix_ms;
    std::vector<uint8_t> key_tail;
    if (!make_build_key_payload(key,
                                sizeof(request),
                                &request.build_key,
                                &key_tail,
                                error)) return false;
    if (sizeof(request) > FASTFS_SERVICE_MAX_PAYLOAD - key_tail.size()) {
        set_error(error, "Store commit payload header is too large");
        return false;
    }
    std::vector<uint8_t> descriptor_tail;
    if (!make_descriptor_payload(descriptor,
                                 sizeof(request) + key_tail.size(),
                                 &request.descriptor,
                                 &descriptor_tail,
                                 error)) return false;

    std::vector<uint8_t> payload;
    try {
        payload.resize(sizeof(request) + key_tail.size() + descriptor_tail.size());
    } catch (...) {
        set_error(error, "cannot allocate Store commit payload");
        return false;
    }
    std::memcpy(payload.data(), &request, sizeof(request));
    std::memcpy(payload.data() + sizeof(request),
                key_tail.data(),
                key_tail.size());
    std::memcpy(payload.data() + sizeof(request) + key_tail.size(),
                descriptor_tail.data(),
                descriptor_tail.size());
    if (!fastfs_service_store_commit_request_is_valid(&request, payload.size())) {
        set_error(error, "constructed Store commit request failed local validation");
        return false;
    }

    std::vector<uint8_t> response;
    if (!transact_locked(FASTFS_SERVICE_MESSAGE_STORE_COMMIT,
                         payload,
                         sizeof(fastfs_service_store_operation_reply),
                         &response,
                         error)) return false;
    return decode_operation_reply(response, lease.reservation_id, output, error);
}

bool ServiceStoreClient::abort(
    const BuilderLease &lease,
    const BuildKey &key,
    uint64_t now_unix_ms,
    ServiceStoreOperationResult *output,
    std::string *error)
{
    if (output == nullptr) {
        set_error(error, "abort output is null");
        return false;
    }
    *output = ServiceStoreOperationResult{};
    std::lock_guard<std::mutex> lock(mutex_);
    if (!lease.valid() || lease.service_epoch != identity_.service_epoch ||
        !ids_equal(lease.request_key.client_id, identity_.client_id) ||
        now_unix_ms == 0) {
        set_error(error, "invalid Store abort lease input");
        return false;
    }

    fastfs_service_store_abort_request request;
    fastfs_service_store_abort_request_init(&request);
    request.identity = identity_;
    builder_lease_to_wire(lease, &request.lease);
    request.now_unix_ms = now_unix_ms;
    std::vector<uint8_t> key_tail;
    if (!make_build_key_payload(key,
                                sizeof(request),
                                &request.build_key,
                                &key_tail,
                                error)) return false;
    std::vector<uint8_t> payload;
    try {
        payload.resize(sizeof(request) + key_tail.size());
    } catch (...) {
        set_error(error, "cannot allocate Store abort payload");
        return false;
    }
    std::memcpy(payload.data(), &request, sizeof(request));
    std::memcpy(payload.data() + sizeof(request),
                key_tail.data(),
                key_tail.size());
    if (!fastfs_service_store_abort_request_is_valid(&request, payload.size())) {
        set_error(error, "constructed Store abort request failed local validation");
        return false;
    }

    std::vector<uint8_t> response;
    if (!transact_locked(FASTFS_SERVICE_MESSAGE_STORE_ABORT,
                         payload,
                         sizeof(fastfs_service_store_operation_reply),
                         &response,
                         error)) return false;
    return decode_operation_reply(response, lease.reservation_id, output, error);
}

bool ServiceStoreClient::pin(
    const fastfs_runtime_id &request_id,
    const ObjectDescriptor &descriptor,
    const fastfs_runtime_id &holder_id,
    const fastfs_runtime_id &generation_id,
    ServiceStorePinResult *output,
    std::string *error)
{
    if (output == nullptr) {
        set_error(error, "pin output is null");
        return false;
    }
    *output = ServiceStorePinResult{};
    std::lock_guard<std::mutex> lock(mutex_);
    if (!request_id_is_valid(request_id) || !request_id_is_valid(holder_id) ||
        !request_id_is_valid(generation_id)) {
        set_error(error, "invalid Store pin identity input");
        return false;
    }

    fastfs_service_store_pin_request request;
    fastfs_service_store_pin_request_init(&request);
    request.identity = identity_;
    request.request_key.client_id = identity_.client_id;
    request.request_key.request_id = request_id;
    request.holder_id = holder_id;
    request.generation_id = generation_id;
    std::vector<uint8_t> descriptor_tail;
    if (!make_descriptor_payload(descriptor,
                                 sizeof(request),
                                 &request.descriptor,
                                 &descriptor_tail,
                                 error)) return false;
    std::vector<uint8_t> payload;
    try {
        payload.resize(sizeof(request) + descriptor_tail.size());
    } catch (...) {
        set_error(error, "cannot allocate Store pin payload");
        return false;
    }
    std::memcpy(payload.data(), &request, sizeof(request));
    std::memcpy(payload.data() + sizeof(request),
                descriptor_tail.data(),
                descriptor_tail.size());
    if (!fastfs_service_store_pin_request_is_valid(&request, payload.size())) {
        set_error(error, "constructed Store pin request failed local validation");
        return false;
    }

    PinLease request_lease;
    request_lease.request_key.client_id = identity_.client_id;
    request_lease.request_key.request_id = request_id;
    request_lease.descriptor = descriptor;
    request_lease.holder_id = holder_id;
    request_lease.generation_id = generation_id;
    request_lease.state = PinState::Active;
    std::vector<uint8_t> response;
    if (!transact_locked(FASTFS_SERVICE_MESSAGE_STORE_PIN,
                         payload,
                         sizeof(fastfs_service_store_pin_reply),
                         &response,
                         error)) return false;
#if defined(FASTFS_TEST_DROP_PIN_REPLY)
    if (test_drop_pin_reply_once) {
        test_drop_pin_reply_once = false;
        // 测试验证 Service 实际答复 Active；只让调用方看不到这份 proof。
        ServiceStorePinResult hidden;
        if (!decode_pin_reply(response, request_lease, false, false,
                              &hidden, error) ||
            hidden.status != FASTFS_STATUS_OK ||
            !hidden.lease.valid() || hidden.lease.state != PinState::Active) {
            invalidate_locked();
            set_error(error, "test PIN reply was not an active acknowledged pin");
            return false;
        }
        invalidate_locked();
        set_error(error, "test-injected active PIN reply loss");
        return false;
    }
#endif
    return decode_pin_reply(response,
                            request_lease,
                            false,
                            false,
                            output,
                            error);
}

bool ServiceStoreClient::pin_view(
    const fastfs_runtime_id &view_id,
    const fastfs_runtime_id &generation_id,
    const fastfs_runtime_id &pin_request_id,
    const fastfs_runtime_id &unpin_request_id,
    const fastfs_runtime_id &holder_id,
    const ObjectDescriptor &descriptor,
    ServiceStorePinResult *output,
    std::string *error)
{
    if (output == nullptr) {
        set_error(error, "view pin output is null");
        return false;
    }
    *output = ServiceStorePinResult{};
    std::lock_guard<std::mutex> lock(mutex_);
    if (!request_id_is_valid(view_id) ||
        !request_id_is_valid(generation_id) ||
        !request_id_is_valid(pin_request_id) ||
        !request_id_is_valid(unpin_request_id) ||
        !request_id_is_valid(holder_id) || !descriptor.valid(error) ||
        !ids_equal(descriptor.cache_domain_id, identity_.cache_domain_id) ||
        pipe_ == INVALID_HANDLE_VALUE) {
        set_error(error, "invalid view pin identity or descriptor");
        return false;
    }

    fastfs_service_store_pin_view_request request;
    fastfs_service_store_pin_view_request_init(&request);
    request.identity = identity_;
    request.view_id = view_id;
    request.generation_id = generation_id;
    request.pin_request_id = pin_request_id;
    request.unpin_request_id = unpin_request_id;
    request.holder_id = holder_id;
    std::vector<uint8_t> descriptor_tail;
    if (!make_descriptor_payload(descriptor, sizeof(request),
                                 &request.descriptor, &descriptor_tail,
                                 error)) return false;
    std::vector<uint8_t> payload;
    try {
        payload.resize(sizeof(request) + descriptor_tail.size());
    } catch (...) {
        set_error(error, "cannot allocate view pin payload");
        return false;
    }
    std::memcpy(payload.data(), &request, sizeof(request));
    std::memcpy(payload.data() + sizeof(request), descriptor_tail.data(),
                descriptor_tail.size());
    if (!fastfs_service_store_pin_view_request_is_valid(&request,
                                                        payload.size())) {
        set_error(error, "constructed view pin request failed local validation");
        return false;
    }
    std::vector<uint8_t> response;
    if (!transact_locked(FASTFS_SERVICE_MESSAGE_STORE_PIN_VIEW,
                         payload,
                         sizeof(fastfs_service_store_pin_reply),
                         &response,
                         error)) return false;
    if (response.size() != sizeof(fastfs_service_store_pin_reply)) {
        invalidate_locked();
        set_error(error, "view pin reply size invalid");
        return false;
    }
    fastfs_service_store_pin_reply reply;
    std::memcpy(&reply, response.data(), sizeof(reply));
    if (!fastfs_service_store_pin_reply_is_valid(&reply)) {
        invalidate_locked();
        set_error(error, "view pin reply is invalid");
        return false;
    }
    output->status = reply.status;
    if (reply.status != FASTFS_STATUS_OK) {
        set_error(error, "Service refused durable view pin");
        return true;
    }
    if (reply.service_epoch != identity_.service_epoch ||
        reply.state != FASTFS_SERVICE_STORE_PIN_ACTIVE ||
        !ids_equal(reply.holder_id, holder_id) ||
        !ids_equal(reply.generation_id, generation_id)) {
        invalidate_locked();
        set_error(error, "view pin proof identity or epoch mismatched");
        return false;
    }
    output->lease.pin_id = reply.pin_id;
    output->lease.request_key.client_id = identity_.client_id;
    output->lease.request_key.request_id = pin_request_id;
    output->lease.descriptor = descriptor;
    output->lease.holder_id = holder_id;
    output->lease.generation_id = generation_id;
    output->lease.service_epoch = reply.service_epoch;
    output->lease.fencing_revision = reply.fencing_revision;
    output->lease.state = PinState::Active;
    if (!output->lease.valid()) {
        invalidate_locked();
        set_error(error, "constructed durable view pin proof is invalid");
        return false;
    }
    if (error != nullptr) error->clear();
    return true;
}

bool ServiceStoreClient::admit_machine_shared_view(
    const fastfs_request_key &request_key,
    const fastfs_runtime_id &grant_id,
    uint64_t grant_revision,
    const fastfs_mount_id &mount_id,
    const fastfs_view_id &view_id,
    const fastfs_generation_id &generation_id,
    fastfs_machine_shared_prepare_reply *output,
    std::string *error)
{
    if (output == nullptr) {
        set_error(error, "machine-shared admission output is null");
        return false;
    }
    fastfs_machine_shared_prepare_reply_init(output);
    std::lock_guard<std::mutex> lock(mutex_);
    if (!fastfs_request_key_is_valid(&request_key) ||
        !fastfs_runtime_id_is_valid(&grant_id) ||
        fastfs_runtime_id_is_zero(&grant_id) || grant_revision == 0 ||
        !fastfs_runtime_id_is_valid(&mount_id) ||
        !fastfs_runtime_id_is_valid(&view_id) ||
        !fastfs_runtime_id_is_valid(&generation_id) ||
        fastfs_runtime_id_is_zero(&mount_id) ||
        fastfs_runtime_id_is_zero(&view_id) ||
        fastfs_runtime_id_is_zero(&generation_id) ||
        !fastfs_runtime_id_is_valid(&identity_.client_id) ||
        !fastfs_runtime_id_is_valid(&identity_.registration_token) ||
        identity_.service_epoch == 0 || pipe_ == INVALID_HANDLE_VALUE) {
        set_error(error, "invalid machine-shared admission identity");
        return false;
    }

    fastfs_machine_shared_attach_request request;
    fastfs_machine_shared_attach_request_init(&request);
    request.request_key = request_key;
    request.grant_id = grant_id;
    request.grant_revision = grant_revision;
    request.mount_id = mount_id;
    request.view_id = view_id;
    request.generation_id = generation_id;
    request.worker_id = identity_.client_id;
    request.service_epoch = identity_.service_epoch;
    request.registration_token = identity_.registration_token;
    if (!fastfs_machine_shared_attach_request_is_valid(&request)) {
        set_error(error, "constructed machine-shared admission request failed local validation");
        return false;
    }

    std::vector<uint8_t> payload(sizeof(request));
    std::memcpy(payload.data(), &request, sizeof(request));
    std::vector<uint8_t> response;
    if (!transact_locked(
            FASTFS_SERVICE_MESSAGE_MACHINE_SHARED_ADMISSION_ATTACH,
            payload, sizeof(fastfs_machine_shared_prepare_reply), &response,
            error)) {
        return false;
    }
    if (response.size() != sizeof(fastfs_machine_shared_prepare_reply)) {
        invalidate_locked();
        set_error(error, "machine-shared admission reply size invalid");
        return false;
    }
    fastfs_machine_shared_prepare_reply reply;
    std::memcpy(&reply, response.data(), sizeof(reply));
    if (!fastfs_machine_shared_prepare_reply_is_valid(&reply)) {
        invalidate_locked();
        set_error(error, "machine-shared admission reply is invalid");
        return false;
    }
    *output = reply;
    if (reply.status == FASTFS_STATUS_OK &&
        (!fastfs_runtime_id_equal(&reply.grant_id, &grant_id) ||
         reply.grant_revision == 0 ||
         !fastfs_runtime_id_equal(&reply.mount_id, &mount_id) ||
         !fastfs_runtime_id_equal(&reply.view_id, &view_id) ||
         !fastfs_runtime_id_equal(&reply.generation_id, &generation_id))) {
        invalidate_locked();
        set_error(error, "machine-shared admission reply identity mismatched");
        return false;
    }
    if (reply.status != FASTFS_STATUS_OK) {
        set_error(error, "Service refused machine-shared admission");
        return true;
    }
    if (error != nullptr) error->clear();
    return true;
}

bool ServiceStoreClient::unpin(
    const PinLease &lease,
    const fastfs_runtime_id &request_id,
    ServiceStorePinResult *output,
    std::string *error)
{
    if (output == nullptr) {
        set_error(error, "unpin output is null");
        return false;
    }
    *output = ServiceStorePinResult{};
    std::lock_guard<std::mutex> lock(mutex_);
    if (!lease.valid() || lease.state != PinState::Active ||
        lease.service_epoch != identity_.service_epoch ||
        !ids_equal(lease.request_key.client_id, identity_.client_id) ||
        !request_id_is_valid(request_id)) {
        set_error(error, "invalid Store unpin lease input");
        return false;
    }

    fastfs_service_store_unpin_request request;
    fastfs_service_store_unpin_request_init(&request);
    request.identity = identity_;
    request.request_key.client_id = identity_.client_id;
    request.request_key.request_id = request_id;
    request.pin_request_key.client_id = lease.request_key.client_id;
    request.pin_request_key.request_id = lease.request_key.request_id;
    request.pin_id = lease.pin_id;
    request.holder_id = lease.holder_id;
    request.generation_id = lease.generation_id;
    request.fencing_revision = lease.fencing_revision;
    std::vector<uint8_t> descriptor_tail;
    if (!make_descriptor_payload(lease.descriptor,
                                 sizeof(request),
                                 &request.descriptor,
                                 &descriptor_tail,
                                 error)) return false;
    std::vector<uint8_t> payload;
    try {
        payload.resize(sizeof(request) + descriptor_tail.size());
    } catch (...) {
        set_error(error, "cannot allocate Store unpin payload");
        return false;
    }
    std::memcpy(payload.data(), &request, sizeof(request));
    std::memcpy(payload.data() + sizeof(request),
                descriptor_tail.data(),
                descriptor_tail.size());
    if (!fastfs_service_store_unpin_request_is_valid(&request, payload.size())) {
        set_error(error, "constructed Store unpin request failed local validation");
        return false;
    }

    std::vector<uint8_t> response;
    if (!transact_locked(FASTFS_SERVICE_MESSAGE_STORE_UNPIN,
                         payload,
                         sizeof(fastfs_service_store_pin_reply),
                         &response,
                         error)) return false;
    return decode_pin_reply(response,
                            lease,
                            true,
                            false,
                            output,
                            error);
}

bool ServiceStoreClient::reconcile_view(
    const fastfs_runtime_id &view_id,
    const fastfs_runtime_id &generation_id,
    const PinLease &old_proof,
    ServiceStorePinResult *output,
    std::string *error)
{
    if (output == nullptr) {
        set_error(error, "view reconcile output is null");
        return false;
    }
    *output = ServiceStorePinResult{};
    std::lock_guard<std::mutex> lock(mutex_);
    if (!request_id_is_valid(view_id) ||
        !request_id_is_valid(generation_id) ||
        !old_proof.valid() || old_proof.state != PinState::Active ||
        old_proof.service_epoch == identity_.service_epoch ||
        !ids_equal(old_proof.request_key.client_id, identity_.client_id) ||
        !ids_equal(old_proof.generation_id, generation_id) ||
        !ids_equal(old_proof.descriptor.cache_domain_id,
                   identity_.cache_domain_id) ||
        pipe_ == INVALID_HANDLE_VALUE) {
        set_error(error, "invalid view reconcile identity or old owner proof");
        return false;
    }

    fastfs_service_store_reconcile_view_request request;
    fastfs_service_store_reconcile_view_request_init(&request);
    request.identity = identity_;
    request.view_id = view_id;
    request.generation_id = generation_id;
    if (!fastfs_service_store_reconcile_view_request_is_valid(&request)) {
        set_error(error, "constructed view reconcile request is invalid");
        return false;
    }
    std::vector<uint8_t> payload(sizeof(request));
    std::memcpy(payload.data(), &request, sizeof(request));
    std::vector<uint8_t> response;
    if (!transact_locked(FASTFS_SERVICE_MESSAGE_STORE_RECONCILE_VIEW,
                         payload,
                         sizeof(fastfs_service_store_pin_reply),
                         &response,
                         error)) return false;
    if (response.size() != sizeof(fastfs_service_store_pin_reply)) {
        invalidate_locked();
        set_error(error, "view reconcile reply size invalid");
        return false;
    }
    fastfs_service_store_pin_reply reply;
    std::memcpy(&reply, response.data(), sizeof(reply));
    if (!fastfs_service_store_pin_reply_is_valid(&reply)) {
        invalidate_locked();
        set_error(error, "view reconcile reply is invalid");
        return false;
    }
    output->status = reply.status;
    if (reply.status != FASTFS_STATUS_OK) {
        set_error(error, "Service refused owner-journaled view reconcile");
        return true;
    }
    if (reply.service_epoch != identity_.service_epoch ||
        reply.state != FASTFS_SERVICE_STORE_PIN_ACTIVE ||
        !ids_equal(reply.pin_id, old_proof.pin_id) ||
        !ids_equal(reply.holder_id, old_proof.holder_id) ||
        !ids_equal(reply.generation_id, generation_id) ||
        reply.fencing_revision <= old_proof.fencing_revision) {
        invalidate_locked();
        set_error(error, "view reconcile proof does not advance the exact owner pin");
        return false;
    }
    output->lease = old_proof;
    output->lease.service_epoch = reply.service_epoch;
    output->lease.fencing_revision = reply.fencing_revision;
    output->lease.state = PinState::Active;
    if (!output->lease.valid()) {
        invalidate_locked();
        set_error(error, "constructed reconciled view proof is invalid");
        return false;
    }
    if (error != nullptr) error->clear();
    return true;
}

bool ServiceStoreClient::open_section(
    const fastfs_runtime_id &view_id,
    const fastfs_runtime_id &generation_id,
    ServiceStoreSectionResult *output,
    std::string *error)
{
    if (output == nullptr) {
        set_error(error, "section output is null");
        return false;
    }
    *output = ServiceStoreSectionResult{};
    std::lock_guard<std::mutex> lock(mutex_);
    if (!request_id_is_valid(view_id) || !request_id_is_valid(generation_id) ||
        pipe_ == INVALID_HANDLE_VALUE) {
        set_error(error, "invalid section identity or closed Store client");
        return false;
    }

    fastfs_service_store_open_section_request request;
    fastfs_service_store_open_section_request_init(&request);
    request.identity = identity_;
    request.view_id = view_id;
    request.generation_id = generation_id;
    if (!fastfs_service_store_open_section_request_is_valid(&request)) {
        set_error(error, "constructed section request failed local validation");
        return false;
    }
    std::vector<uint8_t> payload(sizeof(request));
    std::memcpy(payload.data(), &request, sizeof(request));
    std::vector<uint8_t> response;
    if (!transact_locked(FASTFS_SERVICE_MESSAGE_STORE_OPEN_SECTION,
                         payload, 0, &response, error)) return false;
    if (response.size() < sizeof(fastfs_service_store_open_section_reply)) {
        invalidate_locked();
        set_error(error, "section reply is truncated");
        return false;
    }
    fastfs_service_store_open_section_reply reply;
    std::memcpy(&reply, response.data(), sizeof(reply));
    if (!fastfs_service_store_open_section_reply_is_valid(
            &reply, response.size()) ||
        (reply.status != FASTFS_STATUS_OK && response.size() != sizeof(reply))) {
        invalidate_locked();
        set_error(error, "section reply is invalid");
        return false;
    }
    output->status = reply.status;
    output->service_epoch = reply.service_epoch;
    if (reply.status != FASTFS_STATUS_OK) {
        set_error(error, "Service refused the exact pinned section request");
        return true;
    }

    const uint8_t *descriptor_bytes = fastfs_wire_span_data(
        response.data(), response.size(), &reply.descriptor);
    std::wstring wide_name;
    if (reply.service_epoch != identity_.service_epoch ||
        descriptor_bytes == nullptr ||
        !decode_object_descriptor(
            descriptor_bytes, static_cast<size_t>(reply.descriptor.size),
            &output->descriptor, error) ||
        !ids_equal(output->descriptor.cache_domain_id,
                   identity_.cache_domain_id) ||
        output->descriptor.stored_size != reply.section_size ||
        !section_name_to_wide(reply.section_name, &wide_name)) {
        invalidate_locked();
        if (error == nullptr || error->empty())
            set_error(error, "section descriptor, epoch or name mismatched");
        return false;
    }
    HANDLE section = OpenFileMappingW(FILE_MAP_READ, FALSE, wide_name.c_str());
    if (section == nullptr) {
        const DWORD platform_error = GetLastError();
        invalidate_locked();
        set_error(error, "Worker cannot open the Service readonly section");
        (void)platform_error;
        return false;
    }
    output->section_name.assign(reply.section_name);
    output->section = section;
    if (error != nullptr) error->clear();
    return true;
}

bool ServiceStoreClient::close_section(
    const fastfs_runtime_id &view_id,
    const fastfs_runtime_id &generation_id,
    fastfs_status_t *status,
    std::string *error)
{
    if (status != nullptr) *status = FASTFS_STATUS_INTERNAL;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!request_id_is_valid(view_id) || !request_id_is_valid(generation_id) ||
        pipe_ == INVALID_HANDLE_VALUE) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "invalid section close identity or closed Store client",
                   status, error);
        return false;
    }
    fastfs_service_store_close_section_request request;
    fastfs_service_store_close_section_request_init(&request);
    request.identity = identity_;
    request.view_id = view_id;
    request.generation_id = generation_id;
    if (!fastfs_service_store_close_section_request_is_valid(&request)) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "constructed section close request is invalid",
                   status, error);
        return false;
    }
    std::vector<uint8_t> payload(sizeof(request));
    std::memcpy(payload.data(), &request, sizeof(request));
    std::vector<uint8_t> response;
    if (!transact_locked(FASTFS_SERVICE_MESSAGE_STORE_CLOSE_SECTION,
                         payload,
                         sizeof(fastfs_service_store_close_section_reply),
                         &response,
                         error)) return false;
    if (response.size() != sizeof(fastfs_service_store_close_section_reply)) {
        invalidate_locked();
        set_error(error, "section close reply size invalid");
        return false;
    }
    fastfs_service_store_close_section_reply reply;
    std::memcpy(&reply, response.data(), sizeof(reply));
    if (!fastfs_service_store_close_section_reply_is_valid(&reply)) {
        invalidate_locked();
        set_error(error, "section close reply is invalid");
        return false;
    }
    set_result(reply.status,
               reply.status == FASTFS_STATUS_OK ? "" :
                   "Service refused the section close request",
               status, error);
    return true;
}

bool ServiceStoreClient::unpin_view(
    const fastfs_runtime_id &view_id,
    const PinLease &proof,
    fastfs_status_t *status,
    std::string *error)
{
    if (status != nullptr) *status = FASTFS_STATUS_INTERNAL;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!request_id_is_valid(view_id) || !proof.valid() ||
        proof.state != PinState::Active ||
        proof.service_epoch != identity_.service_epoch ||
        !ids_equal(proof.request_key.client_id, identity_.client_id) ||
        !request_id_is_valid(proof.generation_id) ||
        pipe_ == INVALID_HANDLE_VALUE) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "invalid durable view pin release proof",
                   status, error);
        return false;
    }
    fastfs_service_store_unpin_view_request request;
    fastfs_service_store_unpin_view_request_init(&request);
    request.identity = identity_;
    request.view_id = view_id;
    request.generation_id = proof.generation_id;
    if (!fastfs_service_store_unpin_view_request_is_valid(&request)) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "constructed view unpin request is invalid",
                   status, error);
        return false;
    }
    std::vector<uint8_t> payload(sizeof(request));
    std::memcpy(payload.data(), &request, sizeof(request));
    std::vector<uint8_t> response;
    if (!transact_locked(FASTFS_SERVICE_MESSAGE_STORE_UNPIN_VIEW,
                         payload,
                         sizeof(fastfs_service_store_pin_reply),
                         &response,
                         error)) return false;
    if (response.size() != sizeof(fastfs_service_store_pin_reply)) {
        invalidate_locked();
        set_error(error, "view unpin reply size invalid");
        return false;
    }
    fastfs_service_store_pin_reply reply;
    std::memcpy(&reply, response.data(), sizeof(reply));
    if (!fastfs_service_store_pin_reply_is_valid(&reply)) {
        invalidate_locked();
        set_error(error, "view unpin reply is invalid");
        return false;
    }
    if (status != nullptr) *status = reply.status;
    if (reply.status != FASTFS_STATUS_OK) {
        set_error(error, "Service refused journaled view unpin");
        return true;
    }
    if (reply.service_epoch != identity_.service_epoch ||
        reply.state != FASTFS_SERVICE_STORE_PIN_RELEASED ||
        !ids_equal(reply.pin_id, proof.pin_id) ||
        !ids_equal(reply.holder_id, proof.holder_id) ||
        !ids_equal(reply.generation_id, proof.generation_id) ||
        reply.fencing_revision != proof.fencing_revision) {
        invalidate_locked();
        set_error(error, "released owner proof differs from active pin");
        return false;
    }
    if (error != nullptr) error->clear();
    return true;
}

bool ServiceStoreClient::reconcile_builder(
    const BuilderLease &old_lease,
    const BuildKey &key,
    uint64_t now_unix_ms,
    uint64_t lease_duration_ms,
    ServiceStoreBuilderLeaseResult *output,
    std::string *error)
{
    if (output == nullptr) {
        set_error(error, "reconcile_builder output is null");
        return false;
    }
    *output = ServiceStoreBuilderLeaseResult{};
    std::lock_guard<std::mutex> lock(mutex_);
    if (!old_lease.valid() || old_lease.service_epoch == identity_.service_epoch ||
        !ids_equal(old_lease.request_key.client_id, identity_.client_id) ||
        now_unix_ms == 0 || lease_duration_ms == 0) {
        set_error(error, "invalid builder reconcile input");
        return false;
    }

    fastfs_service_store_reconcile_request request;
    fastfs_service_store_reconcile_request_init(&request);
    request.identity = identity_;
    request.kind = FASTFS_SERVICE_STORE_RECONCILE_BUILDER;
    builder_lease_to_wire(old_lease, &request.builder_lease);
    request.now_unix_ms = now_unix_ms;
    request.lease_duration_ms = lease_duration_ms;
    std::vector<uint8_t> key_tail;
    if (!make_build_key_payload(key,
                                sizeof(request),
                                &request.build_key,
                                &key_tail,
                                error)) return false;
    std::vector<uint8_t> payload;
    try {
        payload.resize(sizeof(request) + key_tail.size());
    } catch (...) {
        set_error(error, "cannot allocate builder reconcile payload");
        return false;
    }
    std::memcpy(payload.data(), &request, sizeof(request));
    std::memcpy(payload.data() + sizeof(request),
                key_tail.data(),
                key_tail.size());
    if (!fastfs_service_store_reconcile_request_is_valid(
            &request, payload.size())) {
        set_error(error, "constructed builder reconcile request failed local validation");
        return false;
    }

    std::vector<uint8_t> response;
    if (!transact_locked(FASTFS_SERVICE_MESSAGE_STORE_RECONCILE,
                         payload,
                         sizeof(fastfs_service_store_builder_lease_reply),
                         &response,
                         error)) return false;
    if (!decode_builder_reply(response,
                              &old_lease,
                              &old_lease.reservation_id,
                              &old_lease.request_key.request_id,
                              true,
                              output,
                              error)) return false;
    if (output->status == FASTFS_STATUS_OK &&
        ids_equal(output->lease.lease_id, old_lease.lease_id)) {
        invalidate_locked();
        set_error(error, "reconciled builder lease identity was not replaced");
        return false;
    }
    return true;
}

bool ServiceStoreClient::reconcile_pin(
    const PinLease &old_lease,
    ServiceStorePinResult *output,
    std::string *error)
{
    if (output == nullptr) {
        set_error(error, "reconcile_pin output is null");
        return false;
    }
    *output = ServiceStorePinResult{};
    std::lock_guard<std::mutex> lock(mutex_);
    if (!old_lease.valid() || old_lease.state != PinState::Active ||
        old_lease.service_epoch == identity_.service_epoch ||
        !ids_equal(old_lease.request_key.client_id, identity_.client_id)) {
        set_error(error, "invalid pin reconcile input");
        return false;
    }

    fastfs_service_store_reconcile_request request;
    fastfs_service_store_reconcile_request_init(&request);
    request.identity = identity_;
    request.kind = FASTFS_SERVICE_STORE_RECONCILE_PIN;
    request.pin_request_key.client_id = old_lease.request_key.client_id;
    request.pin_request_key.request_id = old_lease.request_key.request_id;
    request.pin_id = old_lease.pin_id;
    request.holder_id = old_lease.holder_id;
    request.generation_id = old_lease.generation_id;
    request.old_service_epoch = old_lease.service_epoch;
    request.fencing_revision = old_lease.fencing_revision;
    std::vector<uint8_t> descriptor_tail;
    if (!make_descriptor_payload(old_lease.descriptor,
                                 sizeof(request),
                                 &request.descriptor,
                                 &descriptor_tail,
                                 error)) return false;
    std::vector<uint8_t> payload;
    try {
        payload.resize(sizeof(request) + descriptor_tail.size());
    } catch (...) {
        set_error(error, "cannot allocate pin reconcile payload");
        return false;
    }
    std::memcpy(payload.data(), &request, sizeof(request));
    std::memcpy(payload.data() + sizeof(request),
                descriptor_tail.data(),
                descriptor_tail.size());
    if (!fastfs_service_store_reconcile_request_is_valid(
            &request, payload.size())) {
        set_error(error, "constructed pin reconcile request failed local validation");
        return false;
    }

    std::vector<uint8_t> response;
    if (!transact_locked(FASTFS_SERVICE_MESSAGE_STORE_RECONCILE,
                         payload,
                         sizeof(fastfs_service_store_pin_reply),
                         &response,
                         error)) return false;
    return decode_pin_reply(response,
                            old_lease,
                            true,
                            true,
                            output,
                            error);
}

bool ServiceStoreClient::recover_pin_intent(
    const fastfs_runtime_id &request_id,
    const ObjectDescriptor &descriptor,
    const fastfs_runtime_id &holder_id,
    const fastfs_runtime_id &generation_id,
    ServiceStorePinResult *output,
    std::string *error)
{
    if (output == nullptr) {
        set_error(error, "pin intent recovery output is null");
        return false;
    }
    *output = ServiceStorePinResult{};
    std::lock_guard<std::mutex> lock(mutex_);
    if (!request_id_is_valid(request_id) ||
        !request_id_is_valid(holder_id) ||
        !request_id_is_valid(generation_id)) {
        set_error(error, "pin recovery intent identity is invalid");
        return false;
    }
    fastfs_service_store_reconcile_request request;
    fastfs_service_store_reconcile_request_init(&request);
    request.identity = identity_;
    request.kind = FASTFS_SERVICE_STORE_RECONCILE_PIN_INTENT;
    request.pin_request_key.client_id = identity_.client_id;
    request.pin_request_key.request_id = request_id;
    request.holder_id = holder_id;
    request.generation_id = generation_id;
    std::vector<uint8_t> tail;
    if (!make_descriptor_payload(descriptor, sizeof(request),
                                 &request.descriptor, &tail, error)) return false;
    std::vector<uint8_t> payload;
    try {
        payload.resize(sizeof(request) + tail.size());
    } catch (...) {
        set_error(error, "cannot allocate pin intent recovery payload");
        return false;
    }
    std::memcpy(payload.data(), &request, sizeof(request));
    std::memcpy(payload.data() + sizeof(request), tail.data(), tail.size());
    if (!fastfs_service_store_reconcile_request_is_valid(
            &request, payload.size())) {
        set_error(error, "constructed pin intent recovery request is invalid");
        return false;
    }
    std::vector<uint8_t> response;
    if (!transact_locked(FASTFS_SERVICE_MESSAGE_STORE_RECONCILE, payload,
                         sizeof(fastfs_service_store_pin_reply),
                         &response, error)) return false;
    PinLease intent;
    intent.request_key.client_id = identity_.client_id;
    intent.request_key.request_id = request_id;
    intent.descriptor = descriptor;
    intent.holder_id = holder_id;
    intent.generation_id = generation_id;
    intent.state = PinState::Active;
    if (!decode_pin_reply(response, intent, false, false, output, error))
        return false;
    if (output->status == FASTFS_STATUS_OK &&
        output->lease.state != PinState::Active) {
        invalidate_locked();
        set_error(error, "recovered pin intent did not return an active lease");
        return false;
    }
    return true;
}

bool ServiceStoreClient::decode_maintenance_plan_reply(
    const std::vector<uint8_t> &response,
    const fastfs_runtime_id &expected_request_id,
    ServiceStoreMaintenancePlanResult *output,
    std::string *error)
{
    if (output == nullptr || response.size() <
            sizeof(fastfs_service_store_maintenance_plan_reply)) {
        invalidate_locked();
        set_error(error, "Store maintenance plan reply size invalid");
        return false;
    }
    fastfs_service_store_maintenance_plan_reply reply;
    std::memcpy(&reply, response.data(), sizeof(reply));
    if (!fastfs_service_store_maintenance_plan_reply_is_valid(
            &reply, response.size())) {
        invalidate_locked();
        set_error(error, "Store maintenance plan reply payload invalid");
        return false;
    }
    output->status = reply.status;
    if (reply.status != FASTFS_STATUS_OK) return true;
    if (reply.service_epoch != identity_.service_epoch ||
        reply.fencing_revision == 0 ||
        !ids_equal(reply.request_key.client_id, identity_.client_id) ||
        !ids_equal(reply.request_key.request_id, expected_request_id) ||
        !ids_equal(reply.cache_domain_id, identity_.cache_domain_id) ||
        !decode_maintenance_descriptor_array(
            response, reply.object_candidates, identity_.cache_domain_id,
            &output->plan.object_candidates) ||
        !decode_maintenance_descriptor_array(
            response, reply.retained_objects, identity_.cache_domain_id,
            &output->plan.retained_objects) ||
        !decode_maintenance_descriptor_array(
            response, reply.deferred_objects, identity_.cache_domain_id,
            &output->plan.deferred_objects) ||
        output->plan.object_candidates.size() != reply.object_candidate_count ||
        output->plan.retained_objects.size() != reply.retained_root_count ||
        output->plan.deferred_objects.size() != reply.deferred_count) {
        invalidate_locked();
        set_error(error, "Store maintenance plan reply semantic validation failed");
        return false;
    }
    output->plan.request_key.client_id = reply.request_key.client_id;
    output->plan.request_key.request_id = reply.request_key.request_id;
    output->plan.cache_domain_id = reply.cache_domain_id;
    output->plan.service_epoch = reply.service_epoch;
    output->plan.fencing_revision = reply.fencing_revision;
    return true;
}

bool ServiceStoreClient::maintenance_plan(
    const fastfs_runtime_id &request_id,
    uint64_t now_unix_ms,
    size_t max_object_candidates,
    size_t max_retained_roots,
    const std::vector<ObjectDescriptor> &object_candidates,
    const std::vector<ObjectDescriptor> &retained_objects,
    ServiceStoreMaintenancePlanResult *output,
    std::string *error)
{
    if (output == nullptr) {
        set_error(error, "maintenance_plan output is null");
        return false;
    }
    *output = ServiceStoreMaintenancePlanResult{};
    if (!request_id_is_valid(request_id) || now_unix_ms == 0 ||
        max_object_candidates == 0 ||
        max_object_candidates > FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS ||
        max_retained_roots == 0 ||
        max_retained_roots > FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS ||
        object_candidates.size() > max_object_candidates ||
        retained_objects.size() > max_retained_roots) {
        set_error(error, "invalid maintenance plan input or work bound");
        return false;
    }
    for (const ObjectDescriptor &descriptor : object_candidates) {
        if (!descriptor.valid() ||
            !ids_equal(descriptor.cache_domain_id, identity_.cache_domain_id)) {
            set_error(error, "maintenance candidate does not match Store domain");
            return false;
        }
    }
    for (const ObjectDescriptor &descriptor : retained_objects) {
        if (!descriptor.valid() ||
            !ids_equal(descriptor.cache_domain_id, identity_.cache_domain_id)) {
            set_error(error, "maintenance retained root does not match Store domain");
            return false;
        }
    }

    std::lock_guard<std::mutex> lock(mutex_);
    fastfs_service_store_maintenance_plan_request request;
    fastfs_service_store_maintenance_plan_request_init(&request);
    request.identity = identity_;
    request.request_key.client_id = identity_.client_id;
    request.request_key.request_id = request_id;
    request.now_unix_ms = now_unix_ms;
    request.max_object_candidates = static_cast<uint32_t>(max_object_candidates);
    request.max_retained_roots = static_cast<uint32_t>(max_retained_roots);
    std::vector<uint8_t> payload;
    try {
        payload.resize(sizeof(request));
    } catch (...) {
        set_error(error, "cannot allocate maintenance plan request");
        return false;
    }
    if (!append_maintenance_descriptors(object_candidates,
                                        sizeof(request),
                                        &request.object_candidates,
                                        &payload,
                                        max_object_candidates) ||
        !append_maintenance_descriptors(retained_objects,
                                        sizeof(request),
                                        &request.retained_objects,
                                        &payload,
                                        max_retained_roots)) {
        set_error(error, "cannot encode maintenance plan descriptors");
        return false;
    }
    std::memcpy(payload.data(), &request, sizeof(request));
    if (!fastfs_service_store_maintenance_plan_request_is_valid(
            &request, payload.size())) {
        set_error(error, "constructed maintenance plan request failed validation");
        return false;
    }

    std::vector<uint8_t> response;
    if (!transact_locked(FASTFS_SERVICE_MESSAGE_STORE_MAINTENANCE_PLAN,
                         payload, 0, &response, error)) return false;
    return decode_maintenance_plan_reply(response, request_id, output, error);
}

bool ServiceStoreClient::maintenance_report(
    const fastfs_runtime_id &request_id,
    const MaintenancePlan &plan,
    const std::vector<MaintenanceReportEntry> &entries,
    ServiceStoreMaintenanceReportResult *output,
    std::string *error)
{
    if (output == nullptr) {
        set_error(error, "maintenance_report output is null");
        return false;
    }
    *output = ServiceStoreMaintenanceReportResult{};
    if (!request_id_is_valid(request_id) || !plan.request_key.valid() ||
        !ids_equal(plan.request_key.client_id, identity_.client_id) ||
        !ids_equal(plan.cache_domain_id, identity_.cache_domain_id) ||
        plan.service_epoch != identity_.service_epoch ||
        plan.fencing_revision == 0 ||
        entries.size() > FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS) {
        set_error(error, "invalid maintenance report input");
        return false;
    }
    for (const MaintenanceReportEntry &entry : entries) {
        if (!entry.descriptor.valid() ||
            !ids_equal(entry.descriptor.cache_domain_id,
                       identity_.cache_domain_id) ||
            (entry.disposition != MaintenanceDisposition::Removed &&
             entry.disposition != MaintenanceDisposition::Deferred)) {
            set_error(error, "invalid maintenance report entry");
            return false;
        }
    }

    std::lock_guard<std::mutex> lock(mutex_);
    fastfs_service_store_maintenance_report_request request;
    fastfs_service_store_maintenance_report_request_init(&request);
    request.identity = identity_;
    request.request_key.client_id = identity_.client_id;
    request.request_key.request_id = request_id;
    request.plan_request_key.client_id = plan.request_key.client_id;
    request.plan_request_key.request_id = plan.request_key.request_id;
    request.plan_fencing_revision = plan.fencing_revision;
    std::vector<uint8_t> payload;
    try {
        payload.resize(sizeof(request));
    } catch (...) {
        set_error(error, "cannot allocate maintenance report request");
        return false;
    }
    if (!append_maintenance_report_entries(entries,
                                           sizeof(request),
                                           &request.entries,
                                           &payload)) {
        set_error(error, "cannot encode maintenance report entries");
        return false;
    }
    std::memcpy(payload.data(), &request, sizeof(request));
    if (!fastfs_service_store_maintenance_report_request_is_valid(
            &request, payload.size())) {
        set_error(error, "constructed maintenance report request failed validation");
        return false;
    }

    std::vector<uint8_t> response;
    if (!transact_locked(FASTFS_SERVICE_MESSAGE_STORE_MAINTENANCE_REPORT,
                         payload,
                         sizeof(fastfs_service_store_maintenance_report_reply),
                         &response,
                         error)) return false;
    fastfs_service_store_maintenance_report_reply reply;
    std::memcpy(&reply, response.data(), sizeof(reply));
    if (!fastfs_service_store_maintenance_report_reply_is_valid(&reply)) {
        invalidate_locked();
        set_error(error, "Store maintenance report reply payload invalid");
        return false;
    }
    output->status = reply.status;
    output->service_epoch = reply.service_epoch;
    output->plan_fencing_revision = reply.plan_fencing_revision;
    output->object_candidates = reply.object_candidate_count;
    output->objects_removed = reply.objects_removed;
    output->object_deferred = reply.object_deferred;
    if (reply.status != FASTFS_STATUS_OK) return true;
    if (reply.service_epoch != identity_.service_epoch ||
        reply.plan_fencing_revision != plan.fencing_revision ||
        reply.object_candidate_count != entries.size()) {
        invalidate_locked();
        set_error(error, "Store maintenance report reply semantic validation failed");
        return false;
    }
    return true;
}

} // namespace fastfs::shared_content_store
