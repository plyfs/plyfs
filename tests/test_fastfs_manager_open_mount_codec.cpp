#include "runtime/manager/manager_open_mount_codec.h"

#include <cstdio>
#include <cstring>
#include <utility>

namespace fm = fastfs::manager;
namespace {
int passed = 0, failed = 0;
void check(const char *label, bool ok)
{
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", label);
    ok ? ++passed : ++failed;
}
fastfs_runtime_id id(uint8_t seed)
{
    fastfs_runtime_id result;
    fastfs_runtime_id_init(&result);
    result.bytes[0] = seed;
    return result;
}
fastfs_request_key key()
{
    fastfs_request_key result;
    fastfs_manager_open_key_init(&result);
    result.client_id = id(1);
    result.request_id = id(2);
    return result;
}
fm::OpenMountReply accepted(const std::string &path)
{
    fm::OpenMountReply reply;
    fastfs_manager_open_mount_reply_init(&reply.facts);
    reply.facts.status = FASTFS_STATUS_OK;
    reply.facts.mount_state = FASTFS_MOUNT_STATE_STARTING;
    reply.facts.disposition = FASTFS_MANAGER_OPEN_MOUNT_ACCEPTED_NEW;
    reply.facts.request_key = key();
    reply.facts.mount_id = id(3);
    reply.mount_point = path;
    fastfs_wire_span_init(&reply.facts.mount_point, sizeof(reply.facts), path.size());
    return reply;
}
template<typename T> T header(const std::vector<uint8_t> &payload)
{
    T result;
    std::memcpy(&result, payload.data(), sizeof(result));
    return result;
}
template<typename T> std::vector<uint8_t> replace_header(std::vector<uint8_t> payload, const T &value)
{
    std::memcpy(payload.data(), &value, sizeof(value));
    return payload;
}
bool zero_reply(const fm::OpenMountReply &reply)
{
    const fastfs_manager_open_mount_reply empty{};
    return reply.mount_point.empty() && std::memcmp(&reply.facts, &empty, sizeof(empty)) == 0;
}
} // namespace

int main()
{
    const auto expected_key = key();
    check("message 17 与 operation 15/16 和旧 MOUNT 10 不冲突",
          FASTFS_MANAGER_MESSAGE_OPEN_MOUNT == 17 &&
          FASTFS_MANAGER_MESSAGE_OPERATION_STATUS == 15 &&
          FASTFS_MANAGER_MESSAGE_OPERATION_CANCEL == 16 && FASTFS_MANAGER_MESSAGE_MOUNT == 10);
    const std::string source = u8"D:\\不存在的源\\镜像😀.dwarfs";
    std::vector<uint8_t> payload;
    check("不存在的 Unicode source 只做文本编解码", fm::encode_open_mount_request(key(), source, &payload));
    const auto original = payload;
    fm::OpenMountRequest request;
    check("exact request 保持完整字节与幂等键", fm::decode_open_mount_request(payload, &request) &&
          request.source == source && fastfs_request_key_equal(&request.key, &expected_key));
    std::vector<uint8_t> replay;
    check("同 key/source 构造得到完全相同原始 payload",
          fm::encode_open_mount_request(key(), source, &replay) && replay == original);

    const std::string rejected[] = {
        "", "relative.dwarfs", "D:relative", "\\rooted", "1:\\image", "D:\\a*", "D:\\a?",
        "D:\\a\"b", "D:\\a|b", "D:\\a<b", "D:\\a>b", "D:\\a:stream", "D:\\a\\..\\b",
        "D:\\a\\.\\b", "D:\\a\\\\b", "D:\\a.", "D:\\a ", "D:\\CON", "D:\\nul.txt",
        "D:\\com1.tar", "D:\\LPT9", "D:\\CON .txt", u8"D:\\COM¹.txt", "\\\\.\\C:\\a",
        "\\\\?\\C:\\a", "\\\\?\\GLOBALROOT\\Device\\a", "\\Device\\a", "\\\\server",
        std::string("D:\\a\0b", 7), "D:\\a\n", "D:\\a\x7f", "D:\\a\xc2\x85",
        "D:\\a\xc0\xaf", "D:\\a\x80", "D:\\a\xe0\x80\xaf", "D:\\a\xed\xa0\x80",
        "D:\\a\xf4\x90\x80\x80", "D:\\a\xf5\x80\x80\x80", "D:\\a\xe4\xb8",
        "D:\\a\xe4x\x80", std::string(32769, 'a')
    };
    for (const auto &bad : rejected) {
        payload = original;
        check("拒绝不安全 path/非法 UTF-8 且清空旧输出",
              !fm::encode_open_mount_request(key(), bad, &payload) && payload.empty());
        fastfs_manager_open_mount_request wire;
        fastfs_manager_open_mount_request_init(&wire);
        wire.request_key = key();
        fastfs_wire_span_init(&wire.source, sizeof(wire), bad.size());
        std::vector<uint8_t> injected(sizeof(wire) + bad.size());
        std::memcpy(injected.data(), &wire, sizeof(wire));
        if (!bad.empty()) std::memcpy(injected.data() + sizeof(wire), bad.data(), bad.size());
        check("绕过 builder 的原始不安全 path/UTF-8 也被 decoder 拒绝",
              !fm::decode_open_mount_request(injected, &request) && request.source.empty());
    }
    for (const auto &good : {std::string("D:/a/image"), std::string("\\\\server\\share\\image"),
                             std::string("D:\\"), std::string("D:\\COM10.txt")}) {
        check("安全绝对 source 文本允许但不宣称 source 可挂载",
              fm::encode_open_mount_request(key(), good, &payload));
    }
    const std::string limit = "D:\\" + std::string(32765, 'a');
    check("32 KiB 字节边界可编码", fm::encode_open_mount_request(key(), limit, &payload));
    auto zero_key = key();
    fastfs_runtime_id_init(&zero_key.request_id);
    check("零 payload request id 拒绝", !fm::encode_open_mount_request(zero_key, source, &payload));
    check("空输出指针拒绝", !fm::encode_open_mount_request(key(), source, nullptr) &&
          !fm::decode_open_mount_request(original, nullptr));

    for (int mutation = 0; mutation < 15; ++mutation) {
        auto bytes = original;
        auto wire = header<fastfs_manager_open_mount_request>(bytes);
        switch (mutation) {
        case 0: ++wire.struct_size; break;
        case 1: ++wire.abi_version; break;
        case 2: ++wire.request_key.struct_size; break;
        case 3: ++wire.request_key.client_id.struct_size; break;
        case 4: ++wire.request_key.request_id.abi_version; break;
        case 5: ++wire.source.struct_size; break;
        case 6: ++wire.source.abi_version; break;
        case 7: ++wire.source.offset; break;
        case 8: wire.source.offset = UINT64_MAX; break;
        case 9: wire.source.size = UINT64_MAX; break;
        case 10: wire.options = 1; break;
        case 11: wire.reserved = 1; break;
        case 12: bytes.push_back(0); break;
        case 13: bytes.pop_back(); break;
        case 14: bytes.resize(sizeof(wire) - 1); break;
        }
        if (bytes.size() >= sizeof(wire)) bytes = replace_header(std::move(bytes), wire);
        request.source = "stale";
        check("decode 拒绝扩展/尾部/越界/截断并清空输出",
              !fm::decode_open_mount_request(bytes, &request) && request.source.empty() &&
              fastfs_runtime_id_is_zero(&request.key.client_id));
    }

    auto reply = accepted(u8"D:\\隔离\\mounts-v1\\00000000000000000000000000000003");
    check("synthetic STARTING 成功 wire 可编解码（不是运行时验收）",
          fm::encode_open_mount_reply(reply, &payload));
    const auto success = payload;
    fm::OpenMountReply decoded;
    check("成功保留 key/mount/path/disposition", fm::decode_open_mount_reply(success, &decoded) &&
          decoded.mount_point == reply.mount_point && fastfs_request_key_equal(&decoded.facts.request_key, &expected_key));
    reply.facts.mount_state = FASTFS_MOUNT_STATE_READY;
    reply.facts.disposition = FASTFS_MANAGER_OPEN_MOUNT_REPLAYED;
    check("synthetic READY/replayed 成功 wire", fm::encode_open_mount_reply(reply, &payload));
    for (int mutation = 0; mutation < 13; ++mutation) {
        reply = accepted("D:\\mounts\\leaf");
        switch (mutation) {
        case 0: reply.facts.mount_state = FASTFS_MOUNT_STATE_FAILED; break;
        case 1: reply.facts.disposition = 3; break;
        case 2: fastfs_runtime_id_init(&reply.facts.mount_id); break;
        case 3: reply.facts.manager_state = FASTFS_MANAGER_STATE_DRAINING; break;
        case 4: reply.facts.mount_point.offset = 0; break;
        case 5: ++reply.facts.mount_point.size; break;
        case 6: ++reply.facts.struct_size; break;
        case 7: reply.facts.reserved = 1; break;
        case 8: reply.facts.reserved2 = 1; break;
        case 9: ++reply.facts.mount_id.struct_size; break;
        case 10: reply.mount_point = "\\\\server\\share"; break;
        case 11: reply.mount_point = "D:\\"; break;
        case 12: reply.mount_point = "D:\\bad*"; break;
        }
        if (mutation >= 10) fastfs_wire_span_init(&reply.facts.mount_point, sizeof(reply.facts), reply.mount_point.size());
        check("成功 reply 不接受无效状态/字段/默认路径", !fm::encode_open_mount_reply(reply, &payload) && payload.empty());
    }
    fastfs_manager_open_mount_reply_init(&reply.facts);
    reply.mount_point.clear();
    check("UNSUPPORTED 为规范零事实错误 wire", fm::encode_open_mount_reply(reply, &payload));
    const auto refusal = payload;
    for (int mutation = 0; mutation < 8; ++mutation) {
        auto facts = header<fastfs_manager_open_mount_reply>(refusal);
        auto bytes = refusal;
        switch (mutation) {
        case 0: facts.mount_state = FASTFS_MOUNT_STATE_STARTING; break;
        case 1: facts.disposition = FASTFS_MANAGER_OPEN_MOUNT_ACCEPTED_NEW; break;
        case 2: facts.mount_id = id(3); break;
        case 3: facts.request_key = key(); break;
        case 4: facts.mount_point.offset = sizeof(facts); break;
        case 5: facts.status = FASTFS_STATUS_PROTOCOL + 1; break;
        case 6: bytes.push_back('x'); break;
        case 7: bytes.pop_back(); break;
        }
        if (bytes.size() >= sizeof(facts)) bytes = replace_header(std::move(bytes), facts);
        decoded = accepted("stale");
        check("失败 reply 禁止夹带事实/尾部且不遗留旧成功",
              !fm::decode_open_mount_reply(bytes, &decoded) && zero_reply(decoded));
    }

    fm::OpenMountExchange exchange, retry;
    check("client adapter 使用独立传输 id 准备 request",
          fm::prepare_open_mount_exchange(key(), source, id(9), &exchange));
    check("传输重试可换 frame id，但原始幂等 payload 不变",
          fm::prepare_open_mount_exchange(key(), source, id(10), &retry) &&
          retry.payload == exchange.payload && !fastfs_runtime_id_equal(&retry.header.request_id, &exchange.header.request_id));
    auto response = exchange.header;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    response.payload_size = success.size();
    check("client 验证成功帧/完整 reply/key", fm::parse_open_mount_response(exchange, response, success, &decoded));
    response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    response.payload_size = refusal.size();
    check("可信错误帧仍为 UNSUPPORTED 不是 mount 接受",
          fm::parse_open_mount_response(exchange, response, refusal, &decoded) &&
          decoded.facts.status == FASTFS_STATUS_UNSUPPORTED && decoded.mount_point.empty());
    const auto error_frame = response;
    for (int mutation = 0; mutation < 10; ++mutation) {
        response = error_frame;
        switch (mutation) {
        case 0: response.request_id = id(11); break;
        case 1: ++response.struct_size; break;
        case 2: ++response.header_size; break;
        case 3: ++response.abi_version; break;
        case 4: ++response.payload_size; break;
        case 5: response.message_type = FASTFS_MANAGER_MESSAGE_OPERATION_STATUS; break;
        case 6: response.flags = FASTFS_IPC_FRAME_FLAG_REQUEST; break;
        case 7: response.flags |= FASTFS_IPC_FRAME_FLAG_MORE; break;
        case 8: response.flags &= ~FASTFS_IPC_FRAME_FLAG_ERROR; break;
        case 9: response.magic = 0; break;
        }
        decoded = accepted("stale");
        check("client 拒绝传输关联/头/消息/flag 异常并清零",
              !fm::parse_open_mount_response(exchange, response, refusal, &decoded) && zero_reply(decoded));
    }
    reply = accepted("D:\\mounts\\leaf");
    reply.facts.request_key.request_id = id(12);
    check("可编码的另一 key 成功不能冒充本 Invoke",
          fm::encode_open_mount_reply(reply, &payload));
    response = exchange.header;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    response.payload_size = payload.size();
    check("client 拒绝 payload key 不匹配", !fm::parse_open_mount_response(exchange, response, payload, &decoded));
    check("零 frame id 准备失败且清空原 payload",
          !fm::prepare_open_mount_exchange(key(), source, id(0), &exchange) && exchange.payload.empty());
    std::printf("SUMMARY %d PASS / %d FAIL\n", passed, failed);
    return failed ? 1 : 0;
}
