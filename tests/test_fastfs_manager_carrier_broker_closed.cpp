// FA07.18 production 变体：默认关闭/无效配置在访问机器配置或固定 pipe 前拒绝。
#include "runtime/manager/manager_carrier_broker.h"
#include <cstdio>
int main() {
    fastfs::manager::ManagerCarrierBroker broker;
    fastfs_manager_id manager; fastfs_runtime_id_init(&manager); manager.bytes[0] = 1;
    fastfs_status_t status = FASTFS_STATUS_OK; unsigned passed = 0;
    if (!broker.open(manager, {}, &status) && status == FASTFS_STATUS_UNSUPPORTED && !broker.prepared()) ++passed;
    if (!broker.prepare(&status) && status == FASTFS_STATUS_BUSY && !broker.prepared()) ++passed;
    fastfs::manager::CarrierBrokerOptions options; options.enabled = true; options.timeout_ms = 0;
    if (!broker.open(manager, options, &status) && status == FASTFS_STATUS_INVALID_ARGUMENT && !broker.prepared()) ++passed;
    std::printf("RESULT %u PASS / %u FAIL; production client closed paths only\n", passed, 3 - passed);
    return passed == 3 ? 0 : 1;
}
