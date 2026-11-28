// 生产库关闭分支：没有 broker，绝不解析或创建机器目录。
#include "runtime/manager/manager_carrier_leaf_lease.h"
#include <cstdio>
using namespace fastfs::manager;
int main() {
    UserSessionIdentity user; if (!capture_current_user_session(&user)) return 1;
    ManagerCarrierLeafLeases leases(user, nullptr);
    fastfs_mount_id mount; fastfs_runtime_id_init(&mount); mount.bytes[0] = 1;
    fastfs_request_key key{}; key.struct_size = sizeof(key); key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&key.client_id); key.client_id.bytes[0] = 2;
    fastfs_runtime_id_init(&key.request_id); key.request_id.bytes[0] = 3;
    CarrierLeafLeaseSnapshot out; bool replayed = true; unsigned passed = 0;
    if (leases.reserve(mount, key, {L"D:\\unopened-fa07-source"}, &out, &replayed) == FASTFS_STATUS_ACCESS_DENIED && !replayed && out.binding.leaf_path.empty() && !leases.size()) ++passed;
    if (leases.revalidate(mount, key) == FASTFS_STATUS_NOT_FOUND) ++passed;
    if (leases.snapshot(mount, key, &out) == FASTFS_STATUS_NOT_FOUND && out.binding.leaf_path.empty()) ++passed;
    std::printf("RESULT %u PASS / %u FAIL; production closed paths only\n", passed, 3 - passed); return passed == 3 ? 0 : 1;
}
