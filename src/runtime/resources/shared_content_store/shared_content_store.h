/**
 * @file shared_content_store.h
 *
 * FA10A per-user SharedContentStore 的独立 Store client core。
 *
 * 本文件只提供用户态对象写入、验证和规范编码，不连接 Service/Manager，
 * 不修改 Archive/Dwarfs/Inject 热路径，也不把现有 CacheStore 改成共享写入。
 */
#pragma once

#include "contracts/fastfs_runtime_contract.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace fastfs::shared_content_store {

constexpr uint32_t kSchemaVersion = 1;

enum class ObjectDomain : uint32_t {
    RawFile = 1,
    DecodedFile = 2,
    DecodedBlock = 3,
    Snapshot = 4,
    Index = 5,
};

const char *object_domain_name(ObjectDomain domain);
bool is_valid_object_domain(ObjectDomain domain);

struct ObjectDigest {
    uint32_t algorithm = FASTFS_DIGEST_SHA256;
    std::array<uint8_t, 32> bytes{};

    bool valid() const;
    std::string hex() const;
};

bool operator==(const ObjectDigest &left, const ObjectDigest &right);
bool operator!=(const ObjectDigest &left, const ObjectDigest &right);

/**
 * BuildKey 只描述一次派生构建请求，不能作为对象内容身份或 final 文件名。
 * 所有字符串都是 UTF-8、带长度编码且不得含 NUL；byte vector 是原始字节。
 */
struct BuildKey {
    uint32_t schema_version = kSchemaVersion;
    fastfs_runtime_id cache_domain_id{};
    ObjectDomain object_domain = ObjectDomain::RawFile;
    std::string producer;
    uint32_t reader_compat_version = 0;
    std::vector<uint8_t> source_identity;
    std::string logical_selector;
    std::array<uint8_t, 32> options_digest{};
    uint64_t logical_size = 0;

    bool valid(std::string *error = nullptr) const;
};

/**
 * index 中保存的最小对象描述。source_generation_hint 只用于诊断/失效，
 * 不能替代 object_digest；final 对象只保存原始字节，元数据单独保存。
 */
struct ObjectDescriptor {
    uint32_t schema_version = kSchemaVersion;
    fastfs_runtime_id cache_domain_id{};
    ObjectDomain object_domain = ObjectDomain::RawFile;
    ObjectDigest object_digest{};
    uint64_t logical_size = 0;
    uint64_t stored_size = 0;
    std::string producer;
    uint32_t reader_compat_version = 0;
    std::vector<uint8_t> source_generation_hint;

    bool valid(std::string *error = nullptr) const;
};

bool operator==(const ObjectDescriptor &left, const ObjectDescriptor &right);
bool operator!=(const ObjectDescriptor &left, const ObjectDescriptor &right);

/** 规范编码严格包含类型域，防止不同语义对象发生前缀/类型碰撞。 */
bool encode_object_digest(const ObjectDigest &value,
                          std::vector<uint8_t> *output,
                          std::string *error = nullptr);
bool encode_build_key(const BuildKey &value,
                      std::vector<uint8_t> *output,
                      std::string *error = nullptr);
bool decode_build_key(const void *data,
                      size_t size,
                      BuildKey *output,
                      std::string *error = nullptr);
bool encode_object_descriptor(const ObjectDescriptor &value,
                              std::vector<uint8_t> *output,
                              std::string *error = nullptr);
bool decode_object_descriptor(const void *data,
                              size_t size,
                              ObjectDescriptor *output,
                              std::string *error = nullptr);

/**
 * ObjectDigest = SHA-256(类型域 || object_domain || 实际发布字节)。
 * 类型域和 object_domain 是哈希输入的一部分，不能由路径或 source mtime 代替。
 */
bool compute_object_digest(ObjectDomain domain,
                           const void *data,
                           size_t size,
                           ObjectDigest *output,
                           std::string *error = nullptr);

class Publisher;
class VerifiedObjectView;

/**
 * 用户态 maintenance client 的有界请求。
 *
 * object_candidates 必须由上层 Service 选出精确 descriptor；Store 不扫描 objects/ 来猜测
 * 可删除对象。retained_objects 是当前 Worker/Process/generation/profile pin 等根的投影，
 * 同一对象身份命中该列表时永不删除。该请求只允许操作当前 Store 的 cache domain。
 */
struct MaintenanceRequest {
    uint64_t now_unix_ms = 0;
    uint64_t staging_timeout_ms = 0;
    size_t max_staging_entries = 64;
    size_t max_object_candidates = 64;
    size_t max_retained_roots = 256;
    std::vector<ObjectDescriptor> object_candidates;
    std::vector<ObjectDescriptor> retained_objects;
};

enum class MaintenanceObjectDisposition : uint32_t {
    Removed = 1,
    Deferred = 2,
};

struct MaintenanceObjectResult {
    ObjectDescriptor descriptor;
    MaintenanceObjectDisposition disposition =
        MaintenanceObjectDisposition::Deferred;
};

struct MaintenanceReport {
    uint64_t staging_scanned = 0;
    uint64_t staging_removed = 0;
    uint64_t staging_deferred = 0;
    uint64_t object_candidates = 0;
    uint64_t objects_removed = 0;
    uint64_t object_deferred = 0;
    uint64_t index_orphans_removed = 0;
    /* 每个 object_candidates 恰好对应一条结果，供 Service report 精确回报。 */
    std::vector<MaintenanceObjectResult> object_results;
};

class Store final {
public:
    ~Store();

    Store(const Store &) = delete;
    Store &operator=(const Store &) = delete;

    /**
     * 在 root 下创建/校验当前用户的独立 cache domain。cache_domain_id 必须是
     * 非零的 opaque ID；Store 不从路径、PID 或时间戳伪造该 ID。
     */
    static std::unique_ptr<Store> open(
        const std::wstring &root,
        const fastfs_runtime_id &cache_domain_id,
        fastfs_status_t *status = nullptr,
        std::string *error = nullptr);

    /** 创建随机 staging 目录、owner marker 和独占 payload 文件。 */
    fastfs_status_t begin_publish(const BuildKey &key,
                                  std::unique_ptr<Publisher> *output,
                                  std::string *error = nullptr) const;

    /**
     * 根据 descriptor 重新计算 final/index 路径，校验非 reparse、大小、摘要、
     * descriptor 和只读属性；成功后才向调用方返回可信 final 路径。
     */
    fastfs_status_t verify_object(const ObjectDescriptor &descriptor,
                                  std::wstring *object_path = nullptr,
                                  std::string *error = nullptr) const;

    /**
     * 同一已验证只读文件句柄上的 file-backed 映射；仅供可信单域根的隔离原型。
     * 本地盘符根在 map_verified_object 时锚定，final/index 从该句柄逐级相对打开；
     * 已有可写 mapping、UNC、权限 grant/pin 及写删路径尚未通过安全准入，
     * 不能将本接口当作整体对象不可变或跨用户权限证明。
     * 调用方必须另行完成 Service 授权和 pin；cache_domain_id 不是权限凭据，
     * 禁止直接用于跨用户读取或生产 Worker 挂载路径。
     */
    fastfs_status_t map_verified_object(
        const ObjectDescriptor &descriptor,
        std::unique_ptr<VerifiedObjectView> *output,
        std::string *error = nullptr) const;

    /**
     * 有界 maintenance：只处理过期且 owner 已失效的 staging，以及调用方明确给出的
     * object_candidates；遇到活动 owner、保留根、reparse、身份/摘要/锁或删除不确定时保守
     * deferred，不递归扫描或删除 Store 外路径。
     */
    fastfs_status_t maintenance_gc(const MaintenanceRequest &request,
                                    MaintenanceReport *report,
                                    std::string *error = nullptr) const;

    const std::wstring &root() const { return root_; }
    const std::wstring &domain_root() const { return domain_root_; }
    const fastfs_runtime_id &cache_domain_id() const { return cache_domain_id_; }

private:
    struct Private;

    Store(std::wstring root,
          fastfs_runtime_id cache_domain_id,
          std::wstring domain_root);

    std::wstring object_path(ObjectDomain domain,
                             const ObjectDigest &digest) const;
    std::wstring index_path(ObjectDomain domain,
                            const ObjectDigest &digest) const;

    std::wstring root_;
    fastfs_runtime_id cache_domain_id_{};
    std::wstring domain_root_;
    friend class Publisher;
};

class Publisher final {
public:
    ~Publisher();

    Publisher(const Publisher &) = delete;
    Publisher &operator=(const Publisher &) = delete;
    Publisher(Publisher &&other) noexcept;
    Publisher &operator=(Publisher &&other) noexcept;

    /** 以流式方式追加 payload；允许 size=0 且 data=nullptr。 */
    fastfs_status_t write(const void *data,
                          size_t size,
                          std::string *error = nullptr);

    /** flush/reopen/hash/原子发布 index 和 final；一次成功或失败后不可重用。 */
    fastfs_status_t finish(ObjectDescriptor *output,
                            std::string *error = nullptr);

private:
    struct Impl;

    explicit Publisher(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;

    friend class Store;
};

/** 每进程独立虚拟地址，同一 Store final 提供只读 file-backed 字节。 */
class VerifiedObjectView final {
public:
    struct FileIdentity {
        uint32_t volume_serial = 0;
        uint64_t file_index = 0;
    };

    ~VerifiedObjectView();
    VerifiedObjectView(const VerifiedObjectView &) = delete;
    VerifiedObjectView &operator=(const VerifiedObjectView &) = delete;

    const uint8_t *data() const;
    size_t size() const;
    FileIdentity file_identity() const;
    /**
     * 返回同一已验证 final 的只读 Windows file-mapping HANDLE 副本；
     * 由调用方 CloseHandle。只能交给受信任、按 FILE_MAP_READ 打开的 reader；
     * 本接口不授予跨用户访问，也不替代 Service pin/视图 ACL。
     */
    void *duplicate_readonly_file_mapping() const;
    /**
     * 基于此 view 锚定的同一 verified final 创建全新命名只读 section，
     * 显式授予 FastFS Service SID 的 section 查询/读取安全描述符权和本次
     * Worker Logon SID 的只读映射权；不授予 Service SID 修改 DACL 的权限。
     * name 必须是单次随机名称；碰撞即拒绝。同一 Logon SID 下的其他进程仍可按名读取，
     * 此原语不提供进程级隔离，也不适用于继承 Service token 的持久 Worker。
     * SID 参数是通过认证上下文捕获的 SID 原始字节。成功句柄由调用者 CloseHandle；
     * 此低层接口不执行 Service pin，也不代表生产 handoff 已接线。
     */
    void *create_named_readonly_file_mapping(
        const std::wstring &name,
        const std::vector<uint8_t> &service_sid,
        const std::vector<uint8_t> &worker_logon_sid,
        std::string *error = nullptr) const;

private:
    struct Impl;
    explicit VerifiedObjectView(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
    friend class Store;
};

#if defined(FASTFS_TEST_STORE_PATH_HOOK)
// 仅供独立测试目标编译的注入点；生产库不定义此宏，也不暴露此符号。
using TestBeforeRelativeOpen = bool (*)(const wchar_t *component,
                                         bool directory, void *context);
void set_test_before_relative_open(TestBeforeRelativeOpen callback,
                                   void *context);
#endif

} // namespace fastfs::shared_content_store
