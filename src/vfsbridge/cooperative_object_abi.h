/**
 * @file cooperative_object_abi.h
 *
 * P38.10.a 的 C 兼容、固定宽度对象视图 ABI。
 *
 * 该头文件不依赖 Windows、Inject、C++ STL 或任何宿主地址。portable
 * descriptor 只描述 profile/generation/object/lease；Windows section
 * handle transfer 位于 frontends/inject/cooperative_windows_transfer.h。
 */

#pragma once

#include <stdint.h>

#define P38_COOP_ABI_VERSION_V1 UINT16_C(1)
#define P38_COOP_DIGEST_SIZE UINT32_C(32)

typedef uint64_t P38CooperativeCapabilities;

/* capability 只代表显式协作能力；默认值必须为 0。 */
#define P38_COOP_CAP_READONLY_OBJECT_SECTION (UINT64_C(1) << 0)
#define P38_COOP_KNOWN_CAPABILITIES P38_COOP_CAP_READONLY_OBJECT_SECTION

#define P38_COOP_FLAGS_NONE UINT16_C(0)

typedef uint32_t P38CooperativeStatus;
#define P38_COOP_STATUS_OK UINT32_C(0)
#define P38_COOP_STATUS_UNSUPPORTED UINT32_C(1)
#define P38_COOP_STATUS_PROFILE_MISMATCH UINT32_C(2)
#define P38_COOP_STATUS_STALE_GENERATION UINT32_C(3)
#define P38_COOP_STATUS_NOT_IMMUTABLE UINT32_C(4)
#define P38_COOP_STATUS_NOT_FOUND UINT32_C(5)
#define P38_COOP_STATUS_BUDGET_EXCEEDED UINT32_C(6)
#define P38_COOP_STATUS_BROKER_UNAVAILABLE UINT32_C(7)
#define P38_COOP_STATUS_INVALID_DESCRIPTOR UINT32_C(8)
#define P38_COOP_STATUS_ALREADY_RELEASED UINT32_C(9)
#define P38_COOP_STATUS_CANCELED UINT32_C(10)

typedef uint16_t P38CooperativeTargetArchitecture;
#define P38_COOP_ARCH_UNKNOWN UINT16_C(0)
#define P38_COOP_ARCH_X86 UINT16_C(1)
#define P38_COOP_ARCH_X64 UINT16_C(2)

/* 与 vfsbridge ObjectDigest 的稳定域/算法值保持一致，不创建第二种摘要。 */
#define P38_COOP_DIGEST_ALGORITHM_SHA256 UINT16_C(1)
#define P38_COOP_DIGEST_DOMAIN_INJECT_FILE_V1 UINT16_C(1)

#pragma pack(push, 1)

typedef struct P38CooperativeProfileIdentityV1 {
    uint32_t struct_size;
    uint16_t version;
    uint16_t flags;
    uint16_t target_architecture;
    uint16_t reserved0;
    uint64_t profile_id;
    uint8_t executable_digest[P38_COOP_DIGEST_SIZE];
    uint64_t supported_capabilities;
    uint64_t required_capabilities;
    uint32_t reserved1;
} P38CooperativeProfileIdentityV1;

typedef struct P38CooperativeNegotiationResultV1 {
    uint32_t struct_size;
    uint16_t version;
    uint16_t reserved0;
    uint32_t status;
    uint32_t reserved1;
    uint64_t accepted_capabilities;
    uint64_t rejected_required_capabilities;
    uint64_t profile_id;
    uint8_t executable_digest[P38_COOP_DIGEST_SIZE];
} P38CooperativeNegotiationResultV1;

typedef struct P38ObjectRequestV1 {
    uint32_t struct_size;
    uint16_t version;
    uint16_t flags;
    uint64_t generation;
    uint64_t profile_id;
    uint8_t content_id[P38_COOP_DIGEST_SIZE];
    uint32_t reserved0;
} P38ObjectRequestV1;

typedef struct P38ObjectDescriptorV1 {
    uint32_t struct_size;
    uint16_t version;
    uint16_t flags;
    uint64_t generation;
    uint64_t profile_id;
    uint64_t logical_size;
    uint64_t lease_id;
    uint16_t digest_version;
    uint16_t digest_algorithm;
    uint16_t digest_domain;
    uint16_t reserved0;
    uint8_t digest[P38_COOP_DIGEST_SIZE];
} P38ObjectDescriptorV1;

#pragma pack(pop)

#ifdef __cplusplus
static_assert(sizeof(P38CooperativeProfileIdentityV1) == 72,
              "P38 cooperative profile identity wire layout changed");
static_assert(sizeof(P38CooperativeNegotiationResultV1) == 72,
              "P38 cooperative negotiation result wire layout changed");
static_assert(sizeof(P38ObjectRequestV1) == 60,
              "P38 cooperative object request wire layout changed");
static_assert(sizeof(P38ObjectDescriptorV1) == 80,
              "P38 cooperative object descriptor wire layout changed");
#endif
