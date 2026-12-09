#pragma once

/**
 * @file fuse_wire_protocol.h
 * @brief Pure-MIT, zero-dependency Linux FUSE 7.31 binary wire-protocol ABI definitions.
 *
 * Matches Linux kernel `uapi/linux/fuse.h` (little-endian, 64-bit aligned) byte-for-byte
 * so that PlyFS can act as a userspace Linux VFS initiator ("virtual /dev/fuse kernel")
 * on Windows, macOS, and Linux, talking natively to standard Linux FUSE wire daemons
 * (C libfuse3 low-level, Go go-fuse / bazil, Rust fuser, Python raw /dev/fuse, etc.).
 *
 * Framing note:
 *   Because both `fuse_in_header.len` (offset 0, uint32_t) and `fuse_out_header.len`
 *   (offset 0, uint32_t) carry the exact total byte length of each message, standard
 *   Linux `/dev/fuse` messages are natively self-framing on stream transports (TCP,
 *   Unix domain socket, Windows Named Pipe) with zero extra wrapper overhead.
 */

#include <cstddef>
#include <cstdint>

namespace plyfs_fuse_wire {

inline constexpr uint32_t kFuseKernelVersion = 7u;
inline constexpr uint32_t kFuseKernelMinorVersion = 31u;
inline constexpr uint64_t kFuseRootId = 1ULL;

// ---------------------------------------------------------------------------
// FUSE Opcodes (Linux kernel uapi/linux/fuse.h)
// ---------------------------------------------------------------------------
inline constexpr uint32_t kFuseLookup       = 1u;
inline constexpr uint32_t kFuseForget       = 2u;  // no reply
inline constexpr uint32_t kFuseGetattr      = 3u;
inline constexpr uint32_t kFuseSetattr      = 4u;
inline constexpr uint32_t kFuseReadlink     = 5u;
inline constexpr uint32_t kFuseSymlink      = 6u;
inline constexpr uint32_t kFuseMknod        = 8u;
inline constexpr uint32_t kFuseMkdir        = 9u;
inline constexpr uint32_t kFuseUnlink       = 10u;
inline constexpr uint32_t kFuseRmdir        = 11u;
inline constexpr uint32_t kFuseRename       = 12u;
inline constexpr uint32_t kFuseLink         = 13u;
inline constexpr uint32_t kFuseOpen         = 14u;
inline constexpr uint32_t kFuseRead         = 15u;
inline constexpr uint32_t kFuseWrite        = 16u;
inline constexpr uint32_t kFuseStatfs       = 17u;
inline constexpr uint32_t kFuseRelease      = 18u;
inline constexpr uint32_t kFuseFsync        = 20u;
inline constexpr uint32_t kFuseFlush        = 25u;
inline constexpr uint32_t kFuseInit         = 26u;
inline constexpr uint32_t kFuseOpendir      = 27u;
inline constexpr uint32_t kFuseReaddir      = 28u;
inline constexpr uint32_t kFuseReleasedir   = 29u;
inline constexpr uint32_t kFuseFsyncdir     = 30u;
inline constexpr uint32_t kFuseAccess       = 34u;
inline constexpr uint32_t kFuseCreate       = 35u;
inline constexpr uint32_t kFuseInterrupt    = 36u;
inline constexpr uint32_t kFuseDestroy      = 38u;
inline constexpr uint32_t kFuseBatchForget  = 42u; // no reply
inline constexpr uint32_t kFuseReaddirplus  = 44u;
inline constexpr uint32_t kFuseRename2      = 45u;

// Unsolicited server-to-kernel notification codes (out_hdr.unique == 0, out_hdr.error == code)
inline constexpr int32_t kFuseNotifyPoll       = 1;
inline constexpr int32_t kFuseNotifyInvalInode = 2;
inline constexpr int32_t kFuseNotifyInvalEntry = 3;
inline constexpr int32_t kFuseNotifyStore      = 4;
inline constexpr int32_t kFuseNotifyRetrieve   = 5;
inline constexpr int32_t kFuseNotifyDelete     = 6;

// ---------------------------------------------------------------------------
// FUSE_INIT flags
// ---------------------------------------------------------------------------
inline constexpr uint32_t kFuseAsyncRead       = (1u << 0);
inline constexpr uint32_t kFuseBigWrites       = (1u << 5);
inline constexpr uint32_t kFuseAtomicOTrunc    = (1u << 3);
inline constexpr uint32_t kFuseAutoInvalData   = (1u << 12);
inline constexpr uint32_t kFuseDoReaddirplus   = (1u << 13);
inline constexpr uint32_t kFuseReaddirplusAuto = (1u << 14);
inline constexpr uint32_t kFuseAsyncDio        = (1u << 15);
inline constexpr uint32_t kFuseWritebackCache  = (1u << 16);
inline constexpr uint32_t kFuseNoOpenSupport   = (1u << 17);
inline constexpr uint32_t kFuseParallelDirops  = (1u << 18);
inline constexpr uint32_t kFuseMaxPages        = (1u << 22);

// ---------------------------------------------------------------------------
// FATTR_* bitmask for fuse_setattr_in.valid
// ---------------------------------------------------------------------------
inline constexpr uint32_t kFattrMode      = (1u << 0);
inline constexpr uint32_t kFattrUid       = (1u << 1);
inline constexpr uint32_t kFattrGid       = (1u << 2);
inline constexpr uint32_t kFattrSize      = (1u << 3);
inline constexpr uint32_t kFattrAtime     = (1u << 4);
inline constexpr uint32_t kFattrMtime     = (1u << 5);
inline constexpr uint32_t kFattrFh        = (1u << 6);
inline constexpr uint32_t kFattrAtimeNow  = (1u << 7);
inline constexpr uint32_t kFattrMtimeNow  = (1u << 8);
inline constexpr uint32_t kFattrLockowner = (1u << 9);
inline constexpr uint32_t kFattrCtime     = (1u << 10);

// FUSE_GETATTR_FH flag
inline constexpr uint32_t kFuseGetattrFh  = (1u << 0);

// Linux wire open flags (independent of host OS <fcntl.h>)
inline constexpr uint32_t kLinuxORdonly = 0u;
inline constexpr uint32_t kLinuxOWronly = 1u;
inline constexpr uint32_t kLinuxORdwr   = 2u;
inline constexpr uint32_t kLinuxOCreat  = 0100u;
inline constexpr uint32_t kLinuxOExcl   = 0200u;
inline constexpr uint32_t kLinuxOTrunc  = 01000u;
inline constexpr uint32_t kLinuxOAppend = 02000u;

// ---------------------------------------------------------------------------
// Wire ABI Structures (exact Linux uapi/linux/fuse.h 7.31 binary layout)
// ---------------------------------------------------------------------------

struct FuseInHeader {
    uint32_t len = 0;
    uint32_t opcode = 0;
    uint64_t unique = 0;
    uint64_t nodeid = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint32_t pid = 0;
    uint32_t padding = 0;
};
static_assert(sizeof(FuseInHeader) == 40, "FuseInHeader must be 40 bytes");

struct FuseOutHeader {
    uint32_t len = 0;
    int32_t error = 0;
    uint64_t unique = 0;
};
static_assert(sizeof(FuseOutHeader) == 16, "FuseOutHeader must be 16 bytes");

struct FuseAttr {
    uint64_t ino = 0;
    uint64_t size = 0;
    uint64_t blocks = 0;
    uint64_t atime = 0;
    uint64_t mtime = 0;
    uint64_t ctime = 0;
    uint32_t atimensec = 0;
    uint32_t mtimensec = 0;
    uint32_t ctimensec = 0;
    uint32_t mode = 0;
    uint32_t nlink = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint32_t rdev = 0;
    uint32_t blksize = 0;
    uint32_t flags = 0;
};
static_assert(sizeof(FuseAttr) == 88, "FuseAttr must be 88 bytes");

struct FuseKstatfs {
    uint64_t blocks = 0;
    uint64_t bfree = 0;
    uint64_t bavail = 0;
    uint64_t files = 0;
    uint64_t ffree = 0;
    uint32_t bsize = 0;
    uint32_t namelen = 0;
    uint32_t frsize = 0;
    uint32_t padding = 0;
    uint32_t spare[6] = {0, 0, 0, 0, 0, 0};
};
static_assert(sizeof(FuseKstatfs) == 80, "FuseKstatfs must be 80 bytes");

struct FuseEntryOut {
    uint64_t nodeid = 0;
    uint64_t generation = 0;
    uint64_t entry_valid = 0;
    uint64_t attr_valid = 0;
    uint32_t entry_valid_nsec = 0;
    uint32_t attr_valid_nsec = 0;
    FuseAttr attr{};
};
static_assert(sizeof(FuseEntryOut) == 128, "FuseEntryOut must be 128 bytes");

struct FuseForgetIn {
    uint64_t nlookup = 0;
};
static_assert(sizeof(FuseForgetIn) == 8, "FuseForgetIn must be 8 bytes");

struct FuseForgetOne {
    uint64_t nodeid = 0;
    uint64_t nlookup = 0;
};
static_assert(sizeof(FuseForgetOne) == 16, "FuseForgetOne must be 16 bytes");

struct FuseBatchForgetIn {
    uint32_t count = 0;
    uint32_t dummy = 0;
};
static_assert(sizeof(FuseBatchForgetIn) == 8, "FuseBatchForgetIn must be 8 bytes");

struct FuseGetattrIn {
    uint32_t getattr_flags = 0;
    uint32_t dummy = 0;
    uint64_t fh = 0;
};
static_assert(sizeof(FuseGetattrIn) == 16, "FuseGetattrIn must be 16 bytes");

struct FuseAttrOut {
    uint64_t attr_valid = 0;
    uint32_t attr_valid_nsec = 0;
    uint32_t dummy = 0;
    FuseAttr attr{};
};
static_assert(sizeof(FuseAttrOut) == 104, "FuseAttrOut must be 104 bytes");

struct FuseMknodIn {
    uint32_t mode = 0;
    uint32_t rdev = 0;
    uint32_t umask = 0;
    uint32_t padding = 0;
};
static_assert(sizeof(FuseMknodIn) == 16, "FuseMknodIn must be 16 bytes");

struct FuseMkdirIn {
    uint32_t mode = 0;
    uint32_t umask = 0;
};
static_assert(sizeof(FuseMkdirIn) == 8, "FuseMkdirIn must be 8 bytes");

struct FuseRenameIn {
    uint64_t newdir = 0;
};
static_assert(sizeof(FuseRenameIn) == 8, "FuseRenameIn must be 8 bytes");

struct FuseRename2In {
    uint64_t newdir = 0;
    uint32_t flags = 0;
    uint32_t padding = 0;
};
static_assert(sizeof(FuseRename2In) == 16, "FuseRename2In must be 16 bytes");

struct FuseLinkIn {
    uint64_t oldnodeid = 0;
};
static_assert(sizeof(FuseLinkIn) == 8, "FuseLinkIn must be 8 bytes");

struct FuseSetattrIn {
    uint32_t valid = 0;
    uint32_t padding = 0;
    uint64_t fh = 0;
    uint64_t size = 0;
    uint64_t lock_owner = 0;
    uint64_t atime = 0;
    uint64_t mtime = 0;
    uint64_t ctime = 0;
    uint32_t atimensec = 0;
    uint32_t mtimensec = 0;
    uint32_t ctimensec = 0;
    uint32_t mode = 0;
    uint32_t unused4 = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint32_t unused5 = 0;
};
static_assert(sizeof(FuseSetattrIn) == 88, "FuseSetattrIn must be 88 bytes");

struct FuseOpenIn {
    uint32_t flags = 0;
    uint32_t open_flags = 0;
};
static_assert(sizeof(FuseOpenIn) == 8, "FuseOpenIn must be 8 bytes");

struct FuseCreateIn {
    uint32_t flags = 0;
    uint32_t mode = 0;
    uint32_t umask = 0;
    uint32_t open_flags = 0;
};
static_assert(sizeof(FuseCreateIn) == 16, "FuseCreateIn must be 16 bytes");

struct FuseOpenOut {
    uint64_t fh = 0;
    uint32_t open_flags = 0;
    uint32_t padding = 0;
};
static_assert(sizeof(FuseOpenOut) == 16, "FuseOpenOut must be 16 bytes");

struct FuseReleaseIn {
    uint64_t fh = 0;
    uint32_t flags = 0;
    uint32_t release_flags = 0;
    uint64_t lock_owner = 0;
};
static_assert(sizeof(FuseReleaseIn) == 24, "FuseReleaseIn must be 24 bytes");

struct FuseFlushIn {
    uint64_t fh = 0;
    uint32_t unused = 0;
    uint32_t padding = 0;
    uint64_t lock_owner = 0;
};
static_assert(sizeof(FuseFlushIn) == 24, "FuseFlushIn must be 24 bytes");

struct FuseReadIn {
    uint64_t fh = 0;
    uint64_t offset = 0;
    uint32_t size = 0;
    uint32_t read_flags = 0;
    uint64_t lock_owner = 0;
    uint32_t flags = 0;
    uint32_t padding = 0;
};
static_assert(sizeof(FuseReadIn) == 40, "FuseReadIn must be 40 bytes");

struct FuseWriteIn {
    uint64_t fh = 0;
    uint64_t offset = 0;
    uint32_t size = 0;
    uint32_t write_flags = 0;
    uint64_t lock_owner = 0;
    uint32_t flags = 0;
    uint32_t padding = 0;
};
static_assert(sizeof(FuseWriteIn) == 40, "FuseWriteIn must be 40 bytes");

struct FuseWriteOut {
    uint32_t size = 0;
    uint32_t padding = 0;
};
static_assert(sizeof(FuseWriteOut) == 8, "FuseWriteOut must be 8 bytes");

struct FuseStatfsOut {
    FuseKstatfs st{};
};
static_assert(sizeof(FuseStatfsOut) == 80, "FuseStatfsOut must be 80 bytes");

struct FuseFsyncIn {
    uint64_t fh = 0;
    uint32_t fsync_flags = 0;
    uint32_t padding = 0;
};
static_assert(sizeof(FuseFsyncIn) == 16, "FuseFsyncIn must be 16 bytes");

struct FuseInitIn {
    uint32_t major = 0;
    uint32_t minor = 0;
    uint32_t max_readahead = 0;
    uint32_t flags = 0;
};
static_assert(sizeof(FuseInitIn) == 16, "FuseInitIn must be 16 bytes");

struct FuseInitOut {
    uint32_t major = 0;
    uint32_t minor = 0;
    uint32_t max_readahead = 0;
    uint32_t flags = 0;
    uint16_t max_background = 0;
    uint16_t congestion_threshold = 0;
    uint32_t max_write = 0;
    uint32_t time_gran = 0;
    uint16_t max_pages = 0;
    uint16_t map_alignment = 0;
    uint32_t flags2 = 0;
    uint32_t max_stack_depth = 0;
    uint32_t unused[6] = {0, 0, 0, 0, 0, 0};
};
static_assert(sizeof(FuseInitOut) == 64, "FuseInitOut must be 64 bytes");

struct FuseAccessIn {
    uint32_t mask = 0;
    uint32_t padding = 0;
};
static_assert(sizeof(FuseAccessIn) == 8, "FuseAccessIn must be 8 bytes");

struct FuseDirent {
    uint64_t ino = 0;
    uint64_t off = 0;
    uint32_t namelen = 0;
    uint32_t type = 0;
    // Followed by `namelen` bytes of name (no NUL), padded to 8-byte boundary.
};
static_assert(sizeof(FuseDirent) == 24, "FuseDirent must be 24 bytes");

struct FuseDirentplus {
    FuseEntryOut entry_out{};
    FuseDirent dirent{};
    // Followed by `dirent.namelen` bytes of name, padded to 8-byte boundary.
};
static_assert(sizeof(FuseDirentplus) == 152, "FuseDirentplus must be 152 bytes");

struct FuseNotifyInvalInodeOut {
    uint64_t ino = 0;
    int64_t off = 0;
    int64_t len = 0;
};
static_assert(sizeof(FuseNotifyInvalInodeOut) == 24, "FuseNotifyInvalInodeOut must be 24 bytes");

struct FuseNotifyInvalEntryOut {
    uint64_t parent = 0;
    uint32_t namelen = 0;
    uint32_t flags = 0;
    // Followed by `namelen` bytes of name + NUL.
};
static_assert(sizeof(FuseNotifyInvalEntryOut) == 16, "FuseNotifyInvalEntryOut must be 16 bytes");

struct FuseNotifyDeleteOut {
    uint64_t parent = 0;
    uint64_t child = 0;
    uint32_t namelen = 0;
    uint32_t padding = 0;
    // Followed by `namelen` bytes of name + NUL.
};
static_assert(sizeof(FuseNotifyDeleteOut) == 24, "FuseNotifyDeleteOut must be 24 bytes");

inline constexpr size_t fuse_dirent_align(size_t n) noexcept {
    return (n + 7u) & ~static_cast<size_t>(7u);
}

} // namespace plyfs_fuse_wire
