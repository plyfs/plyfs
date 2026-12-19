# Wave-2 Engineering Spec: Seekable Zstd Block Container & Apple FSKit Architecture

> Status:
> - **Seekable Zstd (`SeekableZstdBlockImagePort`)**: **Implemented & Integrated** in `plyfs-backends` (`src/backends/common/virtual_disk_container.{h,cpp}`, `partition_container.cpp`, `posix_image_factory.cpp`) and `plyfs` (`src/runtime/mount_plan/container_probe_stage2.cpp`).
> - **Apple `FSKit` (`plyfs-fskit`)**: **M1 + M2 + M3 COW Overlay Bridge Landed** — pure-C11 inode-addressed bridge (`src/frontends/fskit/plyfs_fskit_bridge.{h,cpp}`) + SwiftPM extension package (`macos/PlyFSKitExtension/`) verified on `macos-latest` CI; signed `.appex` host bundle activation (`mount -F -t plyfs`) requires Apple Developer ID signing on macOS 15.4+.

---

## 1. Seekable Zstd Block Container (`SeekableZstdBlockImagePort`)

### 1.1 Motivation

Users frequently distribute raw disk/filesystem images (`.ext4.zst`, `.iso.zst`, `.img.zst`, `.vhdx.zst`) compressed with `zstd` seekable format (e.g., `t2sz`, `zstd-seekable`, `pzstd` seekable tables). Unlike monolithic `.zst` streams, the [Zstandard Seekable Format](https://github.com/facebook/zstd/blob/dev/contrib/seekable_format/zstd_seekable_compression_format.md) splits data into independent Zstd frames (typically 64 KiB–4 MiB) and appends a standard Zstd skippable frame containing a seek table at EOF.

By unwrapping Seekable Zstd as a transparent `BlockImagePort` layer ahead of virtual disk containers (`VHDX`/`QCOW2`/`VHD`/`DMG`) and partition tables (`GPT`/`MBR`), `plyfs` enables **instant random-access mounting of compressed block images** without decompressing the entire archive to disk.

### 1.2 Wire Format & Validation Rules

The container probes from EOF (`O(1)`):

```text
[ Zstd Frame 0 ] [ Zstd Frame 1 ] ... [ Zstd Frame N-1 ] [ Skippable Seek Table Frame ]
                                                           |
                                                           +-> 0x184D2A5E (4B LE magic)
                                                           +-> Frame_Size (4B LE payload_sz)
                                                           +-> Entries[N] (8B or 12B LE each):
                                                           |     Compressed_Size   (4B LE)
                                                           |     Decompressed_Size (4B LE)
                                                           |     [Checksum]        (4B LE, if desc & 0x80)
                                                           +-> Footer (9B):
                                                                 Number_Of_Frames  (4B LE)
                                                                 Seek_Table_Desc   (1B; bit 7 = checksum flag; bits 0..6 MUST be 0)
                                                                 Seekable_Magic    (4B LE = 0x8F92EAB1)
```

Hardening guards enforced in `SeekableZstdBlockImagePort`:
- Rejects `num_frames == 0` or `num_frames > 1,000,000`, `entries_bytes > 32 MiB`, and any non-zero reserved bits (`desc & 0x7F != 0`).
- Rejects zero-length compressed frames (`c_sz == 0`), oversized frames (`d_sz > 64 MiB`), or cumulative compressed offsets exceeding `table_start`.
- Skips metadata/skippable frames with `d_sz == 0` while advancing `comp_off`.
- Enforces read-only semantics (`is_readonly() == true`, `pwrite()` returns `false`).

### 1.3 Read Path & Concurrency Model

- **Lookup**: `std::upper_bound` over sorted `frames_` (`O(log N)`).
- **Cache**: 64 MiB byte-bounded LRU (`frame_lru_` + `frame_map_`) storing `std::shared_ptr<const std::vector<uint8_t>>`.
- **Lock decoupling**: `cache_mu_` is only held for map lookup / LRU splice and insertion; compressed `inner_->pread(...)` and `ZSTD_decompress(...)` execute completely lock-free, enabling parallel random reads across FUSE3 / WinFsp / Dokany worker threads.
- **Diagnostics**: Reports cache hits, misses, and decompression nanoseconds to `global_io_diagnostics()`.
- **Container chaining**: Unwrapped in `open_block_container()` (`plyfs-backends`), `open_posix_image()` (`plyfs-backends`), and `unwrap_stage2_block_containers()` (`plyfs`), so chains such as `disk.vhdx.zst#part=1` or `rootfs.ext4.zst` work automatically.

---

## 2. Apple `FSKit` Kext-Less macOS Architecture (`plyfs-fskit`)

### 2.1 Motivation

On macOS 15.4+ (Sequoia and later), Apple ships **FSKit**, a first-party user-space filesystem framework that eliminates kernel extensions (`macFUSE` kext / Reduced Security mode in Recovery OS). Today, `plyfs` mounts on macOS via `plyfs-fuse-overlay` (`FUSE-T` SMB/NFS loopback or `macFUSE`). Adding an FSKit App Extension gives Apple Silicon users native Finder/POSIX mounts with zero kext installation and no SIP downgrade.

### 2.2 High-Level Architecture

```text
  macOS Kernel VFS  <-- XPC / FSKit Mach IPC -->  PlyFSKitExtension.appex (Swift)
                                                         |
                                                         | C FFI (dlopen / linked)
                                                         v
                                               libplyfs_fskit_bridge.dylib (C++20 -> C11)
                                                         |
                                                         +-> plyfs::open_posix_image()  (plyfs-backends)
                                                         +-> plyfs::CachedPosixFsOps    (256 KiB chunk LRU)
                                                         +-> plyfs::PosixOverlayFs      (upper COW + lower RO)
```

### 2.3 Bundle & Entitlement Layout

FSKit modules must be packaged as an **App Extension (`com.apple.fskit.fsmodule`)** embedded inside a host `.app` bundle (`PlyFS.app/Contents/Extensions/PlyFSKitExtension.appex`):

- `Info.plist` (`EXAppExtensionAttributes`):
  - `EXExtensionPointIdentifier`: `com.apple.fskit.fsmodule`
  - `FSSupportedPersonalities`: declares `plyfs` short name and probe order
  - `FSSupportsBlockResources`: `true` (for block-backed images via `FSBlockDeviceResource`)
  - `FSSupportsPathURLs`: `true` (for file-backed image paths & upper COW dirs when using `FSPathURLResource` on macOS 26+ / `FSGenericURLResource`)
- Code signing:
  - Requires Apple Developer ID / App Sandbox entitlements (`com.apple.security.app-sandbox`) plus FSKit extension entitlement.
  - Because `FSKit` extensions run sandboxed inside a dedicated system container, host CLI (`plyfs mount`) activates/mounts volumes via `mount -F -t plyfs ...` or `FSClient.shared` (`DiskArbitration` / `fskitd`).

### 2.4 C11 Bridge Contract (Extending `plyfs_c.h`)

The existing pure-C ABI in `src/vfsbridge/plyfs_c.h` (`PLYFS_ABI_VERSION_CURRENT`, `plyfs_error_t`, `plyfs_extension_header_t`) already enforces platform-neutral error codes and struct versioning. For FSKit (and future Swift/Rust consumers), expose a thin `PosixFsOps` handle layer (`plyfs_posix_c.h`) backed by `plyfs-backends` + `CachedPosixFsOps`:

| FSKit `FSVolume` / `FSVolume.Operations` Callback | Bridge C Call | Notes |
| --- | --- | --- |
| `FSUnaryFileSystem.probeResource(resource:)` | `plyfs_posix_probe(path_utf8, &info)` | Uses `open_posix_image` magic probing (SquashFS/EROFS/DwarFS/WIM/ISO/ext4/SeekableZstd) |
| `loadResource` / `unloadResource` | `plyfs_posix_open(...)` / `plyfs_posix_close(ctx)` | Wraps `PosixFsOps` in `CachedPosixFsOps` (256 KiB chunks, 64 MiB LRU) |
| `lookupItem(named:inDirectory:)` | `plyfs_posix_stat(ctx, path, &st)` | Maps `ino`, `mode`, `size`, `mtime` to `FSItem.Attributes`; assigns stable `FSItem.Identifier` |
| `enumerateDirectory(_:startingAt:verifier:attributes:packer:)` | `plyfs_posix_readdir(ctx, path, cb, ud)` | Streams entries into `FSDirectoryEntryPacker`; supports cookie-based pagination |
| `read(from:at:length:into:)` | `plyfs_posix_pread(ctx, fh, buf, len, off, &nread)` | Zero-copy into `FSMutableFileDataBuffer`; lock-free under `CachedPosixFsOps` + lock-decoupled backends |
| `readSymbolicLink(_:)` | `plyfs_posix_readlink(ctx, path, buf, cap)` | Maps `S_IFLNK` targets |
| `createItem` / `write` / `removeItem` / `renameItem` | `plyfs_posix_create/pwrite/unlink/rename` | Enabled when an upper COW directory (`PosixOverlayFs`) is attached; returns `EROFS` on RO mounts |

### 2.5 Mapping FSKit `FSItem.Identifier` to `plyfs` Paths

Because `plyfs::PosixFsOps` is path-addressed while FSKit operates on `FSItem.Identifier` (`UInt64` inode numbers), the Swift/C bridge maintains a lightweight `InodeTable`:
- Root directory is pinned to `FSItem.Identifier.rootDirectory` (`id = 2`).
- Every `lookupItem` / `enumerateDirectory` assigns or reuses a canonical normalized UTF-8 path <-> `uint64_t` ID pair (using backend `st.ino` when guaranteed unique, or a monotonic table keyed by canonical path with refcounting paired to `reclaimItem(_:)`).
- `reclaimItem(_:)` releases open file handles and evicts cold path entries, bounding extension memory inside `fskitd`'s jetsam limit.

### 2.6 Phased Implementation Plan

1. **M1 — `plyfs_posix_c` C ABI & `libplyfs_posix.dylib` (Cross-platform CMake target)**:
   - Wrap `open_posix_image` + `CachedPosixFsOps` + `PosixOverlayFs` behind a pure C11 header (`src/vfsbridge/plyfs_posix_c.h`) with full unit tests on Linux/macOS/Windows.
2. **M2 — Read-Only `PlyFSKitExtension` (Swift Package / XcodeGen on macOS 15.4+ CI)**:
   - Implement `FSUnaryFileSystem` + `FSVolume.Operations` + `FSVolume.ReadWriteOperations` (returning `EROFS` initially) over `libplyfs_posix.dylib`.
   - Verify `mount -F -t plyfs` against SquashFS, EROFS, ISO, and `.ext4.zst` Seekable Zstd images on `macos-15` GitHub Actions runners.
3. **M3 — Writable COW Overlay & `plyfs mount --frontend fskit`**:
   - Pass upper directory URL via mount options (`-o upper=...`), enabling full `FSVolume.ReadWriteOperations` + `cowgit` integration on macOS without `FUSE-T` or `macFUSE`.
