# PlyFS Drop-in `<fuse3/fuse.h>` + `fuse_main()` Examples

Three zero-`#ifdef _WIN32`, pure ISO C99 High-level FUSE3 filesystems that compile and run identically on **Windows** (`WinFsp 2.2` / `Dokany 2` / driverless `ProjFS`) and **Linux** (unprivileged `FUSE3`) by adding `-I<plyfs>/include/plyfs_fuse3` and linking `plyfs-sdk`:

| Demo | Source | Capabilities |
| :--- | :--- | :--- |
| **`hello_fuse3`** | `hello_fuse3.c` | Classic libfuse3 `hello.c` port (`getattr`, `readdir`, `open`, `read`, `statfs`) |
| **`memfs_fuse3`** | `memfs_fuse3.c` | Full read-write in-memory POSIX FS (`create`, `write`, `truncate`, `mkdir`, `rmdir`, `unlink`, `rename`, `chmod`, `utimens`, `fuse_get_context`) |
| **`tarfs_fuse3`** | `tarfs_fuse3_main.c` | Mounts any POSIX.1-1988 ustar `.tar` archive (`tarfs_fuse3 archive.tar <mnt>`) |

## Supported Portability Scope

- **Supported**: Standard POSIX/C99 High-level `struct fuse_operations` + `fuse_main()` (covers the vast majority of portable FUSE3 filesystems), with:
  1. 64-bit `struct stat` / `off_t` / `struct statvfs` / `struct timespec` isolation;
  2. Win32 delete-on-close deferred unlink for open files (`-o no_defer_unlink` to disable);
  3. Cross-platform filename & case policies (`-o win_names`, `-o ignore_case`);
  4. Safe single-thread callback serialization lock (`-s` / `-o serialize`, opt-out via `-o multithreaded`).
- **Out of scope**: Linux-only Low-level inode API (`fuse_lowlevel.h`) and raw Linux `fork()` / `epoll()` / `ioctl()`.

## Quick Run

```bash
# Windows (WinFsp / Dokan / ProjFS)
hello_fuse3.exe C:\Temp\mnt_hello -o frontend=winfsp
memfs_fuse3.exe C:\Temp\mnt_memfs -o frontend=winfsp
tarfs_fuse3.exe sample.tar C:\Temp\mnt_tar -o frontend=projfs

# Linux (unprivileged FUSE3)
mkdir -p /tmp/mnt_memfs
./memfs_fuse3 /tmp/mnt_memfs
```
