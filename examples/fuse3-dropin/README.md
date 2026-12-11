# PlyFS Drop-in Linux FUSE2/FUSE3 & Userspace `/dev/fuse` 7.31 Examples

Seven zero-`#ifdef _WIN32`, pure ISO C99 Linux FUSE filesystems (High-level FUSE3, High-level FUSE2, Low-level FUSE3, and POSIX host-directory passthrough) that compile and run unmodified across **Windows** (`WinFsp 2.2` / `Dokany 2` / driverless `ProjFS`), **Linux** (unprivileged `FUSE3`), and **macOS** (kext-less loopback `NFSv3`) via `plyfs-sdk`:

| Demo | Source | API Tier | Capabilities |
| :--- | :--- | :--- | :--- |
| **`hello_fuse3`** | `hello_fuse3.c` | High-level FUSE3 (`<fuse3/fuse.h>`) | Classic libfuse3 `hello.c` (`getattr`, `readdir`, `open`, `read`, `statfs`) |
| **`hello_fuse2`** | `hello_fuse2.c` | High-level FUSE2 (`FUSE_USE_VERSION 26`, `<fuse.h>`) | 2-arg `getattr`, 4-arg `filler`, 1-arg `init`, plus `read_buf` (`fuse_bufvec`) auto-bridging |
| **`memfs_fuse3`** | `memfs_fuse3.c` | High-level FUSE3 (`<fuse3/fuse.h>`) | Full read-write in-memory POSIX FS (`create`, `write`, `truncate`, `mkdir`, `rmdir`, `unlink`, `rename`, `chmod`, `utimens`, `fuse_get_context`) |
| **`passthrough_fuse3`** | `passthrough_fuse3.c` | High-level FUSE3 + POSIX shim | Host-directory passthrough (`fuse_opt_parse`, `lstat`/`fstat`/`statvfs`, `opendir`/`readdir`, `open`, `pread`/`pwrite`, `fsync`, `ftruncate`, `mkdir`/`unlink`/`rmdir`/`rename`) |
| **`tarfs_fuse3`** | `tarfs_fuse3_main.c` | High-level FUSE3 (`fuse_compat.h`) | Mounts any POSIX.1-1988 ustar `.tar` archive (`tarfs_fuse3 archive.tar <mnt>`) |
| **`hello_ll_fuse3`** | `hello_ll_fuse3.c` | Low-level FUSE3 (`<fuse3/fuse_lowlevel.h>`) | Canonical upstream `hello_ll.c` lifecycle over PlyFS L2 userspace `/dev/fuse` 7.31 wire bridge |
| **`memfs_ll_fuse3`** | `memfs_ll_fuse3.c` | Low-level FUSE3 (`<fuse3/fuse_lowlevel.h>`) | Full RW inode-based low-level FS (`lookup`, `forget`, `getattr`, `setattr`, `create`, `mkdir`, `read`, `write`, `unlink`, `rmdir`, `rename`, `readdirplus`) |

## Out-of-Tree Build (Zero Source Changes)

### Option A: CMake (`find_package(plyfs-sdk)`)

```bash
cmake -S examples/fuse3-dropin -B build-dropin -DCMAKE_PREFIX_PATH=<plyfs-install-prefix>
cmake --build build-dropin --parallel
ctest --test-dir build-dropin --output-on-failure
```

In your own `CMakeLists.txt`:

```cmake
find_package(plyfs-sdk REQUIRED CONFIG)
add_executable(my_fuse_fs main.c)
target_link_libraries(my_fuse_fs PRIVATE plyfs::fuse3)
```

The shared SDK packages also install these standalone CMake examples in
`share/plyfs/examples/fuse3-dropin`. The Linux static CLI does not include the SDK.

### Option B: `pkg-config` (`fuse3.pc` / `fuse.pc` for Make, Meson, Autotools)

For the Linux .deb/.rpm use `PKG_CONFIG_PATH=/usr/lib/plyfs-pkgconfig` in the
commands below; the system libfuse metadata is left untouched.

```bash
# FUSE3 project (#include <fuse3/fuse.h> or <fuse3/fuse_lowlevel.h>)
PKG_CONFIG_PATH="<prefix>/lib/pkgconfig" \
  gcc -std=c99 my_fs.c $(PKG_CONFIG_PATH="<prefix>/lib/pkgconfig" pkg-config --cflags --libs fuse3) -o my_fs

# FUSE2 project (#define FUSE_USE_VERSION 26 / #include <fuse.h>)
PKG_CONFIG_PATH="<prefix>/lib/pkgconfig" \
  gcc -std=c99 legacy_fs.c $(PKG_CONFIG_PATH="<prefix>/lib/pkgconfig" pkg-config --cflags --libs fuse) -o legacy_fs
```

## Supported Virtual Linux FUSE Scope & Explicit Non-Goals

- **Supported (Virtual Linux `/dev/fuse` + libfuse2/libfuse3 Drop-in)**:
  1. **High-level FUSE3 (`FUSE_USE_VERSION >= 30`) & FUSE2 (`FUSE_USE_VERSION < 30`)** via `<fuse3/fuse.h>` / `<fuse.h>` + `<fuse3/fuse_common.h>` + `<fuse3/fuse_opt.h>`, including automatic `read_buf`/`write_buf` (`fuse_bufvec` / `fuse_buf_copy` for mem & FD) and `mknod` create-fallback.
  2. **Low-level FUSE3 (`<fuse3/fuse_lowlevel.h>`)** over the pure-MIT **L2 Userspace Linux `/dev/fuse` 7.31 wire-protocol engine** (`fusewire://`), including multi-threaded request dispatch (`fuse_session_loop_mt`), `fuse_reply_iov` / `fuse_reply_data`, `fsyncdir`, and unsolicited server-to-kernel cache invalidation (`fuse_lowlevel_notify_inval_inode`, `fuse_lowlevel_notify_inval_entry`, `fuse_lowlevel_notify_delete`).
  3. **Filesystem-focused Windows POSIX compat shim (`plyfs_posix_win32.h`, MSYS2 MinGW64 / Clang-MinGW)**: 64-bit `struct stat`/`off_t`/`statvfs`/`timespec`, `stat`/`lstat`/`fstat`/`fstatat`, `opendir`/`readdir` (`d_type`), `open` (with `FILE_SHARE_DELETE`), `pread`/`pwrite`/`ftruncate`/`fsync`/`flock`, and `*at()` path helpers.
  4. **Cross-platform runtime policies**: Win32 deferred unlink (`-o no_defer_unlink`), filename/case normalization (`-o win_names`, `-o ignore_case`), callback serialization (`-s` / `-o serialize`, opt-out via `-o multithreaded`), and `plyfs.mount("fusewire://host:port?token=...")` for external Go/Rust/Python `/dev/fuse` wire daemons.
- **Explicit Non-Goals (Not a general-purpose "reverse Wine" / Cygwin)**:
  - No general Linux syscall/kernel emulation (`fork()`, `exec()`, `epoll()`, `inotify()`, `signalfd()`, `ioctl()`, `/proc`, `/sys`, FIFO/char/block device nodes, or Linux UID/GID POSIX ACLs).
  - No full libc header replacement (`<unistd.h>`, `<pthread.h>`, `<sys/socket.h>`) and no MSVC CRT POSIX emulation (MSVC consumers should embed via native `<vfsbridge/plyfs_vfs_c.h>` or `plyfs::PosixFsOps`).
  - High-level `setxattr`/`getxattr`/`listxattr`/`removexattr`/`flock`/`fallocate`/`copy_file_range`/`lseek` slots are declared in `struct fuse_operations` for source compatibility but not dispatched by core `PosixFsOps`.

## Quick Run

```bash
# Windows (WinFsp / Dokan / ProjFS)
hello_fuse3.exe C:\Temp\mnt_hello -o frontend=winfsp
hello_fuse2.exe C:\Temp\mnt_hello2 -o frontend=projfs
memfs_fuse3.exe C:\Temp\mnt_memfs -o frontend=winfsp
passthrough_fuse3.exe --root=C:\Temp\src -f C:\Temp\mnt_pt -o frontend=winfsp
hello_ll_fuse3.exe C:\Temp\mnt_ll -o frontend=winfsp
memfs_ll_fuse3.exe C:\Temp\mnt_ll_rw -o frontend=winfsp
tarfs_fuse3.exe sample.tar C:\Temp\mnt_tar -o frontend=projfs

# Linux (unprivileged FUSE3) / macOS (kext-less loopback NFSv3)
./memfs_fuse3 /tmp/mnt_memfs
./memfs_ll_fuse3 /tmp/mnt_ll_rw
```
