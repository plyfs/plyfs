# Pure-C Linux FUSE3 Port Example (`tarfs_fuse.c`)

This example demonstrates how a standard pure-C99 Linux FUSE3 filesystem (`struct fuse_operations`) compiles **without a single `#ifdef _WIN32` or Windows header** and mounts directly onto PlyFS (`Dokany`, `ProjFS`, `WinFsp`, Linux `FUSE3`, macOS) through `vfsbridge/fuse_compat.h` and `plyfs::FuseOpsAdapter`.

## What It Implements

`tarfs_fuse.c` parses POSIX.1-1988 `ustar` `.tar` archives (including `prefix` + `name` paths, implicit parent directories, regular files, directories, and symlinks) and exposes standard FUSE3 callbacks:

- Lifecycle: `init`, `destroy` (using `fuse_get_context()->private_data`)
- Metadata: `getattr`, `readlink`, `statfs`, `access`
- Directories: `opendir`, `readdir` (with `FUSE_FILL_DIR_PLUS`), `releasedir`
- File I/O: `open`, `read`, `release`

## Wiring into PlyFS (`PosixFsOps` / `Backend`)

```cpp
#include "tarfs_fuse.h"
#include "vfsbridge/fuse_ops_adapter.h"

plyfs_fuse_operations ops{};
tarfs_fill_fuse_ops(&ops);

plyfs::FuseAdapterOptions opts;
opts.root_utf8 = "tarfs://archive.tar";
opts.read_only = true;
opts.user_data = tarfs_create_from_buffer(bytes.data(), bytes.size());

// Ready to mount on Dokany, ProjFS, WinFsp, or Linux/macOS FUSE3!
auto backend = plyfs::make_fuse_backend(ops, opts);
```

See `tests/test_fuse_ops_adapter.cpp` for the complete automated integration test verifying `tarfs_fuse.c` end-to-end through `FuseOpsAdapter` and `PosixBackendAdapter`.
