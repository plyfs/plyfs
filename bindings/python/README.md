# PlyFS Python Bindings (`plyfs`)

With Python 3.9 or later, install the candidate wheel for your platform from the
release artifacts, for example on Windows x64:

```powershell
python -m pip install ./plyfs-0.3.5-py3-none-win_amd64.whl
```

The wheel includes the native reader: `plyfs.open` needs neither a compiler
nor a mount driver. Mounting uses an available OS frontend; the Windows MIT
wheel includes the ProjFS plugin. The `plyfs.cowgit` helper also needs the
`cowgit` executable on PATH.

Examples:

1. **Zero-driver VFS reading** (`plyfs.open`) across Windows, Linux, and macOS for 28+ filesystem/container formats (`QCOW2`, `VHDX`, `VHD`, `DMG`, `GPT`/`MBR`/`super.img`, `ISO9660`, `UDF`, `Ext2/3/4`, `exFAT`, `APFS`, `Btrfs`, `XFS`, `EROFS`, `F2FS`, `WIM`, `ASAR`, etc.):
   ```python
   import plyfs

   with plyfs.open("assets/demo-qcow2-iso.qcow2#part=1") as fs:
       print(fs.listdir("/"))
       print(fs.read_text("/HELLO.TXT"))
   ```
2. **One-line cross-platform mounting** (`plyfs.mount`, Windows WinFsp / Dokan / zero-driver ProjFS & Linux FUSE3):
   ```python
   with plyfs.mount("assets/demo-qcow2-iso.qcow2#part=1", "M:"):
       ...
   ```
3. **Pythonic custom filesystems** (`plyfs.SimpleFS` & `plyfs.fusepy` compatibility layer):
   ```python
   import plyfs

   class HelloFS(plyfs.SimpleFS):
       def readdir(self, path):
           return ["hello.txt"] if path == "/" else []
       def read(self, path, size, offset):
           if path == "/hello.txt":
               return b"Hello from SimpleFS!\n"[offset : offset + size]
           raise FileNotFoundError(path)

   with plyfs.mount(HelloFS(), "M:"):
       ...
   ```
4. **Custom Python `BlockSource` -> C++ parsers** (feed encrypted/chunked/S3 blocks directly into C++ QCOW2 / GPT / ZIP / Ext4 / ISO engines):
   ```python
   class XorBlockSource(plyfs.BlockSource):
       def __init__(self, data: bytes, key: int = 0xA5):
           self._data, self._key = data, key
       def size(self) -> int:
           return len(self._data)
       def read_at(self, offset: int, size: int) -> bytes:
           return bytes(b ^ self._key for b in self._data[offset : offset + size])

   with plyfs.open(XorBlockSource(cipher_bytes)) as fs:
       print(fs.format, fs.listdir("/"))
   ```
5. **Composable `MiddlewareFS` + C++ `CachedPosixFsOps` & `CowOverlay`**:
   ```python
   class AuditMiddleware(plyfs.MiddlewareFS):
       def read(self, path, size, offset):
           return super().read(path, size, offset).upper()

   with plyfs.mount(AuditMiddleware("dataset.zip"), "M:", cow="./delta", enable_cache=True):
       ...
   ```
6. **AI Agent Sandboxes (`plyfs.cowgit`)**:
   ```python
   with plyfs.cowgit.sandbox("./my-repo") as sb:
       snap = sb.snapshot("before-edit")
       sb.run(["pytest"])
       sb.reset(snap)
   ```
