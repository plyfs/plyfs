# PlyFS Python Bindings (`plyfs`)

Zero-compiler Python bindings (`ctypes` over `plyfs-sdk`) providing:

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
