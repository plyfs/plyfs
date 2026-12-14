# PlyFS Python SDK Examples

Three runnable, zero-compiler examples showcasing the `plyfs` Python SDK (`bindings/python/`):

| Example | Highlighted SDK Feature | What It Shows |
|---|---|---|
| [`encrypted_block_source.py`](encrypted_block_source.py) | `plyfs.BlockSource` -> C++ parsers | Decrypts an encrypted `QCOW2 -> GPT -> ISO9660` image in Python on the fly and feeds the stream directly into PlyFS's native C++ filesystem parsers (zero plaintext on disk). |
| [`sqlite_fs.py`](sqlite_fs.py) | `plyfs.SimpleFS` + optional `--cow` | Projects any SQLite database into a browsable virtual folder tree (`/<table>/_schema.sql`, `/<table>/<rowid>.json`). |
| [`py_exfat_ro.py`](py_exfat_ro.py) | `plyfs.SimpleFS` (~190 LOC) | Pure-Python read-only **exFAT** parser (boot sector, FAT chain, UTF-16LE directory entry sets) with built-in sample image generator and byte-for-byte cross-validation against PlyFS's native C++ `exfat` engine. |

## Quick Self-Test (No Mount Driver Needed)

```powershell
python examples/python/encrypted_block_source.py --self-test
python examples/python/sqlite_fs.py --self-test
python examples/python/py_exfat_ro.py --self-test
```

## Live Mount (Windows WinFsp / Dokany / ProjFS or Linux FUSE3)

```powershell
python examples/python/encrypted_block_source.py --mount M:
python examples/python/sqlite_fs.py --mount M: --cow ./sqlite_edits
python examples/python/py_exfat_ro.py --mount X:
```

## Building a Self-Contained Platform Wheel

```powershell
# Package a standalone `plyfs-<ver>-py3-none-<plat>.whl` bundling `plyfs-sdk`
python bindings/python/build_wheel.py --install-prefix <cmake_install_prefix> --smoke-test
```
