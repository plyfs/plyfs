"""Custom Python BlockSource feeding directly into PlyFS C++ container & FS parsers.

Subclass `plyfs.BlockSource` and implement `size()` + `read_at(offset, size)` to
feed encrypted chunks, S3/object-store blocks, or in-memory buffers straight into
PlyFS's pure-MIT C++ parsers (QCOW2 / VHDX / DMG / GPT / Ext4 / ISO / ZIP / APFS...).
"""

from __future__ import annotations

import ctypes
import errno
from typing import Any, List, Optional, Tuple, Union

from ._native import (
    BLOCK_DESTROY_CB,
    BLOCK_FLUSH_CB,
    BLOCK_READ_AT_CB,
    BLOCK_WRITE_AT_CB,
    PLYFS_VFS_ABI_VERSION,
    PlyfsBlockSourceOps,
)


def _exc_to_posix_errno(exc: BaseException) -> int:
    if isinstance(exc, OSError) and exc.errno:
        return abs(int(exc.errno))
    if isinstance(exc, NotImplementedError):
        return errno.ENOSYS
    if isinstance(exc, PermissionError):
        return errno.EACCES
    if isinstance(exc, ValueError):
        return errno.EINVAL
    return errno.EIO


class BlockSource:
    """Base class for Python custom block devices / virtual image streams."""

    block_size: int = 4096

    def size(self) -> int:
        raise NotImplementedError("BlockSource subclasses must implement size()")

    def read_at(self, offset: int, size: int) -> bytes:
        raise NotImplementedError("BlockSource subclasses must implement read_at(offset, size)")

    def write_at(self, offset: int, data: bytes) -> int:
        raise PermissionError("BlockSource is read-only")

    def flush(self) -> None:
        return None

    def close(self) -> None:
        return None

    @property
    def is_read_only(self) -> bool:
        return type(self).write_at is BlockSource.write_at

    def _to_plyfs_block_source_ops(self) -> Tuple[PlyfsBlockSourceOps, List[Any]]:
        keepalive: List[Any] = [self]
        total_size = int(self.size())
        if total_size < 0:
            raise ValueError(f"BlockSource.size() must be non-negative, got {total_size}")

        def _read_at(_ud, offset, buf, req_size, out_read) -> int:
            try:
                if out_read:
                    out_read[0] = 0
                n_req = int(req_size)
                if n_req == 0:
                    return 0
                raw = self.read_at(int(offset), n_req)
                if not isinstance(raw, (bytes, bytearray, memoryview)):
                    return errno.EIO
                chunk = bytes(raw)
                n = min(len(chunk), n_req)
                if n > 0:
                    ctypes.memmove(buf, chunk, n)
                if out_read:
                    out_read[0] = n
                return 0
            except BaseException as exc:
                return _exc_to_posix_errno(exc)

        read_cb = BLOCK_READ_AT_CB(_read_at)
        keepalive.append(read_cb)

        ops = PlyfsBlockSourceOps()
        ops.struct_size = ctypes.sizeof(PlyfsBlockSourceOps)
        ops.version = PLYFS_VFS_ABI_VERSION
        ops.size_bytes = total_size
        ops.block_size = max(512, int(getattr(self, "block_size", 4096)))
        ops.is_readonly = 1 if self.is_read_only else 0
        ops.user_data = None
        ops.read_at = read_cb

        if not self.is_read_only:
            def _write_at(_ud, offset, buf, req_size, out_written) -> int:
                try:
                    if out_written:
                        out_written[0] = 0
                    n_req = int(req_size)
                    payload = ctypes.string_at(buf, n_req) if n_req > 0 else b""
                    written = int(self.write_at(int(offset), payload))
                    if out_written:
                        out_written[0] = max(0, min(written, n_req))
                    return 0
                except BaseException as exc:
                    return _exc_to_posix_errno(exc)

            write_cb = BLOCK_WRITE_AT_CB(_write_at)
            keepalive.append(write_cb)
            ops.write_at = write_cb

        if type(self).flush is not BlockSource.flush:
            def _flush(_ud) -> int:
                try:
                    self.flush()
                    return 0
                except BaseException as exc:
                    return _exc_to_posix_errno(exc)

            flush_cb = BLOCK_FLUSH_CB(_flush)
            keepalive.append(flush_cb)
            ops.flush = flush_cb

        if type(self).close is not BlockSource.close:
            def _destroy(_ud) -> None:
                try:
                    self.close()
                except BaseException:
                    pass

            destroy_cb = BLOCK_DESTROY_CB(_destroy)
            keepalive.append(destroy_cb)
            ops.destroy = destroy_cb

        keepalive.append(ops)
        return ops, keepalive


class BytesBlockSource(BlockSource):
    """In-memory `BlockSource` backed by `bytes` / `bytearray` / `memoryview`."""

    def __init__(self, data: Union[bytes, bytearray, memoryview], *, block_size: int = 4096) -> None:
        self._buf = memoryview(data)
        self.block_size = block_size

    def size(self) -> int:
        return len(self._buf)

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or offset >= len(self._buf) or size <= 0:
            return b""
        return self._buf[offset : offset + size].tobytes()
