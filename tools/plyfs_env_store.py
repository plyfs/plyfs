"""Build indexed, immutable Windows dependency views from standard DwarFS images."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import time
import uuid
from contextlib import closing
from pathlib import Path

HEADER = b"PLYFS-ENV\t1\n"
FILETIME_EPOCH = 116444736000000000
CHUNK = 1024 * 1024


def _check_type(path: Path, st: os.stat_result) -> None:
    if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError(f"cannot seal a symlink or reparse point: {path}")
    if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
        raise ValueError(f"not a regular file or directory: {path}")


def check_component(name: str) -> None:
    stem = name.split(".", 1)[0].upper()
    if (not name or re.search(r'[\x00-\x1f\x7f-\x9f<>:"/\\|?*]', name)
            or name.endswith((" ", "."))
            or re.fullmatch(r"CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³]", stem)):
        raise ValueError(f"not a Windows path component: {name!r}")
    lower = name.lower()
    if lower == ".opaque" or lower.endswith(".wh") or ".cowtmp." in lower:
        raise ValueError(f"reserved overlay name: {name!r}")


def _walk(root: Path):
    """Visit parents before children, retaining package locality and empty directories."""
    seen = set()
    for path in sorted(root.iterdir(), key=lambda p: p.name):
        name = path.name
        check_component(name)
        if name.casefold() in seen:
            raise ValueError(f"case-insensitive name collision: {path}")
        seen.add(name.casefold())
        st = path.lstat()
        _check_type(path, st)
        yield path, st
        if stat.S_ISDIR(st.st_mode):
            yield from _walk(path)


def _pack(stage: Path, output: Path, objects: list[str]) -> None:
    # Object names are hashes; make the input list, not their lexical order,
    # determine layout. Keep related files together inside small decode blocks.
    subprocess.run(
        ["mkdwarfs", "-i", str(stage), "-o", str(output), "--input-list=-",
         "--order=none", "-S", "17", "-C", "zstd:level=9", "--no-history",
         "--no-create-timestamp", "--log-level=warn"],
        input=("\n".join(objects) + "\n").encode("ascii"), check=True, stdout=subprocess.DEVNULL,
    )


class _Batch:
    """One new image at most; previously indexed bytes never enter the staging tree."""

    def __init__(self, db: sqlite3.Connection, stage: Path):
        self.db = db
        self.stage = stage
        self.segment = uuid.uuid4().hex
        self.new: list[str] = []
        self.locations: dict[str, str] = {}

    def add(self, path: Path, st: os.stat_result) -> tuple[str, str]:
        # Keep small files in memory. For large files, spool exactly the bytes
        # hashed in this pass so a concurrent edit cannot poison the shared CAS.
        spool = self.stage.parent / "large.tmp"
        with path.open("rb") as source:
            first = source.read(CHUNK)
            count = len(first)
            digest = hashlib.blake2b(first, digest_size=32)
            if st.st_size > CHUNK:
                with spool.open("xb") as out:
                    out.write(first)
                    for chunk in iter(lambda: source.read(CHUNK), b""):
                        count += len(chunk)
                        digest.update(chunk)
                        out.write(chunk)
            after = os.fstat(source.fileno())
            if (count != st.st_size or not os.path.samestat(st, after) or after.st_size != st.st_size
                    or after.st_mtime_ns != st.st_mtime_ns):
                raise ValueError(f"source changed while sealing: {path}")

        oid = digest.hexdigest()
        if oid not in self.locations:
            row = self.db.execute("SELECT segment FROM objects WHERE id=?", (oid,)).fetchone()
            if row:
                self.locations[oid] = row[0]
            else:
                target = self.stage / oid
                if st.st_size > CHUNK:
                    spool.replace(target)
                else:
                    target.write_bytes(first)
                self.locations[oid] = self.segment
                self.new.append(oid)
        if st.st_size > CHUNK:
            spool.unlink(missing_ok=True)
        return self.locations[oid], oid

    def publish(self, root: Path) -> int:
        for segment in set(self.locations.values()) - {self.segment}:
            if not re.fullmatch("[0-9a-f]{32}", segment):
                raise ValueError(f"invalid DwarFS segment ID: {segment}")
            image = root / f"{segment}.dwarfs"
            st = image.lstat()
            _check_type(image, st)
            if not stat.S_ISREG(st.st_mode) or not st.st_size:
                raise ValueError(f"invalid DwarFS segment: {image}")
        if not self.new:
            return 0
        image = self.stage.parent / f"{self.segment}.dwarfs"
        _pack(self.stage, image, self.new)
        with image.open("r+b") as f:
            os.fsync(f.fileno())
        size = image.stat().st_size
        if not size:
            raise ValueError("mkdwarfs produced an empty image")
        image.replace(root / image.name)
        self.db.executemany("INSERT INTO objects VALUES (?, ?)",
                            ((oid, self.segment) for oid in self.new))
        return size


def seal(source: Path, store: Path) -> dict:
    """Publish a complete namespace, adding only previously unseen file contents."""
    _check_type(source, source.lstat())
    source = source.resolve(strict=True)
    root = (store / "snapshots").resolve()
    if not source.is_dir():
        raise ValueError(f"not a directory: {source}")
    if root.is_relative_to(source) or source.is_relative_to(root):
        raise ValueError("snapshot store and source directory must not overlap")
    root.mkdir(parents=True, exist_ok=True)
    files = dirs = source_bytes = 0
    manifest = bytearray(HEADER)
    with tempfile.TemporaryDirectory(dir=root, prefix=".seal-") as tmp:
        stage = Path(tmp) / "objects"
        stage.mkdir()
        with closing(sqlite3.connect(root / "index.sqlite")) as db:
            # Serialize dedup decisions across sealers. Readers need only immutable
            # files; SQLite is never opened on a stat, directory lookup or read.
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS objects "
                       "(id TEXT PRIMARY KEY, segment TEXT NOT NULL) WITHOUT ROWID")
            batch = _Batch(db, stage)
            for path, st in _walk(source):
                rel = path.relative_to(source).as_posix()
                mtime = st.st_mtime_ns // 100 + FILETIME_EPOCH
                if not 0 <= mtime < 2**64:
                    raise ValueError(f"mtime outside FILETIME range: {path}")
                if stat.S_ISDIR(st.st_mode):
                    line = f"D\t{mtime}\t{rel}\n"
                    dirs += 1
                else:
                    segment, oid = batch.add(path, st)
                    line = f"F\t{mtime}\t{st.st_size}\t{segment}\t{oid}\t{rel}\n"
                    files += 1
                    source_bytes += st.st_size
                manifest.extend(line.encode("utf-8"))
            added_bytes = batch.publish(root)
            # Publish the manifest before releasing the SQLite write lock so a
            # concurrent prune_snapshots() sees it as live before examining segments.
            key = hashlib.blake2b(manifest, digest_size=32).hexdigest()
            dest = root / f"{key}.plyenv"
            if not dest.exists():
                temp = Path(tmp) / dest.name
                with temp.open("xb") as f:
                    f.write(manifest)
                    f.flush()
                    os.fsync(f.fileno())
                temp.replace(dest)
            elif dest.read_bytes() != manifest:
                raise ValueError(f"corrupt snapshot already exists: {dest}")
            db.commit()
    return {
        "key": key, "manifest": dest.as_posix(), "files": files, "dirs": dirs,
        "source_bytes": source_bytes, "manifest_bytes": len(manifest),
        "segments": len(set(batch.locations.values())), "new_objects": len(batch.new),
        "reused_files": files - len(batch.new), "added_image_bytes": added_bytes,
    }


def _parse_manifest(path: Path) -> tuple[int, set[str]]:
    files = 0
    segments: set[str] = set()
    with path.open("rb") as f:
        if f.readline() != HEADER:
            raise ValueError(f"unsupported manifest: {path}")
        for line in f:
            if line.startswith(b"F\t"):
                fields = line.split(b"\t", 5)
                if len(fields) != 6:
                    raise ValueError(f"malformed manifest: {path}")
                seg = fields[3].decode("ascii")
                if not re.fullmatch(r"[0-9a-f]{32}", seg):
                    raise ValueError(f"invalid segment reference in manifest: {path}")
                segments.add(seg)
                files += 1
    return files, segments


def inventory(store: Path) -> dict:
    """Count each shared image once, regardless of how many views use it."""
    root = store / "snapshots"
    snapshots = []
    manifest_bytes = 0
    for path in sorted(root.glob("*.plyenv")):
        files, segments = _parse_manifest(path)
        manifest_bytes += path.stat().st_size
        snapshots.append({"key": path.stem, "manifest": path.as_posix(),
                          "files": files, "segments": len(segments)})
    images = list(root.glob("*.dwarfs"))
    index = root / "index.sqlite"
    return {
        "store": root.as_posix(), "snapshots": snapshots, "segments": len(images),
        "image_bytes": sum(path.stat().st_size for path in images),
        "manifest_bytes": manifest_bytes,
        "index_bytes": index.stat().st_size if index.exists() else 0,
    }


def prune_snapshots(store: Path,
                    drop_keys: list[str] | None = None,
                    dry_run: bool = False,
                    orphan_age_sec: float = 300.0) -> dict:
    """Safely drop named snapshots and garbage-collect unreferenced DwarFS segments.

    Acquires the same SQLite BEGIN IMMEDIATE lock as seal(), parses every remaining
    .plyenv manifest (failing closed if any manifest is corrupt), removes dropped
    manifests and unreachable index rows before unlinking dead .dwarfs segments, and
    cleans stale .seal-* staging directories.
    """
    root = (store / "snapshots").resolve()
    if not root.is_dir():
        return {
            "store": root.as_posix(), "dry_run": dry_run,
            "dropped_snapshots": [], "kept_snapshots": 0,
            "removed_segments": [], "kept_segments": 0,
            "removed_objects": 0, "removed_orphans": [], "reclaimed_bytes": 0,
        }

    normalized_drops: list[str] = []
    seen_drops: set[str] = set()
    for raw in drop_keys or ():
        key = raw.strip()
        if key.endswith(".plyenv"):
            key = key[:-7]
        if not re.fullmatch(r"[0-9a-f]{64}", key):
            raise ValueError(f"invalid snapshot key: {raw!r}")
        if key not in seen_drops:
            seen_drops.add(key)
            normalized_drops.append(key)

    with closing(sqlite3.connect(root / "index.sqlite")) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS objects "
                   "(id TEXT PRIMARY KEY, segment TEXT NOT NULL) WITHOUT ROWID")

        manifests = {p.stem: p for p in sorted(root.glob("*.plyenv"))}
        for key in normalized_drops:
            if key not in manifests:
                raise ValueError(f"snapshot not found: {key}")

        to_drop = [manifests[k] for k in normalized_drops]
        to_keep = [p for k, p in manifests.items() if k not in seen_drops]

        # Fail closed: every kept manifest must parse cleanly before any segment is deleted.
        live_segments: set[str] = set()
        for path in to_keep:
            _, segs = _parse_manifest(path)
            live_segments.update(segs)

        image_files = [p for p in sorted(root.glob("*.dwarfs")) if re.fullmatch(r"[0-9a-f]{32}", p.stem)]
        dead_files = [p for p in image_files if p.stem not in live_segments]
        kept_files = [p for p in image_files if p.stem in live_segments]

        db_segments = [row[0] for row in db.execute("SELECT DISTINCT segment FROM objects").fetchall()]
        dead_db_segments = [seg for seg in db_segments if seg not in live_segments]
        removed_objects = 0
        for seg in dead_db_segments:
            removed_objects += db.execute("SELECT COUNT(*) FROM objects WHERE segment=?", (seg,)).fetchone()[0]

        now = time.time()
        orphan_dirs: list[Path] = []
        for cand in sorted(root.glob(".seal-*")):
            if cand.is_dir():
                try:
                    if now - cand.stat().st_mtime >= orphan_age_sec:
                        orphan_dirs.append(cand)
                except OSError:
                    pass

        reclaimed_bytes = sum(p.stat().st_size for p in to_drop) + sum(p.stat().st_size for p in dead_files)

        if dry_run:
            db.rollback()
        else:
            # Remove dropped manifests first so remaining manifests never reference deleted segments.
            for path in to_drop:
                path.unlink()
            for seg in dead_db_segments:
                db.execute("DELETE FROM objects WHERE segment=?", (seg,))
            db.commit()
            for path in dead_files:
                path.unlink(missing_ok=True)
            for cand in orphan_dirs:
                shutil.rmtree(cand, ignore_errors=True)

    return {
        "store": root.as_posix(),
        "dry_run": dry_run,
        "dropped_snapshots": [p.stem for p in to_drop],
        "kept_snapshots": len(to_keep),
        "removed_segments": [p.stem for p in dead_files],
        "kept_segments": len(kept_files),
        "removed_objects": removed_objects,
        "removed_orphans": [p.name for p in orphan_dirs],
        "reclaimed_bytes": reclaimed_bytes,
    }
