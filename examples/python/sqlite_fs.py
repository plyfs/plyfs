#!/usr/bin/env python3
"""Mount any SQLite database as a browsable folder tree via `plyfs.SimpleFS`.

Virtual layout:
  /
  └── <table>/
      ├── _schema.sql        (CREATE TABLE statement)
      ├── 1.json             (pretty-printed JSON for rowid 1)
      └── 2.json             ...

Usage:
  python examples/python/sqlite_fs.py --self-test
  python examples/python/sqlite_fs.py mydb.sqlite --mount M:
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "bindings" / "python") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "bindings" / "python"))

import plyfs  # noqa: E402


class SqliteFS(plyfs.SimpleFS):
    """Read-only virtual filesystem projecting SQLite tables and rows as JSON files."""

    def __init__(self, db_path: Path) -> None:
        super().__init__()
        self._db_path = Path(db_path).resolve()

    def _connect(self) -> contextlib.closing[sqlite3.Connection]:
        conn = sqlite3.connect(f"file:{self._db_path.as_posix()}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        return contextlib.closing(conn)

    def _tables(self) -> dict[str, str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT name, sql FROM sqlite_master "
                "WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            return {r["name"]: (r["sql"] or "") + ";\n" for r in rows}

    def _row_bytes(self, table: str, name: str) -> bytes:
        tables = self._tables()
        if table not in tables:
            raise FileNotFoundError(table)
        if name == "_schema.sql":
            return tables[table].encode("utf-8")
        if not name.endswith(".json"):
            raise FileNotFoundError(name)
        try:
            rowid = int(name[:-5])
        except ValueError as exc:
            raise FileNotFoundError(name) from exc
        with self._connect() as conn:
            row = conn.execute(f'SELECT * FROM "{table}" WHERE rowid = ?', (rowid,)).fetchone()
            if row is None:
                raise FileNotFoundError(name)
            return (json.dumps(dict(row), indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    def readdir(self, path: str) -> list[str]:
        parts = [p for p in path.strip("/").split("/") if p]
        if not parts:
            return sorted(self._tables().keys())
        if len(parts) == 1:
            table = parts[0]
            if table not in self._tables():
                raise FileNotFoundError(path)
            with self._connect() as conn:
                ids = [r[0] for r in conn.execute(f'SELECT rowid FROM "{table}" ORDER BY rowid').fetchall()]
            return ["_schema.sql"] + [f"{rid}.json" for rid in ids]
        raise NotADirectoryError(path)

    def getattr(self, path: str) -> dict:
        parts = [p for p in path.strip("/").split("/") if p]
        if not parts:
            return {"is_dir": True, "mode": 0o555, "size": 0}
        if len(parts) == 1:
            if parts[0] not in self._tables():
                raise FileNotFoundError(path)
            return {"is_dir": True, "mode": 0o555, "size": 0}
        if len(parts) == 2:
            data = self._row_bytes(parts[0], parts[1])
            return {"is_dir": False, "mode": 0o444, "size": len(data)}
        raise FileNotFoundError(path)

    def read(self, path: str, size: int, offset: int) -> bytes:
        parts = [p for p in path.strip("/").split("/") if p]
        if len(parts) != 2:
            raise IsADirectoryError(path) if len(parts) <= 1 else FileNotFoundError(path)
        data = self._row_bytes(parts[0], parts[1])
        return data[offset : offset + size]


def create_sample_db(db_path: Path) -> None:
    with contextlib.closing(sqlite3.connect(db_path)) as conn:
        with conn:
            conn.execute("CREATE TABLE projects (name TEXT, lang TEXT, license TEXT)")
            conn.execute("CREATE TABLE benchmarks (case_name TEXT, native_s REAL, plyfs_s REAL)")
            conn.executemany(
                "INSERT INTO projects VALUES (?, ?, ?)",
                [
                    ("plyfs", "C++17", "MIT"),
                    ("cowgit", "C++17", "MIT"),
                    ("plyfs-python", "Python", "MIT"),
                ],
            )
            conn.executemany(
                "INSERT INTO benchmarks VALUES (?, ?, ?)",
                [
                    ("100k_worktree_ready", 76.48, 6.36),
                    ("100k_worktree_lifecycle", 125.09, 25.88),
                ],
            )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("database", nargs="?", type=Path, help="SQLite file to project (omit for generated demo DB)")
    ap.add_argument("--mount", help="Mount target (e.g. M: or ./mnt)")
    ap.add_argument("--cow", help="Optional COW upper dir for safe virtual edits")
    ap.add_argument("--self-test", action="store_true", help="Verify virtual FS reads and exit")
    args = ap.parse_args()

    tmp_dir = None
    db_path = args.database
    if db_path is None:
        tmp_dir = tempfile.TemporaryDirectory(prefix="plyfs-sqlite-demo-")
        db_path = Path(tmp_dir.name) / "demo.sqlite"
        create_sample_db(db_path)

    try:
        fs = SqliteFS(db_path)
        tables = fs.readdir("/")
        print(f"SQLite DB: {db_path} -> root tables: {tables}")
        for tbl in tables:
            entries = fs.readdir(f"/{tbl}")
            first = entries[1] if len(entries) > 1 else entries[0]
            preview = fs.read(f"/{tbl}/{first}", 4096, 0).decode("utf-8").strip()
            print(f"  /{tbl}/{first} ({len(entries)} items):\n{preview}")
        assert "projects" in tables and "benchmarks" in tables
        row1 = json.loads(fs.read("/projects/1.json", 4096, 0).decode("utf-8"))
        assert row1["name"] == "plyfs" and row1["license"] == "MIT"

        if args.mount:
            print(f"Mounting SQLiteFS at {args.mount} (Ctrl+C to unmount)...")
            with plyfs.mount(fs, args.mount, cow=args.cow):
                try:
                    while True:
                        time.sleep(0.5)
                except KeyboardInterrupt:
                    print("\nUnmounting...")
    finally:
        if tmp_dir is not None:
            tmp_dir.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
