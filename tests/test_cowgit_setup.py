#!/usr/bin/env python3
"""Cross-platform regression test for `cowgit setup` and `cowgit mcp status|install|uninstall`."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def run_json(cowgit: str, args: list[str]) -> dict:
    p = subprocess.run([cowgit, "--json", *args], capture_output=True, text=True, timeout=15)
    assert p.returncode == 0, f"cmd {args} failed ({p.returncode}): {p.stdout} {p.stderr}"
    return json.loads(p.stdout)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cowgit", required=True)
    args = ap.parse_args()
    cg = args.cowgit

    tmp = Path(tempfile.mkdtemp(prefix="cowgit_setup_test_"))
    try:
        # 1. Initial status in clean fake home -> 5 clients, all unconfigured
        st0 = run_json(cg, ["setup", "status", "--home", str(tmp)])
        assert st0["ok"] is True and st0["tools_count"] == 19, st0
        ids = [c["id"] for c in st0["clients"]]
        assert ids == ["agy", "claude", "codex", "cursor", "gemini"], ids
        assert all(not c["configured"] for c in st0["clients"])

        # 2. Dry-run install --all -> nothing written
        dr = run_json(cg, ["setup", "--all", "--dry-run", "--home", str(tmp)])
        assert dr["ok"] is True and dr["dry_run"] is True and len(dr["targets"]) == 5
        assert not (tmp / ".gemini" / "settings.json").exists()

        # 3. Real install --all -> all 5 clients written
        ins = run_json(cg, ["setup", "--all", "--home", str(tmp)])
        assert ins["ok"] is True and ins["dry_run"] is False and len(ins["targets"]) == 5

        # Verify Gemini CLI settings.json & Codex config.toml
        gem_cfg = json.loads((tmp / ".gemini" / "settings.json").read_text(encoding="utf-8"))
        assert gem_cfg["mcpServers"]["cowgit"]["command"] == "cowgit"
        assert gem_cfg["mcpServers"]["cowgit"]["args"] == ["mcp"]
        codex_txt = (tmp / ".codex" / "config.toml").read_text(encoding="utf-8")
        assert "[mcp_servers.cowgit]" in codex_txt

        # 4. Status now shows all 5 configured
        st1 = run_json(cg, ["mcp", "status", "--home", str(tmp)])
        assert all(c["configured"] for c in st1["clients"]), st1

        # 5. Uninstall --gemini only -> gemini unconfigured, other 4 remain configured
        un_gem = run_json(cg, ["mcp", "uninstall", "--gemini", "--home", str(tmp)])
        assert un_gem["ok"] is True and len(un_gem["targets"]) == 1
        st2 = run_json(cg, ["mcp", "status", "--home", str(tmp)])
        by_id = {c["id"]: c["configured"] for c in st2["clients"]}
        assert by_id["gemini"] is False and all(by_id[k] for k in ["agy", "claude", "codex", "cursor"]), by_id

        # 6. Uninstall --all -> all 5 unconfigured
        run_json(cg, ["mcp", "uninstall", "--all", "--home", str(tmp)])
        st3 = run_json(cg, ["mcp", "status", "--home", str(tmp)])
        assert all(not c["configured"] for c in st3["clients"]), st3

        print("TEST_COWGIT_SETUP_5_CLIENTS: PASS")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
