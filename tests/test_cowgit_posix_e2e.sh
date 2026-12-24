#!/usr/bin/env sh
# Comprehensive POSIX / macOS APFS E2E test suite for CowGit (Pure MIT).
# Usage: sh tests/test_cowgit_posix_e2e.sh <path-to-cowgit-bin>
set -eu

COWGIT="${1:-cowgit}"
case "$COWGIT" in
    */*) COWGIT="$(cd "$(dirname "$COWGIT")" && pwd)/$(basename "$COWGIT")" ;;
esac
WORK="$(mktemp -d /tmp/cowgit-posix-e2e.XXXXXX)"
cleanup() {
    cd /tmp 2>/dev/null || true
    if [ -n "${WORK:-}" ] && [ -d "$WORK" ]; then
        if command -v mount >/dev/null 2>&1; then
            mount | awk -v w="$WORK" '$3 ~ w {print $3}' | while IFS= read -r m; do
                fusermount3 -u "$m" 2>/dev/null || umount "$m" 2>/dev/null || true
            done
        fi
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT

sha256_file() {
    if command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        sha256sum "$1" | awk '{print $1}'
    fi
}

json_field() {
    python3 -c 'import json,sys; d=json.loads(sys.stdin.read()); print(d.get(sys.argv[1], ""))' "$1"
}

echo "=== CowGit POSIX/macOS E2E ($(uname -s) $(uname -m)) ==="
"$COWGIT" --version

# 0) Create realistic base repo with packfile, 500 ignored node_modules files, .env, and 8 MiB binary
mkdir -p "$WORK/work"
cd "$WORK/work"
BASE="$WORK/work/real-app"
mkdir -p "$BASE/src/sub" "$BASE/node_modules/pkg"
git -C "$BASE" init -b main >/dev/null
git -C "$BASE" config user.name "CowGit E2E"
git -C "$BASE" config user.email "cowgit-e2e@example.invalid"

printf '# Real App\ninitial\n' > "$BASE/README.md"
printf 'console.log("v1");\n' > "$BASE/src/app.js"
printf 'export const x = 1;\n' > "$BASE/src/sub/mod.js"
printf 'node_modules/\n.env\n' > "$BASE/.gitignore"

# Deterministic 8 MiB non-zero binary
python3 -c '
p = "'"$BASE"'/test_8mb.bin"
chunk = bytes([0xA5, 0x5A] * 32768)
with open(p, "wb") as f:
    for _ in range(128):
        f.write(chunk)
'
ORIG_8MB_SHA="$(sha256_file "$BASE/test_8mb.bin")"

git -C "$BASE" add .
git -C "$BASE" commit -m "initial commit" >/dev/null
git -C "$BASE" gc --aggressive >/dev/null 2>&1 || git -C "$BASE" repack -ad >/dev/null
test -n "$(ls "$BASE/.git/objects/pack"/*.pack 2>/dev/null || true)"

# Add dirty edit + 500 ignored node_modules files + .env
printf 'console.log("dirty-from-base");\n' > "$BASE/src/app.js"
printf 'API_KEY=secret-base\n' > "$BASE/.env"
python3 -c '
import os
root = "'"$BASE"'/node_modules"
for d in range(10):
    sub = os.path.join(root, f"dep-{d}")
    os.makedirs(sub, exist_ok=True)
    for i in range(50):
        with open(os.path.join(sub, f"f{i}.js"), "w") as f:
            f.write(f"module.exports = {d * 50 + i};\n")
'
BASE_HEAD="$(git -C "$BASE" rev-parse HEAD)"

echo "--- 1) Sandbox: dirty + ignored + 8 MiB patch + snapshot/reset + rebase/stash + apply + promote ---"
SB_JSON="$("$COWGIT" sandbox create "$BASE" --name e2e-main --json)"
SB_ID="$(printf '%s' "$SB_JSON" | json_field id)"
SB_PATH="$(printf '%s' "$SB_JSON" | json_field view_path)"
test -n "$SB_ID"
test -d "$SB_PATH"

grep -q 'dirty-from-base' "$SB_PATH/src/app.js"
grep -q 'API_KEY=secret-base' "$SB_PATH/.env"
test "$(find "$SB_PATH/node_modules" -type f | wc -l | tr -d ' ')" -eq 500

# Verify 0 copied packfiles in sandbox .git/objects/pack
SB_STORE="$(dirname "$SB_PATH")"
test -f "$SB_STORE/.git/objects/info/alternates"
test -z "$(ls "$SB_STORE/.git/objects/pack"/*.pack 2>/dev/null || true)"

# Patch 128 bytes at offset 4 MiB in test_8mb.bin
python3 -c '
p = "'"$SB_PATH"'/test_8mb.bin"
with open(p, "r+b") as f:
    f.seek(4 * 1024 * 1024)
    f.write(b"\xFF" * 128)
'
PATCHED_8MB_SHA="$(sha256_file "$SB_PATH/test_8mb.bin")"
test "$PATCHED_8MB_SHA" != "$ORIG_8MB_SHA"
test "$(sha256_file "$BASE/test_8mb.bin")" = "$ORIG_8MB_SHA"

# Snapshot -> delete whole directory + write junk -> reset -> verify exact restoration
SNAP_JSON="$("$COWGIT" sandbox snapshot "$SB_ID" --label ckpt1 --json)"
SNAP_ID="$(printf '%s' "$SNAP_JSON" | json_field snapshot_id)"
test -n "$SNAP_ID"

rm -rf "$SB_PATH/src/sub"
printf 'junk\n' > "$SB_PATH/junk.txt"
test ! -d "$SB_PATH/src/sub"

"$COWGIT" sandbox reset "$SB_ID" --snapshot ckpt1 >/dev/null
test -f "$SB_PATH/src/sub/mod.js"
test ! -e "$SB_PATH/junk.txt"
test "$(sha256_file "$SB_PATH/test_8mb.bin")" = "$PATCHED_8MB_SHA"

# Diff + Apply back to base
DIFF_JSON="$("$COWGIT" sandbox diff "$SB_ID" --json)"
printf '%s' "$DIFF_JSON" | grep -q 'test_8mb.bin'
"$COWGIT" sandbox apply "$SB_ID" >/dev/null
test "$(sha256_file "$BASE/test_8mb.bin")" = "$PATCHED_8MB_SHA"

# Complex Git ops inside sandbox: branch, commit, stash, stash pop, promote
git -C "$SB_PATH" checkout -b exp/feature >/dev/null 2>&1
printf 'export const feat = 42;\n' > "$SB_PATH/src/feat.js"
git -C "$SB_PATH" add src/feat.js
git -C "$SB_PATH" commit -m "feat commit in sandbox" >/dev/null
printf 'temp stash edit\n' >> "$SB_PATH/README.md"
git -C "$SB_PATH" stash push -m "wip" >/dev/null
git -C "$SB_PATH" stash pop >/dev/null
grep -q 'temp stash edit' "$SB_PATH/README.md"

"$COWGIT" sandbox promote "$SB_ID" --branch promoted-e2e >/dev/null
git -C "$BASE" rev-parse --verify promoted-e2e >/dev/null
git -C "$BASE" show promoted-e2e:src/feat.js | grep -q 'feat = 42'
test "$(git -C "$BASE" rev-parse HEAD)" = "$BASE_HEAD"
git -C "$BASE" fsck --full >/dev/null

"$COWGIT" sandbox destroy "$SB_ID" >/dev/null
test ! -d "$SB_STORE"

echo "--- 2) Worktree with .cowgit.toml selective COW ignored deps ---"
printf '[worktree]\nshare_ignored = ["node_modules", ".env"]\n' > "$BASE/.cowgit.toml"
WT_JSON="$("$COWGIT" worktree add --base "$BASE" -b feat/wt-e2e --json)"
WT_ID="$(printf '%s' "$WT_JSON" | json_field id)"
WT_PATH="$(printf '%s' "$WT_JSON" | json_field path)"
test -d "$WT_PATH"

# Dirty edit from base MUST NOT leak; git status must be 100% clean
test -z "$(git -C "$WT_PATH" status --porcelain)"
grep -q 'console.log("v1");' "$WT_PATH/src/app.js"
test "$(find "$WT_PATH/node_modules" -type f | wc -l | tr -d ' ')" -eq 500
grep -q 'API_KEY=secret-base' "$WT_PATH/.env"

# Isolate edits to .env inside worktree
printf 'API_KEY=wt-override\n' > "$WT_PATH/.env"
grep -q 'API_KEY=secret-base' "$BASE/.env"

# Commit inside worktree appears immediately in base
printf 'wt commit\n' > "$WT_PATH/wt_note.txt"
git -C "$WT_PATH" add wt_note.txt
git -C "$WT_PATH" commit -m "worktree commit" >/dev/null
git -C "$BASE" log feat/wt-e2e -1 --oneline | grep -q 'worktree commit'

# Unmount sentinel -> remount -> remove
"$COWGIT" unmount "$WT_ID" >/dev/null
test -f "$WT_PATH/_COWGIT_NOT_MOUNTED.txt"
"$COWGIT" mount "$WT_ID" >/dev/null
test ! -f "$WT_PATH/_COWGIT_NOT_MOUNTED.txt"
test -f "$WT_PATH/wt_note.txt"
"$COWGIT" worktree remove "$WT_ID" >/dev/null

echo "--- 3) 3 Concurrent Sandboxes Isolation ---"
S1="$("$COWGIT" sandbox create "$BASE" --name c1 --json)"
S2="$("$COWGIT" sandbox create "$BASE" --name c2 --json)"
S3="$("$COWGIT" sandbox create "$BASE" --name c3 --json)"
ID1="$(printf '%s' "$S1" | json_field id)"; P1="$(printf '%s' "$S1" | json_field view_path)"
ID2="$(printf '%s' "$S2" | json_field id)"; P2="$(printf '%s' "$S2" | json_field view_path)"
ID3="$(printf '%s' "$S3" | json_field id)"; P3="$(printf '%s' "$S3" | json_field view_path)"
printf 'from-c1\n' > "$P1/README.md"
printf 'from-c2\n' > "$P2/README.md"
printf 'from-c3\n' > "$P3/README.md"
grep -qx 'from-c1' "$P1/README.md"
grep -qx 'from-c2' "$P2/README.md"
grep -qx 'from-c3' "$P3/README.md"
grep -q 'initial' "$BASE/README.md"
"$COWGIT" sandbox destroy "$ID1" >/dev/null
"$COWGIT" sandbox destroy "$ID2" >/dev/null
"$COWGIT" sandbox destroy "$ID3" >/dev/null

echo "--- 4) cowgit run (--on-exit discard & apply) ---"
(cd "$BASE" && "$COWGIT" run --on-exit discard -- sh -c 'echo ephem > ephem.txt')
test ! -e "$BASE/ephem.txt"
(cd "$BASE" && "$COWGIT" run --on-exit apply -- sh -c 'echo kept > kept_by_run.txt')
test -f "$BASE/kept_by_run.txt"

echo "--- 5) workspace init + clone + nested sandbox + unmount/restore + convert --in-place ---"
MGD="$WORK/managed"
mkdir -p "$MGD"
"$COWGIT" workspace init "$MGD" >/dev/null
"$COWGIT" clone "$BASE" "$MGD/cloned-app" >/dev/null
printf 'cloned-edit\n' >> "$MGD/cloned-app/README.md"

# Nested sandbox on top of a managed CowGit repo must see managed dirty edits
NS_JSON="$("$COWGIT" sandbox create "$MGD/cloned-app" --name nested-mgd --json)"
NS_ID="$(printf '%s' "$NS_JSON" | json_field id)"
NS_PATH="$(printf '%s' "$NS_JSON" | json_field view_path)"
grep -q 'cloned-edit' "$NS_PATH/README.md"
(cd "$MGD" && "$COWGIT" sandbox destroy "$NS_ID" >/dev/null)

"$COWGIT" unmount "$MGD/cloned-app" >/dev/null
test -f "$MGD/cloned-app/_COWGIT_NOT_MOUNTED.txt"
"$COWGIT" restore "$MGD/cloned-app" >/dev/null
test -d "$MGD/cloned-app/.git"
grep -q 'cloned-edit' "$MGD/cloned-app/README.md"

# convert --in-place CWD guard + ignored preservation (both while mounted AND after restore)
INP="$MGD/inplace-app"
git clone "$BASE" "$INP" >/dev/null 2>&1
printf 'SECRET=stay\n' > "$INP/.env"
mkdir -p "$INP/node_modules/x"
printf 'ok\n' > "$INP/node_modules/x/a.js"
if (cd "$INP" && "$COWGIT" convert --in-place . --yes >/dev/null 2>&1); then
    echo "ERROR: convert --in-place from inside repo should have failed!" >&2
    exit 1
fi
"$COWGIT" convert --in-place "$INP" --yes >/dev/null
grep -q 'SECRET=stay' "$INP/.env"
test -f "$INP/node_modules/x/a.js"
"$COWGIT" restore "$INP" >/dev/null
test -d "$INP/.git"
grep -q 'SECRET=stay' "$INP/.env"
test -f "$INP/node_modules/x/a.js"

echo "--- 5b) Real Python .venv symlink execution + Node/Python run inside sandbox ---"
if python3 -m venv "$BASE/.venv" >/dev/null 2>&1; then
    printf '.venv/\n' >> "$BASE/.gitignore"
    VS_JSON="$("$COWGIT" sandbox create "$BASE" --name venv-check --json)"
    VS_ID="$(printf '%s' "$VS_JSON" | json_field id)"
    VS_PATH="$(printf '%s' "$VS_JSON" | json_field view_path)"
    "$VS_PATH/.venv/bin/python" -c 'import sys; assert sys.version_info.major == 3; print("VENV_OK", sys.executable)'
    "$COWGIT" sandbox destroy "$VS_ID" >/dev/null
    rm -rf "$BASE/.venv"
fi

echo "--- 6) cowgit mcp 11-tool stdio JSON-RPC 2.0 E2E (cross-CWD + worktree) ---"
python3 - "$COWGIT" "$BASE" <<'PY'
import json, os, subprocess, sys

cowgit, base = sys.argv[1], sys.argv[2]
# Launch MCP from /tmp to verify base_repo resolution works even when IDE CWD != repo
p = subprocess.Popen([cowgit, "mcp"], cwd="/tmp", stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

def call(req_id, method, params=None):
    msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    p.stdin.write(json.dumps(msg) + "\n")
    p.stdin.flush()
    line = p.stdout.readline()
    assert line, f"EOF waiting for {method}"
    return json.loads(line)

r = call(1, "initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}})
assert r["result"]["serverInfo"]["name"] == "cowgit"

r = call(2, "tools/list", {})
names = {t["name"] for t in r["result"]["tools"]}
expected = {
    "sandbox_create", "sandbox_list", "sandbox_snapshot", "sandbox_reset",
    "sandbox_diff", "sandbox_apply", "sandbox_promote", "sandbox_destroy",
    "sandbox_reset_env", "sandbox_exec", "cowgit_doctor",
    "worktree_add", "worktree_list", "worktree_remove", "worktree_mount", "recover", "plyfs_inspect", "plyfs_ls", "plyfs_cat", "plyfs_doctor", "env_status",
    "env_status_du", "env_park", "env_wake", "env_npm_ci", "env_dedup",
    "plaza_status", "plaza_post", "plaza_claim", "plaza_release",
}
assert names == expected, f"tool mismatch: missing={expected - names} extra={names - expected}"

def tool(req_id, name, args):
    r = call(req_id, "tools/call", {"name": name, "arguments": args})
    assert not r["result"]["isError"], f"{name} error: {r}"
    return json.loads(r["result"]["content"][0]["text"])

sb = tool(3, "sandbox_create", {"base_repo": base, "name": "mcp-apfs"})
sb_id, sb_path = sb["id"], sb["path"]

sbl = tool(4, "sandbox_list", {"base_repo": base})
assert any(x["id"] == sb_id and x["mounted"] for x in sbl["sandboxes"]), f"sandbox_list missing {sb_id}: {sbl}"

with open(os.path.join(sb_path, "mcp_file.txt"), "w") as f:
    f.write("v1\n")
snap = tool(5, "sandbox_snapshot", {"sandbox_id": sb_id, "base_repo": base, "label": "s1"})
with open(os.path.join(sb_path, "mcp_file.txt"), "w") as f:
    f.write("broken\n")
tool(6, "sandbox_reset", {"sandbox_id": sb_id, "base_repo": base, "snapshot_id": snap["snapshot_id"]})
with open(os.path.join(sb_path, "mcp_file.txt")) as f:
    assert f.read().strip() == "v1"

d = tool(7, "sandbox_diff", {"sandbox_id": sb_id, "base_repo": base})
assert d["added"] >= 1
ap = tool(8, "sandbox_apply", {"sandbox_id": sb_id, "base_repo": base})
assert ap["applied_count"] >= 1
assert os.path.isfile(os.path.join(base, "mcp_file.txt"))

subprocess.run(["git", "-C", sb_path, "add", "mcp_file.txt"], check=True)
subprocess.run(["git", "-C", sb_path, "commit", "-m", "mcp commit"], check=True, stdout=subprocess.DEVNULL)
tool(9, "sandbox_promote", {"sandbox_id": sb_id, "base_repo": base, "branch": "mcp-promoted"})
tool(10, "sandbox_destroy", {"sandbox_id": sb_id, "base_repo": base})

sbl2 = tool(11, "sandbox_list", {"base_repo": base})
assert not any(x["id"] == sb_id for x in sbl2["sandboxes"]), f"destroyed sandbox still listed: {sbl2}"

# Worktree MCP lifecycle: add -> list -> verify clean status & shared ignored -> commit -> remove
wt = tool(12, "worktree_add", {"base_repo": base, "branch": "mcp-wt-branch", "share_ignored": ["node_modules", ".env"]})
wt_id, wt_path = wt["id"], wt["path"]
assert wt["branch"] == "mcp-wt-branch"
assert os.path.isdir(os.path.join(wt_path, "node_modules"))
assert os.path.isfile(os.path.join(wt_path, ".env"))
st = subprocess.check_output(["git", "-C", wt_path, "status", "--porcelain"], text=True).strip()
assert st == "", f"worktree git status should be clean, got: {st!r}"

wtl = tool(13, "worktree_list", {"base_repo": base})
assert any(x["id"] == wt_id and x["mounted"] and x["branch"] == "mcp-wt-branch" for x in wtl["worktrees"]), f"worktree_list missing {wt_id}: {wtl}"

with open(os.path.join(wt_path, "mcp_wt.txt"), "w") as f:
    f.write("from mcp worktree\n")
subprocess.run(["git", "-C", wt_path, "add", "mcp_wt.txt"], check=True)
subprocess.run(["git", "-C", wt_path, "commit", "-m", "mcp worktree commit"], check=True, stdout=subprocess.DEVNULL)

tool(14, "worktree_remove", {"worktree_id": wt_id, "base_repo": base})
wtl2 = tool(15, "worktree_list", {"base_repo": base})
assert not any(x["id"] == wt_id for x in wtl2["worktrees"]), f"removed worktree still listed: {wtl2}"

p.stdin.close()
assert p.wait() == 0
PY

git -C "$BASE" rev-parse --verify mcp-promoted >/dev/null
git -C "$BASE" rev-parse --verify mcp-wt-branch >/dev/null
git -C "$BASE" show mcp-wt-branch:mcp_wt.txt | grep -q 'from mcp worktree'
git -C "$BASE" fsck --full >/dev/null

echo "--- 7) cowgit mcp install/uninstall + .cowgit.toml non-dot mount_base ---"
FAKE_HOME="$WORK/fake-home"
mkdir -p "$FAKE_HOME/.gemini/config" "$FAKE_HOME/.codex" "$FAKE_HOME/.cursor"
printf '{"mcpServers":{"other":{"command":"echo"}}}\n' > "$FAKE_HOME/.gemini/config/mcp_config.json"
printf '{"numStartups":7,"mcpServers":{"keepme":{"command":"npx"}}}\n' > "$FAKE_HOME/.claude.json"
printf '[model_providers.test]\nname = "Test"\n\n[mcp_servers.other]\ncommand = "echo"\n' > "$FAKE_HOME/.codex/config.toml"

HOME="$FAKE_HOME" "$COWGIT" mcp install --all --command "$COWGIT" --json | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] and len(d["targets"]) == 5, d
'
python3 - "$FAKE_HOME" << 'PY'
import json, os, sys
home = sys.argv[1]
agy = json.load(open(os.path.join(home, ".gemini/config/mcp_config.json")))
assert "other" in agy["mcpServers"] and "cowgit" in agy["mcpServers"]
claude = json.load(open(os.path.join(home, ".claude.json")))
assert claude["numStartups"] == 7 and "keepme" in claude["mcpServers"]
assert claude["mcpServers"]["cowgit"]["type"] == "stdio"
cursor = json.load(open(os.path.join(home, ".cursor/mcp.json")))
assert "cowgit" in cursor["mcpServers"]
toml = open(os.path.join(home, ".codex/config.toml")).read()
assert "[mcp_servers.other]" in toml and "[mcp_servers.cowgit]" in toml
gemini = json.load(open(os.path.join(home, ".gemini/settings.json")))
assert "cowgit" in gemini["mcpServers"]
PY

HOME="$FAKE_HOME" "$COWGIT" mcp uninstall --all --json | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] and len(d["targets"]) == 5, d
'
python3 - "$FAKE_HOME" << 'PY'
import json, os, sys
home = sys.argv[1]
agy = json.load(open(os.path.join(home, ".gemini/config/mcp_config.json")))
assert "other" in agy["mcpServers"] and "cowgit" not in agy["mcpServers"]
claude = json.load(open(os.path.join(home, ".claude.json")))
assert claude["numStartups"] == 7 and "keepme" in claude["mcpServers"] and "cowgit" not in claude["mcpServers"]
toml = open(os.path.join(home, ".codex/config.toml")).read()
assert "[mcp_servers.other]" in toml and "[mcp_servers.cowgit]" not in toml
gemini = json.load(open(os.path.join(home, ".gemini/settings.json")))
assert "cowgit" not in gemini["mcpServers"]
PY

# Verify .cowgit.toml non-dot mount_base for sandboxes + reject self-nested mount_base
printf '[worktree]\nshare_ignored = ["node_modules", ".env"]\nmount_base = "../_cowgit_mounts"\n' > "$BASE/.cowgit.toml"
MB_JSON=$("$COWGIT" sandbox create "$BASE" --name nodot --json)
MB_PATH=$(printf '%s' "$MB_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("view_path") or d["path"])')
MB_ID=$(printf '%s' "$MB_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["id"])')
case "$MB_PATH" in
  *"/.cowgit/"*) echo "ERROR: mount_base still has /.cowgit/: $MB_PATH" >&2; exit 1 ;;
  *"/_cowgit_mounts/"*) : ;;
  *) echo "ERROR: unexpected mount_base path: $MB_PATH" >&2; exit 1 ;;
esac
test -f "$MB_PATH/README.md"
"$COWGIT" sandbox destroy "$MB_ID" >/dev/null
test ! -d "$MB_PATH"

printf '[worktree]\nmount_base = "_inside_self"\n' > "$BASE/.cowgit.toml"
if "$COWGIT" sandbox create "$BASE" --name bad-self --json >/dev/null 2>&1; then
  echo "ERROR: expected self-nested mount_base inside base_repo to fail" >&2
  exit 1
fi
printf '[worktree]\nshare_ignored = ["node_modules", ".env"]\n' > "$BASE/.cowgit.toml"

echo "--- 8) git shim: no clone recursion + --bare passthrough + ordinary repo worktree add/remove + COWGIT_REAL_GIT ---"
SHIM_FAKE_HOME="$WORK/shim-home"
mkdir -p "$SHIM_FAKE_HOME"
HOME="$SHIM_FAKE_HOME" "$COWGIT" shim enable --json | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] and d["enabled"], d
'
SHIM_BIN_DIR="$SHIM_FAKE_HOME/.local/share/cowgit/shim"
test -x "$SHIM_BIN_DIR/git"

# 8a) Clone inside workspace_root via shim must NOT self-recurse when calling internal `git clone --bare`,
#     and `git clone --bare` itself must pass through to real git.
SHIM_WS="$WORK/shim-ws"
mkdir -p "$SHIM_WS"
"$COWGIT" workspace init "$SHIM_WS" >/dev/null
(
  cd "$SHIM_WS"
  PATH="$SHIM_BIN_DIR:$PATH" git clone "$BASE" "$SHIM_WS/shimmed-repo" >/dev/null
  test -f "$SHIM_WS/shimmed-repo/README.md"
  "$COWGIT" unmount "$SHIM_WS/shimmed-repo" >/dev/null
  "$COWGIT" restore "$SHIM_WS/shimmed-repo" >/dev/null
  test -d "$SHIM_WS/shimmed-repo/.git"

  # --bare must pass through cleanly to real git (not be turned into a CowGit workspace clone)
  PATH="$SHIM_BIN_DIR:$PATH" git clone --bare "$BASE" "$SHIM_WS/bare-pass.git" >/dev/null 2>&1
  test -f "$SHIM_WS/bare-pass.git/HEAD"
  test ! -f "$SHIM_WS/bare-pass.git/_COWGIT_NOT_MOUNTED.txt"
)

# 8b) Ordinary repo WITHOUT .cowgit.toml or enclosing .cowgit/:
#     - compatible `git worktree add` uses COW via shim (without modifying base repo)
#     - unsupported flags (--detach) fall back cleanly to native git
#     - symmetric `git worktree remove` unmounts & removes CowGit worktree cleanly
ORD_BASE="$WORK/op/repo"
mkdir -p "$(dirname "$ORD_BASE")"
git init -q "$ORD_BASE"
git -C "$ORD_BASE" config user.email "e2e@cowgit.test"
git -C "$ORD_BASE" config user.name "CowGit E2E"
printf 'ordinary\n' > "$ORD_BASE/app.txt"
git -C "$ORD_BASE" add app.txt
git -C "$ORD_BASE" commit -q -m "init"

(
  cd "$ORD_BASE"
  PATH="$SHIM_BIN_DIR:$PATH" git worktree add "$WORK/owt" -b ocb >/dev/null
  grep -q 'ordinary' "$WORK/owt/app.txt"
  # Base repo stayed native Git (`.git` is still a directory) and clean
  test -d "$ORD_BASE/.git"
  test -z "$(git -C "$ORD_BASE" status --porcelain)"
  # Symmetric removal unmounts & cleans registry entry
  PATH="$SHIM_BIN_DIR:$PATH" git worktree remove "$WORK/owt" >/dev/null
  test ! -d "$WORK/owt"

  # Unsupported native flags (--detach) must pass through cleanly to native git
  PATH="$SHIM_BIN_DIR:$PATH" git worktree add --detach "$WORK/nwt" HEAD >/dev/null 2>&1
  test -f "$WORK/nwt/.git"
  PATH="$SHIM_BIN_DIR:$PATH" git worktree remove "$WORK/nwt" >/dev/null 2>&1
)

# 8c) COWGIT_REAL_GIT override works even when no other git exists on PATH (L3 geek binary-replace path)
REAL_GIT_BIN="$(command -v git)"
ONLY_SHIM_PATH="$WORK/only-shim"
mkdir -p "$ONLY_SHIM_PATH"
ln -s "$COWGIT" "$ONLY_SHIM_PATH/git"
OUT_VER="$(PATH="$ONLY_SHIM_PATH" COWGIT_REAL_GIT="$REAL_GIT_BIN" "$ONLY_SHIM_PATH/git" --version)"
echo "$OUT_VER" | grep -q 'git version'

HOME="$SHIM_FAKE_HOME" "$COWGIT" shim disable --json | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] and not d["enabled"], d
'

echo "--- 9) Regression: -C <dir>, long path (>115 chars), branch attach, --force flag order, same-path reuse ---"
git -C "$BASE" branch feat/e2e-attach-existing
LONG_WT="$WORK/very_long_nested_directory_name_to_exceed_108_byte_unix_socket_limit/sub_alpha/sub_beta/wt_reg"
"$COWGIT" -C "$BASE" worktree add "$LONG_WT" feat/e2e-attach-existing >/dev/null
test "$(git -C "$LONG_WT" branch --show-current)" = "feat/e2e-attach-existing"
printf 'reg-edit\n' >> "$LONG_WT/README.md"
"$COWGIT" -C "$BASE" worktree remove --force "$LONG_WT" >/dev/null
test ! -d "$LONG_WT"

# Immediate same-path reuse (detached) must show clean base file
"$COWGIT" -C "$BASE" worktree add "$LONG_WT" -d HEAD >/dev/null
test -z "$(git -C "$LONG_WT" branch --show-current)"
if grep -q 'reg-edit' "$LONG_WT/README.md"; then
  echo "ERROR: same-path reuse leaked prior edit" >&2
  exit 1
fi
"$COWGIT" -C "$BASE" worktree remove --force "$LONG_WT" >/dev/null
git -C "$BASE" branch -D feat/e2e-attach-existing >/dev/null

echo "--- 10) Regression: reboot-dropped worktree conflict guard, desired_state & worktree mount --all ---"
if [ "$(uname -s)" = "Linux" ]; then
  WT_REBOOT="$WORK/wt_reboot_sim"
  WT_INTENT="$WORK/wt_intent_unmount"
  "$COWGIT" -C "$BASE" worktree add "$WT_REBOOT" -b feat/reboot-sim >/dev/null
  "$COWGIT" -C "$BASE" worktree add "$WT_INTENT" -b feat/intent-unmount >/dev/null
  printf 'untracked-precious-data\n' > "$WT_REBOOT/precious_untracked.txt"

  # Intentionally unmount WT_INTENT (desired_state -> unmounted)
  "$COWGIT" -C "$BASE" worktree unmount "$WT_INTENT" >/dev/null

  # Simulate sudden host reboot on WT_REBOOT (drop FUSE mount directly without updating desired_state)
  fusermount3 -u "$WT_REBOOT" >/dev/null 2>&1 || umount "$WT_REBOOT" >/dev/null 2>&1 || true
  sleep 0.3

  # 10a) worktree add onto same path MUST be refused with restore hint
  CONFLICT_ERR="$("$COWGIT" -C "$BASE" worktree add "$WT_REBOOT" HEAD 2>&1 || true)"
  echo "$CONFLICT_ERR" | grep -q 'existing unmounted worktree'
  echo "$CONFLICT_ERR" | grep -q 'cowgit worktree mount'

  # 10b) worktree list & doctor must show reboot-recovery hint
  "$COWGIT" -C "$BASE" worktree list | grep -q 'cowgit worktree mount --all'
  "$COWGIT" -C "$BASE" doctor | grep -q 'cowgit worktree mount --all'

  # 10c) worktree mount --all restores WT_REBOOT (with untracked file!) and skips intentionally unmounted WT_INTENT
  "$COWGIT" -C "$BASE" worktree mount --all >/dev/null
  grep -qx 'untracked-precious-data' "$WT_REBOOT/precious_untracked.txt"
  "$COWGIT" -C "$BASE" --json worktree list | python3 -c '
import json, sys
d = json.load(sys.stdin)
by_path = {w["path"]: w for w in d["worktrees"]}
assert by_path["'"$WT_REBOOT"'"]["mounted"] is True, by_path
assert by_path["'"$WT_INTENT"'"]["mounted"] is False, by_path
assert by_path["'"$WT_INTENT"'"]["desired_state"] == "unmounted", by_path
'
  "$COWGIT" -C "$BASE" worktree remove --force "$WT_REBOOT" >/dev/null
  "$COWGIT" -C "$BASE" worktree remove --force "$WT_INTENT" >/dev/null
  git -C "$BASE" branch -D feat/reboot-sim feat/intent-unmount >/dev/null
fi


echo "--- 11) Chaos: SIGKILL worker -> ENOTCONN stale mount self-healing ---"
if [ "$(uname -s)" = "Linux" ]; then
  WT_KILL="$WORK/wt_sigkill_chaos"
  "$COWGIT" -C "$BASE" worktree add "$WT_KILL" -b feat/chaos-sigkill >/dev/null
  printf 'survive-sigkill\n' > "$WT_KILL/untracked_sigkill.txt"
  printf 'edited-before-kill\n' >> "$WT_KILL/README.md"

  KILL_ID="$("$COWGIT" -C "$BASE" --json worktree list | python3 -c '
import json, sys
d = json.load(sys.stdin)
for w in d["worktrees"]:
    if w["path"] == "'"$WT_KILL"'":
        print(w["id"])
        break
')"
  KILL_META="$(find "$(dirname "$BASE")/.cowgit/worktrees" -maxdepth 2 -name meta -type d | grep "$KILL_ID" | head -n 1)"
  test -f "$KILL_META/mounted.json"
  KILL_PID="$(python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("start_ticks", 0) > 0, d
print(d["pid"])
' "$KILL_META/mounted.json")"
  test -n "$KILL_PID" && test "$KILL_PID" -gt 0
  kill -9 "$KILL_PID"
  sleep 0.3

  # Must detect dead worker / stale mount and self-heal on mount without losing data
  "$COWGIT" -C "$BASE" --json worktree list | python3 -c '
import json, sys
d = json.load(sys.stdin)
by_path = {w["path"]: w for w in d["worktrees"]}
assert by_path["'"$WT_KILL"'"]["mounted"] is False, by_path["'"$WT_KILL"'"]
'
  "$COWGIT" -C "$BASE" worktree mount "$WT_KILL" >/dev/null
  grep -qx 'survive-sigkill' "$WT_KILL/untracked_sigkill.txt"
  grep -q 'edited-before-kill' "$WT_KILL/README.md"
  "$COWGIT" -C "$BASE" worktree remove --force "$WT_KILL" >/dev/null
  git -C "$BASE" branch -D feat/chaos-sigkill >/dev/null
fi

echo "--- 12) Chaos: PID reuse safety (forged mounted.json must never kill innocent process) ---"
if [ "$(uname -s)" = "Linux" ]; then
  WT_PID="$WORK/wt_pid_reuse"
  "$COWGIT" -C "$BASE" worktree add "$WT_PID" -b feat/chaos-pid >/dev/null
  META_DIR="$("$COWGIT" -C "$BASE" --json worktree list | python3 -c '
import json, sys, os
d = json.load(sys.stdin)
for w in d["worktrees"]:
    if w["path"] == "'"$WT_PID"'":
        # Derive meta dir from .cowgit/worktrees/<id>/meta
        print(w["id"])
        break
')"
  "$COWGIT" -C "$BASE" worktree unmount "$WT_PID" >/dev/null

  sleep 30 &
  INNOCENT_PID=$!
  COWGIT_META="$(find "$(dirname "$BASE")/.cowgit/worktrees" -maxdepth 2 -name meta -type d | grep "$META_DIR" | head -n 1)"
  test -d "$COWGIT_META"
  printf '{"pid": %s, "frontend": "fuse3", "mount_point": "%s"}\n' "$INNOCENT_PID" "$WT_PID" > "$COWGIT_META/mounted.json"

  # Status must see it as unmounted (cmdline != plyfs-fuse-overlay), and unmount must NOT kill INNOCENT_PID
  "$COWGIT" -C "$BASE" --json worktree list | python3 -c '
import json, sys
d = json.load(sys.stdin)
by_path = {w["path"]: w for w in d["worktrees"]}
assert by_path["'"$WT_PID"'"]["mounted"] is False, by_path["'"$WT_PID"'"]
'
  "$COWGIT" -C "$BASE" worktree unmount "$WT_PID" >/dev/null
  kill -0 "$INNOCENT_PID"
  kill "$INNOCENT_PID" >/dev/null 2>&1 || true
  wait "$INNOCENT_PID" >/dev/null 2>&1 || true

  "$COWGIT" -C "$BASE" worktree remove --force "$WT_PID" >/dev/null
  git -C "$BASE" branch -D feat/chaos-pid >/dev/null
fi

echo "--- 13) Chaos: EBUSY lock-holder diagnostics & non-empty unmounted dir guard ---"
if [ "$(uname -s)" = "Linux" ]; then
  WT_BUSY="$WORK/wt_busy_guard"
  "$COWGIT" -C "$BASE" worktree add "$WT_BUSY" -b feat/chaos-busy >/dev/null

  # Hold cwd inside the mountpoint from a background subshell
  (cd "$WT_BUSY" && sleep 15) &
  HOLDER_PID=$!
  sleep 0.3

  BUSY_ERR="$("$COWGIT" -C "$BASE" worktree unmount "$WT_BUSY" 2>&1 || true)"
  echo "$BUSY_ERR" | grep -q 'busy'
  echo "$BUSY_ERR" | grep -q "PID $HOLDER_PID"

  kill "$HOLDER_PID" >/dev/null 2>&1 || true
  wait "$HOLDER_PID" >/dev/null 2>&1 || true

  "$COWGIT" -C "$BASE" worktree unmount "$WT_BUSY" >/dev/null

  # Drop an accidental file into the unmounted mountpoint -> remount MUST refuse so it isn't shadowed
  printf 'accidental-write\n' > "$WT_BUSY/accidental.txt"
  NONEMPTY_ERR="$("$COWGIT" -C "$BASE" worktree mount "$WT_BUSY" 2>&1 || true)"
  echo "$NONEMPTY_ERR" | grep -q 'non-empty'
  echo "$NONEMPTY_ERR" | grep -q 'accidental.txt'

  rm -f "$WT_BUSY/accidental.txt"
  "$COWGIT" -C "$BASE" worktree mount "$WT_BUSY" >/dev/null
  "$COWGIT" -C "$BASE" worktree remove --force "$WT_BUSY" >/dev/null
  git -C "$BASE" branch -D feat/chaos-busy >/dev/null
fi

echo "--- 14) Chaos: Spaces in mountpoint path (/proc/mounts \\040) & git worktree prune protection ---"
if [ "$(uname -s)" = "Linux" ]; then
  WT_SPACE="$WORK/wt with spaces"
  "$COWGIT" -C "$BASE" worktree add "$WT_SPACE" -b feat/chaos-space >/dev/null
  printf 'space-untracked\n' > "$WT_SPACE/space_file.txt"

  # Must report mounted=True even though /proc/mounts encodes spaces as \040
  "$COWGIT" -C "$BASE" --json worktree list | python3 -c '
import json, sys
d = json.load(sys.stdin)
by_path = {w["path"]: w for w in d["worktrees"]}
assert by_path["'"$WT_SPACE"'"]["mounted"] is True, by_path["'"$WT_SPACE"'"]
'

  # Unmount and run `git worktree prune` -> locked worktree metadata MUST survive
  "$COWGIT" -C "$BASE" worktree unmount "$WT_SPACE" >/dev/null
  git -C "$BASE" worktree prune
  git -C "$BASE" worktree list | grep -q 'wt with spaces'

  # Remount and verify untracked file & git status are completely intact
  "$COWGIT" -C "$BASE" worktree mount "$WT_SPACE" >/dev/null
  grep -qx 'space-untracked' "$WT_SPACE/space_file.txt"
  git -C "$WT_SPACE" status --short | grep -q 'space_file.txt'

  "$COWGIT" -C "$BASE" worktree remove --force "$WT_SPACE" >/dev/null
  git -C "$BASE" branch -D feat/chaos-space >/dev/null
fi


echo "--- 15) Chaos Wave 2: SlabUpper (--upper-backend slab) SIGKILL crash recovery (untracked + edit + whiteout) ---"
if [ "$(uname -s)" = "Linux" ]; then
  WT_SLAB="$WORK/wt_slab_sigkill"
  "$COWGIT" -C "$BASE" worktree add "$WT_SLAB" --upper-backend slab -b feat/chaos-slab-kill >/dev/null
  mkdir -p "$WT_SLAB/nested/deep"
  printf 'slab-untracked-payload\n' > "$WT_SLAB/nested/deep/keep.txt"
  printf 'slab-edit-before-kill\n' >> "$WT_SLAB/README.md"
  rm -f "$WT_SLAB/src/app.py"

  SLAB_ID="$("$COWGIT" -C "$BASE" --json worktree list | python3 -c '
import json, sys
d = json.load(sys.stdin)
for w in d["worktrees"]:
    if w["path"] == "'"$WT_SLAB"'":
        print(w["id"])
        break
')"
  SLAB_META="$(find "$(dirname "$BASE")/.cowgit/worktrees" -maxdepth 2 -name meta -type d | grep "$SLAB_ID" | head -n 1)"
  SLAB_PID="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["pid"])' "$SLAB_META/mounted.json")"
  kill -9 "$SLAB_PID"
  sleep 0.3

  # Remount must self-heal ENOTCONN and replay SlabUpper WAL cleanly
  "$COWGIT" -C "$BASE" worktree mount "$WT_SLAB" >/dev/null
  grep -qx 'slab-untracked-payload' "$WT_SLAB/nested/deep/keep.txt"
  grep -q 'slab-edit-before-kill' "$WT_SLAB/README.md"
  test ! -e "$WT_SLAB/src/app.py"
  "$COWGIT" -C "$BASE" worktree remove --force "$WT_SLAB" >/dev/null
  git -C "$BASE" branch -D feat/chaos-slab-kill >/dev/null
fi

echo "--- 16) Chaos Wave 2: MCP worktree_add reboot-conflict guard + EBUSY remove non-destructive abort + recover ---"
if [ "$(uname -s)" = "Linux" ]; then
  WT_MCP_C="$WORK/wt_mcp_chaos"
  "$COWGIT" -C "$BASE" worktree add "$WT_MCP_C" -b feat/chaos-mcp >/dev/null
  printf 'mcp-precious\n' > "$WT_MCP_C/precious.txt"

  # 16a) EBUSY worktree remove MUST abort cleanly without deleting metadata or untracked files
  (cd "$WT_MCP_C" && sleep 15) &
  RM_HOLDER=$!
  sleep 0.3
  RM_ERR="$("$COWGIT" -C "$BASE" worktree remove --force "$WT_MCP_C" 2>&1 || true)"
  echo "$RM_ERR" | grep -q 'busy'
  echo "$RM_ERR" | grep -q "PID $RM_HOLDER"
  kill "$RM_HOLDER" >/dev/null 2>&1 || true
  wait "$RM_HOLDER" >/dev/null 2>&1 || true
  grep -qx 'mcp-precious' "$WT_MCP_C/precious.txt"

  # 16b) Drop FUSE mount (reboot simulation), verify MCP worktree_add blocks & worktree_list flags pending_remount
  fusermount3 -u "$WT_MCP_C" >/dev/null 2>&1 || umount "$WT_MCP_C" >/dev/null 2>&1 || true
  sleep 0.3
  python3 - "$COWGIT" "$BASE" "$WT_MCP_C" << 'PYMCP'
import json, subprocess, sys
cowgit_bin, base_repo, wt_path = sys.argv[1], sys.argv[2], sys.argv[3]
reqs = [
    {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"chaos","version":"1"}}},
    {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"worktree_list","arguments":{"base_repo":base_repo}}},
    {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"worktree_add","arguments":{"base_repo":base_repo,"path":wt_path,"branch":"feat/should-not-leak","create_branch":True}}},
]
inp = "\n".join(json.dumps(r) for r in reqs) + "\n"
p = subprocess.run([cowgit_bin, "mcp"], input=inp, text=True, capture_output=True, check=True)
resps = {json.loads(line)["id"]: json.loads(line) for line in p.stdout.splitlines() if line.strip()}
wl = json.loads(resps[2]["result"]["content"][0]["text"])
by_path = {w["path"]: w for w in wl["worktrees"]}
assert by_path[wt_path]["pending_remount"] is True, by_path[wt_path]
assert by_path[wt_path]["desired_state"] == "mounted", by_path[wt_path]
assert resps[3]["result"].get("isError") is True, resps[3]
err_txt = resps[3]["result"]["content"][0]["text"]
assert "ERR_UNMOUNTED_ENTRY_CONFLICT" in err_txt, err_txt
PYMCP
  # Branch must NOT have been leaked by rejected MCP worktree_add
  if git -C "$BASE" show-ref --verify --quiet refs/heads/feat/should-not-leak; then
    echo "ERROR: rejected MCP worktree_add leaked branch" >&2
    exit 1
  fi

  # 16c) `cowgit recover` restores WT_MCP_C with untracked data intact
  "$COWGIT" -C "$BASE" recover >/dev/null
  grep -qx 'mcp-precious' "$WT_MCP_C/precious.txt"
  "$COWGIT" -C "$BASE" worktree remove --force "$WT_MCP_C" >/dev/null
  git -C "$BASE" branch -D feat/chaos-mcp >/dev/null
fi


echo "--- 17) Chaos Wave 3: 4-way concurrent worktree add & remove registry locking stress ---"
if [ "$(uname -s)" = "Linux" ]; then
  PIDS=""
  for idx in 1 2 3 4; do
    "$COWGIT" -C "$BASE" worktree add "$WORK/wt_conc_$idx" -b "feat/chaos-conc-$idx" >/dev/null &
    PIDS="$PIDS $!"
  done
  for p in $PIDS; do
    wait "$p"
  done
  "$COWGIT" -C "$BASE" --json worktree list | python3 -c '
import json, sys
d = json.load(sys.stdin)
paths = {w["path"]: w["mounted"] for w in d["worktrees"]}
for idx in (1, 2, 3, 4):
    p = "'"$WORK"'/wt_conc_" + str(idx)
    assert paths.get(p) is True, (p, paths)
'
  for idx in 1 2 3 4; do
    printf 'conc-%s\n' "$idx" > "$WORK/wt_conc_$idx/marker.txt"
  done
  for idx in 1 2 3 4; do
    grep -qx "conc-$idx" "$WORK/wt_conc_$idx/marker.txt"
  done
  PIDS=""
  for idx in 1 2 3 4; do
    "$COWGIT" -C "$BASE" worktree remove --force --purge "$WORK/wt_conc_$idx" >/dev/null &
    PIDS="$PIDS $!"
  done
  for p in $PIDS; do
    wait "$p"
  done
  "$COWGIT" -C "$BASE" --json worktree list | python3 -c '
import json, sys
d = json.load(sys.stdin)
paths = {w["path"] for w in d["worktrees"]}
for idx in (1, 2, 3, 4):
    assert ("'"$WORK"'/wt_conc_" + str(idx)) not in paths, paths
'
  git -C "$BASE" branch -D feat/chaos-conc-1 feat/chaos-conc-2 feat/chaos-conc-3 feat/chaos-conc-4 >/dev/null
fi

echo "--- 18) Chaos Wave 3: Soft-trash restore path-traversal guard & untracked data recovery ---"
if [ "$(uname -s)" = "Linux" ]; then
  WT_TRASH="$WORK/wt_trash_test"
  "$COWGIT" -C "$BASE" worktree add "$WT_TRASH" -b feat/chaos-trash >/dev/null
  printf 'salvage-me-from-trash\n' > "$WT_TRASH/lost_treasure.txt"
  # Remove WITHOUT --purge so it lands in 7-day soft-trash
  "$COWGIT" -C "$BASE" worktree remove --force "$WT_TRASH" >/dev/null

  # Traversal attempt must be rejected
  TRAV_ERR="$("$COWGIT" -C "$BASE" trash restore '../escape' 2>&1 || true)"
  echo "$TRAV_ERR" | grep -q 'invalid trash item name'

  TRASH_NAME="$("$COWGIT" -C "$BASE" --json trash list | python3 -c '
import json, sys
d = json.load(sys.stdin)
matches = [it["name"] for it in d["items"] if "chaos-trash" in it["name"]]
assert matches, d
print(matches[-1])
')"
  RESTORE_DIR="$WORK/trash_restored_out"
  "$COWGIT" -C "$BASE" trash restore "$TRASH_NAME" --to "$RESTORE_DIR" >/dev/null
  grep -qx 'salvage-me-from-trash' "$RESTORE_DIR/cow/lost_treasure.txt"
  rm -rf "$RESTORE_DIR"
  "$COWGIT" -C "$BASE" trash purge --all >/dev/null
  git -C "$BASE" branch -D feat/chaos-trash >/dev/null
fi

echo "--- 19) Phase 1: Zero-pollution cowgit enable/disable & config layering (.git/cowgit.toml > global > .cowgit.toml) ---"
if [ "$(uname -s)" = "Linux" ]; then
  ZREPO="$WORK/zero_pollution_repo"
  mkdir -p "$ZREPO"
  git -C "$ZREPO" init -q
  git -C "$ZREPO" config user.email "e2e@plyfs.local"
  git -C "$ZREPO" config user.name "PlyFS E2E"
  printf 'hello\n' > "$ZREPO/README.md"
  git -C "$ZREPO" add README.md
  git -C "$ZREPO" commit -q -m "init"

  # 19a) `cowgit enable` writes `.git/cowgit.toml` without polluting `git status`
  "$COWGIT" -C "$ZREPO" --json enable | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is True and d["enabled"] is True, d
assert d["config_file"].endswith("/.git/cowgit.toml"), d
'
  [ -z "$(git -C "$ZREPO" status --porcelain)" ]

  # 19b) Global PLYFS_CONFIG sets mount_base; `.git/cowgit.toml` overrides it
  GCFG="$WORK/global_plyfs_config.toml"
  GMB="$WORK/global_mounts"
  LMB="$WORK/local_mounts"
  printf 'mount_base = "%s"\nshim_dirs = ["%s"]\n' "$GMB" "$WORK" > "$GCFG"

  PLYFS_CONFIG="$GCFG" "$COWGIT" -C "$ZREPO" --json worktree add -b feat/global-mb | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is True, d
assert d["path"].startswith("'"$GMB"'/"), d
'
  "$COWGIT" -C "$ZREPO" worktree remove --force --purge "$GMB/"* >/dev/null
  git -C "$ZREPO" branch -D feat/global-mb >/dev/null

  # Now set mount_base in `.git/cowgit.toml` — must override global PLYFS_CONFIG
  printf '\nmount_base = "%s"\n' "$LMB" >> "$ZREPO/.git/cowgit.toml"
  PLYFS_CONFIG="$GCFG" "$COWGIT" -C "$ZREPO" --json worktree add -b feat/local-mb | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is True, d
assert d["path"].startswith("'"$LMB"'/"), d
'
  "$COWGIT" -C "$ZREPO" worktree remove --force --purge "$LMB/"* >/dev/null
  git -C "$ZREPO" branch -D feat/local-mb >/dev/null

  # 19c) `cowgit disable` updates `enabled = false` while preserving `mount_base`
  "$COWGIT" -C "$ZREPO" --json disable | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is True and d["enabled"] is False, d
'
  grep -q '^enabled = false$' "$ZREPO/.git/cowgit.toml"
  grep -q "^mount_base = \"$LMB\"$" "$ZREPO/.git/cowgit.toml"
  [ -z "$(git -C "$ZREPO" status --porcelain)" ]
fi

echo "--- 20) Phase 1: MCP self-recovery (worktree_mount & recover) + auto >7-day trash GC ---"
if [ "$(uname -s)" = "Linux" ]; then
  WT_MCP="$WORK/wt_mcp_rec"
  "$COWGIT" -C "$BASE" worktree add "$WT_MCP" -b feat/mcp-recover >/dev/null
  printf 'keep-me-across-mcp-remount\n' > "$WT_MCP/agent_note.txt"
  "$COWGIT" -C "$BASE" unmount "$WT_MCP" >/dev/null

  # Run MCP JSON-RPC session: tools/list (21 tools), worktree_add conflict -> worktree_mount -> verify file
  python3 - "$COWGIT" "$BASE" "$WT_MCP" << 'PYEOF'
import json, subprocess, sys

cowgit, base, wt_path = sys.argv[1], sys.argv[2], sys.argv[3]
reqs = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "worktree_add", "arguments": {"base_repo": base, "path": wt_path, "branch": "feat/mcp-dup"}}},
    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "worktree_mount", "arguments": {"base_repo": base, "path": wt_path}}},
]
payload = "".join(json.dumps(r) + "\n" for r in reqs)
proc = subprocess.run([cowgit, "mcp"], input=payload, text=True, capture_output=True, check=True)
resps = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
by_id = {r["id"]: r for r in resps}

tools = [t["name"] for t in by_id[2]["result"]["tools"]]
assert "worktree_mount" in tools and "recover" in tools, tools
assert len(tools) >= 21, len(tools)

c3 = json.loads(by_id[3]["result"]["content"][0]["text"])
assert c3["error_code"] == "ERR_UNMOUNTED_ENTRY_CONFLICT", c3
assert "worktree_mount" in c3["hint"], c3

c4 = json.loads(by_id[4]["result"]["content"][0]["text"])
assert c4["ok"] is True and c4["status"] == "mounted", c4
PYEOF

  grep -qx 'keep-me-across-mcp-remount' "$WT_MCP/agent_note.txt"

  # Simulate worker crash & recover via MCP `recover` tool
  WT_PID="$("$COWGIT" -C "$BASE" --json status "$WT_MCP" | python3 -c 'import json, sys; print(json.load(sys.stdin)["pid"])')"
  kill -9 "$WT_PID" 2>/dev/null || true
  sleep 0.4
  fusermount3 -uz "$WT_MCP" 2>/dev/null || true
  sleep 0.2

  python3 - "$COWGIT" "$BASE" "$WT_MCP" << 'PYEOF'
import json, subprocess, sys

cowgit, base, wt_path = sys.argv[1], sys.argv[2], sys.argv[3]
reqs = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "recover", "arguments": {"base_repo": base}}},
]
payload = "".join(json.dumps(r) + "\n" for r in reqs)
proc = subprocess.run([cowgit, "mcp"], input=payload, text=True, capture_output=True, check=True)
resps = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
by_id = {r["id"]: r for r in resps}
c2 = json.loads(by_id[2]["result"]["content"][0]["text"])
assert c2["ok"] is True and c2["recovered"] >= 1, c2
PYEOF

  grep -qx 'keep-me-across-mcp-remount' "$WT_MCP/agent_note.txt"
  "$COWGIT" -C "$BASE" worktree remove --force --purge "$WT_MCP" >/dev/null
  git -C "$BASE" branch -D feat/mcp-recover >/dev/null

  # Auto >7-day trash GC check
  TRASH_DIR="$("$COWGIT" -C "$BASE" --json trash list | python3 -c 'import json, sys; print(json.load(sys.stdin)["trash_root"])')"
  mkdir -p "$TRASH_DIR/expired_gc_item" "$TRASH_DIR/fresh_gc_item"
  touch -d "10 days ago" "$TRASH_DIR/expired_gc_item"
  "$COWGIT" -C "$BASE" recover >/dev/null
  [ ! -d "$TRASH_DIR/expired_gc_item" ]
  [ -d "$TRASH_DIR/fresh_gc_item" ]
  rm -rf "$TRASH_DIR/fresh_gc_item"
fi

echo "--- 21) Phase 2: Scratch/Ephemeral Submount bypassing SlabUpper WAL & excluded from diff/apply ---"
if [ "$(uname -s)" = "Linux" ]; then
  SB_SCRATCH_JSON="$("$COWGIT" -C "$BASE" --json sandbox create --name scratch-slab --upper slab --scratch target)"
  SB_SCRATCH_ID="$(printf '%s' "$SB_SCRATCH_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
  SB_SCRATCH_VIEW="$(printf '%s' "$SB_SCRATCH_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["view_path"])')"
  SB_SCRATCH_COW="$(printf '%s' "$SB_SCRATCH_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["cow_dir"])')"
  SB_SCRATCH_STORE="$(dirname "$SB_SCRATCH_COW")"

  mkdir -p "$SB_SCRATCH_VIEW/target/debug"
  printf 'heavy-build-artifact\n' > "$SB_SCRATCH_VIEW/target/debug/app.o"
  printf 'real-source-change\n' > "$SB_SCRATCH_VIEW/phase2_src.txt"

  grep -qx 'heavy-build-artifact' "$SB_SCRATCH_VIEW/target/debug/app.o"
  # When plyfs-fuse-overlay supports --scratch, artifact lands directly in native host scratch dir (bypassing SlabUpper WAL)
  OVERLAY_BIN="$(dirname "$COWGIT")/plyfs-fuse-overlay"
  [ -x "$OVERLAY_BIN" ] || OVERLAY_BIN="plyfs-fuse-overlay"
  if "$OVERLAY_BIN" --help 2>&1 | grep -q -- '--scratch'; then
    grep -qx 'heavy-build-artifact' "$SB_SCRATCH_STORE/scratch/target/debug/app.o"
  fi

  # Diff must contain ONLY phase2_src.txt and ZERO target/* entries
  "$COWGIT" -C "$BASE" --json sandbox diff "$SB_SCRATCH_ID" | python3 -c '
import json, sys
d = json.load(sys.stdin)
paths = [c["path"] for c in d.get("changes", [])]
assert "phase2_src.txt" in paths, paths
assert not any(p == "target" or p.startswith("target/") for p in paths), paths
'
  "$COWGIT" -C "$BASE" sandbox apply "$SB_SCRATCH_ID" >/dev/null
  grep -qx 'real-source-change' "$BASE/phase2_src.txt"
  [ ! -e "$BASE/target/debug/app.o" ]
  rm -f "$BASE/phase2_src.txt"
  "$COWGIT" -C "$BASE" sandbox destroy "$SB_SCRATCH_ID" --force --purge >/dev/null
fi

echo "--- 22) Phase 2: Declarative Ecosystem Profiles (env inspect, auto-scratch, --no-profile & env injection) ---"
if [ "$(uname -s)" = "Linux" ]; then
  PREPO="$WORK/profile_polyglot_repo"
  mkdir -p "$PREPO"
  git -C "$PREPO" init -q
  git -C "$PREPO" config user.email "e2e@plyfs.local"
  git -C "$PREPO" config user.name "PlyFS E2E"
  printf '[package]\nname = "demo"\nversion = "0.1.0"\n' > "$PREPO/Cargo.toml"
  printf '{"name":"demo"}\n' > "$PREPO/package.json"
  printf '{"lockfileVersion":3}\n' > "$PREPO/package-lock.json"
  printf '[project]\nname = "demo"\n' > "$PREPO/pyproject.toml"
  git -C "$PREPO" add Cargo.toml package.json package-lock.json pyproject.toml
  git -C "$PREPO" commit -q -m "polyglot init"

  # 22a) `cowgit env inspect` detects Rust, Node, Python profiles transparently
  "$COWGIT" -C "$PREPO" --json env inspect | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is True and d["disabled"] is False, d
for p in ("rust", "node", "python"):
    assert p in d["profiles"], d
for sp in ("target", ".next", ".pytest_cache"):
    assert sp in d["scratch_paths"], d
assert any(b["lockfile"] == "package-lock.json" and b["mount_target"] == "node_modules" for b in d["env_bindings"]), d
assert d["env_vars"].get("PYTHONDONTWRITEBYTECODE") == "1", d
'

  # 22b) `--no-profile` disables all profile detection
  "$COWGIT" -C "$PREPO" --json env inspect --no-profile | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is True and d["disabled"] is True, d
assert d["profiles"] == [] and d["scratch_paths"] == [], d
'

  # 22c) Auto-profile routes `target/` to scratch (zero diff noise), whereas `--no-profile` keeps `target/` in CoW upper
  PSB_AUTO="$("$COWGIT" -C "$PREPO" --json sandbox create --name prof-auto)"
  PSB_AUTO_ID="$(printf '%s' "$PSB_AUTO" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
  PSB_AUTO_VIEW="$(printf '%s' "$PSB_AUTO" | python3 -c 'import json,sys; print(json.load(sys.stdin)["view_path"])')"
  mkdir -p "$PSB_AUTO_VIEW/target"
  printf 'cargo-out\n' > "$PSB_AUTO_VIEW/target/auto.bin"
  "$COWGIT" -C "$PREPO" --json sandbox diff "$PSB_AUTO_ID" | python3 -c '
import json, sys
d = json.load(sys.stdin)
paths = [c["path"] for c in d.get("changes", [])]
assert not any(p.startswith("target") for p in paths), paths
'
  "$COWGIT" -C "$PREPO" sandbox destroy "$PSB_AUTO_ID" --force --purge >/dev/null

  PSB_RAW="$("$COWGIT" -C "$PREPO" --json sandbox create --name prof-raw --no-profile)"
  PSB_RAW_ID="$(printf '%s' "$PSB_RAW" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
  PSB_RAW_VIEW="$(printf '%s' "$PSB_RAW" | python3 -c 'import json,sys; print(json.load(sys.stdin)["view_path"])')"
  mkdir -p "$PSB_RAW_VIEW/target"
  printf 'raw-cow-out\n' > "$PSB_RAW_VIEW/target/raw.bin"
  "$COWGIT" -C "$PREPO" --json sandbox diff "$PSB_RAW_ID" | python3 -c '
import json, sys
d = json.load(sys.stdin)
paths = [c["path"] for c in d.get("changes", [])]
assert "target/raw.bin" in paths, paths
'
  "$COWGIT" -C "$PREPO" sandbox destroy "$PSB_RAW_ID" --force --purge >/dev/null

  # 22d) `cowgit run` injects PYTHONDONTWRITEBYTECODE=1 by default, and skips it with --no-profile
  ENV_OUT_ON="$WORK/prof_env_on.txt"
  ENV_OUT_OFF="$WORK/prof_env_off.txt"
  env -u PYTHONDONTWRITEBYTECODE "$COWGIT" -C "$PREPO" run --on-exit discard -- sh -c 'printf "%s" "${PYTHONDONTWRITEBYTECODE:-UNSET}" > "'"$ENV_OUT_ON"'"' >/dev/null
  grep -qx '1' "$ENV_OUT_ON"
  env -u PYTHONDONTWRITEBYTECODE "$COWGIT" -C "$PREPO" run --no-profile --on-exit discard -- sh -c 'printf "%s" "${PYTHONDONTWRITEBYTECODE:-UNSET}" > "'"$ENV_OUT_OFF"'"' >/dev/null
  grep -qx 'UNSET' "$ENV_OUT_OFF"
fi

echo "--- 23) Phase 3: Lockfile-Hash Env Index (env register/resolve & worktree add --env auto) ---"
if [ "$(uname -s)" = "Linux" ]; then
  P3_STORE="$WORK/env_store_p3"
  P3_REPO="$WORK/lockfile_env_repo"
  P3_DEPS_V1="$WORK/deps_node_v1"
  mkdir -p "$P3_STORE" "$P3_REPO" "$P3_DEPS_V1/left-pad"
  printf 'module.exports = "v1-from-env";\n' > "$P3_DEPS_V1/left-pad/index.js"

  git -C "$P3_REPO" init -q
  git -C "$P3_REPO" config user.email "e2e@plyfs.local"
  git -C "$P3_REPO" config user.name "PlyFS E2E"
  printf '{"name":"p3-demo"}\n' > "$P3_REPO/package.json"
  printf '{"lockfileVersion":3,"version":"1.0.0"}\n' > "$P3_REPO/package-lock.json"
  git -C "$P3_REPO" add package.json package-lock.json
  git -C "$P3_REPO" commit -q -m "v1 lockfile"

  git -C "$P3_REPO" checkout -q -b branch-v2
  printf '{"lockfileVersion":3,"version":"2.0.0-different"}\n' > "$P3_REPO/package-lock.json"
  git -C "$P3_REPO" commit -q -am "v2 lockfile"
  git -C "$P3_REPO" checkout -q -

  # 23a) Register v1 deps keyed by exact SHA-256 of v1 package-lock.json
  PLYFS_ENV_STORE="$P3_STORE" "$COWGIT" --json env register "$P3_DEPS_V1" \
    --lockfile "$P3_REPO/package-lock.json" --mount node_modules --name node-v1 | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is True and len(d["lockfile_sha256"]) == 64, d
'

  # 23b) `env resolve` hits on HEAD (v1) and misses on branch-v2 (different lockfile hash)
  PLYFS_ENV_STORE="$P3_STORE" "$COWGIT" -C "$P3_REPO" --json env resolve | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is True, d
ms = [m for m in d["matches"] if m["lockfile"] == "package-lock.json"]
assert len(ms) == 1 and ms[0]["matched"] is True and ms[0]["mount_target"] == "node_modules", ms
'
  PLYFS_ENV_STORE="$P3_STORE" "$COWGIT" -C "$P3_REPO" --json env resolve --ref branch-v2 | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is True, d
ms = [m for m in d["matches"] if m["lockfile"] == "package-lock.json"]
assert len(ms) == 1 and ms[0]["matched"] is False, ms
'

  # 23c) `worktree add --env auto` mounts v1 node_modules on matching lockfile, NEVER on mismatched branch-v2
  WT_ENV_HIT="$WORK/wt_p3_env_hit"
  WT_ENV_MISS="$WORK/wt_p3_env_miss"
  PLYFS_ENV_STORE="$P3_STORE" "$COWGIT" -C "$P3_REPO" --json worktree add "$WT_ENV_HIT" -b feat/p3-hit --env auto | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is True and len(d.get("env_submounts", [])) == 1, d
'
  grep -q 'v1-from-env' "$WT_ENV_HIT/node_modules/left-pad/index.js"

  PLYFS_ENV_STORE="$P3_STORE" "$COWGIT" -C "$P3_REPO" --json worktree add "$WT_ENV_MISS" -b feat/p3-miss branch-v2 --env auto | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is True and d.get("env_submounts", []) == [], d
'
  [ ! -e "$WT_ENV_MISS/node_modules/left-pad/index.js" ]

  "$COWGIT" -C "$P3_REPO" worktree remove "$WT_ENV_HIT" --force --purge >/dev/null
  "$COWGIT" -C "$P3_REPO" worktree remove "$WT_ENV_MISS" --force --purge >/dev/null
fi

echo "--- 24) Phase 3: General Non-Git Directory Sandbox (cowgit env sandbox & cowgit env run) ---"
if [ "$(uname -s)" = "Linux" ]; then
  PLAIN_DIR="$WORK/plain_non_git_workspace"
  mkdir -p "$PLAIN_DIR/sub"
  printf 'mode=prod\n' > "$PLAIN_DIR/config.ini"
  printf 'hello-plain\n' > "$PLAIN_DIR/sub/data.txt"

  # 24a) Create non-Git sandbox via `cowgit env sandbox create`
  PSB_OUT="$("$COWGIT" --json env sandbox create "$PLAIN_DIR" --name plain-sb)"
  PSB_ID="$(printf '%s' "$PSB_OUT" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is True and d["git_dir"] == "", d
print(d["id"])
')"
  PSB_VIEW="$(printf '%s' "$PSB_OUT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["view_path"])')"

  grep -qx 'mode=prod' "$PSB_VIEW/config.ini"
  [ ! -e "$PSB_VIEW/.git" ]

  # 24b) Mutate inside sandbox -> original plain dir untouched
  printf 'mode=staging\n' > "$PSB_VIEW/config.ini"
  printf 'created-in-sandbox\n' > "$PSB_VIEW/extra.txt"
  grep -qx 'mode=prod' "$PLAIN_DIR/config.ini"
  [ ! -e "$PLAIN_DIR/extra.txt" ]

  # 24c) `env sandbox diff` reports both changes; `promote` cleanly rejects non-Git sandbox
  "$COWGIT" -C "$PLAIN_DIR" --json env sandbox diff "$PSB_ID" | python3 -c '
import json, sys
d = json.load(sys.stdin)
paths = [c["path"] for c in d.get("changes", [])]
assert "config.ini" in paths and "extra.txt" in paths, paths
'
  PROMOTE_ERR="$("$COWGIT" -C "$PLAIN_DIR" env sandbox promote "$PSB_ID" --branch nope 2>&1 || true)"
  echo "$PROMOTE_ERR" | grep -q 'Git-backed sandbox'

  # 24c2) Snapshot + reset with relative symlink must preserve both target file and symlink (no fs::relative deref bug)
  ln -s config.ini "$PSB_VIEW/cfg-link.ini"
  PSB_SNAP="$("$COWGIT" -C "$PLAIN_DIR" --json env sandbox snapshot "$PSB_ID" --label sym-cp | python3 -c 'import json,sys; print(json.load(sys.stdin)["snapshot_id"])')"
  printf 'mode=broken
' > "$PSB_VIEW/config.ini"
  "$COWGIT" -C "$PLAIN_DIR" env sandbox reset "$PSB_ID" --snapshot "$PSB_SNAP" >/dev/null
  grep -qx 'mode=staging' "$PSB_VIEW/config.ini"
  [ -L "$PSB_VIEW/cfg-link.ini" ]

  # 24d) `env sandbox apply` writes changes back to plain dir, then `destroy` cleans up
  "$COWGIT" -C "$PLAIN_DIR" env sandbox apply "$PSB_ID" >/dev/null
  grep -qx 'mode=staging' "$PLAIN_DIR/config.ini"
  grep -qx 'created-in-sandbox' "$PLAIN_DIR/extra.txt"
  "$COWGIT" -C "$PLAIN_DIR" env sandbox destroy "$PSB_ID" --force --purge >/dev/null

  # 24e) `cowgit env run` works on non-Git directory with automatic discard
  "$COWGIT" -C "$PLAIN_DIR" env run --on-exit discard -- sh -c 'printf "tmp\n" > ephemeral.txt && grep -qx "mode=staging" config.ini' >/dev/null
  [ ! -e "$PLAIN_DIR/ephemeral.txt" ]
fi

echo "--- 25) Container reboot recovery: worktree remount, --adopt-stray, and non-systemd shell_profile service fallback ---"
if [ "$(uname -s)" = "Linux" ]; then
  WT_STRAY="$WORK/wt_stray_adopt"
  "$COWGIT" -C "$BASE" worktree add "$WT_STRAY" -b feat/stray-adopt >/dev/null
  printf 'pre-reboot-upper\n' > "$WT_STRAY/before_reboot.txt"

  # Simulate container reboot dropping FUSE mount while desired_state stays "mounted"
  fusermount3 -u "$WT_STRAY" >/dev/null 2>&1 || umount "$WT_STRAY" >/dev/null 2>&1 || true
  sleep 0.3

  # Simulate an agent writing a stray file into the unmounted mountpoint directory
  mkdir -p "$WT_STRAY/tests/local"
  printf 'stray-script-payload\n' > "$WT_STRAY/tests/local/stray_probe.sh"

  # 25a) Default `worktree remount <path>` must refuse without shadowing and suggest `--adopt-stray`
  STRAY_ERR="$("$COWGIT" -C "$BASE" worktree remount "$WT_STRAY" 2>&1 || true)"
  echo "$STRAY_ERR" | grep -q -- '--adopt-stray'
  grep -qx 'stray-script-payload' "$WT_STRAY/tests/local/stray_probe.sh"

  # 25b) `worktree remount <path> --adopt-stray` migrates stray files into mounted upper layer cleanly
  ADOPT_JSON="$("$COWGIT" -C "$BASE" --json worktree remount "$WT_STRAY" --adopt-stray)"
  printf '%s' "$ADOPT_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is True and d["adopted_stray"] >= 1, d
'
  grep -qx 'pre-reboot-upper' "$WT_STRAY/before_reboot.txt"
  grep -qx 'stray-script-payload' "$WT_STRAY/tests/local/stray_probe.sh"
  git -C "$WT_STRAY" rev-parse --is-inside-work-tree | grep -qx 'true'

  # 25c) `worktree remount` (no target) + `--quiet` remounts all pending unmounted worktrees
  fusermount3 -u "$WT_STRAY" >/dev/null 2>&1 || umount "$WT_STRAY" >/dev/null 2>&1 || true
  sleep 0.3
  "$COWGIT" -C "$BASE" worktree remount --quiet
  grep -qx 'pre-reboot-upper' "$WT_STRAY/before_reboot.txt"
  grep -qx 'stray-script-payload' "$WT_STRAY/tests/local/stray_probe.sh"

  # 25d) Non-systemd container `service install|status|uninstall` shell_profile fallback (isolated HOME)
  if ! systemctl --user show-environment >/dev/null 2>&1; then
    TMP_HOME="$WORK/fake_home_service"
    mkdir -p "$TMP_HOME"
    printf '# existing bashrc\n' > "$TMP_HOME/.bashrc"
    SVC_INST="$(HOME="$TMP_HOME" "$COWGIT" --json service install)"
    printf '%s' "$SVC_INST" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is True and d["installed"] is True and d["mechanism"] == "shell_profile", d
'
    grep -q 'cowgit-autoremount' "$TMP_HOME/.profile"
    grep -q 'cowgit-autoremount' "$TMP_HOME/.bashrc"
    HOME="$TMP_HOME" "$COWGIT" --json service status | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is True and d["installed"] is True and d["mechanism"] == "shell_profile", d
'
    HOME="$TMP_HOME" "$COWGIT" --json service uninstall | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is True and d["installed"] is False, d
'
    ! grep -q 'cowgit-autoremount' "$TMP_HOME/.profile"
    ! grep -q 'cowgit-autoremount' "$TMP_HOME/.bashrc"
  fi

  # 25e) git shim zero-overhead on-demand auto-remount after reboot drop
  fusermount3 -u "$WT_STRAY" >/dev/null 2>&1 || umount "$WT_STRAY" >/dev/null 2>&1 || true
  sleep 0.3
  SHIM_TEST_DIR="$WORK/shim_autoremount_bin"
  mkdir -p "$SHIM_TEST_DIR"
  ln -sf "$COWGIT" "$SHIM_TEST_DIR/git"
  REAL_GIT_BIN="$(command -v git)"
  SHIM_OUT="$(COWGIT_REAL_GIT="$REAL_GIT_BIN" "$SHIM_TEST_DIR/git" -C "$WT_STRAY" status --short 2>&1)"
  echo "$SHIM_OUT" | grep -q 'auto-remounted'
  grep -qx 'pre-reboot-upper' "$WT_STRAY/before_reboot.txt"
  grep -qx 'stray-script-payload' "$WT_STRAY/tests/local/stray_probe.sh"

  # 25f) `cowgit recover --adopt-stray` also migrates stray files into mounted upper layer
  fusermount3 -u "$WT_STRAY" >/dev/null 2>&1 || umount "$WT_STRAY" >/dev/null 2>&1 || true
  sleep 0.3
  printf 'recover-stray-file\n' > "$WT_STRAY/from_recover.txt"
  "$COWGIT" -C "$BASE" recover --adopt-stray >/dev/null
  grep -qx 'recover-stray-file' "$WT_STRAY/from_recover.txt"
  grep -qx 'pre-reboot-upper' "$WT_STRAY/before_reboot.txt"

  "$COWGIT" -C "$BASE" worktree remove --force "$WT_STRAY" --purge >/dev/null
  git -C "$BASE" branch -D feat/stray-adopt >/dev/null
fi

echo "--- 26) Git 3.0 readiness: automatic SHA-256 objectFormat & reftable refStorage compatibility ---"
if [ "$(uname -s)" = "Linux" ]; then
  # 26a) SHA-256 repository (64-char OIDs)
  SHA256_REPO="$WORK/repo_sha256"
  mkdir -p "$SHA256_REPO"
  if git init -q --object-format=sha256 "$SHA256_REPO" 2>/dev/null; then
    git -C "$SHA256_REPO" config user.email "e2e@plyfs.local"
    git -C "$SHA256_REPO" config user.name "PlyFS E2E"
    printf 'hello-sha256\n' > "$SHA256_REPO/app.txt"
    git -C "$SHA256_REPO" add app.txt
    git -C "$SHA256_REPO" commit -q -m "init sha256"
    HEAD_LEN="$(git -C "$SHA256_REPO" rev-parse HEAD | tr -d '\n' | wc -c)"
    [ "$HEAD_LEN" -eq 64 ]

    SB256_JSON="$("$COWGIT" -C "$SHA256_REPO" --json sandbox create --name sb-sha256)"
    SB256_ID="$(printf '%s' "$SB256_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
    SB256_VIEW="$(printf '%s' "$SB256_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["view_path"])')"
    grep -qx 'hello-sha256' "$SB256_VIEW/app.txt"
    git -C "$SB256_VIEW" rev-parse HEAD | grep -qx "$(git -C "$SHA256_REPO" rev-parse HEAD)"
    printf 'updated-in-sha256-sandbox\n' > "$SB256_VIEW/app.txt"
    "$COWGIT" -C "$SHA256_REPO" --json sandbox diff "$SB256_ID" | python3 -c '
import json, sys
d = json.load(sys.stdin)
paths = [c["path"] for c in d.get("changes", [])]
assert "app.txt" in paths, paths
'
    "$COWGIT" -C "$SHA256_REPO" sandbox apply "$SB256_ID" >/dev/null
    grep -qx 'updated-in-sha256-sandbox' "$SHA256_REPO/app.txt"
    "$COWGIT" -C "$SHA256_REPO" sandbox destroy "$SB256_ID" --force --purge >/dev/null
  fi

  # 26b) SHA-256 + reftable repository (Git 3.0 default format, when supported by host git >= 2.45)
  RT_REPO="$WORK/repo_sha256_reftable"
  mkdir -p "$RT_REPO"
  if git init -q --object-format=sha256 --ref-format=reftable "$RT_REPO" 2>/dev/null; then
    git -C "$RT_REPO" config user.email "e2e@plyfs.local"
    git -C "$RT_REPO" config user.name "PlyFS E2E"
    printf 'hello-reftable\n' > "$RT_REPO/rt.txt"
    git -C "$RT_REPO" add rt.txt
    git -C "$RT_REPO" commit -q -m "init reftable"

    SBRT_JSON="$("$COWGIT" -C "$RT_REPO" --json sandbox create --name sb-reftable)"
    SBRT_ID="$(printf '%s' "$SBRT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
    SBRT_VIEW="$(printf '%s' "$SBRT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["view_path"])')"
    grep -qx 'hello-reftable' "$SBRT_VIEW/rt.txt"
    git -C "$SBRT_VIEW" rev-parse HEAD | grep -qx "$(git -C "$RT_REPO" rev-parse HEAD)"
    printf 'updated-in-reftable-sandbox\n' > "$SBRT_VIEW/rt.txt"
    "$COWGIT" -C "$RT_REPO" sandbox apply "$SBRT_ID" >/dev/null
    grep -qx 'updated-in-reftable-sandbox' "$RT_REPO/rt.txt"
    "$COWGIT" -C "$RT_REPO" sandbox destroy "$SBRT_ID" --force --purge >/dev/null
  fi
fi

echo "--- 27) Single-process multi-mount daemon (COWGIT_SINGLE_PROCESS=1) ---"
if [ "$(uname -s)" = "Linux" ]; then
  SP_SOCK="$WORK/sp-daemon.sock"
  WT_SP1="$WORK/wt_single_proc_1"
  WT_SP2="$WORK/wt_single_proc_2"
  COWGIT_SINGLE_PROCESS=1 COWGIT_CACHE_TIMEOUT_SEC=5 COWGIT_DAEMON_SOCK="$SP_SOCK" "$COWGIT" -C "$BASE" worktree add "$WT_SP1" -b feat/sp-1 >/dev/null
  COWGIT_SINGLE_PROCESS=1 COWGIT_CACHE_TIMEOUT_SEC=5 COWGIT_DAEMON_SOCK="$SP_SOCK" "$COWGIT" -C "$BASE" worktree add "$WT_SP2" -b feat/sp-2 >/dev/null

  printf 'from-sp-1\n' > "$WT_SP1/sp_marker.txt"
  printf 'from-sp-2\n' > "$WT_SP2/sp_marker.txt"
  grep -qx 'from-sp-1' "$WT_SP1/sp_marker.txt"
  grep -qx 'from-sp-2' "$WT_SP2/sp_marker.txt"
  test ! -e "$BASE/sp_marker.txt"

  SP_PID="$(python3 - "$BASE" "$WT_SP1" "$WT_SP2" "$SP_SOCK" "$COWGIT" << 'PYSP'
import glob, json, os, subprocess, sys
base, wt1, wt2, sp_sock, cowgit = sys.argv[1:6]
out = subprocess.check_output([cowgit, "-C", base, "--json", "worktree", "list"], text=True)
d = json.loads(out)
by_path = {w["path"]: w for w in d["worktrees"]}
assert by_path[wt1]["mounted"] is True, by_path[wt1]
assert by_path[wt2]["mounted"] is True, by_path[wt2]
id1, id2 = by_path[wt1]["id"], by_path[wt2]["id"]
wt_root = os.path.join(os.path.dirname(base), ".cowgit", "worktrees")
m1 = json.load(open(glob.glob(os.path.join(wt_root, f"*{id1}*", "meta", "mounted.json"))[0]))
m2 = json.load(open(glob.glob(os.path.join(wt_root, f"*{id2}*", "meta", "mounted.json"))[0]))
assert m1["pid"] == m2["pid"] and m1["pid"] > 0, (m1, m2)
assert m1.get("single_process") is True and m2.get("single_process") is True, (m1, m2)
assert m1.get("daemon_sock") == sp_sock and m2.get("daemon_sock") == sp_sock, (m1, m2)
print(m1["pid"])
PYSP
)"
  test -n "$SP_PID" && test "$SP_PID" -gt 0

  # Verify folded 1+N thread count (1 main/control poll thread + 2 FUSE loop threads = 3 threads)
  SP_THREADS="$(awk '/^Threads:/ {print $2}' "/proc/$SP_PID/status" 2>/dev/null || echo 0)"
  echo "single-process daemon threads (2 mounts): $SP_THREADS"
  test "$SP_THREADS" -eq 3

  # Verify control-socket SNAP_ROLLBACK works over multiplexed poll() AND invalidates kernel cache (TTL=5s)
  SB_SP_JSON="$(COWGIT_SINGLE_PROCESS=1 COWGIT_CACHE_TIMEOUT_SEC=5 COWGIT_DAEMON_SOCK="$SP_SOCK" "$COWGIT" -C "$BASE" --json sandbox create --name sb-sp-cache)"
  SB_SP_ID="$(printf '%s' "$SB_SP_JSON" | json_field id)"
  SB_SP_VIEW="$(printf '%s' "$SB_SP_JSON" | json_field view_path)"
  "$COWGIT" -C "$BASE" sandbox snapshot "$SB_SP_ID" --label sp-ckpt1 >/dev/null
  rm -rf "$SB_SP_VIEW/src/sub"
  test ! -d "$SB_SP_VIEW/src/sub"
  "$COWGIT" -C "$BASE" sandbox reset "$SB_SP_ID" --snapshot sp-ckpt1 >/dev/null
  test -f "$SB_SP_VIEW/src/sub/mod.js"
  "$COWGIT" -C "$BASE" sandbox destroy "$SB_SP_ID" --force --purge >/dev/null

  # Unmounting WT_SP1 must NOT kill the shared daemon or disturb WT_SP2
  "$COWGIT" -C "$BASE" worktree unmount "$WT_SP1" >/dev/null
  kill -0 "$SP_PID"
  grep -qx 'from-sp-2' "$WT_SP2/sp_marker.txt"

  "$COWGIT" -C "$BASE" worktree remove --force --purge "$WT_SP1" >/dev/null
  "$COWGIT" -C "$BASE" worktree remove --force --purge "$WT_SP2" >/dev/null
  git -C "$BASE" branch -D feat/sp-1 feat/sp-2 >/dev/null
  kill -TERM "$SP_PID" >/dev/null 2>&1 || true
fi

echo "=== ALL COWGIT POSIX/MACOS E2E SCENARIOS PASSED ==="
