# `plyfs-cowgit` Agent Plugin

Official cross-harness AI coding agent plugin for **PlyFS & CowGit (`v0.3.1+`)**, packaging:
- **11-tool CowGit MCP Server** (`cowgit mcp`: `sandbox_create`, `sandbox_list`, `sandbox_snapshot`, `sandbox_reset`, `sandbox_diff`, `sandbox_apply`, `sandbox_promote`, `sandbox_destroy`, `worktree_add`, `worktree_list`, `worktree_remove`).
- **Concise Always-On Rule** (`rules/AGENTS.md`): teaches the agent when to use Copy-on-Write sandboxes/worktrees vs direct edits, cross-CWD `base_repo` hygiene, and cleanup discipline.
- **On-Demand Workflow Skill** (`skills/cowgit/SKILL.md`): full 11-tool recipes, `.cowgit.toml` config, CLI fallbacks, and platform caveats.
- **Lightweight `SessionStart` Hook** (`hooks.json` + `scripts/session-start.mjs`): detects Git repos, verifies `cowgit`, reads `.cowgit/registry.json`, and surfaces active/leftover sandboxes on session start or resume (silent in non-Git workspaces).

---

## Prerequisites

Install **PlyFS & CowGit `v0.3.1+`** so `cowgit` is on your `PATH`:

- **Windows (MIT, Scoop)**:
  ```powershell
  scoop bucket add plyfs https://github.com/plyfs/scoop-bucket
  scoop install plyfs
  ```
- **Windows (Full GPL Setup with Dokany 2)**:
  ```powershell
  irm https://plyfs.github.io/install-full.ps1 | iex
  ```
- **Linux / macOS**:
  ```bash
  curl -fsSL https://plyfs.github.io/install.sh | sh
  ```

Verify: `cowgit --version` (should print `cowgit 0.3.1` or newer).

---

## Installation

### Antigravity (`agy`)

```bash
agy plugin install https://github.com/plyfs/plyfs/tree/main/plugins/plyfs-cowgit
```

Or from a local checkout:

```bash
agy plugin validate ./plugins/plyfs-cowgit --strict
agy plugin install ./plugins/plyfs-cowgit
```

### Codex CLI (`codex`)

```bash
codex plugin marketplace add https://github.com/plyfs/plyfs
codex plugin add plyfs-cowgit@plyfs
```

Or register the MCP server directly:

```bash
codex mcp add cowgit -- cowgit mcp
```

### Claude Code

Add `./plugins/plyfs-cowgit` as a plugin directory (reads `.claude-plugin/plugin.json`, `mcp_config.json`, and `skills/cowgit/SKILL.md`), or register the MCP server directly:

```bash
claude mcp add cowgit -- cowgit mcp
```
