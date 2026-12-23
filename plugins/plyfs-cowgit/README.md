# `plyfs-cowgit` Agent Plugin

Official cross-harness AI coding agent plugin for **PlyFS & CowGit (`v0.5.7+`)**, packaging:
- **30-tool PlyFS & CowGit MCP Server** (`cowgit mcp`: 10 sandbox tools including `sandbox_exec` with timeout guard & `sandbox_reset_env`, 3 worktree tools, `cowgit_doctor`, `env_status`, 4 zero-extract read-only `plyfs_*` image inspection tools, 4 `plaza_*` multi-agent lease/coordination tools, and 5 `env_*` (`plyfs-env` v2) disk/park/wake/dedup/npm-ci tools).
- **Concise Always-On Rule** (`rules/AGENTS.md`): teaches the agent when to use Copy-on-Write sandboxes/worktrees vs direct edits, cross-CWD `base_repo` hygiene, and cleanup discipline.
- **On-Demand Workflow Skill** (`skills/cowgit/SKILL.md`): full 30-tool recipes, structured error recovery contract (`error_code` / `recovery_policy`), `.cowgit.toml` config, CLI fallbacks, and platform caveats.
- **Lightweight `SessionStart` Hook** (`hooks.json` + `scripts/session-start.mjs`): detects Git repos, verifies `cowgit`, reads `.cowgit/registry.json`, and surfaces active/leftover sandboxes on session start or resume (silent in non-Git workspaces).

---

## Prerequisites

Install **PlyFS & CowGit `v0.5.7+`** so `cowgit` is on your `PATH`:

- **Windows (MIT, Scoop)**:
  ```powershell
  scoop bucket add plyfs https://github.com/plyfs/scoop-bucket
  scoop install plyfs
  ```
- **Windows (Full GPL Setup with WinFsp & GPL Backends)**:
  ```powershell
  curl.exe -fsSL https://plyfs.github.io/install-full.ps1 -o $env:TEMP\plyfs-install.ps1; powershell -ExecutionPolicy Bypass -File $env:TEMP\plyfs-install.ps1
  ```
- **macOS / Linuxbrew (Homebrew)**:
  ```bash
  brew install plyfs/tap/plyfs    # or: brew install plyfs/tap/cowgit
  ```
- **Linux / macOS (shell installer)**:
  ```bash
  curl -fsSL https://plyfs.github.io/install.sh | sh
  ```

Verify: `cowgit --version` (should print `cowgit 0.5.7` or newer).

---

## Installation

### Quickest Zero-Friction Setup (All Clients)

Check detected clients and runtime readiness, then register the 30-tool MCP server in one command:

```bash
cowgit setup                  # inspect detected clients, engine, plyfs CLI, and env tool
cowgit setup --all            # register in Antigravity, Claude Code, Codex CLI, Cursor, and Gemini CLI
# or target a single client:
cowgit setup --gemini         # --claude | --cursor | --codex | --agy | --gemini
```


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

### Claude Code & Grok Build

Inside Claude Code (or Grok Build `/plugins` TUI):

```text
/plugin marketplace add plyfs/plyfs
/plugin install plyfs-cowgit@plyfs
```

Or register the MCP server directly:

```bash
claude mcp add cowgit -- cowgit mcp
```

### Universal (Cursor, Gemini CLI, Windsurf, Copilot, OpenCode, DeepSeek Harness `dsh`, etc.)

Any agent supporting **MCP** + **Agent Skills (`SKILL.md`)** can connect in two steps:

1. **Install the skill**:
   ```bash
   npx skills add plyfs/plyfs --skill cowgit
   ```
2. **Add the stdio MCP server** in your agent's MCP config:
   ```json
   {
     "mcpServers": {
       "cowgit": {
         "command": "cowgit",
         "args": ["mcp"]
       }
     }
   }
   ```
