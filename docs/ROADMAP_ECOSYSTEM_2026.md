# PlyFS Ecosystem Roadmap (Post-v0.5.7)

This document captures the prioritized engineering roadmap for the public `plyfs` ecosystem (`plyfs`, `cowgit`, `plyfs-env`, `plyfs-backends`, `plyfs-plugins-gpl`, and distribution channels) following the native C++17 `plyfs-env` rewrite and Ed25519 signed update pipeline.

## P0: Release Integrity & Zero-Friction Distribution

- **v0.5.7 Full 5-Platform Release**:
  - Register `bin/plyfs-env.exe` in the Windows first-party PE manifest allowlist (`own_bin_files`), `VERSIONINFO`, install verification gates, Inno Setup upgrade exclusions, and Scoop manifest.
  - Add `linux-headers` to the Alpine `musl` static release container so `overlay_store.cpp` builds cleanly on both `x86_64` and `aarch64`.
- **Zero-Secret Automated Channel Sync**:
  - Extend the pull-based `GITHUB_TOKEN` sync workflow pattern (already live for `https://plyfs.github.io/updates/` signed manifests) to keep `plyfs/homebrew-tap`, `plyfs/scoop-bucket`, and `plyfs.github.io` one-line installers automatically aligned with every GitHub Release.

## P1: AI Agent Collaboration & Workspace Ergonomics

- **`cowgit plaza` / `cowgit lease` (Zero-Daemon Local Multi-Agent Coordination)**:
  - Lightweight `.git/info/exclude`-backed `leases.json` and bounded 20-entry `feed.jsonl` enabling parallel worktrees and AI coding agents to claim file scopes, broadcast non-blocking notices, and avoid edit collisions with zero daemon overhead and minimal context footprint.
- **`cowgit` MCP × `plyfs-env` v2 Integration**:
  - Expose core native `plyfs-env` operations (`env_status_du` with `UPPER`/`SCRATCH` physical usage & soft-quota warnings, `env_park`/`env_wake`, `env_npm_ci`, `env_dedup`) in `cowgit mcp`.
  - Sync `plugins/plyfs-cowgit/README.md` with the current 21+ MCP tool inventory and `curl.exe` Windows installer command.
- **Multi-Worktree Build Scratch Ergonomics (`target/` `EBUSY` & Write Amplification)**:
  - Virtualize `rmdir` on top-level scratch submount roots in `plyfs-fuse-overlay` so `rm -rf target` and `cargo clean` clear contents cleanly instead of returning `EBUSY`.
  - Surface `UPPER` and `SCRATCH` physical disk usage columns in `cowgit worktree list`.
- **Static Host Capability Fingerprint (`env-fingerprint` / `HostEnvelope` JSON)**:
  - Zero-execution static probe outputting `{os, arch, fs_type, reflink_support, fuse_backend, cache_schema_ver, config_hash}` for deterministic, fail-closed cache invalidation whenever host storage capabilities or format versions change.

## P2: Storage Fabric, Command Memoization & Container Fast-Paths

- **Unified Content-Addressed Store (`plyfs-cas`)**:
  - Shared `blobs/sha256/<hex>` + namespaced `manifests/<ns>/<key>` store with read-time integrity verification, grace-window orphan GC (`gc --grace-ms --dry-run`), and LRU budget eviction.
- **CoW Workspace Command Memoization (`plyfs-env memo`)**:
  - Opt-in local command-result cache over CoW workspaces keyed by `(input_tree_sha256, argv, env_allowlist)` that replays exact filesystem diffs, stdout/stderr, and exit codes on cache hit without requiring a Bazel/Nix migration.
- **Explicit Clone Fallback & Invariant Guard (`CloneFallbackChain`)**:
  - Standardized ordered clone strategy enum (`overlay -> reflink -> copy`) with deterministic SHA-256 baseline invariant verification and explicit `--strict` diagnostics across Linux, Windows, and macOS.
- **Zero-`preflate` `STORE` Container Fast-Path + Optional Codec Plugin**:
  - Ship zero-dependency `STORE` passthrough unpack/dedup for Android APK/APEX and multi-version JAR/WHL archives (preserving 100% SHA-256 and signature bit-exactness), with optional per-entry `preflate` recompression isolated in an external codec plugin.
- **Windows `PlyDevDrive` Guided Workflow & Release Signing**:
  - Turn `plyfs-env devdrive` into a guided one-command Windows ReFS Dev Drive setup pairing `<64 KiB` virtual slab storage with async `FSCTL_DUPLICATE_EXTENTS_TO_FILE` dedup, and enable Authenticode signing for official Windows release binaries.
- **Public Extension Hook Stability**:
  - Maintain strict MIT core neutrality while exposing a minimal read-only `PLYIDX02` lookup C ABI and `env_submounts` exclusion metadata for external frontends and plugins.
