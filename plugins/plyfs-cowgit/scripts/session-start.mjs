#!/usr/bin/env node
// plyfs-cowgit SessionStart hook (zero-dependency ESM)
// Detects Git repos, cowgit CLI availability, .cowgit.toml, and active/leftover COW sandboxes/worktrees.

import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

function readStdinSync() {
  try {
    return fs.readFileSync(0, "utf8");
  } catch {
    return "";
  }
}

function findUp(startDir, predicate) {
  let cur = path.resolve(startDir);
  for (let i = 0; i < 64; i++) {
    if (predicate(cur)) return cur;
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return null;
}

function detectEngineFallbackLabel() {
  if (process.platform === "win32") return "Windows WinFsp / external frontend / Dokany 2";
  if (process.platform === "darwin") return "macOS APFS clonefile";
  if (process.platform === "linux") return "Linux FUSE3";
  return process.platform;
}

function probeCowgitDoctor(repoRoot) {
  const bin = process.env.COWGIT_BIN || "cowgit";
  const res = spawnSync(bin, ["--json", "doctor"], {
    cwd: repoRoot,
    encoding: "utf8",
    timeout: 2000,
    windowsHide: true
  });
  if (res.error) return null;
  const raw = (res.stdout || "").trim();
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function detectCowgitVersion() {
  const bin = process.env.COWGIT_BIN || "cowgit";
  const res = spawnSync(bin, ["--version"], {
    encoding: "utf8",
    timeout: 1500,
    windowsHide: true
  });
  if (res.error || res.status !== 0) return null;
  const line = (res.stdout || res.stderr || "").trim().split(/\r?\n/)[0] || "";
  return line || "cowgit";
}

function normalizePathKey(p) {
  if (!p) return "";
  const resolved = path.resolve(p);
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

function loadRegistryEntries(cowgitDir, repoRoot) {
  const regPath = path.join(cowgitDir, "registry.json");
  if (!fs.existsSync(regPath)) return [];
  try {
    const raw = fs.readFileSync(regPath, "utf8");
    const parsed = JSON.parse(raw);
    const list = Array.isArray(parsed) ? parsed : (Array.isArray(parsed.entries) ? parsed.entries : []);
    const repoKey = normalizePathKey(repoRoot);
    return list.filter((e) => {
      if (!e || typeof e !== "object") return false;
      if (!e.base_repo) return true;
      return normalizePathKey(e.base_repo) === repoKey;
    });
  } catch {
    return [];
  }
}

function main() {
  let payload = {};
  try {
    const raw = readStdinSync().trim();
    if (raw) payload = JSON.parse(raw);
  } catch {
    payload = {};
  }

  const targetDir =
    (typeof payload.cwd === "string" && payload.cwd) ||
    (Array.isArray(payload.workspacePaths) && payload.workspacePaths[0]) ||
    process.cwd();

  if (!targetDir || !fs.existsSync(targetDir)) {
    process.stdout.write("{}");
    return;
  }

  const repoRoot = findUp(targetDir, (d) =>
    fs.existsSync(path.join(d, ".git")) || fs.existsSync(path.join(d, ".cowgit"))
  );

  // Stay silent outside Git/CowGit workspaces to avoid cluttering unrelated sessions.
  if (!repoRoot) {
    process.stdout.write("{}");
    return;
  }

  const version = detectCowgitVersion();
  const lines = [];

  const heavyDeps = ["node_modules", ".venv", "venv", "target", "build", ".next", "vendor", "Pods"]
    .filter((d) => fs.existsSync(path.join(repoRoot, d)));
  let isDirty = false;
  try {
    const st = spawnSync("git", ["status", "--porcelain", "--untracked-files=no"], {
      cwd: repoRoot,
      encoding: "utf8",
      timeout: 800,
      windowsHide: true
    });
    if (!st.error && st.status === 0 && (st.stdout || "").trim().length > 0) {
      isDirty = true;
    }
  } catch {
    isDirty = false;
  }
  const signals = [];
  if (isDirty) signals.push("dirty_worktree");
  if (heavyDeps.length > 0) signals.push(`heavy_deps=[${heavyDeps.join(",")}]`);

  if (!version) {
    lines.push(
      `[plyfs-cowgit] Plugin active, but 'cowgit' CLI was not found on PATH (repo: ${repoRoot}). ` +
      `Do NOT install OS drivers silently; ask user first. Recommended install (PlyFS v0.5.7+): ` +
      `Windows Full Desktop w/ WinFsp: 'irm https://plyfs.github.io/install-full.ps1 | iex'; ` +
      `Linux/macOS: 'curl -fsSL https://plyfs.github.io/install.sh | sh'.`
    );
  } else {
    const doc = probeCowgitDoctor(repoRoot);
    let engine = detectEngineFallbackLabel();
    if (doc && typeof doc === "object") {
      const feList = Array.isArray(doc.available_frontends) && doc.available_frontends.length > 0
        ? doc.available_frontends.join("/")
        : (doc.default_frontend || "");
      engine = doc.engine_ready
        ? `${doc.platform || process.platform} default=${doc.default_frontend || "auto"}${feList ? ` (${feList})` : ""}`
        : `NOT READY: ${doc.engine_detail || "run cowgit doctor"}`;
    }
    const cowgitRoot = findUp(repoRoot, (d) => fs.existsSync(path.join(d, ".cowgit")));
    const cowgitDir = cowgitRoot ? path.join(cowgitRoot, ".cowgit") : null;
    const hasConfig = fs.existsSync(path.join(repoRoot, ".cowgit.toml"));
    const entries = cowgitDir ? loadRegistryEntries(cowgitDir, repoRoot) : [];
    const sandboxes = entries.filter((e) => e.kind === "sandbox");
    const worktrees = entries.filter((e) => e.kind === "worktree");

    const statusTag = (doc && doc.engine_ready === false) ? "DEGRADED" : "ready";
    let summary = `[plyfs-cowgit] ${version} ${statusTag} (${engine}) | base_repo: ${repoRoot}`;
    if (hasConfig) summary += " | .cowgit.toml detected";
    if (signals.length > 0) summary += ` | signals: ${signals.join(", ")}`;
    lines.push(summary);
    if (statusTag === "DEGRADED") {
      lines.push(
        `[plyfs-cowgit] Engine DEGRADED: fall back to native Git for routine edits. ` +
        `Do NOT silently install OS drivers; ask the user before running 'irm https://plyfs.github.io/install-full.ps1 | iex' (Windows) or installing fuse3 (Linux).`
      );
    }
    if (doc && doc.dokan_quarantined) {
      lines.push(`[plyfs-cowgit] WARNING: Dokany quarantine tripped (${doc.dokan_quarantine_reason || "unclean reboot"}). Prefer WinFsp/external frontend or run 'cowgit recover --cleanup-only'.`);
    }

    if (sandboxes.length > 0 || worktrees.length > 0) {
      const items = [];
      for (const s of sandboxes.slice(0, 4)) {
        items.push(`sandbox:${s.id} (${s.name || "unnamed"} @ ${s.mount_point_abs || s.mount_point_rel || "?"})`);
      }
      for (const w of worktrees.slice(0, 4)) {
        items.push(`worktree:${w.id} (branch:${w.branch || "detached"} @ ${w.mount_point_abs || w.mount_point_rel || "?"})`);
      }
      const extra = (sandboxes.length + worktrees.length) - items.length;
      lines.push(
        `Existing CowGit entries (${sandboxes.length} sandbox, ${worktrees.length} worktree): ` +
        items.join("; ") +
        (extra > 0 ? `; +${extra} more` : "") +
        ". Call sandbox_list / worktree_list with base_repo to inspect or clean up."
      );
    }
  }

  const out = {
    injectSteps: [
      {
        systemMessage: {
          systemMessage: lines.join("\n")
        }
      }
    ]
  };
  process.stdout.write(JSON.stringify(out));
}

try {
  main();
} catch {
  process.stdout.write("{}");
}
