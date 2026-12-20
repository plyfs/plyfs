#!/usr/bin/env node
/**
 * Live Windows WinFsp + CowGit MCP stress suite.
 *
 * Covers 4 real-mount scenarios against WinFsp + SlabUpper:
 *   1. concurrent : 4 simultaneous live WinFsp mounts + COW isolation + diff + snapshot/reset
 *   2. cycles     : rapid mount -> write/read -> destroy cycles
 *   3. lock       : open file handle lock-conflict during MCP sandbox_destroy & recovery
 *   4. timeout    : live ephemeral MCP sandbox_exec ERR_TIMEOUT guard & zero-leak cleanup
 *
 * Usage:
 *   node tests/stress_winfsp_live.mjs --cowgit D:\path\to\cowgit.exe [--only all|concurrent|cycles|lock|timeout] [--cycles 3]
 */

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

function parseArgs(argv) {
  const opts = { cowgit: "cowgit", only: "all", cycles: 3 };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--cowgit" && argv[i + 1]) opts.cowgit = argv[++i];
    else if (a === "--only" && argv[i + 1]) opts.only = argv[++i];
    else if (a === "--cycles" && argv[i + 1]) opts.cycles = Number(argv[++i]) || 3;
  }
  return opts;
}

function runCowgit(cowgit, args, cwd) {
  return execFileSync(cowgit, args, {
    cwd,
    encoding: "utf8",
    timeout: 30000,
    windowsHide: true,
  }).trim();
}

function createTempRepo() {
  const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), "plyfs_winfsp_stress_"));
  execFileSync("git", ["init", "-q"], { cwd: repoDir, windowsHide: true });
  execFileSync("git", ["config", "user.email", "stress@plyfs.dev"], { cwd: repoDir, windowsHide: true });
  execFileSync("git", ["config", "user.name", "PlyFS Stress"], { cwd: repoDir, windowsHide: true });
  fs.writeFileSync(path.join(repoDir, "README.md"), "# WinFsp Live Stress\n", "utf8");
  fs.mkdirSync(path.join(repoDir, "src"), { recursive: true });
  fs.writeFileSync(path.join(repoDir, "src", "main.txt"), "base-content\n", "utf8");
  execFileSync("git", ["add", "."], { cwd: repoDir, windowsHide: true });
  execFileSync("git", ["commit", "-q", "-m", "init"], { cwd: repoDir, windowsHide: true });
  return repoDir;
}

class McpClient {
  constructor(cowgit) {
    this.proc = spawn(cowgit, ["mcp"], {
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
    this.nextId = 1;
    this.pending = new Map();
    this.buf = "";
    this.stderr = "";
    this.proc.stdout.setEncoding("utf8");
    this.proc.stderr.setEncoding("utf8");
    this.proc.stderr.on("data", (d) => { this.stderr += d; });
    this.proc.stdout.on("data", (chunk) => {
      this.buf += chunk;
      let idx;
      while ((idx = this.buf.indexOf("\n")) >= 0) {
        const line = this.buf.slice(0, idx).trim();
        this.buf = this.buf.slice(idx + 1);
        if (!line) continue;
        const msg = JSON.parse(line);
        if (msg.id !== undefined && this.pending.has(msg.id)) {
          const { resolve } = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          resolve(msg);
        }
      }
    });
  }

  request(method, params = {}, timeoutMs = 25000) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP timeout for ${method} (id=${id}); stderr=${this.stderr}`));
      }, timeoutMs);
      this.pending.set(id, {
        resolve: (msg) => {
          clearTimeout(timer);
          resolve(msg);
        },
      });
      this.proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });
  }

  async callTool(name, args, timeoutMs = 25000) {
    const resp = await this.request("tools/call", { name, arguments: args }, timeoutMs);
    assert.ok(resp.result, `Missing result for ${name}: ${JSON.stringify(resp)}`);
    const text = resp.result.content?.[0]?.text || "{}";
    return { isError: Boolean(resp.result.isError), payload: JSON.parse(text), raw: resp };
  }

  async close() {
    try { this.proc.stdin.end(); } catch {}
    await new Promise((res) => {
      const t = setTimeout(() => {
        try { this.proc.kill(); } catch {}
        res();
      }, 2000);
      this.proc.once("exit", () => { clearTimeout(t); res(); });
    });
  }
}

async function stress1Concurrent4x(cowgit, repoDir) {
  const t0 = performance.now();
  const sandboxes = [];
  try {
    for (let i = 0; i < 4; i++) {
      const created = JSON.parse(runCowgit(cowgit, ["sandbox", "create", "--name", `conc-${i}`, "--json"], repoDir));
      const sid = created.id || created.sandbox_id;
      const viewPath = created.view_path || created.mountpoint;
      assert.equal(created.frontend, "winfsp", `Expected winfsp frontend, got ${created.frontend}`);
      assert.ok(sid && viewPath && fs.existsSync(viewPath), `Invalid mount: ${JSON.stringify(created)}`);
      sandboxes.push({ sid, viewPath, idx: i });
    }

    for (const sb of sandboxes) {
      fs.writeFileSync(path.join(sb.viewPath, `worker_${sb.idx}.txt`), `payload-${sb.idx}\n`, "utf8");
      fs.writeFileSync(path.join(sb.viewPath, "src", "main.txt"), `modified-by-${sb.idx}\n`, "utf8");
    }

    // Verify COW isolation across all 4 live mounts and host repo
    assert.equal(fs.readFileSync(path.join(repoDir, "src", "main.txt"), "utf8"), "base-content\n");
    for (const sb of sandboxes) {
      assert.equal(fs.readFileSync(path.join(sb.viewPath, "src", "main.txt"), "utf8"), `modified-by-${sb.idx}\n`);
      for (const other of sandboxes) {
        if (other.idx !== sb.idx) {
          assert.equal(fs.existsSync(path.join(sb.viewPath, `worker_${other.idx}.txt`)), false);
        }
      }
      const diffObj = JSON.parse(runCowgit(cowgit, ["sandbox", "diff", sb.sid, "--json"], repoDir));
      assert.ok((diffObj.changes || []).length >= 2, `Expected >=2 diff entries for ${sb.sid}`);
    }

    // Snapshot & reset on sandbox 0
    const s0 = sandboxes[0];
    runCowgit(cowgit, ["sandbox", "snapshot", s0.sid, "--label", "cp1", "--json"], repoDir);
    fs.writeFileSync(path.join(s0.viewPath, "after_snap.txt"), "ephemeral\n", "utf8");
    assert.equal(fs.existsSync(path.join(s0.viewPath, "after_snap.txt")), true);
    runCowgit(cowgit, ["sandbox", "reset", s0.sid, "--snapshot", "cp1", "--json"], repoDir);
    assert.equal(fs.existsSync(path.join(s0.viewPath, "after_snap.txt")), false);
    assert.equal(fs.readFileSync(path.join(s0.viewPath, "worker_0.txt"), "utf8"), "payload-0\n");
  } finally {
    for (const sb of sandboxes) {
      try { runCowgit(cowgit, ["sandbox", "destroy", sb.sid, "--json"], repoDir); } catch {}
    }
  }
  const dt = ((performance.now() - t0) / 1000).toFixed(2);
  console.log(`WINFSP_STRESS_1_CONCURRENT_4X: PASS (4 live WinFsp mounts + COW isolation + diff + snapshot/reset in ${dt}s)`);
}

async function stress2RapidCycles(cowgit, repoDir, cycles) {
  const t0 = performance.now();
  for (let i = 0; i < cycles; i++) {
    const created = JSON.parse(runCowgit(cowgit, ["sandbox", "create", "--name", `rapid-${i}`, "--json"], repoDir));
    const sid = created.id || created.sandbox_id;
    const viewPath = created.view_path || created.mountpoint;
    assert.equal(created.frontend, "winfsp", `Expected winfsp frontend, got ${created.frontend}`);
    assert.ok(sid && viewPath && fs.existsSync(viewPath));

    const fpath = path.join(viewPath, `cycle_${i}.txt`);
    fs.writeFileSync(fpath, `rapid-cycle-${i}\n`, "utf8");
    assert.equal(fs.readFileSync(fpath, "utf8"), `rapid-cycle-${i}\n`);
    assert.equal(fs.existsSync(path.join(repoDir, `cycle_${i}.txt`)), false);

    runCowgit(cowgit, ["sandbox", "destroy", sid, "--json"], repoDir);
  }
  const totalMs = performance.now() - t0;
  console.log(`WINFSP_STRESS_2_RAPID_CYCLES: PASS (${cycles} cycles in ${(totalMs / 1000).toFixed(2)}s, avg ${Math.round(totalMs / cycles)}ms/cycle)`);
}

async function stress3LockConflict(mcp, repoDir) {
  const t0 = performance.now();
  const c = await mcp.callTool("sandbox_create", { base_repo: repoDir, name: "lock-test" });
  assert.equal(c.isError, false, `sandbox_create failed: ${JSON.stringify(c.payload)}`);
  const sid = c.payload.sandbox_id || c.payload.id;
  const viewPath = c.payload.mountpoint || c.payload.view_path;
  assert.ok(sid && viewPath && fs.existsSync(viewPath));

  const lockedFile = path.join(viewPath, "held_lock.txt");
  const holder = spawn(
    process.execPath,
    [
      "-e",
      `const fs = require("node:fs"); const fd = fs.openSync(process.argv[1], "w+"); fs.writeSync(fd, "locked-by-child"); console.log("LOCKED"); process.stdin.resume(); process.stdin.on("end", () => { try { fs.closeSync(fd); } catch {} process.exit(0); });`,
      lockedFile,
    ],
    { stdio: ["pipe", "pipe", "pipe"], windowsHide: true }
  );

  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Timed out waiting for lock holder")), 8000);
    let out = "";
    holder.stdout.setEncoding("utf8");
    holder.stdout.on("data", (d) => {
      out += d;
      if (out.includes("LOCKED")) {
        clearTimeout(timer);
        resolve();
      }
    });
    holder.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`Lock holder exited early (${code})`));
    });
  });

  const d1 = await mcp.callTool("sandbox_destroy", { base_repo: repoDir, sandbox_id: sid });
  const mode = d1.isError
    ? `structured_busy_error(${d1.payload.error_code}) -> released -> clean_destroy`
    : "clean_force_unmount_while_handle_open";
  if (d1.isError) assert.ok(d1.payload.error_code);

  holder.stdin.end();
  await new Promise((res) => {
    const t = setTimeout(() => { try { holder.kill(); } catch {} res(); }, 3000);
    holder.once("exit", () => { clearTimeout(t); res(); });
  });

  if (d1.isError) {
    const d2 = await mcp.callTool("sandbox_destroy", { base_repo: repoDir, sandbox_id: sid });
    assert.equal(d2.isError, false, `Retry destroy failed: ${JSON.stringify(d2.payload)}`);
  }

  const listAfter = await mcp.callTool("sandbox_list", { base_repo: repoDir });
  const entries = listAfter.payload.sandboxes || listAfter.payload.entries || [];
  assert.equal(entries.length, 0);
  console.log(`WINFSP_STRESS_3_LOCK_CONFLICT: PASS (${mode} in ${((performance.now() - t0) / 1000).toFixed(2)}s, 0 leaked)`);
}

async function stress4LiveTimeout(mcp, repoDir) {
  const t0 = performance.now();
  const r = await mcp.callTool(
    "sandbox_exec",
    {
      base_repo: repoDir,
      name: "timeout-live",
      command: "echo before_winfsp_timeout & ping -n 15 127.0.0.1 >nul",
      timeout_ms: 1500,
    },
    20000
  );
  const dtMs = Math.round(performance.now() - t0);
  assert.equal(r.isError, true);
  assert.equal(r.payload.error_code, "ERR_TIMEOUT");
  assert.equal(r.payload.timed_out, true);
  assert.equal(r.payload.exit_code, 124);
  assert.equal(r.payload.destroyed, true);
  assert.ok(String(r.payload.stdout || "").includes("before_winfsp_timeout"));
  assert.ok(dtMs < 10000);

  const listAfter = await mcp.callTool("sandbox_list", { base_repo: repoDir });
  const entries = listAfter.payload.sandboxes || listAfter.payload.entries || [];
  assert.equal(entries.length, 0);
  console.log(`WINFSP_STRESS_4_LIVE_TIMEOUT: PASS (ERR_TIMEOUT, exit=124, destroyed=true, 0 leaked in ${(dtMs / 1000).toFixed(2)}s)`);
}

async function main() {
  const opts = parseArgs(process.argv);
  const repoDir = createTempRepo();
  const needMcp = ["all", "lock", "timeout"].includes(opts.only);
  const mcp = needMcp ? new McpClient(opts.cowgit) : null;
  try {
    if (opts.only === "all" || opts.only === "concurrent") {
      await stress1Concurrent4x(opts.cowgit, repoDir);
    }
    if (opts.only === "all" || opts.only === "cycles") {
      await stress2RapidCycles(opts.cowgit, repoDir, opts.cycles);
    }
    if (needMcp) {
      const init = await mcp.request("initialize", {});
      assert.ok(init.result, `MCP initialize failed: ${JSON.stringify(init)}`);
      if (opts.only === "all" || opts.only === "lock") {
        await stress3LockConflict(mcp, repoDir);
      }
      if (opts.only === "all" || opts.only === "timeout") {
        await stress4LiveTimeout(mcp, repoDir);
      }
    }
    console.log("WINFSP_LIVE_STRESS_SUITE: PASS");
  } finally {
    if (mcp) await mcp.close();
    try { fs.rmSync(repoDir, { recursive: true, force: true }); } catch {}
  }
}

main().catch((err) => {
  console.error("WINFSP_LIVE_STRESS_FAIL:", err);
  process.exit(1);
});
