# Handoff: `v0.5.0-r1` Pre-Release & `plyfs.github.io` Redesign

> **Date:** 2026-12-16  
> **Repos synced to `origin`:** `plyfs` (`main`), `plyfs.github.io` (`main`), `plyfs-backends` (`main`), `plyfs-plugins-gpl` (`main`), `plyfs-fuse-direct-build` (`feat/fuse-direct-build`)

---

## 1. Current State Summary

### A. `v0.5.0-r1` Pre-Release — Published & 100% Green
- **Release URL:** <https://github.com/plyfs/plyfs/releases/tag/v0.5.0-r1> (`isPrerelease: true`, `isDraft: false`, GitHub Build Provenance attested)
- **Coordinated 3-repo tags:**
  - `plyfs`: `v0.5.0-r1` → `26a7b34`
  - `plyfs-backends`: `v0.5.0-r1` → `507eeed`
  - `plyfs-plugins-gpl`: `v0.5.0-r1` → `0c38fb6`
- **Verified CI & Release runs:**
  - `plyfs-ci` (`main` Run `49706422312`, tag Run `49706430493`): **4/4 GREEN** (includes `test_slab_fuzz` under ASan+UBSan+LSan & TSan + live Linux FUSE3 `verify_slab_ecc_and_cowgit_fuzz.py`).
  - `plyfs-release` (Run `49706430589`): **8/8 GREEN** — all 19 packages (+ 19 `.sha256` sidecars + `demo-qcow2-iso.qcow2`) published across Windows MIT/Full-GPL/Inno Setup, macOS Universal (`arm64;x86_64`), Linux glibc (`x86_64`/`aarch64` `.tar.gz`/`.deb`/`.rpm`), and Linux static musl (`x86_64`/`aarch64` `.tar.gz`/`.apk`).
- **Full `PLYSLAB3` ECC + Fuzz + Soak audit report:** [`docs/wave2/SLAB_ECC_AND_FUZZ_REPORT.md`](SLAB_ECC_AND_FUZZ_REPORT.md).

### B. `plyfs.github.io` — Upgraded to `v0.5.0-r1` & Decluttered (`11e2e6a`)
- **All one-line installers** (`install.sh` [LF], `install.ps1`, `install-full.ps1`) and `assets/site.js` direct-download URLs default to `0.5.0-r1` (all 14 asset filenames verified live against GitHub Release).
- **Interactive Mount Workbench (`assets/demo-workbench.js`):**
  - Paced typing (`1 char / 46ms` or `36ms` for long commands) + staggered `stdout` line reveal (`280ms` + `340ms/line`).
  - 6 scenarios: `Remote HTTP ZIP`, `14 KB Nested Image`, `CowGit + PLYSLAB3` (with `Simulate Bit-Rot Heal`), `Env Snapshots (.plyenv)`, `Drop-In libfuse3`, and `Python VFS`.
  - Prominent primary / next-step pulse / warn / ghost button hierarchy + clickable file affordances + telemetry flash.
  - Mobile (`<= 860px`): segmented `Terminal | Drive View` switcher with live update dot + compact 3-col telemetry.
- **Site-wide mobile & homepage declutter (`index.html`, `assets/site.css`, `assets/site.js`):**
  - Single-row mobile header (`Logo + GitHub + EN/中文 + ☰` 2-col drawer) injected cleanly via `assets/site.js` across all 7 pages.
  - Mobile device detection in `assets/site.js` (no longer offers `.exe` to iOS or Linux x64 to Android).
  - Homepage (`index.html`) reshaped into a lean T3-Code-inspired flow: single-line `v0.5.0-r1` pill → punchy Hero + 1-line quick-install bar → Interactive Workbench → 3 alternating editorial story bands → 4 progressive `<details>` drawers (`#quickstart`, `#formats`, `#readiness`, `#verification`, auto-opening on `#hash`) → quiet closing CTA.

---

## 2. Next Steps on the Next Device

1. **Review `https://plyfs.github.io/` on PC & mobile (`11e2e6a`):**
   - Verify whether Option A (`<details>` drawers on homepage) feels clean enough, or if you want Option B (move full package managers + format/readiness tables to a dedicated `/download/` page).
   - Optionally apply the same lighter editorial density to the 6 subpages (`/agents/`, `/windows-fuse/`, `/gaming/`, `/archive-mount/`, `/android/`, `/sshfs/`).
2. **Release Train — `v0.5.0-r2` → `v0.5.0` GA:**
   - Review and merge `feat/fuse-direct-build` (`db7809b` in `plyfs-fuse-direct-build`) into `plyfs` `main` (see also local untracked `docs/wave2/HANDOFF_VIRTUAL_FUSE_AND_WRITABLE_BACKENDS.md` if continuing virtual FUSE / writable backend work).
   - Cut **`v0.5.0-r2`** pre-release once `feat/fuse-direct-build` is green on 4-platform CI.
   - For **`v0.5.0` GA**:
     - Update `plyfs/homebrew-tap` and `plyfs/scoop-bucket` (currently still on `0.4.0`, intentionally held during pre-release).
     - Publish `bindings/python` wheels to PyPI (if ready).
     - Switch `plyfs.github.io` version references & installers from `0.5.0-r1` to `0.5.0`.

---

## 3. Build & Packaging Guardrails (Do Not Regress)
- **macOS Universal (`arm64;x86_64`)**: keep `-DCOWGIT_ENABLE_LZ4=OFF` in `release.yml` (default `OFF` for multi-arch in `cmake/cowgit-only/CMakeLists.txt`) + `otool -L` gate banning `/opt/homebrew/` and `/usr/local/` runtime dylibs.
- **Alpine `.apk` pre-release versions**: `tools/posix/build_linux_packages.sh` maps `-r([0-9]+)` → `_rc\1` for `apk` version validity while keeping `-rN` in the release filename.
- **Windows release linkers**: keep `mingw-w64-x86_64-lld` + `-fuse-ld=lld` in `.github/workflows/release.yml` (`windows-mit` and `windows-full-gpl`).
- **License boundary**: keep `plyfs` and `plyfs-backends` 100% pure MIT; keep WinFsp/Dokany/DwarFS/ntfs-3g/fuse2fs isolated in `plyfs-plugins-gpl`.
