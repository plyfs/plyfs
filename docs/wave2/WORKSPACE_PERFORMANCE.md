# Workspace performance: CowGit and Env

**P0 and P1 are opt-in Windows experiments.** P1 measures both repeated status after edits and the first query with a fresh monitor cursor. For P0, measure from the start of workspace creation until the first clean `git status --porcelain=v1` returns. A mount that opens quickly but shifts work to the first command is only a partial win. This is distinct from `cowgit status`, which lists workspace state.

Keep the normal filesystem interface for unmodified applications. When a caller knows the intent of an operation, let it request a batch operation explicitly. Git still decides what is staged, ignored or in conflict. Package managers still resolve dependencies and run their own installation logic. Do not infer a reset from a stream of individual deletes.

## P0 — Initialize a new worktree without rereading its contents

- [x] Compare unchanged Git, directory enumeration alone and a seeded stat cache. Enumeration alone did not reduce median time to first clean status on the initial 1,025-entry fixture.
- [x] Add an opt-in Windows experiment to both worktree creation paths (CLI and MCP). Use the **actual** Git lower before WinFsp exposes the writable view. Keep the feature off by default.
- [x] Compare creation **plus** first status on 10,001 entries. Check same-size edits before first status, adds, deletes, renames, the staging area, the base repository, remount and attribute-based fallback.
- [x] Test a projection timestamp taken from the linked worktree's local detached HEAD write, rather than the later mount or a historical commit. A matching git-backend plugin is required. Successful seeds create a worktree-local `cowgit-detached-clock-v1` marker. With the experiment still enabled, a remount reuses this time policy without changing the index. The Ninja fixture rebuilt after a changed HEAD or upper edit and skipped a no-op build and remount.
- [x] Reproduce stale metadata on a second, already queried path after a detached HEAD change. Query the second path before Ninja runs, then verify both timestamps, build outputs and remount behavior with the cache fix below.
- [ ] Small packed trees still hit Git's same-second checks. Never future-date the index, sleep on the hot path, backdate user writes or disable Git's race checks.
- [ ] Before broader use, cover concurrent writes, startup time on large flat trees, packed repositories, and real mixed repositories. Compare against native detached worktrees and a tuned Git baseline. Report slow rounds and fallback frequency as well as medians. Keep the experiment off if the end-to-end gain is unreliable or a change can be missed.

### Trying the experiment

Build CowGit, the Git backend and the WinFsp frontend together on Windows. Use a disposable, local repository. For **one** new detached worktree set `COWGIT_EXPERIMENTAL_INDEX_SEED=1` in the process launching `cowgit worktree add` or `cowgit mcp`. Leave it unset for the control. Use `git ls-files --debug` **before** the first status in an untimed probe: eligible files have nonzero cached times. Setting the variable alone does not establish that the fast path ran.

The [worker](../../src/cowgit/cowgit_engine_win.cpp) restricts the pilot to fresh, empty-upper views without shared directories or submounts. The [index initializer](../../src/cowgit/cowgit_index_seed_win.cpp) checks a detached HEAD against the complete set of index paths, modes and object IDs. It reads directory batches from the Git backend without opening each projected file. It only changes cached creation time, modification time, size and the required index checksum under `index.lock`.

The pilot requires SHA-1, index v2, unambiguous ASCII paths, no attributes or line-ending conversion, and Git's creation-time checks enabled. It checks both 100644 and 100755 entries against HEAD but only seeds nonempty 100644 files. Git still verifies executable files itself. With `core.trustctime=false`, a same-size copy-up that preserves the original modification time could otherwise be reported clean on first status. Uncertain zero sizes remain for Git to check. The worker stops seeding if a directory batch returns after the four-second enumeration budget. This check between batches does not bound a single slow directory. Unsupported cases retain the original index. In particular, don't extend the shortcut to symlinks, gitlinks, filtered files or partial clones without proving equivalence. The ordinary unmount/remount path never seeds.

For a detached directory batch of at least 32 entries, the Git backend checks for loose-object buckets once. If none exist it primes the stat cache from local pack headers. A loose bucket, an enumeration error or a pack miss leaves the normal lookup path available. This avoids one failed loose-object open per packed blob without caching the absence of loose objects across batches. The four-second guard still applies.

### Original mount-time pilot

In three alternating trials on Windows 10, WinFsp, Git 2.54.0.vfs.0.5 and 10,000 synthetic JS files plus one ignore file, median creation-to-ready fell from 7.75 s to 4.51 s. Creation itself got slower (0.70 s to 1.55 s). In round two the candidate took 8.57 s versus 7.12 s for the control. The projected files and index shared a timestamp second in that round; Git repeated 10,001 attribute checks during refresh. Preload still checked 10,001 paths in **every** run. Zero Trace2 `refresh/sum_scan` does not prove zero reads. This compares two CowGit modes, not CowGit against NTFS.

Reproduce in the companion `plyfs-benchmarks` checkout with `python stat_seed.py --native --sources 10000 --rounds 3`. Keep per-round CSV, Git Trace2 counters, timestamp pairs and correctness results together. For background, see [Git's timestamp race](https://git-scm.com/docs/racy-git) and [index format](https://git-scm.com/docs/gitformat-index).

### Detached checkout clock follow-up

Before the cache fix, with 10,000 JS inputs, three rounds each using loose and repacked objects avoided same-second refreshes. With 1,024 repacked inputs, two of three rounds still hit them and the median end-to-end result was slightly slower than the control. Keep the feature experimental. See `experiments/stat-seed/checkout-clock` in the companion benchmark checkout for inputs, raw traces and the separate Ninja check.

### Hot paths after a detached HEAD change

Moving HEAD outside the mount can change the object behind a path without an overlay write. In the two-directory Ninja fixture, the second path returned new bytes but the old modification time. Disabling the WinFsp driver timeout alone did not resolve this. The experimental `cowgit-fresh` and `gitfs-detached` backends now advertise `BACKEND_CAP_DYNAMIC_METADATA`. For these mounts WinFsp bypasses driver metadata timeouts and the frontend's path metadata and directory case caches. Open-handle state and versioned Git caches remain in use. Ordinary mounts keep their existing cache policy.

With matching plugins, both projected timestamps followed the new HEAD. Ninja rebuilt after the change and skipped a no-op remount. Reproduce with `python checkout_clock.py` and `python stat_seed.py --native --packed --sources 10000 --rounds 3`. See `experiments/stat-seed/checkout-clock/hot-path` in the companion checkout.

In this Windows 10 / WinFsp run, median creation through first clean status was **6.380 s unseeded vs 5.529 s seeded** (13.3% less time, three alternating rounds). The seeded run eliminated 10,001 refresh scans but **both modes still issued 10,001 preload stat calls** in every round. The earlier measurements used a different build; the difference between runs does not isolate cache cost.

## P1 — Ask what changed since the last observation

- [x] Share FastGit's [Windows pipe transport](../../src/gitfs/fsmonitor_pipe_win.h) with a separate CowGit endpoint. The [CowGit monitor](../../src/cowgit/cowgit_fsmonitor_win.cpp) subscribes to WinFsp mutation events, including copy-ups, deletions, creations and both rename endpoints. Directory events include their subtree. Report individual file paths to Git rather than invalidating an entire parent subtree for every edit.
- [x] Connect [Git FSMonitor v2](https://git-scm.com/docs/githooks#_fsmonitor_watchman) to one worktree at a time. Compare repeated status with monitoring on and off, including staged and untracked changes. Keep the first full check separate.
- [x] **P1.1 — Native controls.** Compare the same three edits on NTFS with Git's built-in daemon off and on. Measure both CowGit hook entry points on one WinFsp view.
- [x] **P1.1 follow-up — Built-in daemon on WinFsp.** Retain CowGit's hook: the daemon missed changes even with the untracked cache disabled.
- [x] **P1.2 — Scale and realism.** Test a pinned real repository and a 100,000-file fixture with varying edit counts and build outputs. Keep native controls, include slow rounds, and record how often the pilot falls back.
- [x] **P1.3 — Write-layer cost.** Reuse enumeration metadata and group dense siblings while checking bypass writes and event gaps. Test concurrent writers, directory/file replacements, case aliases, parent invalidation and overflow under sustained load.
- [x] **P1.4 — First status.** Seed an opt-in initial cursor for a verified fresh P0 checkout. Compare time through first clean status and test changes before first contact and fallback.
- [x] **P1.5 — Integration.** Opt in for one mount from the CLI or MCP. Test ordinary Git, existing settings, sibling isolation, unmount and recovery after a configuration lock conflict.
- [x] **P1.6 — Untracked discovery.** [Compare Git's untracked cache on and off](#p16--untracked-discovery) in one view. Check normal and per-file output against full scans. Leave cache policy to Git.
- [x] **P1.7 — End-to-end comparison.** [Measure four detached worktree configurations](#p17--creation-through-teardown) including setup, first status, later queries, actual output creation, storage and teardown. Record eligibility and fallback.
- [x] **P1.8 — Small-file creation.** [Count and avoid repeated enumeration](#p18--creating-files-in-upper-only-directories) in confirmed upper-only directories. Retain collision checks, whiteouts and visibility after HEAD changes. Rerun the density and lifecycle experiments.
- [x] **P1.9 — Fixed cost per file.** [Trace the six directory opens](#p19--fixed-cost-per-file), compare native and Python writes, and isolate parent-relative opens, name checks, create, write and close.
- [x] **P1.10 — Volume queries.** [Query the upper directory directly](#p110--live-volume-queries) on fixed-drive NTFS paths. Verify live capacity, cross-volume junctions and fallback. Alternate Python and Win32 controls.
- [x] **P1.11 — Repeated lookups.** [Eliminate redundant overlay lookups, ancestor scans and path-based stats](#p111--repeated-lookups) inside create, open, security and file-info paths without cross-request caching. Verify concurrent case collisions, whiteouts, opaque directories and HEAD changes against full Git scans, and compare paired Python and Win32 writes.

### Windows pilot

For ordinary Git, start with [the per-mount option](#p15--ordinary-git-in-one-worktree). For controlled measurements or repositories without worktree-specific configuration, use a disposable detached worktree with the P0 build and restrictions above. Set both `COWGIT_EXPERIMENTAL_INDEX_SEED=1` and `COWGIT_EXPERIMENTAL_FSMONITOR=1` when creating or remounting it. Only a successfully seeded checkout with matching plugins and a mutation source can serve the hook. Configure the hook **per Git command** inside this view; do not change the base repository or global Git configuration:

```powershell
git -c 'core.fsmonitor=D:/path/to/build/cowgit.exe' -c core.fsmonitorHookVersion=2 status --porcelain=v1 -uall --no-renames
```

Use the executable path alone for the direct v2 entry point. The previous `cowgit.exe _fsmonitor` command still works. For a path with spaces, preserve the quotes around the executable in the Git setting, e.g. `-c 'core.fsmonitor="D:/my build/cowgit.exe"'` in PowerShell.

By default Git checks the entire tree on first contact. For the separate P1.4 pilot, also set `COWGIT_EXPERIMENTAL_FSMONITOR_SEED=1` **when creating** a fresh worktree. Subsequent queries replay the last change per path since the supplied cursor, even if Git reused an older index token. Each mount gets a new generation. A foreign, future or expired token, changed detached HEAD, event gap, journal that cannot be compacted within budget or uncertain scan requests a full refresh. A missing worker or incomplete response fails the hook so Git can check normally.

The worker enumerates the private upper, **not** the projected tree. It covers materialized files and whiteouts on each query and remembers paths that vanished between queries, including bypass writes and edits before close. The P1.3 scan stops after 65,536 entries or 4,096 subdirectories. Pending events, the scan result and the journal each have a 4,096-path budget after grouping. Unscoped overflow, opaque markers, reparse points, unsupported file paths and enumeration errors still force a full check. The work remains proportional to the size of the upper.

### Three edits in a 10,001-entry checkout

On Windows 10, WinFsp and Git 2.54.0.vfs.0.5, two P0-seeded CowGit views used the same packed fixture. Both workers had the monitor available. Only one view's Git commands used the hook. After one clean status per view, each round rewrote the same three files in three directories without changing their sizes. Three alternating rounds gave median **6.059 s off vs 0.406 s on** for the complete status command, including hook startup. Trace2 `preload/sum_lstat` fell from 10,001 to 3 in every round. Refresh still checked 3 paths in both modes.

The initial clean status still preloaded all 10,001 paths. These are repeated-status results for a small upper, not a speedup over NTFS or a measurement of checkout time. Reproduce with `python fsmonitor.py --sources 10000 --rounds 3` in the companion benchmark checkout. See `experiments/fsmonitor/packed-10000` for the per-round CSV and Trace2 counters.

### P1.1 — Native NTFS controls and the direct hook

Run `python fsmonitor.py --compare-native --sources 10000 --rounds 6` in the companion checkout. Add `--untracked-cache` to set `core.untrackedCache=true` and `status.showUntrackedFiles=all` for all timed commands while retaining `-uall`. The script rotates three detached worktrees through all six orders. The CowGit worktree alternates direct and legacy hook calls against the same worker and index. Each timed invocation follows three same-size edits.

With the cache settings above, median status took **346.1 ms** on NTFS without monitoring, **130.7 ms** with Git's built-in daemon, **286.0 ms** with the legacy CowGit command and **244.6 ms** with direct CowGit. Direct invocation beat the legacy command in all six rounds. Both monitors reduced Git's preload count to three, but the built-in daemon remained faster. Trace2 query medians were 1.8 ms for the daemon and 35.5 ms for the direct hook. The index refresh also differed (1.6 vs 23.2 ms); the remaining gap is not just hook startup. See `experiments/fsmonitor/native-cache-10000` for the full traces and `experiments/fsmonitor/native-10000` for the earlier comparison without explicit directory-cache settings.

**Rename regression.** WinFsp may uppercase the destination's parents. Case-insensitive lookup succeeded but materialized a second spelling in the upper: Git missed the new untracked path with caching and reported it twice without caching. Dynamic WinFsp mounts now resolve the displayed spelling of existing parents before create or rename, preserving the requested leaf. The cached comparison verifies creation, cross-directory rename and deletion outside the three edited directories, and checks the rename against Git with both caches disabled.

### P1.1 follow-up — Git's built-in daemon on WinFsp

**Keep the direct v2 hook for the CowGit pilot.** Do not enable `core.fsmonitor=true` across virtual worktrees. Git's built-in daemon started on WinFsp, but it did not reliably tell Git about changes to the projected view. This result does not disqualify the daemon on native NTFS worktrees.

On Windows 10 and Git 2.54.0.vfs.0.5, compare each monitored status to a separate `git --no-optional-locks` status with monitoring and untracked caching disabled. In a disposable 385-entry worktree:

- With the untracked cache enabled, Git traced `SRC/GROUP-0001/NEW.JS` but omitted `?? src/group-0001/new.js`, including on a second status. The destination of a cross-directory rename was also missing. Turning off the untracked cache resolved these cases.
- With either cache setting the daemon missed a tracked file overwritten directly in the upper. Moving detached HEAD to a different tree without writing through the mount produced staged-only `M ` instead of `MM`. A controlled daemon stop, unmount, offline upper edit and restart did pick up the edit.
- The direct hook matched all 12 reference observations, including repeated status and the controlled restart. Keep the upper check and generation invalidation until a replacement covers both.

On a separate packed 10,001-entry fixture, both monitors correctly reported three same-size tracked edits in each of six alternating rounds. Median full status was 193.2 ms for the daemon and 233.7 ms for the direct hook. Median monitor queries took 1.8 and 37.9 ms respectively. Use the faster daemon as a latency reference, not as a substitute for correctness checks.

In the companion benchmark checkout, run `python winfsp_monitor.py` for correctness (nonzero on any mismatch), then `python winfsp_monitor.py --timings` for the narrower comparison. The evidence is in `experiments/fsmonitor/winfsp-builtin`.

### P1.2 — Large trees, real source files and ignored output

In the companion checkout, run `python scale_status.py`, then `python scale_status.py --javaparser ../javaparser` and `python hook_cost.py`. See `experiments/fsmonitor/scale` for the pinned commits, all timings, worst rounds, exact status output and Trace2 counters. JavaParser 3.15.1 (2,054 files) retained all six executable modes. Its run and the hook probe overlapped preparation of the synthetic worktrees; use them for coverage, not isolated performance rankings.

With 100,000 packed JS files plus .gitignore, creating the CowGit view took 2.84 s. First clean status still cost 48.97 s, including 46.39 s in preload. After three same-size edits, median status was **328 ms on CowGit vs 3,102 ms on unmonitored NTFS and 216 ms on NTFS with Git's daemon**. With 1,000 edits it was 4,827 vs 3,451 and 459 ms respectively. The hook query accounted for only 258 ms of the 1,000-edit case (separate medians, three rotating rounds).

All 78 post-edit status results matched the expected paths and columns. In both repositories, CowGit had no full refresh in the first 12 trials, including 512 ignored outputs. Adding enough outputs to reach 4,096 in one ignored directory on top of 1,000 edits exceeded the **whole upper** budget. Each repository fell back on that single stress trial. The large tree took 66.73 s, including 61.88 s in preload and 0.55 s in the hook. These are deliberate overflow tests, not an estimate of field frequency.

### P1.3 — Invalidate dense directories without losing untracked changes

For more than 256 sibling paths below the root, the monitor can report the directory name, its slash-terminated prefix and a real child instead of listing every file. The prefix invalidates tracked descendants. The child invalidates the directory's own untracked listing, not just its parent's. Nested directories retain their own evidence. The worker still enumerates all entries within the scan budget, reusing attributes supplied by Windows enumeration. It never infers Git ignore rules from a directory name.

With the same 100,001-entry tree and 1,000 edits, increasing ignored outputs from 512 to 4,096 left preload at **1,000 paths in all six trials**. Median status went from 12.74 to 12.91 s; the previous single 4,096-output trial checked 100,001 paths in 66.73 s. These were separate runs, not a controlled speed ratio. Even without outputs the 1,000-edit median differed (8.43 s here vs 4.83 s previously). First clean status still took 70.60 s, including 65.59 s of preload.

In the companion checkout run `python dense_monitor.py`, `python monitor_burst.py` and `python scale_status.py --direct-only`. See `experiments/fsmonitor/dense` for the timings and full-scan comparisons. The mixed-directory test matched 12 full scans, including deep untracked changes, case aliases, cross-directory rename, open writers and directory/file replacements. Four concurrent writers produced 4,100 files without a whole-tree invalidation. Old cursors retained directory coverage across 4,320 vanished paths. At the root, 4,097 unrelated files still triggered a full refresh; after recovery the pre-gap cursor was rejected. Keep the pilot opt-in.

### P1.4 — A cursor for the first status

After P0 checks the projected tree, the worker can append a Git FSMN v2 extension under the same index lock, before exposing the writable view. The cursor binds a worker-local nonce to the detached HEAD object ID and full Windows write timestamp. The dirty bitmap leaves executable and zero-size files for Git. If checkout and seeding share a timestamp second, or a reserved overlay name makes the projection uncertain, the worker omits the extension. A remount never seeds and cannot reuse the previous worker's cursor.

The first hook call still checks the entire private upper and replays pending events. At startup the monitor lists the commit's directories once so it can distinguish ordinary copy-up parents from new directories that may hide tracked files. Without this distinction an empty directory created outside the mount could silently replace a tracked file. In an 8,193-entry test, Git checked 11 paths: five uncertain entries and six changes, including two file-to-directory replacements and an open same-size edit. Monitor disabled, worker without a monitor, and remount all restored full checks.

On the same Windows build with Git 2.54.0.vfs.0.5, both groups used P0 and the direct hook. In one 100,001-entry pair, first status fell from **78.44 to 6.45 s**, and creation through first clean status from **85.38 to 12.71 s**. Preload checked 100,001 vs zero paths. Git still spent 5.97 s discovering untracked files. Two earlier attempts lacked an eligible P0 control; the four-second guard remains. On JavaParser 3.15.1, two alternating pairs reduced preload from 2,054 to 52, with all 52 still checked by refresh. Keep these separate from native NTFS comparisons.

In the companion checkout run `python first_status.py`, `python first_status.py --javaparser ../javaparser --rounds 2` and `python first_checks.py`. See `experiments/fsmonitor/first` for the raw results, eligibility failures and regression cases. Verify `extension/fsmn/read/token` in the first Git trace; a token written after a full scan does not establish that the fast path ran.

### P1.5 — Ordinary Git in one worktree

Use a disposable repository that already has `extensions.worktreeConfig=true`. Check with `git config --local --bool --get extensions.worktreeConfig`. The option is off by default and requires a detached WinFsp worktree eligible for P0. Do not configure shared directories or submounts.

```powershell
cowgit worktree add ../review --frontend winfsp --fsmonitor
git -C ../review status
cowgit worktree unmount ../review
cowgit worktree mount ../review --fsmonitor
```

On Windows, MCP `worktree_add` accepts `"fsmonitor": true` with the same scope. The option requests P0 and the P1.4 cursor when eligible, with no experimental environment variables required. A remount needs the existing P0 marker and never reseeds the index. An already mounted view must be unmounted first.

The [configuration helper](../../src/cowgit/cowgit_fsmonitor_config_win.cpp) checks for an existing `core.fsmonitor` (including `false`) or `core.fsmonitorHookVersion` before seeding. It checks again under the linked worktree's configuration lock before publishing the hook. It never enables the shared extension or changes global settings. If setup is unavailable, the mount reports a warning and Git keeps its existing behavior. A successful mount alone does not establish hook use.

Unmount removes the exact installed value, preserving a replacement and unrelated settings. If Git holds the configuration lock during cleanup, let the writer finish and retry `cowgit worktree unmount <id>`. The next mount also checks for an outstanding cleanup record.

Run `python monitor_config.py` in the companion checkout. On 2,049 entries, Git Trace2 showed a hook query and applied results without any `-c` options. Git reported both same-size edits and the new file, including after remount. With the option omitted on remount Git read an existing index token but made no hook query. See `experiments/fsmonitor/config/checks.json` for the CLI and MCP checks, including a quoted executable path, configuration conflicts and recovery. These are functional checks; the P1.4 timings above used per-command configuration.

### P1.6 — Untracked discovery

**Use Git's untracked cache for repeated queries, not to accelerate first contact.** On a disposable P1.5 worktree with no explicit cache policy, run:

```powershell
git -C ../review -c core.untrackedCache=true status
git -C ../review status
git -C ../review -c core.untrackedCache=false status
```

With Git 2.54.0.vfs.0.5, the first command populated the worktree index. The next ordinary status reused it. The last command removed the cache; a subsequent ordinary status did not use it. The `-c` setting itself is temporary, but the index state can persist even across an unmount. CowGit does not change the user's cache policy. Do not use this sequence to override pre-existing settings.

On Windows 10, two independent copies of the initial index shared one WinFsp view with 100,001 tracked entries and the same P1.5 hook. Both read the seeded cursor. Git used normal untracked reporting. Times are milliseconds for status alone; repeat rows are medians of three alternating pairs.

| Workload | Cache off | Cache on | Paths visited off → on |
| --- | ---: | ---: | ---: |
| First query per index, one pair (off first) | 1,311 | 1,769 | 100,785 → 100,785 |
| Clean repeat | 1,277 | 188 | 100,785 → 783 |
| Three same-size edits plus 4,096 ignored files | 1,952 | 285 | 100,786 → 1,170 |

The first cached query still opened 784 directories. Repeats opened zero on the clean tree and five after edits. These are two modes of the same virtual worktree, not a comparison to NTFS. P1.4 used a different reporting mode and run; do not infer a speedup from comparing first-query times across experiments.

In a separate 4,097-entry fixture, normal reporting and `-uall` with `status.showUntrackedFiles=all` matched full scans in 19 states each. With default settings, adding only `-uall` bypassed the cache on this Git build: the second query visited 4,131 paths instead of 33. Keep the reporting mode fixed within each comparison. Never hide untracked files to reduce the measured cost.

Run `python untracked.py`, `python untracked.py --lifecycle` and `python untracked.py --scale` in the companion checkout. See `experiments/fsmonitor/untracked` for the full-scan comparisons, remount behavior and individual timings. The lifecycle comparison below uses normal reporting in all four configurations.

### P1.7 — Creation through teardown

**Prioritize large, short-lived worktrees with little generated output.** On Windows 10 build 19044 with Git 2.54.0.vfs.0.5, each configuration ran once per size in the order shown. Both native NTFS configurations used detached Git worktrees. Both WinFsp configurations requested the P1.5 hook. Cache means Git's untracked cache. Each trial includes configuration, a first clean status, a repeat, three same-size edits and another status, then serial creation of 4,096 ignored files in one directory and one visible file, a final status and teardown.

| 100,001 tracked entries | Ready (s) | Clean repeat (ms) | Edited status (ms) | Write outputs (s) | Status after outputs (ms) | Teardown (s) | Total (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| NTFS, monitor and cache off | 83.01 | 3,809 | 3,744 | 2.46 | 3,611 | 45.91 | 142.54 |
| NTFS, built-in monitor and cache | 83.46 | 146 | 252 | 3.12 | 293 | 48.05 | 135.32 |
| CowGit, cache off | 5.93 | 1,429 | 1,758 | 80.64 | 1,759 | 2.82 | 94.39 |
| CowGit, cache on | 6.26 | 197 | 263 | 85.38 | 353 | 3.31 | 95.82 |

With both monitors and caches active, CowGit saved 29.2% over the complete large-tree workload. Native Git won all three follow-up queries. CowGit allocated 9.27 MiB of additional regular-file storage versus 319.01 MiB for native Git, excluding the shared repository, directories and MFT. The benchmark records process-tree write I/O and volume writes separately; the former includes pipes and virtual I/O, the latter includes unrelated and delayed writes. Neither isolates physical device writes by a single application.

With only 2,049 tracked entries and the same output workload, the tuned native and CowGit totals were **7.49 s and 94.93 s**. All four CowGit mounts across both sizes activated the hook. Three read an initial cursor; the small cached view checked all 2,049 entries on first contact. None of the 12 subsequent CowGit queries preloaded the whole index. All 32 status outputs matched expectations. These single trials do not establish a crossover size or an npm install speedup.

In a follow-up on the same WinFsp view, creating 32 files took 535–553 ms in lightly populated directories and 1,064–1,095 ms with at least 4,096 existing entries. Overwriting the same files took 281–313 ms across both cases. P1.8 below identifies and removes repeated directory scans in the upper-only case. Even sparse-directory writes remain expensive.

In the companion checkout run `python lifecycle_status.py --sources 2048 --rounds 1`, `python lifecycle_status.py --sources 100000 --rounds 1` and `python create_density.py`. See `experiments/fsmonitor/lifecycle` for timings, Trace2 counters, status output and I/O boundaries. Use more rounds to rotate starting configurations before making public performance claims.

### P1.8 — Creating files in upper-only directories

Creating 64 files in a directory with 4,096 existing siblings triggered **256 target-directory enumerations**: 192 during case-insensitive lookup fallback and 64 during a second by-name check. Those scans returned 1,056,640 entries in total. The updated WinFsp adapter avoided all 256 in this fixture. The 128 ancestor enumerations needed for parent spelling remained. The 384 directory opens remained too, but the adapter now avoids redundant overlay lookups and sparse-map probes on a read-only open of the same NTFS upper directory, verified by its handle and file ID.

The shortcut requires a dynamic view, an ordinary ASCII path, a miss in the overlay, an absent parent in **every** lower, a case-insensitive NTFS upper parent and an explicit file-not-found result for the leaf. It does not cache negative results across requests. Mixed directories, whiteouts and uncertain probes keep their previous lookup behavior.

With diagnostics off, creating 32 files among 4,096 pre-existing siblings fell from 1,064–1,095 ms to **288–314 ms** in two rounds. Overwriting those 32 files took 208–233 ms after the change. The same post-change NTFS create control took 15–17 ms. The directory-size penalty disappeared in these samples; the fixed gap remains.

| Tracked entries | Untracked cache | Write outputs, before → after (s) | Full cycle, before → after (s) |
| ---: | --- | ---: | ---: |
| 100,001 | Off | 80.64 → 40.10 | 94.39 → 52.42 |
| 100,001 | On | 85.38 → 40.51 | 95.82 → 51.11 |
| 2,049 | Off | 80.68 → 43.49 | 86.07 → 49.55 |
| 2,049 | On | 84.24 → 39.19 | 94.93 → 45.03 |

These are individual runs of the two CowGit arms against the P1.7 records, not new native lifecycle timings. All four new worktrees read an initial cursor; the earlier small cached worktree did not. Its total difference includes the first-status fallback. Fourteen cached Git status results matched full scans, including create collisions, rename, direct upper changes, whiteout/rebuild and a previously absent lower file appearing and disappearing across detached HEAD changes. The Ninja clock check also passed.

See `experiments/fsmonitor/create` in the companion checkout. Use `FASTFS_WINFSP_CREATE_DIAGNOSTICS=ON` only with `python profile_create.py` in a dedicated build; restore the normal frontend and plugin manifest for `create_checks.py`, `checkout_clock.py`, `create_density.py` and `lifecycle_status.py --cowgit-only`.

### P1.9 — Fixed cost per file

On Windows 10 build 19044 with WinFsp 2.2, the open accounted for **94.6–96.6%** of the Win32 writer's time to create, write seven bytes and close a file. Each round used 32 new names per method under `node_modules/pkg` in one 2,049-entry tracked worktree. The second round reversed the order. These are medians of three batch means with diagnostics off, excluding process startup and the one-time parent handle setup.

| Operation | CowGit on WinFsp (ms/file) | Native NTFS (ms/file) |
| --- | ---: | ---: |
| Python `Path.write_bytes`, new | 10.26 | 0.41 |
| Win32 create and write | 6.88 | 0.45 |
| Win32 create only | 7.55 | 0.37 |
| Win32 overwrite | 3.88 | 0.43 |
| Python overwrite | 7.97 | 0.53 |
| `NtCreateFile`, absolute path | 7.03 | 0.42 |
| `NtCreateFile`, relative to an open parent | 4.85 | 0.38 |

In a separate diagnostic run, all 240 absolute-path samples had six distinct kernel-mode directory opens before the user-mode file request. They matched the depth of the immediate parent even at depths 0, 1, 2 and 4. Neither Python nor a loop inside one WinFsp handler explains this. Requester PID and mode do not identify the issuing kernel component.

Both NT controls held a parent handle. Passing it as `RootDirectory` with a leaf name reduced the six opens to one in all 24 relative samples. One name query remained. The relative writer saved **30.9%** by the two ordinary-build medians. This requires caller cooperation; caching an upper handle inside the frontend cannot suppress incoming requests.

The P1.9 diagnostic run identified volume queries as a cost for unmodified applications. In that run, Python issued 25 volume queries for 24 new files, versus none for Win32. Per new Python file, `GetVolumePathNameW` cost 2.83 ms and the free-space query itself cost 0.075 ms. This is measured work, not a guaranteed saving. Keep querying live capacity.

See `experiments/fsmonitor/fixed` in the companion checkout for the QPC timelines, inclusive callback breakdown and all rounds. Run `python file_cost.py --trace` with create diagnostics enabled, then rebuild the normal frontend and manifest before `python file_cost.py` and `python create_checks.py`.

### P1.10 — Live volume queries

For an NTFS upper with an absolute drive path shorter than MAX_PATH on a fixed drive, WinFsp now calls `GetDiskFreeSpaceExW` on the directory. It does not cache the volume root or capacity. If the call fails, the original volume-root lookup determines the result and error. Other path types, read-only mounts and non-NTFS uppers retain their original behavior.

A mounted worktree reported the same total and free bytes as the volume-root control before and after allocating and releasing 32 MiB. Temporarily moving the upper directory caused the direct query to fail with error 3; the fallback still reported the correct volume. A junction in its place switched the reported capacity to the other drive and restoring the directory switched it back.

Two concurrent Release mounts alternated batches of 32 seven-byte files under `node_modules/pkg`, reversing order each round. Median batch means over six rounds, in ms/file:

| Writer | New, root → direct | Overwrite, root → direct |
| --- | ---: | ---: |
| Python | 9.702 → 6.490 | 6.720 → 3.243 |
| Win32 | 6.100 → 6.063 | 2.638 → 2.676 |

Python improved in every pair. In separate diagnostic runs it still issued 25 volume queries per 24 new files, but the 25 root resolutions disappeared. The Win32 control issued no volume queries and showed no consistent improvement. Separate before/after runs had much larger control drift; use the interleaved results for this comparison, not as a package installation forecast.

The new trace still shows ten overlay lookups per new file across several requests. See `experiments/fsmonitor/volume` in the companion checkout for paired and sequential results, trace data and reproduction with `volume_checks.py` and `volume_pair.py`.

### P1.11 — Repeated lookups

No cross-request negative or metadata cache was added. Five stateless changes removed redundant probes across the overlay, NTFS backend and WinFsp adapter:

1. `Backend::path_exists` (appended at the end of the vtable, overridden by `NtfsBackend` with `GetFileAttributesW` and fallback to `stat` on reparse points or non-`ENOENT` errors) avoids opening handles for `.wh` and `.cowmap` existence checks.
2. `OverlayFs::lookup` checks `upper_->stat`, then `find_lower` before checking `.wh` or walking ancestor `.opaque`/`.wh`/non-directory blockers. A path absent in both upper and all lowers no longer probes `1 + 3 * depth` ancestor markers.
3. For regular-file creates in a dynamic NTFS upper-only directory, `CbCreate` checks live lower absence of the parent, opens one parent handle to verify directory attributes, non-reparse status, volume serial, `FileCaseSensitiveInfo == 0` and canonical on-disk spelling via `FileNameInfo`, checks parent/leaf `.wh` and protected-path guards, and lets NTFS `CREATE_NEW` enforce upper case-insensitive collisions atomically—skipping the duplicate `resolve_lookup_fs` and ancestor `ovl->readdir` scans.
4. `CbOpen` opens `FILE_DIRECTORY_FILE` read-only NTFS upper directories once (checking handle info and whiteout directly) and opens non-sparse NTFS upper files without a second `lookup` or duplicate `.cowmap` probes (verifying `index_number` equality). `CbGetSecurityByName` returns attributes directly for non-reparse, non-whiteout NTFS upper hits.
5. `CbCreate`, `CbOpen` and `CbGetFileInfo` query `GetFileInformationByHandle` on already-open NTFS upper handles instead of re-opening by path.

Two concurrent Release mounts (P1.10 baseline vs P1.11) alternated six rounds of 32 seven-byte files under `node_modules/pkg`, reversing order each round. Median batch means in ms/file (P1.11 won **6/6 rounds** in every mode):

| Writer | New, P1.10 → P1.11 | Change | Overwrite, P1.10 → P1.11 | Change |
| --- | ---: | ---: | ---: | ---: |
| Python | 5.662 → 3.209 | −43.3% | 2.689 → 2.002 | −25.5% |
| Win32 | 4.970 → 2.917 | −41.3% | 2.527 → 1.970 | −22.0% |

In separate diagnostic runs (24 files per case), `overlay_lookup` calls dropped from **240 to 48** (10 → 2 per new file) and inclusive lookup time fell from 2,502.9 to 219.2 µs/file at depth 2 and from 4,102.8 to 246.8 µs/file at depth 4. Ancestor `parent_scan` calls dropped from 48 / 96 to **0**. Depth-2 and depth-4 Win32 new-file totals converged from 5.73 / 10.41 ms to 3.02 / 3.01 ms.

Full-scan Git status verification passed on the ordinary Release build across `create_checks.py` (14 checks), `lookup_checks.py` (32 concurrent case-alias `CREATE_NEW` races, deep upper-only mixed-case create/overwrite, upper-only leaf whiteout recreate, opaque directory replacement hiding lower files, and tracked lower/upper overwrites), `untracked.py` (38 checks), `volume_checks.py`, `checkout_clock.py` and `ctest -R "overlay|env|cowgit|ntfs|agent_workspace"` (5/5). See `experiments/fsmonitor/lookup` in the companion checkout.

### 0.4.0 Multi-Round Alternating Lifecycle & High-Availability Verification

With P1.8, P1.10, and P1.11 all enabled in Release `cowgit 0.4.0` (`FASTFS_WINFSP_CREATE_DIAGNOSTICS=OFF`), three alternating rounds (`builtin-cache` ↔ `cowgit-cache`, reversing order each round) were run on the 100,001-tracked-file synthetic worktree lifecycle (create → first clean status → repeat clean → edit 3 files → status → write 4,096 ignored files + 1 visible file → status → remove worktree):

| Metric (3-round median, 100,001 files) | Tuned Native NTFS Git (`builtin-cache`) | CowGit 0.4.0 (`cowgit-cache`) | Result |
| --- | ---: | ---: | --- |
| Create to first clean `git status` (`ready_ms`) | 76.48 s (74.74–77.02 s) | **6.36 s** (5.88–6.55 s) | **12.0x faster** |
| Repeat clean `git status` | **133 ms** (124–134 ms) | 172 ms (163–185 ms) | Native 39 ms faster |
| `git status` after 3 edits | **173 ms** (166–181 ms) | 235 ms (235–242 ms) | Native 61 ms faster |
| Generate 4,096 ignored small files | **2.52 s** (2.33–2.54 s) | 15.58 s (15.35–16.22 s) | Down from 85.38 s in P1.7 (−81.7%) |
| `git status` after 4,096 outputs | **181 ms** (161–201 ms) | 239 ms (229–330 ms) | Comparable |
| Remove worktree | 45.53 s (42.36–47.01 s) | **2.69 s** (2.60–3.24 s) | **16.9x faster** |
| Incremental allocated space | 319.01 MiB (104,105 files) | **9.27 MiB** (4,112 files) | **−97.1% space** |
| **Full lifecycle median** | **125.09 s** (120.22–127.15 s) | **25.88 s** (24.51–26.22 s) | **4.83x faster (−79.3%)** |
| FSMonitor cursor seeded / full repeats | N/A / 0 | **3/3 seeded** / **0 full repeats** | 100% hit rate |

High-availability concurrency hardening landed in `cowgit_store.cpp`:
- Cross-platform exclusive file lock (`ScopedFileLock`: `LockFileEx` on Windows, `flock` on POSIX) serializing `upsert_registry_entry`, `remove_registry_entry`, and `register_global_cowgit_root`.
- Atomic Windows `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` with bounded sharing retry in `write_text_file_atomic`, eliminating the delete-then-rename window for concurrent readers.
- Verified via 8-thread registry concurrency CTest (`test_cowgit_submount_isolation`, zero lost updates across 32 concurrent upserts + 16 concurrent deletes) and a 6-process concurrent WinFsp + `.plyenv` + `--fsmonitor` + MCP JSON-RPC 2.0 E2E stress run (6 mounts spawned in 1.12 s, concurrent `cowgit env reset` 108–117 ms, FSMonitor 100% matching uncached Git oracle, concurrent teardown in 0.15 s with zero registry/directory leaks).

## P2 — Replace a view when the caller explicitly requests it

- [x] Before using Env changes in a real repository, exclude submount changes from CowGit diff, apply and promote. Verify that an edit under `node_modules` stays private while a source edit next to it remains visible. (`extract_submount_prefixes` / `is_under_submount_prefix` in `cowgit_diff.{h,cpp}`, sandbox private `.git/info/exclude` + fail-closed range check in `promote_sandbox_to_branch`, verified by `test_cowgit_submount_isolation` and live WinFsp `.plyenv` E2E.)
- [x] Start with a disposable Env submount: reset its private changes, retain unrelated work and keep the shared snapshot intact. Measure time until usable separately from physical reclamation. Ordinary recursive delete must retain ordinary file semantics. (`cowgit sandbox|worktree reset-env [--mount <prefix>]` and MCP `sandbox_reset_env`: O(1) rename into `.reclaim/`, unmount/remount reporting `stage_ms`, `usable_ms`, and `reclaim_ms` separately; verified by `test_cowgit_submount_isolation` and live WinFsp `.plyenv` E2E.)
- [ ] Prototype clean detached tree switching before live branch changes. Prepare privately, recheck the generation and Git locks, then publish the view with matching Git metadata. Test concurrent edits, open handles, notifications and recovery after interruption. Preserve untracked files and fall back to Git for unresolved conflicts.
- [ ] Evaluate restore from the **requested** source (index or tree), workspace checkpoints and forks. A whole-view discard cannot implement general `git reset --hard`, `git rm` or `git stash`.

## P3 — Connect applications without changing their default workflow

- [ ] Start with npm's normal `node_modules` layout and the [indexed DwarFS store](PLYFS_ENV_AND_DEV.md#32-indexed-dwarfs-snapshots-scheme-a). Test CLI tools, links, native addons, lifecycle scripts and concurrent isolation against npm and pnpm. Evaluate Python virtual environments and Maven caches separately.
- [ ] Offer installer consent for automatic reuse without a separate init command, explicit project bindings for enthusiasts, and reversible global interception only by separate opt-in. Keep lookup, writes, isolation and recovery native. Python/JS integrations can coordinate policy and tools.
- [ ] Consider upstream patches or a dedicated npm adapter only after profiling identifies work that the standard interface cannot avoid.
