# Releasing PlyFS

Build the candidate with the same public core, backends and GPL plugin revisions
you intend to tag. Ordinary core CI exercises development builds. The
`plyfs-release` workflow builds the archives, installers, native SDK and Python
wheels that users actually download.

## Build without publishing

For a candidate branch under `release/`, push the corresponding backends branch
first: the core push CI checks out the same branch name. For a release dry run
you can pin both dependencies by commit, including an unchanged plugin release:

```sh
# Run from the core checkout, with the approved sibling revisions checked out.
backends=$(git -C ../plyfs-backends-0.3.5-rc rev-parse HEAD)
plugins=$(git -C ../plyfs-plugins-gpl rev-parse HEAD)
gh workflow run release.yml -R plyfs/plyfs --ref release/0.3.5-rc \
  -f version=0.3.5 -f backends_ref="$backends" -f plugins_ref="$plugins"
```

Dispatch on a **branch**, not a tag: branch runs upload Actions artifacts but
skip publication.
Use the run's artifacts to check the installed CLI version, external SDK
consumer and wheel (including the bundled QCOW2 read). The Linux static tarball
is the self-contained CLI; use the glibc build for the shared SDK.

## Check desktop upgrades on a disposable Windows VM

Install the previous public version and create a test workspace with a dirty
file. Use its existing CLI to mount it; keep a file open. Snapshot the VM before
each path. When testing a driver-changing upgrade, make sure Setup actually
selects a driver update.

- Cancel and confirm that the old mount still serves the file and the installed
  version is unchanged.
- Choose immediate upgrade while the CowGit workspace is mounted. Setup must
  ask for the workspace to be unmounted, rather than killing its worker. A
  silent upgrade must also stop if it would disrupt an active mount.
- Choose to defer. Check the file before reboot, then sign in, complete Setup,
  and check the installed version and workspace data.
- With no active mounts, upgrade normally and verify `plyfs --version` and
  `cowgit --version`. Older CowGit versions may not have a global
  workspace-list command; do not use it as proof that there are no mounts.

## Make the approved binaries public

Once the candidate is accepted, merge the approved core and backends changes
into their default branches. Tag the tested backends and GPL plugin revisions
first, then tag the tested core revision with the **same** release tag. The tag
workflow uses those tags, regardless of manual-dispatch inputs.
A stable tag creates a **draft** GitHub Release; a hyphenated tag creates a
public prerelease. Review the assets and checksums before publishing the draft.

Once the stable Release is public, use its actual URLs and checksums with
`tools/release/update-package-managers.ps1` and update the external Scoop and
Homebrew repositories and the WinGet submission. For PyPI, configure the
`pypi` environment and trusted publisher for `publish-python.yml`, then
dispatch it with the published tag. It uploads the tested release wheels
without rebuilding. Switch the website installers and Python quickstart after
their download and installation commands succeed.
