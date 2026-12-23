# PlyFS Signed Update Keys & Release Runbook

PlyFS decouples update integrity from Authenticode code signing by verifying every update manifest against built-in **Ed25519 (RFC 8032)** public keys. Even before an EV/OV Authenticode certificate is attached to Windows installers, update manifests and installer SHA-256 digests are cryptographically authenticated end-to-end.

## 1. Dual-Key Trust Model

Every release build embeds two 32-byte Ed25519 public keys at compile time (`cmake/modules/core_vfs.cmake`):

| Key ID | Purpose | Storage Location |
| --- | --- | --- |
| `release-2026` | Routine release manifest signing in GitHub Actions | Private key in protected GitHub `release` Environment secret `PLYFS_UPDATE_RELEASE_PRIVATE_KEY_HEX`; public key in Repository Variable `PLYFS_UPDATE_RELEASE_PUBKEY_HEX` |
| `backup-offline-2026` | Cold offline emergency/rotation key | Private key stored strictly offline (password manager / encrypted USB / hardware vault); public key in Repository Variable `PLYFS_UPDATE_BACKUP_PUBKEY_HEX` |

Both keys are scoped to public open-source editions (`mit` and `full-gpl`).

## 2. Generating Key Pairs

Use the pure-Python zero-dependency tool `tools/release/sign_update_manifest.py` on a trusted local machine:

```bash
python3 tools/release/sign_update_manifest.py keygen \
  --key-id release-2026 --out-dir ./plyfs-keys

python3 tools/release/sign_update_manifest.py keygen \
  --key-id backup-offline-2026 --out-dir ./plyfs-keys
```

This creates:
- `release-2026.private.hex` / `release-2026.public.hex`
- `backup-offline-2026.private.hex` / `backup-offline-2026.public.hex`

Never commit `*.private.hex` to Git.

## 3. Configuring GitHub Actions

In `plyfs/plyfs` **Settings -> Secrets and variables -> Actions**:

1. **Variables** (public, passed to CMake release builds):
   - `PLYFS_UPDATE_RELEASE_PUBKEY_HEX` = contents of `release-2026.public.hex`
   - `PLYFS_UPDATE_BACKUP_PUBKEY_HEX` = contents of `backup-offline-2026.public.hex`
2. **Secrets** (protected `release` Environment recommended):
   - `PLYFS_UPDATE_RELEASE_PRIVATE_KEY_HEX` = contents of `release-2026.private.hex`
   - `PLYFS_PAGES_DEPLOY_TOKEN` = fine-grained PAT (Contents: Read & Write on `plyfs/plyfs.github.io`) to auto-publish signed `updates/*.json{,.sig}` on tag release

When `release.yml` runs on a tag (`vX.Y.Z` or `vX.Y.Z-rc.1`), the `publish` job automatically generates and signs `<stable|beta>-mit.json(.sig)` and `<stable|beta>-full-gpl.json(.sig)` via `tools/release/generate_update_manifest.py` and attaches them to the GitHub Release.

## 4. Publishing Manifests to `plyfs.github.io/updates/`

By default, `plyfs update` fetches:
- `https://plyfs.github.io/updates/<stable|beta>-<mit|full-gpl>.json`
- `https://plyfs.github.io/updates/<stable|beta>-<mit|full-gpl>.json.sig`

Copy the signed `.json` and `.json.sig` files from the GitHub Release into `plyfs.github.io/updates/` (or publish via a dedicated Pages deployment step). Because every manifest is Ed25519-signed and enforces anti-rollback (`version > current` and monotonic `published_at`), CDN/mirror hosting cannot forge or downgrade updates.

## 5. Emergency Key Rotation

If `release-2026` is ever compromised or needs routine annual rotation:

1. Generate a new online key pair (`release-2027`) and update `PLYFS_UPDATE_RELEASE_PUBKEY_HEX` in repository variables.
2. Cut a new release whose binary embeds the new `release-2027` public key.
3. Sign the transition manifest offline using `backup-offline-2026.private.hex`:
   ```bash
   python3 tools/release/sign_update_manifest.py sign \
     --key-id backup-offline-2026 \
     --private-key-file /secure/vault/backup-offline-2026.private.hex \
     --in stable-mit.json --out stable-mit.json.sig
   ```
4. Existing installations verify the transition manifest via `backup-offline-2026` and upgrade seamlessly without breaking trust.
