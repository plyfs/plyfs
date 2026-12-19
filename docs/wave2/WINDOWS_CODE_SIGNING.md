# Windows Authenticode Code Signing Guide (`plyfs-release`)

> Status: **Pipeline Hook Ready** (`tools/release/sign-windows-binaries.ps1` integrated into `.github/workflows/release.yml` for both `windows-mit` and `windows-full-gpl`).

## How Release Signing Works

When `plyfs-release` runs on a tag:
1. **`windows-mit`** invokes `tools/release/sign-windows-binaries.ps1` on `stage-mit/bin` (before building the portable ZIP and Inno Setup installer) and again on `dist/plyfs-setup-<ver>-x64.exe` before computing its `.sha256` sidecar.
2. **`windows-full-gpl`** invokes `tools/release/sign-windows-binaries.ps1` on `stage-full/bin` before packaging the Full-GPL archives.
3. If `WINDOWS_SIGN_PFX_BASE64` is not configured in repository Secrets, the script logs a single skip notice and exits `0` so unsigned community releases continue working uninterrupted.

## Enabling Signing via GitHub Repository Secrets

Configure the following encrypted Actions Secrets in **Settings -> Secrets and variables -> Actions**:

| Secret | Description |
| :--- | :--- |
| `WINDOWS_SIGN_PFX_BASE64` | Base64-encoded PKCS#12 (`.pfx`) Authenticode certificate |
| `WINDOWS_SIGN_PFX_PASSWORD` | Password protecting the `.pfx` file |

Once configured, `signtool.exe` automatically signs every `.exe` and `.dll` with SHA-256 + RFC 3161 DigiCert timestamping (`/fd SHA256 /tr http://timestamp.digicert.com /td SHA256`) and verifies `Get-AuthenticodeSignature` returns `Valid`.

## Recommended Free / Low-Cost Options for Open-Source Maintainers

1. **SignPath Foundation (Free for OSS)**: Offers free Authenticode signing for qualifying open-source projects via GitHub Actions artifact handoff (`signpath/github-action-submit-signing-request`) with zero private-key handling on runners.
2. **Azure Trusted Signing**: Cloud HSM-backed short-lived Authenticode certificates ($9.99/mo Basic tier) with instant SmartScreen reputation.
