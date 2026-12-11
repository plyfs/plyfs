# plyfs (한국어 문서)

> 크로스플랫폼 멀티 FS VFS · Windows (`ProjFS` / `WinFsp` / `Dokany`) & Linux `FUSE3` 통합 CLI — ZIP / `.tar.{gz,zst,xz,bz2}` / 디스크 이미지 / 28개 이상의 파일시스템을 압축 해제 없이 바로 마운트

[English](README.md) | [中文](README.zh-CN.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

[Website](https://plyfs.github.io) | [CLI Guide](docs/CLI.md) | [Security](SECURITY.md) | [Contributing](CONTRIBUTING.md) | [Changelog](CHANGELOG.md)

현재 배포 버전은 [v0.3.4](https://github.com/plyfs/plyfs/releases/latest)입니다. 0.3.5 후보 버전에는 디스크 이미지 쓰기, C/Python SDK, 도구 13개를 제공하는 CowGit MCP 서버가 포함됩니다.

> **10초 빠른 설치** ([**Releases**](https://github.com/plyfs/plyfs/releases)에서 **MIT 순수 버전**과 **Full-GPLv3 버전**을 함께 제공합니다):
> - Windows 10 1809+ / 11 (풀 데스크톱 — UAC 전역 설치 + WinFsp 2.2 기본 엔진 & GPL 플러그인 + 네이티브 설정 UI / 탐색기 인접 마운트): `irm https://plyfs.github.io/install-full.ps1 | iex`
> - Windows 10 1809+ / 11 (순수 MIT CLI, UAC 불필요): `irm https://plyfs.github.io/install.ps1 | iex`
> - Linux (`glibc >= 2.28` / 범용 `static`) & macOS `13.0+` Universal: `curl -fsSL https://plyfs.github.io/install.sh | sh`
> - macOS / Linuxbrew (Homebrew): `brew install plyfs/tap/plyfs` (또는 `brew install plyfs/tap/cowgit`)
> - Windows (Scoop): `scoop bucket add plyfs https://github.com/plyfs/scoop-bucket && scoop install plyfs`
> - Windows (설치 마법사): [**Releases**](https://github.com/plyfs/plyfs/releases)에서 `plyfs-setup-0.3.4-x64.exe` 다운로드 (선택형 `WinFsp` / `Dokany 2` 온디맨드 SHA-256 검증 설치 지원)
> - Ubuntu / Debian / RHEL / Alpine: `sudo apt install ./plyfs_0.3.4_amd64.deb` / `sudo dnf install ./plyfs-0.3.4-1.x86_64.rpm` / `sudo apk add --allow-untrusted ./plyfs-0.3.4-x86_64.apk`
> - **지원 OS**: Windows 10 1809+ / 11 (`x64`, Windows 7/8/8.1 미지원, `WinFsp 2.2 > Dokany 2 > ProjFS` + 네이티브 설정 UI `plyfs settings`), Linux `glibc >= 2.28` 및 무의존성 `static` (`x86_64`/`arm64`, 구형 glibc에서는 `install.sh`가 자동으로 `static` 선택; 비루트 FUSE3 마운트 및 `cowgit` 검증 완료), macOS `13.0+` Universal (`arm64`+`x86_64`, APFS `clonefile` `cowgit` + `inspect`/`ls`/`cat`/`doctor` CLI + C/C++ SDK; Apple `FSKit` 마운트는 Wave-2 예정)

![plyfs 실행 데모 (Animated WebP)](assets/demo-wave1.webp)

`plyfs`는 **26,000줄 이상을 처음부터 직접 구현한 순수 MIT C++17 컨테이너·파일시스템 파서**(`libguestfs`나 외부 CLI 래퍼 미사용) 기반의 크로스플랫폼 VFS 추상화 계층(`plyfs::plyfs`), 통합 CLI(`plyfs` / `plyfs.exe` — Windows `WinFsp` / `Dokany 2` / 드라이버리스 `ProjFS`, Linux `FUSE3` 지원), 안정 C11 ABI(`plyfs_c.h`), 동적 백엔드 플러그인 로더, 경로 검증기, 심볼릭 링크 탈출 차단(`RejectEscape`), 그리고 청크 기반 LRU 캐시(`CachedPosixFsOps`)를 제공합니다.

## 아키텍처 및 기존 솔루션 비교

```mermaid
flowchart LR
    App["앱 / 파일 탐색기 / plyfs CLI"] --> Core["PlyFS VFS 계층 + COW Overlay"]
    Core --> Win["Windows: ProjFS (MIT) / WinFsp (GPL) / Dokany 2 (LGPL)"]
    Core --> Posix["Linux FUSE3 + macOS 네이티브 코어"]
    Core --> Chain["복합 컨테이너 체인: HTTP Range -> QCOW2 / VHDX / DMG -> GPT / MBR"]
    Chain --> FS["28+ 엔진: APFS / Ext2-4 / EROFS / Btrfs / XFS / WIM / ISO / SquashFS / ZIP"]
```

| 솔루션 | 압축 해제 없이 바로 마운트 | 28+ 포맷 내장 | 디스크 이미지 + 파티션 체인 | MIT / GPL 라이선스 분리 | 지원 플랫폼 |
|---|---|---|---|---|---|
| **`plyfs`** | 지원 (블록/파일 단위 온디맨드 읽기) | **지원** (`APFS`, `QCOW2`, `DMG`, `WIM`, `EROFS`, `SquashFS`, `ZIP`, `.tar.zst` 등) | **지원** (`HTTP -> QCOW2 -> GPT -> FS`) | **지원** (`MIT` 코어와 `GPL` 플러그인 완전 격리) | Win / Linux / macOS |
| `7-Zip` / `WinRAR` | 미지원 (임시 폴더에 풀어야 함) | 압축/이미지 해제 중심 | 수동 단계 필요 | 독점 / LGPL | Windows / CLI |
| 순수 `WinFsp` / `Dokany` | SDK만 제공 (각 FS 직접 구현) | 미지원 | 미지원 | `GPLv3+FLOSS` / `LGPLv3` | Windows 전용 |
| `WSL2` / `libguestfs` | 무거운 VM 또는 root loopback 필요 | Linux 커널 의존 | 수동 `qemu-nbd` + `losetup` | 혼합 (`GPLv2` VM) | Linux / WSL2 |

## 세 가지 배포 형태와 라이선스 경계

| 에디션 | 라이선스 | 배포 채널 | 주요 특징 |
|---|---|---|---|
| **`plyfs` Open Source (MIT)** | MIT / Permissive | GitHub Releases (`.exe` / `-mit-*`), Scoop, `.deb`/`.rpm`/`.apk`, macOS Universal `.tar.gz` | 순수 MIT SDK + CLI (`plyfs` / `plyfs-inspect` / `cowgit` / `git-cow`) + Windows ProjFS / Linux FUSE3 + 25개 이상 MIT 엔진 (`plyfs-backends`). Info-ZIP `0x7075` UTF-8 및 한국어 Windows CP949 (`CP_ACP`) ZIP 파일명 자동 호환 |
| **`plyfs` Open Source (Full GPLv3)** | GPLv3 / GPLv2+ / LGPLv3 | GitHub Releases (`-full-gpl-*` 및 플러그인 팩) | Release CI에서 tag 기준으로 `plyfs-plugins-gpl` 통합 (**핵심 저장소에 GPL submodule 없음**): WinFsp / Dokany 2 / DwarFS / `ntfs-3g` / `fuse2fs` 포함 |
| **데스크톱 GUI 및 솔리드 아카이브 랜덤 읽기 엔진** *(개발 중)* | 로드맵 | Website / Releases *(예정)* | 시각적 마운트 관리 UI 및 대용량 솔리드 압축 파일(7z / RAR5 / Zstd seekable)용 고속 랜덤 읽기 엔진 |

## 28+ 지원 포맷 요약

- **순수 MIT 컨테이너 및 아카이브** ([`plyfs-backends`](https://github.com/plyfs/plyfs-backends)): `APFS`, `EROFS`, `F2FS`, `Btrfs`, `XFS`, `Ext2/3/4 (ro)`, `exFAT`, `ISO9660 / Joliet / Rock Ridge`, `UDF`, `WIM`, `ASAR`, `Apple UDIF DMG`, `QCOW2`, `VHD (Fixed/Dynamic)`, `VHDX`, `GPT / MBR`, `Android Sparse / super`, `FAT32/16`, `SquashFS`, `ZIP (Store/Deflate/BZip2/Zstd, 0x7075 + CP_ACP)`, `TAR / .tar.gz / .tar.zst / .tar.xz / .tar.bz2`, `HTTP/HTTPS Range`, `Git Object/Pack`, `LUKS2 / BitLocker / VeraCrypt (실험적)`.
- **보안 검증**: 20개 핵심 파서와 경로 검증기가 Clang 19 **`libFuzzer + ASan/UBSan` 각 100만 회(총 2,000만 회)** 실행에서 크래시/UB 0건을 기록했습니다.
- **선택형 GPL/LGPL 플러그인** ([`plyfs-plugins-gpl`](https://github.com/plyfs/plyfs-plugins-gpl)): `DwarFS (.dwarfs)`, `NTFS (ntfs-3g)`, `Ext4 (fuse2fs)`, `WinFsp` / `Dokany 2` 프론트엔드.

### 압축 아카이브 성능 기대치 및 변환 가이드

- **랜덤 읽기 성능 순서**: 블록/파일시스템 이미지(`SquashFS` / `EROFS` / `ISO` / `WIM` / `QCOW2` / `DMG` / `DwarFS`) ≫ 비압축 `TAR` / `Store ZIP` ＞ 압축 `ZIP` · 솔리드 `.tar.{gz,zst,xz,bz2}`.
- **하드 용량 제한 없음 · 메모리/디스크 폭증 방지**: `archive-basic`은 파일 크기 상한이나 임시 디스크 추출 없이 동작합니다(`64 MiB` 초과 `.tar.*` 및 `8 MiB` 초과 압축 ZIP은 O(1) 메모리 순차 스트리밍 모드로 전환되며, 순차 복사는 원활하지만 솔리드 스트림 특성상 역방향 랜덤 시크는 느릴 수 있습니다). 일부 솔리드 아카이브 포맷의 인덱스 랜덤 읽기 기능도 현재 개발 중입니다.
- **빠른 랜덤 읽기용 변환 명령 예시**:
```bash
mksquashfs <dir> out.squashfs -comp zstd     # Pure-MIT 고압축 랜덤 읽기
mkfs.erofs -zlz4hc out.erofs <dir>           # Pure-MIT 읽기 전용 압축 FS
7z a -tzip -mx=0 out.zip <dir>               # 비압축 Store ZIP (즉시 랜덤 시크)
```

## 14 KB 복합 이미지 2줄 체험

저장소에 포함된 [`assets/demo-qcow2-iso.qcow2`](assets/demo-qcow2-iso.qcow2) (`QCOW2 v3 -> GPT -> ISO9660`) 파일로 별도 드라이버나 관리자 권한 없이 즉시 테스트할 수 있습니다:

```bash
plyfs inspect assets/demo-qcow2-iso.qcow2           # Windows / Linux / macOS (FUSE 불필요)
plyfs mount assets/demo-qcow2-iso.qcow2 /tmp/mnt    # Linux FUSE3 (자동 파티션 선택)
```

## 개발자 가이드 (C++17 / C11 ABI / Control SDK)

- `plyfs::PosixFsOps`(UTF-8 `/` 경로 기반, Win32 의존성 없음)를 구현하고 `plyfs::PosixBackendAdapter` / Linux `fuse3_posix_bridge`로 약 50줄 만에 크로스플랫폼 파일시스템을 확장할 수 있습니다([`examples/custom-fs-plugin/minimal_fs_plugin.cpp`](examples/custom-fs-plugin/minimal_fs_plugin.cpp)).
- 통합 UTF-8 C11 VFS/Mount ABI(`<vfsbridge/plyfs_vfs_c.h>`)와 컴파일 불필요 Python 바인딩([`bindings/python/README.md`](bindings/python/README.md): `plyfs.open` / `plyfs.mount` / `SimpleFS` / `fusepy` 호환), GUI·에이전트 제어용 `fastfs_control_sdk.h`를 제공합니다.
- 크로스플랫폼 `ZipFs`(지연 Deflate 체크포인트 랜덤 읽기)와 3단계 HTTP(S) 스파스 캐시(`--http-cache sparse|none|full` + `--cow`)로 원격 ZIP도 압축 해제 없이 온디맨드 마운트할 수 있습니다.

## 릴리스 검증 및 코드 서명 정책

모든 공식 릴리스는 태그된 커밋에서 공개 GitHub Actions 워크플로로 자동 빌드되며 `.sha256` 체크섬 파일이 함께 제공됩니다. **현재 Windows 바이너리는 미서명 상태**이므로 최초 실행 시 Windows SmartScreen 경고가 표시될 수 있습니다(공개 CI 로그와 `.sha256`을 대조하거나 소스에서 직접 빌드할 수 있습니다). 커뮤니티 채택이 확대되면 무료 OSS 코드 서명을 다시 신청할 예정입니다.

- **Committers and reviewers**: [PlyFS Members](https://github.com/orgs/plyfs/people) (`@nieyuanhong`)
- **Approvers**: [PlyFS Owners](https://github.com/orgs/plyfs/people?query=role%3Aowner) (`@nieyuanhong`)
- **Privacy policy**: 사용자 또는 설치·운영자가 명시적으로 요청한 경우(예: 원격 `http(s)://` 이미지 접근 또는 설치 프로그램의 선택적 플러그인/드라이버 다운로드)를 제외하고 외부 네트워크로 어떠한 정보도 전송하지 않습니다. 자세한 내용은 [SECURITY.md](SECURITY.md#code-signing--release-verification-policy)를 참고하세요.

## CowGit & Wave-2 로드맵 투표

**CowGit(제로카피 APFS `clonefile` / WinFsp / Dokany / FUSE3 CoW 샌드박스·워크트리 + 11개 도구 MCP: [가이드](https://plyfs.github.io/agents/))**, **네이티브 설정 UI(`plyfs settings`)**, **Seekable Zstd**, 그리고 **크로스 에이전트 플러그인([`plugins/plyfs-cowgit`](plugins/plyfs-cowgit/README.md))** 이 `v0.3.4`에서 정식 제공됩니다. 다음 Wave-2 우선순위(**PlyFS Desktop GUI**, **macOS `FSKit` 네이티브 마운트**, **솔리드 아카이브 고속 랜덤 읽기**, **추가 쓰기 지원 파일시스템**)에 대해 GitHub Discussions 투표에 참여해 주세요!
