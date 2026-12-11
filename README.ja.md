# plyfs（日本語ドキュメント）

> クロスプラットフォーム対応マルチ FS VFS・Windows (`ProjFS` / `WinFsp` / `Dokany`) & Linux `FUSE3` 統一 CLI — ZIP / `.tar.{gz,zst,xz,bz2}` / ディスクイメージ / 28 種類以上のファイルシステムを解凍なしでそのままマウント

[English](README.md) | [中文](README.zh-CN.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

[Website](https://plyfs.github.io) | [CLI Guide](docs/CLI.md) | [Security](SECURITY.md) | [Contributing](CONTRIBUTING.md) | [Changelog](CHANGELOG.md)

現在の配布版は [v0.3.4](https://github.com/plyfs/plyfs/releases/latest) です。0.3.5 候補版には、ディスクイメージへの書き込み、C/Python SDK、13 個のツールを備えた CowGit MCP サーバーが含まれます。

> **10 秒インストール**（[**Releases**](https://github.com/plyfs/plyfs/releases) に **MIT 版** と **Full-GPLv3 版** を同ページで公開しています）：
> - Windows 10 1809+ / 11 (フル版・UAC グローバル導入 + WinFsp 2.2 優先エンジン & GPL プラグイン + 設定 UI / 右クリック「同階層マウント」): `irm https://plyfs.github.io/install-full.ps1 | iex`
> - Windows 10 1809+ / 11 (純 MIT CLI・UAC 不要): `irm https://plyfs.github.io/install.ps1 | iex`
> - Linux (`glibc >= 2.28` / 汎用 `static`) & macOS `13.0+` Universal: `curl -fsSL https://plyfs.github.io/install.sh | sh`
> - macOS / Linuxbrew (Homebrew): `brew install plyfs/tap/plyfs` (または `brew install plyfs/tap/cowgit`)
> - Windows (Scoop): `scoop bucket add plyfs https://github.com/plyfs/scoop-bucket && scoop install plyfs`
> - Windows (インストーラ): [**Releases**](https://github.com/plyfs/plyfs/releases) から `plyfs-setup-0.3.4-x64.exe` を取得（`WinFsp` / `Dokany 2` のオンデマンド SHA-256 検証インストールにも対応）
> - Ubuntu / Debian / RHEL / Alpine: `sudo apt install ./plyfs_0.3.4_amd64.deb` / `sudo dnf install ./plyfs-0.3.4-1.x86_64.rpm` / `sudo apk add --allow-untrusted ./plyfs-0.3.4-x86_64.apk`
> - **対応 OS**: Windows 10 1809+ / 11 (`x64`, Windows 7/8/8.1 非対応、`WinFsp 2.2 > Dokany 2 > ProjFS` + ネイティブ設定 UI `plyfs settings`)、Linux `glibc >= 2.28` & ゼロ依存 `static` (`x86_64`/`arm64`, 旧 glibc 環境では `install.sh` が自動で `static` にフォールバック; 非 root FUSE3 マウントおよび `cowgit` 検証済み)、macOS `13.0+` Universal (`arm64`+`x86_64`, APFS `clonefile` `cowgit` + `inspect`/`ls`/`cat`/`doctor` CLI + C/C++ SDK; Apple `FSKit` マウントは Wave-2 予定)

![plyfs 動作デモ (Animated WebP)](assets/demo-wave1.webp)

`plyfs` は、**26,000 行以上のゼロから実装した純 MIT C++17 コンテナ／ファイルシステムパーサ**（`libguestfs` や外部 CLI ラッパー不使用）を基盤とするクロスプラットフォーム VFS 抽象層（`plyfs::plyfs`）、統一 CLI（`plyfs` / `plyfs.exe`：Windows `WinFsp` / `Dokany 2` / ドライバ不要 `ProjFS`、Linux `FUSE3` 対応）、安定 C11 ABI（`plyfs_c.h`）、動的バックエンドロード、厳格なパスサニタイズ、Symlink 脱出防止（`RejectEscape`）、およびチャンク型 LRU キャッシュ（`CachedPosixFsOps`）を提供します。

## アーキテクチャと比較

```mermaid
flowchart LR
    App["アプリ / エクスプローラ / plyfs CLI"] --> Core["PlyFS VFS 層 + COW Overlay"]
    Core --> Win["Windows: ProjFS (MIT) / WinFsp (GPL) / Dokany 2 (LGPL)"]
    Core --> Posix["Linux FUSE3 + macOS ネイティブコア"]
    Core --> Chain["多段コンテナ貫通: HTTP Range -> QCOW2 / VHDX / DMG -> GPT / MBR"]
    Chain --> FS["28+ エンジン: APFS / Ext2-4 / EROFS / Btrfs / XFS / WIM / ISO / SquashFS / ZIP"]
```

| 比較対象 | 解凍なしダイレクトマウント | 28+ フォーマット内蔵 | 多段コンテナ + パーティション貫通 | MIT / GPL 完全分離 | 対応 OS |
|---|---|---|---|---|---|
| **`plyfs`** | 対応（ブロック・エントリ単位でオンデマンド読込） | **対応**（`APFS`, `QCOW2`, `DMG`, `WIM`, `EROFS`, `SquashFS`, `ZIP`, `.tar.zst` など） | **対応**（`HTTP -> QCOW2 -> GPT -> FS`） | **対応**（`MIT` コアと `GPL` プラグインを分離） | Win / Linux / macOS |
| `7-Zip` / `WinRAR` | 非対応（一時展開が必要） | アーカイブ・イメージ展開のみ | 手動ステップが必要 | 独自 / LGPL | Windows / CLI |
| 生の `WinFsp` / `Dokany` | SDK のみ（各 FS は自前実装が必要） | 非対応 | 非対応 | `GPLv3+FLOSS` / `LGPLv3` | Windows のみ |
| `WSL2` / `libguestfs` | 重量級 VM / root loopback が必要 | Linux カーネル依存 | 手動 `qemu-nbd` + `losetup` | 混在（`GPLv2` VM） | Linux / WSL2 |

## 3 つのリリース形態とライセンス境界

| エディション | ライセンス | 配布チャネル | 主な特徴 |
|---|---|---|---|
| **`plyfs` Open Source (MIT)** | MIT / Permissive | GitHub Releases (`.exe` / `-mit-*`), Scoop, `.deb`/`.rpm`/`.apk`, macOS Universal `.tar.gz` | 純 MIT SDK + CLI (`plyfs` / `plyfs-inspect` / `cowgit` / `git-cow`) + Windows ProjFS / Linux FUSE3 + 25 以上の MIT エンジン (`plyfs-backends`)。ZIP の Info-ZIP `0x7075` UTF-8 および日本語 Windows の Shift-JIS (`CP_ACP`) 等にも対応 |
| **`plyfs` Open Source (Full GPLv3)** | GPLv3 / GPLv2+ / LGPLv3 | GitHub Releases (`-full-gpl-*` およびプラグインパック) | Release CI が `plyfs-plugins-gpl` を tag 単位で統合（**本体リポジトリに GPL submodule なし**）：WinFsp / Dokany 2 / DwarFS / `ntfs-3g` / `fuse2fs` 同梱 |
| **デスクトップ GUI＆ソリッド書庫ランダムアクセスエンジン** *(開発中)* | ロードマップ | Website / Releases *(予定)* | グラフィカルなマウント管理ツールおよび大容量ソリッド書庫（7z / RAR5 / Zstd seekable）向け高速ランダムアクセスエンジン |

## 主な対応フォーマット（28 種類以上）

- **純 MIT コンテナ・アーカイブ**（[`plyfs-backends`](https://github.com/plyfs/plyfs-backends)）：`APFS`, `EROFS`, `F2FS`, `Btrfs`, `XFS`, `Ext2/3/4 (ro)`, `exFAT`, `ISO9660 / Joliet / Rock Ridge`, `UDF`, `WIM`, `ASAR`, `Apple UDIF DMG`, `QCOW2`, `VHD (Fixed/Dynamic)`, `VHDX`, `GPT / MBR`, `Android Sparse / super`, `FAT32/16`, `SquashFS`, `ZIP (Store/Deflate/BZip2/Zstd, 0x7075 + CP_ACP)`, `TAR / .tar.gz / .tar.zst / .tar.xz / .tar.bz2`, `HTTP/HTTPS Range`, `Git Object/Pack`, `LUKS2 / BitLocker / VeraCrypt (実験的)`。
- **セキュリティ検証**：20 個のコアパーサ・パスサニタイザが Clang 19 **`libFuzzer + ASan/UBSan` 各 100 万回（合計 2,000 万回）** でクラッシュ・UB ゼロを達成しています。
- **任意 GPL/LGPL プラグイン**（[`plyfs-plugins-gpl`](https://github.com/plyfs/plyfs-plugins-gpl)）：`DwarFS (.dwarfs)`, `NTFS (ntfs-3g)`, `Ext4 (fuse2fs)`, `WinFsp` / `Dokany 2` フロントエンド。

### 書庫のランダムアクセス性能と変換ガイド

- **性能目安**：ブロック / FS イメージ（`SquashFS` / `EROFS` / `ISO` / `WIM` / `QCOW2` / `DMG` / `DwarFS`）≫ 非圧縮 `TAR` / `Store ZIP` ＞ 圧縮 `ZIP`・ソリッド `.tar.{gz,zst,xz,bz2}`。
- **サイズ上限なし・メモリ＆一時ディスク圧迫ゼロ**：`archive-basic` にはハード容量上限がなく一時ファイルも生成しません（`64 MiB` 超の `.tar.*` や `8 MiB` 超圧縮 ZIP は自動的に O(1) メモリ・ストリーミングへ移行し、シーケンシャルコピーは快適ですが、ソリッド圧縮の構造上ランダムシークは低速になります）。一部ソリッド形式の高速ランダムアクセス機能も現在開発中です。
- **変換コマンド例（高速ランダムリード向け）**：
```bash
mksquashfs <dir> out.squashfs -comp zstd     # Pure-MIT 高圧縮ランダムリード
mkfs.erofs -zlz4hc out.erofs <dir>           # Pure-MIT 読み取り専用圧縮 FS
7z a -tzip -mx=0 out.zip <dir>               # 無圧縮 Store ZIP（即座にシーク可能）
```

## 14 KB サンプル複合イメージを 2 行で試す

リポジトリ同梱の [`assets/demo-qcow2-iso.qcow2`](assets/demo-qcow2-iso.qcow2)（`QCOW2 v3 -> GPT -> ISO9660`）でドライバ不要・非管理者でもすぐ確認できます：

```bash
plyfs inspect assets/demo-qcow2-iso.qcow2           # Windows / Linux / macOS (FUSE不要)
plyfs mount assets/demo-qcow2-iso.qcow2 /tmp/mnt    # Linux FUSE3 (自動パーティション選択)
```

## 開発者向けクイックガイド（C++17 / C11 / 控制 SDK）

- **開発者向けクイックガイド（C++17 / C11 / Python / 制御 SDK）**：
  - `plyfs::PosixFsOps`（UTF-8 `/` パスのみ・Win32 依存ゼロ）を継承し、`plyfs::PosixBackendAdapter` / Linux `fuse3_posix_bridge` で約 50 行からクロスプラットフォーム FS を実装できます（[`examples/custom-fs-plugin/minimal_fs_plugin.cpp`](examples/custom-fs-plugin/minimal_fs_plugin.cpp)）。
  - 統一 UTF-8 C11 VFS/Mount ABI（`<vfsbridge/plyfs_vfs_c.h>`）とコンパイラ不要の Python バインディング（[`bindings/python/README.md`](bindings/python/README.md)：`plyfs.open` / `plyfs.mount` / `SimpleFS` / `fusepy` 互換）、GUI・エージェント制御向けの `fastfs_control_sdk.h` を提供します。
  - クロスプラットフォーム `ZipFs`（遅延 Deflate チェックポイントによるランダムリード）と 3 段階 HTTP(S) スパースキャッシュ（`--http-cache sparse|none|full` + `--cow`）により、リモート ZIP も解凍なしでオンデマンドにマウントできます。

## リリース検証とコード署名ポリシー

公式リリースはすべて GitHub Actions の公開ワークフローから自動ビルドされ、`.sha256` チェックサムが付属します。**現時点の Windows バイナリは未署名**のため、初回実行時に Windows SmartScreen の警告が表示される場合があります（CI ログとの `.sha256` 照合またはソースからのビルドが可能です）。コミュニティの広がりに応じて、無料 OSS コード署名への再申請を予定しています。

- **Committers and reviewers**: [PlyFS Members](https://github.com/orgs/plyfs/people) (`@nieyuanhong`)
- **Approvers**: [PlyFS Owners](https://github.com/orgs/plyfs/people?query=role%3Aowner) (`@nieyuanhong`)
- **Privacy policy**: ユーザーまたはインストール・操作者が明示的に要求した場合（例：リモート `http(s)://` イメージ参照やインストーラでの任意プラグイン/ドライバ取得）を除き、外部ネットワークへ情報を送信しません。詳細は [SECURITY.md](SECURITY.md#code-signing--release-verification-policy) をご覧ください。

## CowGit & Wave-2 ロードマップ投票

**CowGit（ゼロコピー APFS `clonefile` / WinFsp / Dokany / FUSE3 CoW サンドボックス＆ワークツリー + 11 ツール MCP：[ガイド](https://plyfs.github.io/agents/)）**、**ネイティブ設定 UI（`plyfs settings`）**、**Seekable Zstd**、および **AI エージェント向け統合プラグイン（[`plugins/plyfs-cowgit`](plugins/plyfs-cowgit/README.md)）** は `v0.3.4` で利用可能です。次期 Wave-2 で優先すべき機能（**PlyFS Desktop GUI**、**macOS `FSKit` ネイティブマウント**、**ソリッド書庫の高速ランダムアクセス**、**さらなる書き込み対応 FS**）について、GitHub Discussions の投票にぜひご参加ください！
