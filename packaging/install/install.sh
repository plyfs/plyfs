#!/bin/sh
# PlyFS Linux & macOS installer (MIT).
# Usage:
#   curl -fsSL https://plyfs.github.io/install.sh | sh
# Options / environment:
#   PLYFS_VERSION=0.5.6   PLYFS_INSTALL_DIR=$HOME/.local/share/plyfs   PLYFS_BIN_DIR=$HOME/.local/bin
#   sh install.sh [--version 0.5.6] [--uninstall] [--help]

set -eu

VERSION="${PLYFS_VERSION:-0.5.6}"
REPO_OWNER="${PLYFS_REPO_OWNER:-plyfs}"
REPO_NAME="${PLYFS_REPO_NAME:-plyfs}"
INSTALL_DIR="${PLYFS_INSTALL_DIR:-${HOME}/.local/share/plyfs}"
BIN_DIR="${PLYFS_BIN_DIR:-${HOME}/.local/bin}"
LOCAL_TARBALL="${PLYFS_LOCAL_TARBALL:-}"
UNINSTALL=0

usage() {
    cat <<'EOF'
PlyFS Linux & macOS Installer

Usage:
  curl -fsSL https://plyfs.github.io/install.sh | sh
  sh install.sh [--version <ver>] [--uninstall] [--help]

Environment variables:
  PLYFS_VERSION       Release version to install (default: 0.5.6)
  PLYFS_FLAVOR        Linux bundle flavor: auto (default), static, or glibc
  PLYFS_INSTALL_DIR   Target root directory (default: $HOME/.local/share/plyfs)
  PLYFS_BIN_DIR       Symlink bin directory (default: $HOME/.local/bin)
  PLYFS_LOCAL_TARBALL Install from a local .tar.gz tarball (for offline testing)
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --version)
            if [ "$#" -lt 2 ]; then
                echo "plyfs-install: --version requires an argument" >&2
                exit 2
            fi
            VERSION="$2"
            shift 2
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        *)
            echo "plyfs-install: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

while [ "${#INSTALL_DIR}" -gt 1 ]; do
    case "$INSTALL_DIR" in
        */) INSTALL_DIR="${INSTALL_DIR%/}" ;;
        *) break ;;
    esac
done
NORM_HOME="${HOME%/}"

case "$INSTALL_DIR" in
    ""|"/"|"/usr"|"/usr/local"|"/usr/bin"|"/usr/local/bin"|"/bin"|"/sbin"|"/usr/sbin"|"/lib"|"/etc"|"/var"|"/home"|"/root"|"/opt"|"/tmp"|"$NORM_HOME")
        echo "plyfs-install: refusing unsafe PLYFS_INSTALL_DIR='$INSTALL_DIR'" >&2
        exit 1
        ;;
esac

if [ "$UNINSTALL" -eq 1 ]; then
    for name in plyfs plyfs-inspect plyfs-fuse-ro plyfs-fuse-overlay plyfs-daemon plyfs-ctl cowgit git-cow plyfs-rescue; do
        link_path="$BIN_DIR/$name"
        if [ -L "$link_path" ]; then
            target=$(readlink "$link_path" 2>/dev/null || true)
            case "$target" in
                "$INSTALL_DIR"/*)
                    rm -f "$link_path"
                    ;;
            esac
        fi
    done
    if [ -L "$INSTALL_DIR" ]; then
        echo "plyfs-install: refusing to remove symlink install dir: $INSTALL_DIR" >&2
        exit 1
    fi
    rm -rf "$INSTALL_DIR"
    echo "Uninstalled PlyFS from $INSTALL_DIR"
    exit 0
fi

OS=$(uname -s)
RAW_ARCH=$(uname -m)
PKG_DESC=""
PKG_NAME=""
if [ "$OS" = "Linux" ]; then
    case "$RAW_ARCH" in
        x86_64|amd64) ARCH="x86_64" ;;
        aarch64|arm64) ARCH="aarch64" ;;
        *)
            echo "plyfs-install: unsupported Linux architecture '$RAW_ARCH' (x86_64/aarch64 prebuilt supported); build from source:" >&2
            echo "  https://github.com/$REPO_OWNER/$REPO_NAME#build--install" >&2
            exit 1
            ;;
    esac
    REQ_FLAVOR="${PLYFS_FLAVOR:-${PLYFS_LIBC:-auto}}"
    FLAVOR="glibc"
    FALLBACK_REASON=""
    ver_lt() {
        awk -v a="$1" -v b="$2" 'BEGIN {
            na = split(a, va, "."); nb = split(b, vb, ".");
            n = (na > nb ? na : nb);
            for (i = 1; i <= n; i++) {
                xa = (i <= na ? va[i] + 0 : 0);
                xb = (i <= nb ? vb[i] + 0 : 0);
                if (xa < xb) exit 0;
                if (xa > xb) exit 1;
            }
            exit 1;
        }'
    }
    has_libfuse3_so() {
        if command -v ldconfig >/dev/null 2>&1 && ldconfig -p 2>/dev/null | grep -q 'libfuse3\.so\.3'; then
            return 0
        fi
        for d in /lib /lib64 /usr/lib /usr/lib64 /lib/x86_64-linux-gnu /usr/lib/x86_64-linux-gnu /lib/aarch64-linux-gnu /usr/lib/aarch64-linux-gnu; do
            if [ -e "$d/libfuse3.so.3" ]; then
                return 0
            fi
        done
        return 1
    }
    case "$REQ_FLAVOR" in
        static|musl)
            FLAVOR="static"
            ;;
        glibc)
            FLAVOR="glibc"
            ;;
        auto|"")
            if ldd --version 2>&1 | grep -qi musl || ldd /bin/sh 2>&1 | grep -qi musl; then
                FLAVOR="static"
                FALLBACK_REASON="musl libc detected"
            else
                GLIBC_VER=""
                if command -v getconf >/dev/null 2>&1; then
                    GLIBC_VER=$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}' || true)
                fi
                if [ -z "$GLIBC_VER" ]; then
                    GLIBC_VER=$(ldd --version 2>&1 | head -n 1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?$' || true)
                fi
                if [ -z "$GLIBC_VER" ]; then
                    FLAVOR="static"
                    FALLBACK_REASON="non-glibc environment"
                elif ver_lt "$GLIBC_VER" "2.28"; then
                    FLAVOR="static"
                    FALLBACK_REASON="glibc $GLIBC_VER < 2.28"
                elif ! has_libfuse3_so; then
                    FLAVOR="static"
                    FALLBACK_REASON="libfuse3.so.3 not installed"
                fi
            fi
            ;;
        *)
            echo "plyfs-install: unsupported PLYFS_FLAVOR='$REQ_FLAVOR' (expected auto, static, or glibc)" >&2
            exit 2
            ;;
    esac
    if [ "$FLAVOR" = "static" ] && [ -n "$FALLBACK_REASON" ]; then
        echo "Note: selecting distro-agnostic static build ($FALLBACK_REASON)."
    fi
    PKG_NAME="plyfs-linux-mit-${VERSION}-${ARCH}-${FLAVOR}.tar.gz"
    PKG_DESC="${FLAVOR} ${ARCH}"
elif [ "$OS" = "Darwin" ]; then
    case "$RAW_ARCH" in
        arm64|aarch64|x86_64) ;;
        *)
            echo "plyfs-install: unsupported macOS architecture '$RAW_ARCH'" >&2
            exit 1
            ;;
    esac
    PKG_NAME="plyfs-macos-mit-${VERSION}-universal.tar.gz"
    PKG_DESC="macOS universal (arm64+x86_64)"
else
    case "$OS" in
        MINGW*|MSYS*|CYGWIN*)
            echo "plyfs-install: detected Windows shell ($OS)." >&2
            echo "Use the native Windows PowerShell installer instead:" >&2
            echo "  Full desktop (recommended — UAC global setup, Dokany 2 + GPL plugins, Explorer menu):" >&2
            echo "    powershell.exe -NoProfile -Command \"irm https://plyfs.github.io/install-full.ps1 | iex\"" >&2
            echo "  Pure-MIT user-space CLI (no UAC):" >&2
            echo "    powershell.exe -NoProfile -Command \"irm https://plyfs.github.io/install.ps1 | iex\"" >&2
            exit 1
            ;;
    esac
    echo "plyfs-install: prebuilt POSIX packages currently target Linux and macOS; on $OS see Releases or build from source:" >&2
    echo "  https://github.com/$REPO_OWNER/$REPO_NAME#build--install" >&2
    exit 1
fi

download_file() {
    url="$1"
    out="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$out"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$out" "$url"
    else
        echo "plyfs-install: neither curl nor wget is available" >&2
        exit 1
    fi
}

calc_sha256() {
    file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print tolower($1)}'
    else
        echo "plyfs-install: neither sha256sum nor shasum is available" >&2
        exit 1
    fi
}

WORK=""
cleanup() {
    if [ -n "$WORK" ] && [ -d "$WORK" ]; then
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT INT TERM

WORK=$(mktemp -d "${TMPDIR:-/tmp}/plyfs-install.XXXXXX")
TAR_PATH="$WORK/plyfs.tar.gz"
SHA_PATH="$WORK/plyfs.tar.gz.sha256"

if [ -n "$LOCAL_TARBALL" ]; then
    test -f "$LOCAL_TARBALL" || { echo "plyfs-install: local tarball not found: $LOCAL_TARBALL" >&2; exit 1; }
    cp -f "$LOCAL_TARBALL" "$TAR_PATH"
    if [ -f "${LOCAL_TARBALL}.sha256" ]; then
        cp -f "${LOCAL_TARBALL}.sha256" "$SHA_PATH"
    fi
else
    BASE_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/download/v${VERSION}"
    echo "Downloading PlyFS v${VERSION} (${PKG_DESC}) ..."
    download_file "${BASE_URL}/${PKG_NAME}" "$TAR_PATH"
    download_file "${BASE_URL}/${PKG_NAME}.sha256" "$SHA_PATH"
fi

if [ -f "$SHA_PATH" ]; then
    EXPECTED_SHA=$(awk 'NR==1 {print tolower($1)}' "$SHA_PATH")
    ACTUAL_SHA=$(calc_sha256 "$TAR_PATH")
    if [ -z "$EXPECTED_SHA" ] || [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
        echo "plyfs-install: SHA-256 verification failed (expected=$EXPECTED_SHA, actual=$ACTUAL_SHA)" >&2
        exit 1
    fi
fi

UNPACK="$WORK/unpack"
mkdir -p "$UNPACK"
tar -xzf "$TAR_PATH" -C "$UNPACK"

SRC_ROOT=""
if [ -x "$UNPACK/bin/plyfs" ]; then
    SRC_ROOT="$UNPACK"
else
    FIRST_DIR=$(find "$UNPACK" -mindepth 1 -maxdepth 1 -type d | head -n 1)
    if [ -n "$FIRST_DIR" ] && [ -x "$FIRST_DIR/bin/plyfs" ]; then
        SRC_ROOT="$FIRST_DIR"
    fi
fi
if [ -z "$SRC_ROOT" ]; then
    echo "plyfs-install: unpacked archive does not contain bin/plyfs" >&2
    exit 1
fi

if [ -L "$INSTALL_DIR" ]; then
    echo "plyfs-install: refusing symlink install dir: $INSTALL_DIR" >&2
    exit 1
fi
rm -rf "$INSTALL_DIR"
mkdir -p "$INSTALL_DIR" "$BIN_DIR"
cp -a "$SRC_ROOT"/. "$INSTALL_DIR"/

for name in plyfs plyfs-inspect plyfs-fuse-ro plyfs-fuse-overlay plyfs-daemon plyfs-ctl cowgit git-cow plyfs-rescue; do
    if [ -x "$INSTALL_DIR/bin/$name" ]; then
        ln -sf "$INSTALL_DIR/bin/$name" "$BIN_DIR/$name"
    fi
done

VER_OUT=$("$BIN_DIR/plyfs" --version)
echo "Installed $VER_OUT -> $INSTALL_DIR"
case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *)
        echo "Add $BIN_DIR to PATH if needed:"
        echo "  export PATH=\"$BIN_DIR:\$PATH\""
        ;;
esac
echo "Quick start:"
if [ "$OS" = "Darwin" ]; then
    echo "  plyfs inspect <image>"
    echo "  plyfs ls <image> /"
    echo "  cowgit run -- <your-command>        # instant APFS COW sandbox"
    echo "  cowgit shim enable                  # optional reversible PATH git shim"
else
    echo "  plyfs doctor"
    echo "  plyfs inspect <image>"
    echo "  plyfs mount <image-or-dir> /tmp/plyfs-mnt"
    echo "  cowgit run -- <your-command>        # instant FUSE3 COW sandbox"
    echo "  cowgit shim enable                  # optional reversible PATH git shim"
fi
