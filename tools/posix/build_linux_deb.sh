#!/bin/sh
# M2：将已安装的 plyfs + plyfs-backends + plyfs-fuse stage 目录打成标准 .deb 包并生成 SHA-256。
#
# 用法：
#   sh tools/posix/build_linux_deb.sh <stage_dir> <out_deb> [version] [package_name]

set -eu

if [ "$#" -lt 2 ]; then
    echo "Usage: $0 <stage_dir> <out_deb> [version] [package_name]" >&2
    exit 2
fi

STAGE=$(CDPATH= cd -- "$1" && pwd)
OUT_DEB="$2"
PKG_VER="${3:-0.1.1}"
PKG_NAME="${4:-plyfs}"

command -v dpkg-deb >/dev/null 2>&1 || {
    echo "ERROR: dpkg-deb not found in PATH" >&2
    exit 1
}

if command -v dpkg >/dev/null 2>&1; then
    DEB_ARCH=$(dpkg --print-architecture)
else
    case "$(uname -m)" in
        x86_64) DEB_ARCH="amd64" ;;
        aarch64|arm64) DEB_ARCH="arm64" ;;
        *) DEB_ARCH="$(uname -m)" ;;
    esac
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/plyfs-deb.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
ROOT="$WORK/${PKG_NAME}_${PKG_VER}_${DEB_ARCH}"

mkdir -p \
    "$ROOT/DEBIAN" \
    "$ROOT/usr/bin" \
    "$ROOT/usr/lib" \
    "$ROOT/usr/lib/systemd/user" \
    "$ROOT/usr/share/plyfs-fuse" \
    "$ROOT/usr/share/doc/$PKG_NAME"

for b in plyfs plyfs-fuse-ro plyfs-daemon plyfs-ctl plyfs-fuse-overlay; do
    test -x "$STAGE/bin/$b" || {
        echo "Missing staged binary: $STAGE/bin/$b" >&2
        exit 1
    }
    cp -a "$STAGE/bin/$b" "$ROOT/usr/bin/$b"
    chmod 0755 "$ROOT/usr/bin/$b"
done

# 复制共享库（含 libplyfs.so*，忽略纯静态库与 cmake 开发元数据，保持运行包精简）
for so in "$STAGE"/lib/libplyfs.so*; do
    test -e "$so" || {
        echo "Missing shared library in stage: $STAGE/lib/libplyfs.so*" >&2
        exit 1
    }
    cp -a "$so" "$ROOT/usr/lib/"
done

if [ -f "$STAGE/lib/systemd/user/plyfs-daemon.service" ]; then
    sed 's|^ExecStart=.*/plyfs-daemon|ExecStart=/usr/bin/plyfs-daemon|' \
        "$STAGE/lib/systemd/user/plyfs-daemon.service" \
        > "$ROOT/usr/lib/systemd/user/plyfs-daemon.service"
    chmod 0644 "$ROOT/usr/lib/systemd/user/plyfs-daemon.service"
fi

if [ -d "$STAGE/share/plyfs-fuse" ]; then
    cp -a "$STAGE/share/plyfs-fuse/." "$ROOT/usr/share/plyfs-fuse/"
fi

{
    cat "$STAGE/LICENSE"
    if [ -f "$STAGE/THIRD_PARTY_NOTICES.txt" ]; then
        printf '\n---\n\n'
        cat "$STAGE/THIRD_PARTY_NOTICES.txt"
    fi
} > "$ROOT/usr/share/doc/$PKG_NAME/copyright"
chmod 0644 "$ROOT/usr/share/doc/$PKG_NAME/copyright"

INSTALLED_KB=$(du -sk "$ROOT/usr" | awk '{print $1}')

# 探测当前发行版 fuse3 与 zlib 包名
FUSE_DEP="libfuse3-3 | libfuse3-4"
if command -v dpkg-query >/dev/null 2>&1; then
    if dpkg-query -W -f='${Status}\n' libfuse3-3 2>/dev/null | grep -q "install ok installed"; then
        FUSE_DEP="libfuse3-3"
    elif dpkg-query -W -f='${Status}\n' libfuse3-4 2>/dev/null | grep -q "install ok installed"; then
        FUSE_DEP="libfuse3-4"
    fi
fi

cat > "$ROOT/DEBIAN/control" <<EOF
Package: $PKG_NAME
Version: $PKG_VER
Section: utils
Priority: optional
Architecture: $DEB_ARCH
Installed-Size: $INSTALLED_KB
Depends: libc6, libstdc++6, libgcc-s1, fuse3, $FUSE_DEP, zlib1g
Maintainer: plyfs Contributors <noreply@example.invalid>
Description: Unified FUSE3 virtual filesystem & universal image mounter (MIT)
 Provides the unified `plyfs` CLI and rootless FUSE3 mounting tools for
 APFS, EROFS, Ext2, exFAT, FAT32, ISO9660, SquashFS, UDF, WIM, F2FS,
 Btrfs, XFS, QCOW2/VHD/VHDX, DMG, HTTP Range and COW overlay workspaces.
 Excludes copyleft DwarFS/ntfs-3g/WinFsp components.
EOF

install -m 0755 "$(dirname "$0")/plyfs-preremove.sh" "$ROOT/DEBIAN/prerm"
cat > "$ROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ] && command -v ldconfig >/dev/null 2>&1; then
    ldconfig
fi
EOF
chmod 0755 "$ROOT/DEBIAN/postinst"

cat > "$ROOT/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && command -v ldconfig >/dev/null 2>&1; then
    ldconfig
fi
EOF
chmod 0755 "$ROOT/DEBIAN/postrm"

mkdir -p "$(dirname -- "$OUT_DEB")"
dpkg-deb --build --root-owner-group "$ROOT" "$OUT_DEB"
(
    cd "$(dirname -- "$OUT_DEB")"
    sha256sum "$(basename -- "$OUT_DEB")" > "${OUT_DEB}.sha256"
)
echo "Packaged deb: $OUT_DEB"
cat "${OUT_DEB}.sha256"
