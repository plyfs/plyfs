#!/bin/sh
# Multi-distro Linux packaging via nfpm (.deb + .rpm for glibc, .apk for musl).
# Usage:
#   sh tools/posix/build_linux_packages.sh <stage_dir> <out_dir> <version> <glibc|musl> [nfpm_bin]

set -eu

if [ "$#" -lt 4 ]; then
    echo "Usage: $0 <stage_dir> <out_dir> <version> <glibc|musl> [nfpm_bin]" >&2
    exit 2
fi

STAGE_DIR=$(CDPATH= cd -- "$1" && pwd)
OUT_DIR=$2
RAW_VER=$3
LIBC=$4
NFPM_BIN=${5:-nfpm}

case "$OUT_DIR" in
    /*) ;;
    *) OUT_DIR="$PWD/$OUT_DIR" ;;
esac
mkdir -p "$OUT_DIR"

SELF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SELF_DIR/../.." && pwd)
TEMPLATE="$REPO_ROOT/packaging/linux/nfpm.yaml.in"
test -f "$TEMPLATE" || { echo "Missing nfpm template: $TEMPLATE" >&2; exit 1; }

ARCH=$(uname -m)
case "$ARCH" in
    x86_64|amd64) ARCH="x86_64" ;;
    aarch64|arm64) ARCH="arm64" ;;
esac

WORK=$(mktemp -d "${TMPDIR:-/tmp}/plyfs-nfpm.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

SERVICE_FILE="$WORK/plyfs-daemon.service"
if [ -f "$STAGE_DIR/lib/systemd/user/plyfs-daemon.service" ]; then
    sed 's|^ExecStart=.*/plyfs-daemon|ExecStart=/usr/bin/plyfs-daemon|' \
        "$STAGE_DIR/lib/systemd/user/plyfs-daemon.service" > "$SERVICE_FILE"
else
    cat > "$SERVICE_FILE" <<'EOF'
[Unit]
Description=PlyFS FUSE3 Mount Control Daemon
After=default.target

[Service]
Type=simple
ExecStart=/usr/bin/plyfs-daemon
KillMode=process
Restart=on-failure

[Install]
WantedBy=default.target
EOF
fi

cat > "$WORK/postinst.sh" <<'EOF'
#!/bin/sh
set -e
if command -v ldconfig >/dev/null 2>&1; then
    ldconfig
fi
EOF
cat > "$WORK/postrm.sh" <<'EOF'
#!/bin/sh
set -e
if command -v ldconfig >/dev/null 2>&1; then
    ldconfig
fi
EOF
chmod 0755 "$WORK/postinst.sh" "$WORK/postrm.sh"

render_and_build() {
    fmt="$1"
    pkg_arch="$2"
    pkg_ver="$3"
    out_name="$4"
    depends_block="$5"
    scripts_block="$6"

    cfg="$WORK/nfpm-${fmt}.yaml"
    export PLYFS_TPL="$TEMPLATE"
    export PLYFS_CFG="$cfg"
    export PLYFS_PKG_ARCH="$pkg_arch"
    export PLYFS_PKG_VER="$pkg_ver"
    export PLYFS_STAGE="$STAGE_DIR"
    export PLYFS_SVC="$SERVICE_FILE"
    export PLYFS_DEPENDS="$depends_block"
    export PLYFS_SCRIPTS="$scripts_block"
    export PLYFS_LIB_BLOCK="$lib_block"

    awk '
    {
        gsub(/@PKG_ARCH@/, ENVIRON["PLYFS_PKG_ARCH"])
        gsub(/@PKG_VER@/, ENVIRON["PLYFS_PKG_VER"])
        gsub(/@STAGE_DIR@/, ENVIRON["PLYFS_STAGE"])
        gsub(/@SERVICE_FILE@/, ENVIRON["PLYFS_SVC"])
        if ($0 == "@DEPENDS_BLOCK@") {
            printf "%s\n", ENVIRON["PLYFS_DEPENDS"]
        } else if ($0 == "@SCRIPTS_BLOCK@") {
            printf "%s\n", ENVIRON["PLYFS_SCRIPTS"]
        } else if ($0 == "@LIB_BLOCK@") {
            if (length(ENVIRON["PLYFS_LIB_BLOCK"]) > 0) {
                printf "%s\n", ENVIRON["PLYFS_LIB_BLOCK"]
            }
        } else {
            print
        }
    }' "$PLYFS_TPL" > "$cfg"

    target="$OUT_DIR/$out_name"
    "$NFPM_BIN" package --config "$cfg" --packager "$fmt" --target "$target"
    (
        cd "$OUT_DIR"
        sha256sum "$out_name" > "${out_name}.sha256"
    )
    echo "Packaged ($fmt): $target"
    cat "${target}.sha256"
}

DEB_RPM_VER=$(printf '%s' "$RAW_VER" | sed 's/-/~/g')

HAS_SHARED_LIB=0
for _f in "$STAGE_DIR"/lib/libplyfs.so*; do
    if [ -e "$_f" ]; then
        HAS_SHARED_LIB=1
        break
    fi
done
lib_block=""
if [ "$HAS_SHARED_LIB" -eq 1 ]; then
    lib_block=$(printf '  - src: "%s/lib/libplyfs.so*"\n    dst: "/usr/lib/"' "$STAGE_DIR")
fi

# The glibc SDK is installed for CMake discovery. Keep the drop-in fuse*.pc
# files out of the host libfuse search path unless the consumer opts in.
if [ -f "$STAGE_DIR/lib/libplyfs-sdk.so" ]; then
    lib_block=$(cat <<EOF
$lib_block
  - src: "$STAGE_DIR/lib/libplyfs-sdk.so"
    dst: "/usr/lib/libplyfs-sdk.so"
  - src: "$STAGE_DIR/lib/pkgconfig/fuse*.pc"
    dst: "/usr/lib/plyfs-pkgconfig/"
EOF
)
    for sdk_dir in lib/cmake/plyfs lib/cmake/plyfs-sdk include/plyfs include/vfsbridge include/plyfs_fuse3 share/plyfs/examples; do
        lib_block=$(printf '%s\n  - src: "%s/%s"\n    dst: "/usr/%s"\n    type: tree' "$lib_block" "$STAGE_DIR" "$sdk_dir" "$sdk_dir")
    done
fi

NEEDS_ZSTD_SO=0
if [ "$HAS_SHARED_LIB" -eq 1 ] && command -v readelf >/dev/null 2>&1; then
    if readelf -d "$STAGE_DIR/bin/plyfs-fuse-overlay" 2>/dev/null | grep -q "libzstd\.so"; then
        NEEDS_ZSTD_SO=1
    fi
fi

if [ "$LIBC" = "glibc" ]; then
    DEB_ARCH="amd64"
    RPM_ARCH="x86_64"
    if [ "$ARCH" = "arm64" ]; then
        DEB_ARCH="arm64"
        RPM_ARCH="aarch64"
    fi
    SCRIPTS_GLIBC=$(printf "scripts:\n  preremove: \"%s\"\n  postinstall: \"%s\"\n  postremove: \"%s\"" "$SELF_DIR/plyfs-preremove.sh" "$WORK/postinst.sh" "$WORK/postrm.sh")
    DEB_DEPS=$(printf "depends:\n  - \"libc6\"\n  - \"libstdc++6\"\n  - \"libgcc-s1\"\n  - \"fuse3\"\n  - \"libfuse3-3 | libfuse3-4\"\n  - \"zlib1g\"")
    RPM_DEPS=$(printf "depends:\n  - \"fuse3\"\n  - \"fuse3-libs\"\n  - \"libstdc++\"\n  - \"zlib\"")
    if [ "$NEEDS_ZSTD_SO" -eq 1 ]; then
        DEB_DEPS=$(printf "%s\n  - \"libzstd1\"" "$DEB_DEPS")
        RPM_DEPS=$(printf "%s\n  - \"libzstd\"" "$RPM_DEPS")
    fi

    render_and_build "deb" "$DEB_ARCH" "$DEB_RPM_VER" "plyfs_${RAW_VER}_${DEB_ARCH}.deb" "$DEB_DEPS" "$SCRIPTS_GLIBC"
    render_and_build "rpm" "$RPM_ARCH" "$DEB_RPM_VER" "plyfs-${RAW_VER}-1.${RPM_ARCH}.rpm" "$RPM_DEPS" "$SCRIPTS_GLIBC"
elif [ "$LIBC" = "musl" ]; then
    APK_ARCH="$ARCH"
    APK_OUT_ARCH="$ARCH"
    if [ "$ARCH" = "arm64" ]; then
        APK_OUT_ARCH="aarch64"
    fi
    APK_VER=$(printf '%s' "$RAW_VER" | sed -E 's/-rc\.?([0-9]+)/_rc\1/g; s/-beta\.?([0-9]+)/_beta\1/g; s/-alpha\.?([0-9]+)/_alpha\1/g; s/-/./g')
    if [ "$HAS_SHARED_LIB" -eq 1 ]; then
        APK_DEPS=$(printf "depends:\n  - \"fuse3\"\n  - \"libstdc++\"\n  - \"libgcc\"\n  - \"zlib\"")
    else
        APK_DEPS=$(printf "depends:\n  - \"fuse3\"")
    fi

    SCRIPTS_MUSL=$(printf "scripts:\n  preremove: \"%s\"" "$SELF_DIR/plyfs-preremove.sh")
    render_and_build "apk" "$APK_ARCH" "$APK_VER" "plyfs-${RAW_VER}-${APK_OUT_ARCH}.apk" "$APK_DEPS" "$SCRIPTS_MUSL"
else
    echo "Unsupported libc '$LIBC' (expected glibc or musl)" >&2
    exit 2
fi
