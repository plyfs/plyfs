#!/bin/sh
# FA12 LNX-5 / M2：可重定位 Linux (linux-mit-fuse3) 发行包构建、闭环校验与解压/.deb 打包脚本。
#
# 用法：
#   sh tools/posix/package_linux_release.sh [--no-fuse-mount] [--mit-only] [--deb] [--out-dir <dir>] [仓库根]

set -eu

NO_FUSE_MOUNT=0
MIT_ONLY=0
BUILD_DEB=0
PKG_VER="0.2.1"
OUT_DIR=""
REPO=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --no-fuse-mount)
            NO_FUSE_MOUNT=1
            shift
            ;;
        --mit-only)
            MIT_ONLY=1
            shift
            ;;
        --deb)
            BUILD_DEB=1
            shift
            ;;
        --version)
            PKG_VER="$2"
            shift 2
            ;;
        --out-dir)
            OUT_DIR="$2"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [--no-fuse-mount] [--mit-only] [--deb] [--version <ver>] [--out-dir <dir>] [repo_root]"
            exit 0
            ;;
        *)
            REPO="$1"
            shift
            ;;
    esac
done

SELF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ -z "$REPO" ]; then
    REPO=$(CDPATH= cd -- "$SELF_DIR/../.." && pwd)
fi
WORK="${OUT_DIR:-${FA12_PKG_WORK:-/tmp/fa12-linux-pkg}}"
case "$WORK" in
    /*) ;;
    *) WORK="$PWD/$WORK" ;;
esac

if [ -z "${GENERATOR:-}" ]; then
    if command -v ninja >/dev/null 2>&1; then
        GENERATOR="Ninja"
    else
        GENERATOR="Unix Makefiles"
    fi
fi

PKG_BASE_VER=$(printf '%s' "$PKG_VER" | sed 's/-.*$//')
PKG_ARCH=$(uname -m)
if ldd --version 2>&1 | grep -qi musl; then
    PKG_LIBC="musl"
else
    PKG_LIBC="glibc"
fi
if [ "$MIT_ONLY" -eq 1 ]; then
    PKG_NAME="plyfs-linux-mit-${PKG_VER}-${PKG_ARCH}-${PKG_LIBC}"
    PKG_MODE_JSON="linux-mit-fuse3-public"
else
    PKG_NAME="plyfs-linux-${PKG_VER}-${PKG_ARCH}-${PKG_LIBC}"
    PKG_MODE_JSON="linux-mit-fuse3"
fi
STAGE="$WORK/$PKG_NAME"
TARBALL="$WORK/${PKG_NAME}.tar.gz"
SHAFILE="${TARBALL}.sha256"

cleanup() {
    fusermount3 -u "$WORK/pkg-smoke/repo" >/dev/null 2>&1 || true
    umount -l "$WORK/pkg-smoke/repo" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

rm -rf "$WORK"
mkdir -p "$WORK" "$STAGE"

echo "=== P1) 依赖方向门禁 ==="
cmake -DSRC_ROOT="$REPO" -P "$REPO/cmake/check_layer_boundaries.cmake"

echo
echo "=== P2) 构建并安装可重定位包 ($PKG_NAME) ==="
cmake -G "$GENERATOR" \
    -S "$REPO/cmake/plyfs-only" \
    -B "$WORK/bld-plyfs" \
    -DCMAKE_BUILD_TYPE=Release \
    -DPLYFS_BUILD_SHARED=ON \
    -DPLYFS_BUILD_TESTS=OFF \
    -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_INSTALL_PREFIX="$STAGE"
cmake --build "$WORK/bld-plyfs" --parallel
cmake --install "$WORK/bld-plyfs"

if [ "$MIT_ONLY" -eq 0 ]; then
    cmake -G "$GENERATOR" \
        -S "$REPO/cmake/arcfmt-only" \
        -B "$WORK/bld-arcfmt" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
        -DARCFMT_BUILD_TESTS=OFF \
        -DCMAKE_INSTALL_LIBDIR=lib \
        -DCMAKE_INSTALL_PREFIX="$STAGE"
    cmake --build "$WORK/bld-arcfmt" --parallel
    cmake --install "$WORK/bld-arcfmt"
fi

cmake -G "$GENERATOR" \
    -S "$REPO/cmake/plyfs-backends-only" \
    -B "$WORK/bld-backends" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="$STAGE" \
    -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_INSTALL_PREFIX="$STAGE" \
    -DPLYFS_BACKENDS_BUILD_TESTS=OFF \
    -DPLYFS_BACKENDS_INSTALL=ON
cmake --build "$WORK/bld-backends" --parallel
cmake --install "$WORK/bld-backends"

FUSE_REQ_ARCFMT="ON"
FUSE_INSTALL_FASTGIT="ON"
LINUX_BINS="plyfs-fuse-ro plyfs-daemon plyfs-ctl plyfs-fuse-overlay plyfs-fastgit"
LINUX_SO_USERS="plyfs-fuse-ro|plyfs-fuse-overlay|plyfs-fastgit"
if [ "$MIT_ONLY" -eq 1 ]; then
    FUSE_REQ_ARCFMT="OFF"
    FUSE_INSTALL_FASTGIT="OFF"
    LINUX_BINS="plyfs-fuse-ro plyfs-daemon plyfs-ctl plyfs-fuse-overlay"
    LINUX_SO_USERS="plyfs-fuse-ro|plyfs-fuse-overlay"
fi

cmake -G "$GENERATOR" \
    -S "$REPO/cmake/plyfs-fuse-only" \
    -B "$WORK/bld-fuse" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="$STAGE" \
    -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_INSTALL_PREFIX="$STAGE" \
    -DPLYFS_FUSE_REQUIRE_ARCFMT="$FUSE_REQ_ARCFMT" \
    -DPLYFS_FUSE_REQUIRE_BACKENDS=ON \
    -DPLYFS_FUSE_INSTALL=ON \
    -DPLYFS_FUSE_INSTALL_FASTGIT="$FUSE_INSTALL_FASTGIT" \
    -DPLYFS_FUSE_BUILD_TESTS=OFF
cmake --build "$WORK/bld-fuse" --parallel
cmake --install "$WORK/bld-fuse"

echo
echo "=== P3) ldd 依赖闭包与 \$ORIGIN RPATH 校验 ==="
for b in $LINUX_BINS; do
    bin_path="$STAGE/bin/$b"
    test -x "$bin_path" || { echo "Missing installed binary: $bin_path" >&2; exit 1; }
    ldd_out=$(env -u LD_LIBRARY_PATH ldd "$bin_path" 2>&1 || true)
    if echo "$ldd_out" | grep -qi "not found"; then
        echo "Unresolved library in $bin_path:" >&2
        echo "$ldd_out" >&2
        exit 1
    fi
    if echo "$ldd_out" | grep -qE "libdwarfs|libarchive|$WORK/bld-"; then
        echo "Forbidden dependency or build path leak in $bin_path:" >&2
        echo "$ldd_out" >&2
        exit 1
    fi
    case "$b" in
        plyfs-fuse-ro|plyfs-fuse-overlay|plyfs-fastgit)
            if ! echo "$ldd_out" | grep -qE "$STAGE/(bin/\.\./)?lib/libplyfs\.so"; then
                echo "Expected $bin_path to resolve libplyfs.so via \$ORIGIN/../lib, got:" >&2
                echo "$ldd_out" >&2
                exit 1
            fi
            ;;
    esac
    echo "  ldd OK: $b"
done

if [ "$MIT_ONLY" -eq 1 ] && [ -e "$STAGE/bin/plyfs-fastgit" ]; then
    echo "Unexpected plyfs-fastgit in --mit-only stage!" >&2
    exit 1
fi

test -x "$STAGE/bin/plyfs" || { echo "Missing installed dispatcher: $STAGE/bin/plyfs" >&2; exit 1; }
echo "  script OK: plyfs"

test -f "$STAGE/LICENSE"
test -f "$STAGE/THIRD_PARTY_NOTICES.txt"
test -f "$STAGE/lib/systemd/user/plyfs-daemon.service"
test -f "$STAGE/share/plyfs-fuse/init/plyfs-daemon.openrc.example"

echo
echo "=== P4) 生成 release-manifest.json 与 tar.gz 归档 ==="
MANIFEST="$STAGE/release-manifest.json"
{
    printf '{\n'
    printf '  "schema_version": 1,\n'
    printf '  "package_mode": "%s",\n' "$PKG_MODE_JSON"
    printf '  "version": "%s",\n' "$PKG_VER"
    printf '  "arch": "%s",\n' "$PKG_ARCH"
    printf '  "libc": "%s",\n' "$PKG_LIBC"
    if [ "$MIT_ONLY" -eq 1 ]; then
        printf '  "excluded_components": ["dwarfs", "arcfmt", "libarchive", "sevenzip_archive"],\n'
    else
        printf '  "excluded_components": ["dwarfs", "libarchive", "sevenzip_archive"],\n'
    fi
    printf '  "files": [\n'
    first=1
    (
        cd "$STAGE"
        find . -type f ! -name 'release-manifest.json' | LC_ALL=C sort
    ) | while IFS= read -r rel_raw; do
        rel=${rel_raw#./}
        digest=$(sha256sum "$STAGE/$rel" | awk '{print $1}')
        if [ "$first" -eq 0 ]; then
            printf ',\n'
        fi
        printf '    {"path": "%s", "sha256": "%s"}' "$rel" "$digest"
        first=0
    done > "$WORK/manifest-entries.tmp"
    cat "$WORK/manifest-entries.tmp"
    printf '\n  ]\n}\n'
} > "$MANIFEST"
rm -f "$WORK/manifest-entries.tmp"

tar -C "$WORK" -czf "$TARBALL" "$PKG_NAME"
(
    cd "$WORK"
    sha256sum "${PKG_NAME}.tar.gz" > "${PKG_NAME}.tar.gz.sha256"
)
echo "Packaged: $TARBALL"
cat "$SHAFILE"

if [ "$BUILD_DEB" -eq 1 ]; then
    DEB_ARCH="$PKG_ARCH"
    case "$PKG_ARCH" in
        x86_64) DEB_ARCH="amd64" ;;
        aarch64|arm64) DEB_ARCH="arm64" ;;
    esac
    DEB_VER=$(printf '%s' "$PKG_VER" | sed 's/-/~/g')
    DEB_OUT="$WORK/plyfs_${PKG_VER}_${DEB_ARCH}.deb"
    sh "$SELF_DIR/build_linux_deb.sh" "$STAGE" "$DEB_OUT" "$DEB_VER" "plyfs"
fi

echo
echo "=== P5) 隔离解压（清空 LD_LIBRARY_PATH）+ SHA-256 + 冒烟 ==="
mkdir -p "$WORK/unpack"
(
    cd "$WORK"
    sha256sum -c "$SHAFILE"
)
tar -C "$WORK/unpack" -xzf "$TARBALL"
rm -rf "$STAGE"
UNPACKED="$WORK/unpack/$PKG_NAME"

# 校验 manifest 列出的所有文件 SHA-256
grep '"path":' "$UNPACKED/release-manifest.json" | while IFS= read -r line; do
    fpath=$(echo "$line" | sed -n 's/.*"path": "\([^"]*\)".*/\1/p')
    fhash=$(echo "$line" | sed -n 's/.*"sha256": "\([^"]*\)".*/\1/p')
    actual=$(sha256sum "$UNPACKED/$fpath" | awk '{print $1}')
    if [ "$actual" != "$fhash" ]; then
        echo "Manifest SHA-256 mismatch for $fpath: expected $fhash got $actual" >&2
        exit 1
    fi
done
echo "Manifest SHA-256 verification passed."

for b in plyfs $LINUX_BINS; do
    env -u LD_LIBRARY_PATH "$UNPACKED/bin/$b" --help >/dev/null 2>&1
    echo "  relocated --help OK: $b"
done
env -u LD_LIBRARY_PATH "$UNPACKED/bin/plyfs" --version | grep -q "^plyfs ${PKG_BASE_VER}$"
echo "  relocated --version OK: plyfs ${PKG_BASE_VER}"

if [ "$NO_FUSE_MOUNT" -eq 0 ]; then
    echo
    echo "=== P6) 解压包端到端 FastGit 真挂载冒烟 ==="
    mkdir -p "$WORK/pkg-smoke/repo"
    git -C "$WORK/pkg-smoke/repo" init -b main >/dev/null
    git -C "$WORK/pkg-smoke/repo" config user.name "FA12 Pkg"
    git -C "$WORK/pkg-smoke/repo" config user.email "fa12@example.invalid"
    printf 'pkg-hello\n' > "$WORK/pkg-smoke/repo/hello.txt"
    git -C "$WORK/pkg-smoke/repo" add hello.txt
    git -C "$WORK/pkg-smoke/repo" commit -m "init" >/dev/null

    env -u LD_LIBRARY_PATH "$UNPACKED/bin/plyfs-fastgit" convert "$WORK/pkg-smoke/repo"
    env -u LD_LIBRARY_PATH "$UNPACKED/bin/plyfs-fastgit" mount "$WORK/pkg-smoke/repo"
    st_out=$(env -u LD_LIBRARY_PATH "$UNPACKED/bin/plyfs-fastgit" status "$WORK/pkg-smoke/repo")
    echo "$st_out" | grep -q "state=Mounted"
    grep -q "^pkg-hello$" "$WORK/pkg-smoke/repo/hello.txt"
    env -u LD_LIBRARY_PATH "$UNPACKED/bin/plyfs-fastgit" unmount "$WORK/pkg-smoke/repo"
    env -u LD_LIBRARY_PATH "$UNPACKED/bin/plyfs-fastgit" restore "$WORK/pkg-smoke/repo"
    git -C "$WORK/pkg-smoke/repo" fsck --full >/dev/null
    echo "Relocated package live FastGit smoke passed."
fi

echo
echo "FA12 LINUX RELEASE PACKAGING VERIFICATION PASSED."
