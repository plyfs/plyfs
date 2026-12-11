#!/bin/sh
# FA12 LNX-5 / M2.7：可重定位 Linux (linux-mit-fuse3) 发行包构建、glibc/static 门禁、闭环校验与打包脚本。
#
# 用法：
#   sh tools/posix/package_linux_release.sh [--no-fuse-mount] [--mit-only] [--static] [--max-glibc 2.28] [--deb] [--version <ver>] [--out-dir <dir>] [仓库根]

set -eu

NO_FUSE_MOUNT=0
MIT_ONLY=0
STATIC_BUILD=0
MAX_GLIBC=""
BUILD_DEB=0
PKG_VER="0.3.5"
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
        --static)
            STATIC_BUILD=1
            shift
            ;;
        --max-glibc)
            MAX_GLIBC="$2"
            shift 2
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
            echo "Usage: $0 [--no-fuse-mount] [--mit-only] [--static] [--max-glibc <ver>] [--deb] [--version <ver>] [--out-dir <dir>] [repo_root]"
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
OUT_DIR="${OUT_DIR:-${FA12_PKG_WORK:-/tmp/fa12-linux-pkg}}"
case "$OUT_DIR" in
    /*) ;;
    *) OUT_DIR="$PWD/$OUT_DIR" ;;
esac
mkdir -p "$OUT_DIR"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/plyfs-release.XXXXXX")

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
PKG_FLAVOR="$PKG_LIBC"
if [ "$STATIC_BUILD" -eq 1 ]; then
    PKG_FLAVOR="static"
fi
if [ "$MIT_ONLY" -eq 1 ]; then
    PKG_NAME="plyfs-linux-mit-${PKG_VER}-${PKG_ARCH}-${PKG_FLAVOR}"
    PKG_MODE_JSON="linux-mit-fuse3-public"
else
    PKG_NAME="plyfs-linux-${PKG_VER}-${PKG_ARCH}-${PKG_FLAVOR}"
    PKG_MODE_JSON="linux-mit-fuse3"
fi
STAGE="$WORK/$PKG_NAME"
TARBALL="$WORK/${PKG_NAME}.tar.gz"
SHAFILE="${TARBALL}.sha256"

cleanup() {
    if [ -d "$WORK/pkg-smoke/repo" ]; then
        fusermount3 -u "$WORK/pkg-smoke/repo" >/dev/null 2>&1 || true
        umount -l "$WORK/pkg-smoke/repo" >/dev/null 2>&1 || true
        if ! command -v mountpoint >/dev/null || mountpoint -q "$WORK/pkg-smoke/repo"; then
            echo "Cannot confirm unmount; leaving packaging workspace $WORK" >&2
            return
        fi
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

mkdir -p "$STAGE"

ver_gt() {
    # returns 0 (true) if $1 > $2 (dot-separated numeric version)
    awk -v a="$1" -v b="$2" 'BEGIN {
        na = split(a, va, "."); nb = split(b, vb, ".");
        n = (na > nb ? na : nb);
        for (i = 1; i <= n; i++) {
            xa = (i <= na ? va[i] + 0 : 0);
            xb = (i <= nb ? vb[i] + 0 : 0);
            if (xa > xb) exit 0;
            if (xa < xb) exit 1;
        }
        exit 1;
    }'
}

echo "=== P1) 依赖方向门禁 ==="
cmake -DSRC_ROOT="$REPO" -P "$REPO/cmake/check_layer_boundaries.cmake"

PLYFS_SHARED_OPT="ON"
STATIC_FIND_ARG=""
BACKENDS_STATIC_OPT="OFF"
FUSE_STATIC_OPT="OFF"
if [ "$STATIC_BUILD" -eq 1 ]; then
    PLYFS_SHARED_OPT="OFF"
    STATIC_FIND_ARG="-DCMAKE_FIND_LIBRARY_SUFFIXES=.a"
    BACKENDS_STATIC_OPT="ON"
    FUSE_STATIC_OPT="ON"
fi

echo
echo "=== P2) 构建并安装可重定位包 ($PKG_NAME, static=$STATIC_BUILD) ==="
cmake -G "$GENERATOR" \
    -S "$REPO/cmake/plyfs-only" \
    -B "$WORK/bld-plyfs" \
    -DCMAKE_BUILD_TYPE=Release \
    -DPLYFS_BUILD_SHARED="$PLYFS_SHARED_OPT" \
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
    -DPLYFS_BACKENDS_BUILD_CLI=ON \
    -DPLYFS_BACKENDS_STATIC="$BACKENDS_STATIC_OPT" \
    -DPLYFS_BACKENDS_INSTALL=ON \
    ${STATIC_FIND_ARG:+"$STATIC_FIND_ARG"}
cmake --build "$WORK/bld-backends" --parallel
cmake --install "$WORK/bld-backends"

FUSE_REQ_ARCFMT="ON"
FUSE_INSTALL_FASTGIT="ON"
LINUX_BINS="plyfs-inspect plyfs-fuse-ro plyfs-daemon plyfs-ctl plyfs-fuse-overlay cowgit plyfs-fastgit"
if [ "$MIT_ONLY" -eq 1 ]; then
    FUSE_REQ_ARCFMT="OFF"
    FUSE_INSTALL_FASTGIT="OFF"
    LINUX_BINS="plyfs-inspect plyfs-fuse-ro plyfs-daemon plyfs-ctl plyfs-fuse-overlay cowgit"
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
    -DPLYFS_FUSE_STATIC="$FUSE_STATIC_OPT" \
    -DPLYFS_FUSE_INSTALL=ON \
    -DPLYFS_FUSE_INSTALL_FASTGIT="$FUSE_INSTALL_FASTGIT" \
    -DPLYFS_FUSE_BUILD_TESTS=OFF \
    ${STATIC_FIND_ARG:+"$STATIC_FIND_ARG"}
cmake --build "$WORK/bld-fuse" --parallel
cmake --install "$WORK/bld-fuse"

# Install the drop-in fuse3.pc only after building with system libfuse.
# The static CLI remains standalone; ctypes and out-of-tree C consumers use the shared SDK.
if [ "$STATIC_BUILD" -eq 0 ]; then
    cmake -G "$GENERATOR" -S "$REPO/cmake/plyfs-sdk-only" -B "$WORK/bld-sdk" \
        -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="$STAGE" -DCMAKE_INSTALL_PREFIX="$STAGE" \
        -DCMAKE_INSTALL_LIBDIR=lib -DPLYFS_SDK_REQUIRE_BACKENDS=ON -DPLYFS_SDK_BUILD_TESTS=OFF
    cmake --build "$WORK/bld-sdk" --parallel
    cmake --install "$WORK/bld-sdk"
fi

echo
echo "=== P3) ELF 依赖闭包、静态门禁与 GLIBC 符号上限校验 ==="
for b in $LINUX_BINS; do
    bin_path="$STAGE/bin/$b"
    test -x "$bin_path" || { echo "Missing installed binary: $bin_path" >&2; exit 1; }
    if [ "$STATIC_BUILD" -eq 1 ]; then
        if command -v readelf >/dev/null 2>&1; then
            if readelf -l "$bin_path" | grep -q "INTERP"; then
                echo "Expected fully static binary (no PT_INTERP), but found dynamic interpreter in $bin_path:" >&2
                readelf -l "$bin_path" | grep -A1 "INTERP" >&2
                exit 1
            fi
        elif command -v file >/dev/null 2>&1; then
            file_out=$(file "$bin_path")
            if ! echo "$file_out" | grep -qi "static"; then
                echo "Expected static binary for $bin_path, got: $file_out" >&2
                exit 1
            fi
        fi
        echo "  static OK (zero .so deps): $b"
    else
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
            plyfs-inspect|plyfs-fuse-ro|plyfs-fuse-overlay|plyfs-fastgit)
                if ! echo "$ldd_out" | grep -qE "$STAGE/(bin/\.\./)?lib/libplyfs\.so"; then
                    echo "Expected $bin_path to resolve libplyfs.so via \$ORIGIN/../lib, got:" >&2
                    echo "$ldd_out" >&2
                    exit 1
                fi
                ;;
        esac
        echo "  ldd OK: $b"
    fi
done

if [ -n "$MAX_GLIBC" ]; then
    echo "Checking max GLIBC symbol version <= $MAX_GLIBC ..."
    if ! command -v readelf >/dev/null 2>&1; then
        echo "readelf is required for --max-glibc verification" >&2
        exit 1
    fi
    ELF_TARGETS=""
    for b in $LINUX_BINS; do
        ELF_TARGETS="$ELF_TARGETS $STAGE/bin/$b"
    done
    for libf in "$STAGE"/lib/libplyfs.so* "$STAGE"/lib/libplyfs-sdk.so; do
        if [ -f "$libf" ] && [ ! -L "$libf" ]; then
            ELF_TARGETS="$ELF_TARGETS $libf"
        fi
    done
    for ef in $ELF_TARGETS; do
        max_seen=$(readelf -V "$ef" 2>/dev/null | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sed 's/^GLIBC_//' | sort -V | tail -n 1 || true)
        if [ -n "$max_seen" ]; then
            if ver_gt "$max_seen" "$MAX_GLIBC"; then
                echo "GLIBC gate FAILED for $ef: found GLIBC_$max_seen > max allowed GLIBC_$MAX_GLIBC" >&2
                exit 1
            fi
            echo "  GLIBC OK (max=$max_seen <= $MAX_GLIBC): $(basename "$ef")"
        fi
        if [ "$MAX_GLIBC" = "2.28" ]; then
            max_cxx=$(readelf -V "$ef" 2>/dev/null | grep -oE 'GLIBCXX_[0-9]+(\.[0-9]+)+' | sed 's/^GLIBCXX_//' | sort -V | tail -n 1 || true)
            if [ -n "$max_cxx" ]; then
                if ver_gt "$max_cxx" "3.4.25"; then
                    echo "GLIBCXX gate FAILED for $ef: found GLIBCXX_$max_cxx > max RHEL8/EL8 GLIBCXX_3.4.25" >&2
                    exit 1
                fi
                echo "  GLIBCXX OK (max=$max_cxx <= 3.4.25): $(basename "$ef")"
            fi
        fi
    done
fi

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
    printf '  "static": %s,\n' "$([ "$STATIC_BUILD" -eq 1 ] && echo true || echo false)"
    if [ "$MIT_ONLY" -eq 1 ]; then
        printf '  "excluded_components": ["dwarfs", "libarchive", "sevenzip_archive"],\n'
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
if [ "$STATIC_BUILD" -eq 0 ]; then
    env -u LD_LIBRARY_PATH sh "$REPO/tools/release/verify-sdk-consumer.sh" "$UNPACKED" "$WORK/bld-external"
fi

for b in plyfs $LINUX_BINS; do
    env -u LD_LIBRARY_PATH "$UNPACKED/bin/$b" --help >/dev/null 2>&1
    echo "  relocated --help OK: $b"
done
env -u LD_LIBRARY_PATH "$UNPACKED/bin/plyfs" --version | grep -q "^plyfs ${PKG_BASE_VER}$"
echo "  relocated --version OK: plyfs ${PKG_BASE_VER}"
env -u LD_LIBRARY_PATH "$UNPACKED/bin/cowgit" --version | grep -q "^cowgit "
env -u LD_LIBRARY_PATH "$UNPACKED/bin/git-cow" --version | grep -q "^cowgit "
printf '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n' | env -u LD_LIBRARY_PATH "$UNPACKED/bin/cowgit" mcp | grep -q 'sandbox_create'
echo "  relocated cowgit / git-cow / mcp OK"
env -u LD_LIBRARY_PATH "$UNPACKED/bin/plyfs" doctor --json >/dev/null
echo "  relocated doctor OK"
if [ -f "$REPO/assets/demo-qcow2-iso.qcow2" ]; then
    env -u LD_LIBRARY_PATH "$UNPACKED/bin/plyfs" inspect "$REPO/assets/demo-qcow2-iso.qcow2" --json | grep -q '"detected_fs": "iso"'
    env -u LD_LIBRARY_PATH "$UNPACKED/bin/plyfs" cat "$REPO/assets/demo-qcow2-iso.qcow2" /HELLO.TXT | grep -q "Hello from plyfs"
    echo "  relocated inspect/cat auto-partition OK (demo-qcow2-iso.qcow2)"
fi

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

mv "$TARBALL" "$SHAFILE" "$OUT_DIR/"
if [ "$BUILD_DEB" -eq 1 ]; then
    mv "$DEB_OUT" "$DEB_OUT.sha256" "$OUT_DIR/"
fi
echo "Packaged: $OUT_DIR/${PKG_NAME}.tar.gz"
echo "FA12 LINUX RELEASE PACKAGING VERIFICATION PASSED."
