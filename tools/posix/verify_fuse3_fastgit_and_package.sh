#!/bin/sh
# FA12 LNX-5 一键验证：依赖门禁 + plyfs/arcfmt/plyfs-fuse-only (CTest 4/4) +
# 真实 FUSE3 FastGit vs 原生 Git 对照矩阵 + 可重定位 Linux 发包与闭环校验。

set -eu

SELF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO="${1:-$(CDPATH= cd -- "$SELF_DIR/../.." && pwd)}"
WORK="${FA12_LNX5_WORK:-/tmp/fa12-lnx5-ci}"

if [ -z "${GENERATOR:-}" ]; then
    if command -v ninja >/dev/null 2>&1; then
        GENERATOR="Ninja"
    else
        GENERATOR="Unix Makefiles"
    fi
fi

cleanup() {
    awk -v pfx="$WORK" '$2 ~ "^" pfx {print $2}' /proc/mounts | LC_ALL=C sort -r | while IFS= read -r m; do
        fusermount3 -u "$m" >/dev/null 2>&1 || umount -l "$m" >/dev/null 2>&1 || true
    done
    ps -ef | awk -v w="$WORK" '/plyfs-fuse-overlay/ && $0 ~ w {print $2}' | while IFS= read -r p; do
        kill -9 "$p" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT INT TERM

rm -rf "$WORK"
mkdir -p "$WORK"

echo "=== 1) 依赖方向门禁 ==="
cmake -DSRC_ROOT="$REPO" -P "$REPO/cmake/check_layer_boundaries.cmake"

echo
echo "=== 2) 安装 plyfs (SHARED) 与 arcfmt (STATIC -fPIC) ==="
cmake -G "$GENERATOR" \
    -S "$REPO/cmake/plyfs-only" \
    -B "$WORK/bld-plyfs" \
    -DCMAKE_BUILD_TYPE=Release \
    -DPLYFS_BUILD_SHARED=ON \
    -DPLYFS_BUILD_TESTS=OFF \
    -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_INSTALL_PREFIX="$WORK/stage"
cmake --build "$WORK/bld-plyfs" --parallel
cmake --install "$WORK/bld-plyfs"

cmake -G "$GENERATOR" \
    -S "$REPO/cmake/arcfmt-only" \
    -B "$WORK/bld-arcfmt" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DARCFMT_BUILD_TESTS=OFF \
    -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_INSTALL_PREFIX="$WORK/stage"
cmake --build "$WORK/bld-arcfmt" --parallel
cmake --install "$WORK/bld-arcfmt"

echo
echo "=== 3) 构建 plyfs-fuse-only (含 FastGit) 并运行 CTest 4/4 ==="
cmake -G "$GENERATOR" \
    -S "$REPO/cmake/plyfs-fuse-only" \
    -B "$WORK/bld-fuse" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="$WORK/stage" \
    -DCMAKE_INSTALL_LIBDIR=lib \
    -DPLYFS_FUSE_REQUIRE_ARCFMT=ON
cmake --build "$WORK/bld-fuse" --parallel
ctest --test-dir "$WORK/bld-fuse" --output-on-failure

echo
echo "=== 4) 运行真实 FUSE3 FastGit vs 原生 Git 对照矩阵 ==="
"$WORK/bld-fuse/test_fuse3_fastgit_matrix" \
    "$WORK/matrix" \
    "$WORK/bld-fuse/plyfs-fastgit" \
    "$WORK/bld-fuse/plyfs-fuse-overlay"

echo
echo "=== 5) 执行可重定位 Linux 打包与解包真挂载校验 ==="
sh "$REPO/tools/posix/package_linux_release.sh" --out-dir "$WORK/pkg" "$REPO"

echo
echo "=== 6) 零残留校验 ==="
cleanup
leftover=$(awk -v pfx="$WORK" '$2 ~ "^" pfx {print $2}' /proc/mounts)
if [ -n "$leftover" ]; then
    echo "Residual mounts detected under $WORK:" >&2
    echo "$leftover" >&2
    exit 1
fi
echo "Zero residual mounts under $WORK."
echo
echo "FA12 LNX-5 FASTGIT & PACKAGING VERIFICATION PASSED."
