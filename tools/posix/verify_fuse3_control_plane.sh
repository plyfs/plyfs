#!/bin/sh
# FA12 LNX-3：Linux 控制面（plyfs-daemon / plyfs-ctl / UDS / namespace / 崩溃恢复）全链路验收脚本。
#
# 用法：
#   sh tools/posix/verify_fuse3_control_plane.sh [仓库根]

set -eu

SELF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO="${1:-$(CDPATH= cd -- "$SELF_DIR/../.." && pwd)}"
WORK="${FA12_LNX3_WORK:-/tmp/fa12-lnx3-ci}"
CTRL_WORK="$WORK/ctrl-work"

if [ -z "${GENERATOR:-}" ]; then
    if command -v ninja >/dev/null 2>&1; then
        GENERATOR="Ninja"
    else
        GENERATOR="Unix Makefiles"
    fi
fi

cleanup() {
    for m in "$CTRL_WORK/mnt1" "$CTRL_WORK/mnt2" "$CTRL_WORK/mnt3" "$WORK/cli-smoke/mnt"; do
        if grep -q " $m " /proc/mounts 2>/dev/null; then
            fusermount3 -u "$m" 2>/dev/null || umount -l "$m" 2>/dev/null || true
        fi
    done
    if command -v pkill >/dev/null 2>&1; then
        pkill -f "$WORK/bld-fuse/plyfs-daemon" 2>/dev/null || true
        pkill -f "$WORK/bld-fuse/plyfs-fuse-ro" 2>/dev/null || true
    fi
    return 0
}
trap cleanup EXIT INT TERM

cleanup || true
rm -rf "$WORK"
mkdir -p "$WORK" "$CTRL_WORK"

echo "=== 1) 依赖方向门禁 ==="
cmake -DSRC_ROOT="$REPO" -P "$REPO/cmake/check_layer_boundaries.cmake"

echo
echo "=== 2) 构建并安装 plyfs-only (SHARED) ==="
cmake -G "$GENERATOR" \
    -S "$REPO/cmake/plyfs-only" \
    -B "$WORK/bld-plyfs" \
    -DCMAKE_BUILD_TYPE=Release \
    -DPLYFS_BUILD_SHARED=ON \
    -DPLYFS_BUILD_TESTS=OFF \
    -DCMAKE_INSTALL_PREFIX="$WORK/stage-plyfs"
cmake --build "$WORK/bld-plyfs" --parallel
cmake --install "$WORK/bld-plyfs"

echo
echo "=== 3) 构建 plyfs-fuse-only 并运行 CTest 单元测试 ==="
cmake -G "$GENERATOR" \
    -S "$REPO/cmake/plyfs-fuse-only" \
    -B "$WORK/bld-fuse" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="$WORK/stage-plyfs"
cmake --build "$WORK/bld-fuse" --parallel
LD_LIBRARY_PATH="$WORK/stage-plyfs/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    ctest --test-dir "$WORK/bld-fuse" --output-on-failure

echo
echo "=== 4) 运行真实挂载控制面验收矩阵 ==="
LD_LIBRARY_PATH="$WORK/stage-plyfs/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    "$WORK/bld-fuse/test_fuse3_control_plane" \
    "$WORK/bld-fuse/plyfs-daemon" \
    "$WORK/bld-fuse/plyfs-fuse-ro" \
    "$CTRL_WORK"

echo
echo "=== 5) plyfs-ctl CLI 冒烟验证 ==="
CLI_WORK="$WORK/cli-smoke"
mkdir -p "$CLI_WORK/lower" "$CLI_WORK/mnt"
mkdir -m 0700 "$CLI_WORK/run"
printf 'cli-smoke-ok\n' > "$CLI_WORK/lower/smoke.txt"
LD_LIBRARY_PATH="$WORK/stage-plyfs/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    "$WORK/bld-fuse/plyfs-daemon" \
    --runtime-dir "$CLI_WORK/run" \
    --worker "$WORK/bld-fuse/plyfs-fuse-ro" \
    --ready-file "$CLI_WORK/run/daemon.ready" &
CLI_DPID=$!
i=0
while [ ! -f "$CLI_WORK/run/daemon.ready" ] && [ "$i" -lt 100 ]; do
    sleep 0.05
    i=$((i + 1))
done
"$WORK/bld-fuse/plyfs-ctl" --runtime-dir "$CLI_WORK/run" ping
"$WORK/bld-fuse/plyfs-ctl" --runtime-dir "$CLI_WORK/run" mount \
    --lower "$CLI_WORK/lower" --mount "$CLI_WORK/mnt"
"$WORK/bld-fuse/plyfs-ctl" --runtime-dir "$CLI_WORK/run" list
cat "$CLI_WORK/mnt/smoke.txt"
"$WORK/bld-fuse/plyfs-ctl" --runtime-dir "$CLI_WORK/run" unmount --mount "$CLI_WORK/mnt"
"$WORK/bld-fuse/plyfs-ctl" --runtime-dir "$CLI_WORK/run" shutdown
wait "$CLI_DPID"

echo
echo "=== 6) 零残留校验 ==="
if grep -q "$WORK" /proc/mounts 2>/dev/null; then
    echo "ERROR: residual mount found in /proc/mounts under $WORK"
    exit 1
fi
echo "Zero residual mounts under $WORK."
echo
echo "FA12 LNX-3 CONTROL PLANE VERIFICATION PASSED."
