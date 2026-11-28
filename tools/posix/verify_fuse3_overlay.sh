#!/bin/sh
# FA12 LNX-4：Linux FUSE3 Overlay（目录 lower / Snapshot-Rollback / 崩溃恢复 / MIT arcfmt 归档 + sidecar）全链路验收脚本。
#
# 用法：
#   sh tools/posix/verify_fuse3_overlay.sh [仓库根]

set -eu

SELF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO="${1:-$(CDPATH= cd -- "$SELF_DIR/../.." && pwd)}"
WORK="${FA12_LNX4_WORK:-/tmp/fa12-lnx4-ci}"
OVL_PID=""
MNT_DIR=""

if [ -z "${GENERATOR:-}" ]; then
    if command -v ninja >/dev/null 2>&1; then
        GENERATOR="Ninja"
    else
        GENERATOR="Unix Makefiles"
    fi
fi

cleanup() {
    for m in "$WORK/dir-work/mnt" "$WORK/arc-work/mnt"; do
        if grep -q " $m " /proc/mounts 2>/dev/null; then
            fusermount3 -u "$m" 2>/dev/null || umount -l "$m" 2>/dev/null || true
        fi
    done
    if [ -n "$OVL_PID" ] && kill -0 "$OVL_PID" 2>/dev/null; then
        kill "$OVL_PID" 2>/dev/null || true
        wait "$OVL_PID" 2>/dev/null || true
    fi
    return 0
}
trap cleanup EXIT INT TERM

cleanup || true
rm -rf "$WORK"
mkdir -p "$WORK"

echo "=== 1) 依赖方向门禁 ==="
cmake -DSRC_ROOT="$REPO" -P "$REPO/cmake/check_layer_boundaries.cmake"

echo
echo "=== 2) 构建并安装 plyfs-only (SHARED) 与 arcfmt-only (STATIC) ==="
cmake -G "$GENERATOR" \
    -S "$REPO/cmake/plyfs-only" \
    -B "$WORK/bld-plyfs" \
    -DCMAKE_BUILD_TYPE=Release \
    -DPLYFS_BUILD_SHARED=ON \
    -DPLYFS_BUILD_TESTS=OFF \
    -DCMAKE_INSTALL_PREFIX="$WORK/stage-plyfs"
cmake --build "$WORK/bld-plyfs" --parallel
cmake --install "$WORK/bld-plyfs"

cmake -G "$GENERATOR" \
    -S "$REPO/cmake/arcfmt-only" \
    -B "$WORK/bld-arcfmt" \
    -DCMAKE_BUILD_TYPE=Release \
    -DARCFMT_BUILD_TESTS=OFF \
    -DCMAKE_INSTALL_PREFIX="$WORK/stage-arcfmt"
cmake --build "$WORK/bld-arcfmt" --parallel
cmake --install "$WORK/bld-arcfmt"

echo
echo "=== 3) 构建 plyfs-fuse-only (含 arcfmt Overlay) 并运行 CTest 3/3 ==="
cmake -G "$GENERATOR" \
    -S "$REPO/cmake/plyfs-fuse-only" \
    -B "$WORK/bld-fuse" \
    -DCMAKE_BUILD_TYPE=Release \
    -DPLYFS_FUSE_REQUIRE_ARCFMT=ON \
    -DCMAKE_PREFIX_PATH="$WORK/stage-plyfs;$WORK/stage-arcfmt"
cmake --build "$WORK/bld-fuse" --parallel
LD_LIBRARY_PATH="$WORK/stage-plyfs/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    ctest --test-dir "$WORK/bld-fuse" --output-on-failure

start_overlay() {
    lower_arg="$1"
    upper_arg="$2"
    mnt_arg="$3"
    snaps_arg="$4"
    cache_arg="$5"
    ready_arg="$6"
    sock_arg="$7"
    log_arg="$8"

    rm -f "$ready_arg" "$sock_arg"
    MNT_DIR="$mnt_arg"
    LD_LIBRARY_PATH="$WORK/stage-plyfs/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
        "$WORK/bld-fuse/plyfs-fuse-overlay" \
        --lower "$lower_arg" \
        --upper "$upper_arg" \
        --mount "$mnt_arg" \
        --snapshots "$snaps_arg" \
        --cache-dir "$cache_arg" \
        --ready-file "$ready_arg" \
        --control-sock "$sock_arg" >"$log_arg" 2>&1 &
    OVL_PID=$!

    i=0
    while [ ! -f "$ready_arg" ] && [ "$i" -lt 100 ]; do
        if ! kill -0 "$OVL_PID" 2>/dev/null; then
            echo "ERROR: plyfs-fuse-overlay exited prematurely:"
            cat "$log_arg" || true
            exit 1
        fi
        sleep 0.05
        i=$((i + 1))
    done
    if [ ! -f "$ready_arg" ]; then
        echo "ERROR: timed out waiting for overlay mount ready"
        cat "$log_arg" || true
        exit 1
    fi
}

stop_overlay() {
    mnt_arg="$1"
    fusermount3 -u "$mnt_arg"
    wait "$OVL_PID"
    rc=$?
    OVL_PID=""
    if [ "$rc" -ne 0 ]; then
        echo "ERROR: plyfs-fuse-overlay exited with $rc"
        exit "$rc"
    fi
}

echo
echo "=== 4) 目录 lower 真挂载 Overlay + Snapshot/Rollback + 崩溃恢复验证 ==="
DW="$WORK/dir-work"
mkdir -p "$DW/lower/dir_with_child" "$DW/lower/lower_dir" "$DW/upper" "$DW/mnt" "$DW/snaps"
printf 'outside\n' > "$DW/outside.txt"
printf 'lower-only-content\n' > "$DW/lower/lower_only.txt"
printf 'RO-ORIG' > "$DW/lower/ro_file.txt"
chmod 0444 "$DW/lower/ro_file.txt"
printf 'delete-me\n' > "$DW/lower/del_me.txt"
printf 'child-data\n' > "$DW/lower/dir_with_child/child.txt"
printf 'inner-data\n' > "$DW/lower/lower_dir/inner.txt"
ln -s "$DW/outside.txt" "$DW/lower/link_abs"

start_overlay "$DW/lower" "$DW/upper" "$DW/mnt" "$DW/snaps" "" "$DW/ovl.ready" "$DW/ovl.sock" "$DW/ovl.log"
"$WORK/bld-fuse/test_fuse3_overlay_matrix" --verify-dir "$DW/lower" "$DW/upper" "$DW/mnt" "$DW/ovl.sock"
stop_overlay "$DW/mnt"

# 注入残留 copyup 临时文件后重挂，验证崩溃临时文件清扫与持久上层保留
printf 'stale' > "$DW/upper/orphan.copyup.tmp.42"
start_overlay "$DW/lower" "$DW/upper" "$DW/mnt" "$DW/snaps" "" "$DW/ovl.ready" "$DW/ovl.sock" "$DW/ovl.log"
if [ -e "$DW/upper/orphan.copyup.tmp.42" ]; then
    echo "ERROR: orphan copyup temp file was not cleaned on remount"
    exit 1
fi
[ "$(cat "$DW/mnt/ro_file.txt")" = "RO-ORIG-APPENDED" ]
stop_overlay "$DW/mnt"

echo
echo "=== 5) 归档 lower (.zip / .tar.gz / .tar.zst) 真挂载 Overlay + Sidecar 验证 ==="
AW="$WORK/arc-work"
mkdir -p "$AW/arcs" "$AW/mnt" "$AW/snaps" "$AW/cache"
"$WORK/bld-fuse/test_fuse3_overlay_matrix" --gen-archives "$AW/arcs"

for spec in "zip:test.zip" "tar.gz:test.tar.gz" "tar.zst:test.tar.zst"; do
    kind="${spec%%:*}"
    fname="${spec#*:}"
    arc_path="$AW/arcs/$fname"
    sha_before=$(sha256sum "$arc_path" | awk '{print $1}')

    # 冷开：生成 sidecar + 真挂载读写测试
    rm -rf "$AW/upper" "$AW/snaps"
    mkdir -p "$AW/upper" "$AW/snaps"
    start_overlay "$arc_path" "$AW/upper" "$AW/mnt" "$AW/snaps" "$AW/cache" "$AW/ovl.ready" "$AW/ovl.sock" "$AW/ovl.log"
    "$WORK/bld-fuse/test_fuse3_overlay_matrix" --verify-archive "$kind" "$AW/arcs/expected_big.bin" "$AW/mnt" "$AW/ovl.sock" 0
    stop_overlay "$AW/mnt"

    # 热开：验证 sidecar_loaded=1 命中
    rm -rf "$AW/upper" "$AW/snaps"
    mkdir -p "$AW/upper" "$AW/snaps"
    start_overlay "$arc_path" "$AW/upper" "$AW/mnt" "$AW/snaps" "$AW/cache" "$AW/ovl.ready" "$AW/ovl.sock" "$AW/ovl.log"
    "$WORK/bld-fuse/test_fuse3_overlay_matrix" --verify-archive "$kind" "$AW/arcs/expected_big.bin" "$AW/mnt" "$AW/ovl.sock" 1
    stop_overlay "$AW/mnt"

    sha_after=$(sha256sum "$arc_path" | awk '{print $1}')
    if [ "$sha_before" != "$sha_after" ]; then
        echo "ERROR: archive modified during overlay COW ($arc_path)"
        exit 1
    fi
done

echo
echo "=== 6) 零残留校验 ==="
if grep -q "$WORK" /proc/mounts 2>/dev/null; then
    echo "ERROR: residual mount found under $WORK"
    exit 1
fi
echo "Zero residual mounts under $WORK."
echo
echo "FA12 LNX-4 OVERLAY & STORAGE VERIFICATION PASSED."
