#!/bin/sh
# FA12 LNX-2：Linux FUSE3 最小只读路径（plyfs-fuse-ro）构建、单元测试与真实挂载验收脚本。
#
# 用法：
#   sh tools/posix/verify_fuse3_readonly.sh [仓库根]
#
# 运行环境要求（Linux / WSL2 Alpine）：
#   cmake, ninja(samurai), g++, pkg-config, fuse3, fuse3-dev, /dev/fuse

set -eu

SELF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO="${1:-$(CDPATH= cd -- "$SELF_DIR/../.." && pwd)}"
WORK="${FA12_LNX2_WORK:-/tmp/fa12-lnx2-ci}"

if [ -z "${GENERATOR:-}" ]; then
    if command -v ninja >/dev/null 2>&1; then
        GENERATOR="Ninja"
    else
        GENERATOR="Unix Makefiles"
    fi
fi

FUSE_PID=""
MNT_DIR="$WORK/mnt"
DAEMON_LOG="$WORK/plyfs-fuse-ro.log"

cleanup() {
    set +e
    if [ -n "$MNT_DIR" ] && grep -q " $MNT_DIR " /proc/mounts 2>/dev/null; then
        fusermount3 -u "$MNT_DIR" 2>/dev/null || umount -l "$MNT_DIR" 2>/dev/null
        i=0
        while grep -q " $MNT_DIR " /proc/mounts 2>/dev/null && [ "$i" -lt 30 ]; do
            sleep 0.1
            i=$((i + 1))
        done
    fi
    if [ -n "$FUSE_PID" ] && kill -0 "$FUSE_PID" 2>/dev/null; then
        kill "$FUSE_PID" 2>/dev/null || true
        wait "$FUSE_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

# 清理前先确保上次异常残留挂载已被安全卸载
if [ -d "$MNT_DIR" ] && grep -q " $MNT_DIR " /proc/mounts 2>/dev/null; then
    fusermount3 -u "$MNT_DIR" 2>/dev/null || umount -l "$MNT_DIR" 2>/dev/null || true
fi
rm -rf "$WORK"
mkdir -p "$WORK" "$WORK/lower/nested/sub" "$MNT_DIR"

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
echo "=== 3) 构建 plyfs-fuse-only 并运行单元测试 ==="
cmake -G "$GENERATOR" \
    -S "$REPO/cmake/plyfs-fuse-only" \
    -B "$WORK/bld-fuse" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="$WORK/stage-plyfs"
cmake --build "$WORK/bld-fuse" --parallel
LD_LIBRARY_PATH="$WORK/stage-plyfs/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    ctest --test-dir "$WORK/bld-fuse" --output-on-failure

echo
echo "=== 4) 构造隔离 lower fixture ==="
LOWER="$WORK/lower"
SENTINEL="$WORK/outside_sentinel.txt"
printf 'OUTSIDE-SENTINEL-DO-NOT-TRUST\n' > "$SENTINEL"
printf 'hello-plyfs-fuse-lnx2\n' > "$LOWER/hello.txt"
: > "$LOWER/empty.bin"
printf 'deep-nested-content\n' > "$LOWER/nested/sub/deep.txt"
printf 'utf8-content\n' > "$LOWER/utf8-中文-测试.txt"
printf '#!/bin/sh\necho ok\n' > "$LOWER/exec.sh"
chmod 0755 "$LOWER/exec.sh"
printf 'UPPER-CASE-CONTENT\n' > "$LOWER/CaseFile.txt"
printf 'lower-case-content\n' > "$LOWER/casefile.txt"
printf 'backslash-file\n' > "$LOWER/bad\\backslash.txt"

# 生成 256 KiB 确定性二进制文件与 1 MiB 稀疏文件（使用标准 C/POSIX 工具，不依赖 python）
awk 'BEGIN {
    for (i = 0; i < 262144; ++i) {
        printf "%c", ((i * 73 + 19) % 251) + 1
    }
}' > "$LOWER/binary.dat"

dd if=/dev/zero of="$LOWER/sparse.bin" bs=1 count=0 seek=1048576 2>/dev/null
printf 'SPARSE-HEAD' | dd of="$LOWER/sparse.bin" bs=1 conv=notrunc 2>/dev/null
printf 'SPARSE-TAIL' | dd of="$LOWER/sparse.bin" bs=1 seek=1048565 conv=notrunc 2>/dev/null

ln -s "hello.txt" "$LOWER/link_rel.txt"
ln -s "does_not_exist.txt" "$LOWER/link_dangling"
ln -s "nested" "$LOWER/link_dir"
ln -s "$SENTINEL" "$LOWER/link_abs"
ln -s "../outside_sentinel.txt" "$LOWER/link_dotdot"
mkfifo -m 0644 "$LOWER/pipe.fifo"

echo
echo "=== 5) 启动 plyfs-fuse-ro 真实 FUSE3 只读挂载 ==="
READY_FILE="$WORK/fuse.ready"
LD_LIBRARY_PATH="$WORK/stage-plyfs/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    "$WORK/bld-fuse/plyfs-fuse-ro" \
    --lower "$LOWER" \
    --mount "$MNT_DIR" \
    --symlink-policy raw \
    --ready-file "$READY_FILE" >"$DAEMON_LOG" 2>&1 &
FUSE_PID=$!

i=0
while [ ! -f "$READY_FILE" ] && [ "$i" -lt 100 ]; do
    if ! kill -0 "$FUSE_PID" 2>/dev/null; then
        echo "ERROR: plyfs-fuse-ro exited prematurely:"
        cat "$DAEMON_LOG" || true
        exit 1
    fi
    sleep 0.05
    i=$((i + 1))
done

if [ ! -f "$READY_FILE" ]; then
    echo "ERROR: timed out waiting for FUSE3 mount ready file"
    cat "$DAEMON_LOG" || true
    exit 1
fi

MOUNT_LINE=$(grep " $MNT_DIR " /proc/mounts || true)
echo "Mount entry: $MOUNT_LINE"
if [ -z "$MOUNT_LINE" ]; then
    echo "ERROR: mount point missing from /proc/mounts"
    exit 1
fi

echo
echo "=== 6) 运行真实挂载系统调用验证矩阵 ==="
"$WORK/bld-fuse/test_fuse3_mount_matrix" "$LOWER" "$MNT_DIR" "$SENTINEL"

echo
echo "=== 7) 卸载与零残留校验 ==="
fusermount3 -u "$MNT_DIR"
wait "$FUSE_PID"
DAEMON_RC=$?
FUSE_PID=""
echo "Daemon exit code: $DAEMON_RC"
if [ "$DAEMON_RC" -ne 0 ]; then
    cat "$DAEMON_LOG" || true
    exit "$DAEMON_RC"
fi

if grep -q " $MNT_DIR " /proc/mounts; then
    echo "ERROR: mount point still present after fusermount3 -u"
    exit 1
fi
echo "Unmount verified: zero residual mount in /proc/mounts."
echo
echo "FA12 LNX-2 FUSE3 READONLY VERIFICATION PASSED."
