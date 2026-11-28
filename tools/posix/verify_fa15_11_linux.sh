#!/bin/sh
# FA15.11 Linux 端 plyfs-backends-only + plyfs-fuse-only 验证与真实 FUSE3 挂载冒烟脚本。
#
# 用法：
#   sh tools/posix/verify_fa15_11_linux.sh [repo_root]

set -eu

SELF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO="${1:-$(CDPATH= cd -- "$SELF_DIR/../.." && pwd)}"
WORK="/tmp/fa15-11-linux"
STAGE="$WORK/stage"
SMOKE_PID=""

cleanup() {
    set +e
    if [ -d "$WORK/mnt" ]; then
        fusermount3 -u "$WORK/mnt" >/dev/null 2>&1 || true
        umount -l "$WORK/mnt" >/dev/null 2>&1 || true
    fi
    if [ -n "$SMOKE_PID" ]; then
        kill "$SMOKE_PID" >/dev/null 2>&1 || true
        wait "$SMOKE_PID" >/dev/null 2>&1 || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

if [ -z "${GENERATOR:-}" ]; then
    if command -v ninja >/dev/null 2>&1; then
        GENERATOR="Ninja"
    else
        GENERATOR="Unix Makefiles"
    fi
fi

rm -rf "$WORK"
mkdir -p "$STAGE"

echo "=== 1) 依赖方向门禁 (check_layer_boundaries.cmake) ==="
cmake -DSRC_ROOT="$REPO" -P "$REPO/cmake/check_layer_boundaries.cmake"

echo
echo "=== 2) 构建并安装 plyfs-only ==="
cmake -G "$GENERATOR" -S "$REPO/cmake/plyfs-only" -B "$WORK/bld-plyfs" \
    -DCMAKE_BUILD_TYPE=Release -DPLYFS_BUILD_SHARED=ON \
    -DPLYFS_BUILD_TESTS=OFF -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_INSTALL_PREFIX="$STAGE"
cmake --build "$WORK/bld-plyfs" --parallel
cmake --install "$WORK/bld-plyfs"

echo
echo "=== 3) 构建并安装 arcfmt-only ==="
cmake -G "$GENERATOR" -S "$REPO/cmake/arcfmt-only" -B "$WORK/bld-arcfmt" \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DARCFMT_BUILD_TESTS=OFF -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_INSTALL_PREFIX="$STAGE"
cmake --build "$WORK/bld-arcfmt" --parallel
cmake --install "$WORK/bld-arcfmt"

echo
echo "=== 4) 构建并测试 plyfs-backends-only (test_fa15_11_linux_backends) ==="
cmake -G "$GENERATOR" -S "$REPO/cmake/plyfs-backends-only" -B "$WORK/bld-backends" \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="$STAGE" \
    -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_INSTALL_PREFIX="$STAGE" \
    -DPLYFS_BACKENDS_BUILD_TESTS=ON -DPLYFS_BACKENDS_INSTALL=ON
cmake --build "$WORK/bld-backends" --parallel
ctest --test-dir "$WORK/bld-backends" --output-on-failure
cmake --install "$WORK/bld-backends"

echo
echo "=== 5) 构建并测试 plyfs-fuse-only (REQUIRE_ARCFMT=ON + REQUIRE_BACKENDS=ON) ==="
cmake -G "$GENERATOR" -S "$REPO/cmake/plyfs-fuse-only" -B "$WORK/bld-fuse" \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="$STAGE" \
    -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_INSTALL_PREFIX="$STAGE" \
    -DPLYFS_FUSE_REQUIRE_ARCFMT=ON -DPLYFS_FUSE_REQUIRE_BACKENDS=ON \
    -DPLYFS_FUSE_BUILD_TESTS=ON -DPLYFS_FUSE_INSTALL=ON
cmake --build "$WORK/bld-fuse" --parallel
ctest --test-dir "$WORK/bld-fuse" --output-on-failure
cmake --install "$WORK/bld-fuse"

if [ -e /dev/fuse ] && [ -r /dev/fuse ] && [ -w /dev/fuse ]; then
    echo
    echo "=== 6) 真实 /dev/fuse 挂载冒烟 (压缩 .dmg -> GPT -> APFS + COW Overlay) ==="
    mkdir -p "$WORK/smoke" "$WORK/upper" "$WORK/mnt"
    TEST_IMG="$WORK/smoke/sample.dmg"
    cat > "$WORK/smoke/mkdmg.cpp" << 'CPPEOF'
#include <zlib.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static void w16l(uint8_t *p, uint16_t v){p[0]=v&255;p[1]=(v>>8)&255;}
static void w32l(uint8_t *p, uint32_t v){w16l(p,v&65535);w16l(p+2,v>>16);}
static void w64l(uint8_t *p, uint64_t v){w32l(p,(uint32_t)v);w32l(p+4,(uint32_t)(v>>32));}
static void w32b(uint8_t *p, uint32_t v){p[0]=v>>24;p[1]=(v>>16)&255;p[2]=(v>>8)&255;p[3]=v&255;}
static void w64b(uint8_t *p, uint64_t v){w32b(p,(uint32_t)(v>>32));w32b(p+4,(uint32_t)v);}
static uint32_t crc32_v(const uint8_t *d, size_t n){uint32_t c=~0u;for(size_t i=0;i<n;++i){c^=d[i];for(int b=0;b<8;++b)c=(c&1)?(c>>1)^0xEDB88320u:(c>>1);}return ~c;}
static std::string b64(const uint8_t *d, size_t n){
    static const char T[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string o; for(size_t i=0;i<n;i+=3){uint32_t t=(d[i]<<16)|((i+1<n?d[i+1]:0)<<8)|(i+2<n?d[i+2]:0);
    o+=T[(t>>18)&63];o+=T[(t>>12)&63];o+=(i+1<n?T[(t>>6)&63]:'=');o+=(i+2<n?T[t&63]:'=');}return o;
}
static uint64_t f64(const uint8_t *b, size_t n){
    uint64_t s1=0,s2=0,M=0xFFFFFFFFULL;
    for(size_t o=8;o<n;o+=4){uint64_t w=b[o]|(b[o+1]<<8)|(b[o+2]<<16)|((uint64_t)b[o+3]<<24);s1=(s1+w)%M;s2=(s2+s1)%M;}
    uint64_t c1=M-((s1+s2)%M),c2=M-((s1+c1)%M);return (c2<<32)|c1;
}
int main(int argc, char **argv){
    const uint32_t B=4096; std::vector<uint8_t> apfs(B*10,0);
    auto st=[&](uint64_t i){w64l(&apfs[i*B],0);w64l(&apfs[i*B],f64(&apfs[i*B],B));};
    w32l(&apfs[32],0x4253584Eu);w32l(&apfs[36],B);w64l(&apfs[40],10);w64l(&apfs[160],1);w64l(&apfs[168],100);st(0);
    w64l(&apfs[B+48],2);st(1);
    {uint8_t*p=&apfs[2*B];w16l(p+32,7);w16l(p+34,1);w16l(p+38,4);w16l(p+58,16);w64l(p+60,100);w64l(p+B-48,3);st(2);}
    {uint8_t*p=&apfs[3*B];w32l(p+32,0x42535041u);w64l(p+48,4);w64l(p+56,200);memcpy(p+704,"LiveDMG",8);st(3);}
    w64l(&apfs[4*B+48],5);st(4);
    {uint8_t*p=&apfs[5*B];w16l(p+32,7);w16l(p+34,1);w16l(p+38,4);w16l(p+58,16);w64l(p+60,200);w64l(p+B-48,6);st(5);}
    const std::string txt="Hello FUSE3 DMG APFS Overlay on Linux!\n";
    memcpy(&apfs[7*B],txt.data(),txt.size());
    struct KV{std::vector<uint8_t> k,v;}; std::vector<KV> r(4);
    r[0].k.resize(8);w64l(r[0].k.data(),(3ULL<<60)|2);r[0].v.assign(92,0);w16l(r[0].v.data()+80,0040555);
    r[1].k.assign(22,0);w64l(r[1].k.data(),(9ULL<<60)|2);w32l(r[1].k.data()+8,10);memcpy(r[1].k.data()+12,"hello.txt",10);
    r[1].v.assign(18,0);w64l(r[1].v.data(),10);w16l(r[1].v.data()+16,8);
    r[2].k.resize(8);w64l(r[2].k.data(),(3ULL<<60)|10);r[2].v.assign(108,0);w16l(r[2].v.data()+80,0100444);
    w16l(r[2].v.data()+92,1);w16l(r[2].v.data()+94,12);r[2].v[96]=8;w16l(r[2].v.data()+98,8);w64l(r[2].v.data()+100,txt.size());
    r[3].k.resize(16);w64l(r[3].k.data(),(8ULL<<60)|10);r[3].v.assign(16,0);w64l(r[3].v.data(),B);w64l(r[3].v.data()+8,7);
    uint8_t *p=&apfs[6*B]; uint16_t tl=32; w16l(p+32,3);w16l(p+34,4);w16l(p+38,tl);
    size_t kc=0,vc=0; for(int i=0;i<4;++i){vc+=r[i].v.size();w16l(p+56+i*8,kc);w16l(p+58+i*8,r[i].k.size());w16l(p+60+i*8,vc);w16l(p+62+i*8,r[i].v.size());
    memcpy(p+56+tl+kc,r[i].k.data(),r[i].k.size());memcpy(p+B-40-vc,r[i].v.data(),r[i].v.size());kc+=r[i].k.size();}st(6);

    uint32_t ts=140; std::vector<uint8_t> d(ts*512,0);
    d[450]=0xEE;w32l(&d[454],1);w32l(&d[458],ts-1);d[510]=0x55;d[511]=0xAA;
    memcpy(&d[34*512],apfs.data(),apfs.size());
    uint8_t*pe=&d[1024];pe[0]=0xEF;pe[1]=0x57;pe[16]=0x11;w64l(pe+32,34);w64l(pe+40,34+apfs.size()/512-1);
    uint32_t pc=crc32_v(pe,128*128);uint8_t*gh=&d[512];memcpy(gh,"EFI PART",8);w32l(gh+8,0x10000);w32l(gh+12,92);
    w64l(gh+24,1);w64l(gh+32,ts-1);w64l(gh+40,34);w64l(gh+48,ts-2);w64l(gh+72,2);w32l(gh+80,128);w32l(gh+84,128);w32l(gh+88,pc);w32l(gh+16,crc32_v(gh,92));

    uLongf zb=compressBound(d.size()); std::vector<uint8_t> z(zb); compress2(z.data(),&zb,d.data(),d.size(),Z_BEST_COMPRESSION);
    std::vector<uint8_t> dmg(z.begin(),z.begin()+zb);
    std::vector<uint8_t> m(204+80,0);memcpy(m.data(),"mish",4);w32b(&m[4],1);w64b(&m[16],ts);w32b(&m[200],2);
    w32b(&m[204],0x80000005u);w64b(&m[220],ts);w64b(&m[236],zb);w32b(&m[244],0xFFFFFFFFu);w64b(&m[252],ts);
    std::string xml="<plist><dict><key>blkx</key><array><dict><key>Name</key><string>APFS</string><key>Data</key><data>"+b64(m.data(),m.size())+"</data></dict></array></dict></plist>";
    uint64_t xo=dmg.size();dmg.insert(dmg.end(),xml.begin(),xml.end());
    std::vector<uint8_t> k(512,0);memcpy(k.data(),"koly",4);w32b(&k[4],4);w32b(&k[8],512);w64b(&k[216],xo);w64b(&k[224],xml.size());w64b(&k[492],ts);
    dmg.insert(dmg.end(),k.begin(),k.end());
    FILE*f=fopen(argv[1],"wb");fwrite(dmg.data(),1,dmg.size(),f);fclose(f);return 0;
}
CPPEOF
    "${CXX:-c++}" -O2 "$WORK/smoke/mkdmg.cpp" -lz -o "$WORK/smoke/mkdmg"
    "$WORK/smoke/mkdmg" "$TEST_IMG"
    DMG_SHA_BEFORE=$(sha256sum "$TEST_IMG" | awk '{print $1}')

    LD_LIBRARY_PATH="$STAGE/lib" "$STAGE/bin/plyfs-fuse-overlay" \
        --lower "$TEST_IMG#part=1" --lower-type image \
        --upper "$WORK/upper" --mount "$WORK/mnt" \
        --ready-file "$WORK/ready" &
    SMOKE_PID=$!

    i=0
    while [ ! -f "$WORK/ready" ] && [ "$i" -lt 50 ]; do
        sleep 0.1
        i=$((i + 1))
    done
    test -f "$WORK/ready"

    CONTENT=$(cat "$WORK/mnt/hello.txt")
    test "$CONTENT" = "Hello FUSE3 DMG APFS Overlay on Linux!"
    echo "COW write check" > "$WORK/mnt/cow_added.txt"
    test "$(cat "$WORK/upper/cow_added.txt")" = "COW write check"

    fusermount3 -u "$WORK/mnt"
    wait "$SMOKE_PID"
    SMOKE_PID=""
    DMG_SHA_AFTER=$(sha256sum "$TEST_IMG" | awk '{print $1}')
    test "$DMG_SHA_BEFORE" = "$DMG_SHA_AFTER"
    echo "Real /dev/fuse compressed .dmg->GPT->APFS + COW Overlay mount PASSED!"
else
    echo "=== 6) 跳过真实 /dev/fuse 挂载（当前容器无可用 /dev/fuse 读写权限） ==="
fi

echo "FA15.11 Linux verification ALL PASSED!"
