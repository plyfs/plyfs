#!/bin/sh
# Compile a consumer using only the SDK installed in the extracted archive.
set -eu
prefix=$1
build=$2
cmake -G Ninja -S "$prefix/share/plyfs/examples/fuse3-dropin" -B "$build" \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="$prefix"
cmake --build "$build" --target hello_fuse3
case "$(uname -s)" in
    MINGW*|MSYS*) PATH="$prefix/bin:/c/Windows/System32" "$build/hello_fuse3.exe" --version ;;
    *) "$build/hello_fuse3" --version ;;
esac
