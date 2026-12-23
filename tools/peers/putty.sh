#!/bin/sh
# Builds the command-line programs of a pinned PuTTY release (plink, pscp, psftp, puttygen) under a prefix of your choice.
#
#   tools/peers/putty.sh /some/prefix
#
# Needs a C compiler and make; CMake is fetched with uv when there is none.
set -eu
. "$(dirname "$0")/lib.sh"

version=0.85
sha256=13fd4db2936d03b73812a7bcc2a658e4dd29cc776a56c3670a7fc6f1a0ee8af8

prefix=${1:?usage: putty.sh PREFIX}
if [ -x "$prefix/bin/plink" ]; then
    echo "already installed in $prefix"
    exit 0
fi
prepare "$prefix"
need_cmake
fetch "https://the.earth.li/~sgtatham/putty/$version/putty-$version.tar.gz" $sha256 "$work/putty.tar.gz"
tar -xzf "$work/putty.tar.gz" -C "$work"
cmake -S "$work/putty-$version" -B "$work/build" -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$prefix" > "$prefix/configure.log" 2>&1
cmake --build "$work/build" -j "${JOBS:-4}" --target plink pscp psftp puttygen > "$prefix/make.log" 2>&1
mkdir -p "$prefix/bin"
for program in plink pscp psftp puttygen; do
    cp "$work/build/$program" "$prefix/bin/"
done
"$prefix/bin/plink" -V
