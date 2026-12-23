#!/bin/sh
# Builds a pinned libssh release with its example programs, and the client driver beside it (libssh/driver.c), under a prefix of
# your choice.
#
#   tools/peers/libssh.sh /some/prefix
#
# Needs a C compiler, make, and the OpenSSL and zlib headers; CMake is fetched with uv when there is none. The library is linked
# from the prefix, so the examples run as they are.
set -eu
. "$(dirname "$0")/lib.sh"

version=0.12.2
sha256=49560f677d96e3706a904ac2de1116e25f3680937d51e5c92198fcba4a1c1e9f

prefix=${1:?usage: libssh.sh PREFIX}
if [ -x "$prefix/peer" ]; then
    echo "already installed in $prefix"
    exit 0
fi
prepare "$prefix"
here=$(cd "$(dirname "$0")" && pwd)
need_cmake
need_headers
fetch "https://www.libssh.org/files/0.12/libssh-$version.tar.xz" $sha256 "$work/libssh.tar.xz"
tar -xJf "$work/libssh.tar.xz" -C "$work"
cmake -S "$work/libssh-$version" -B "$work/build" -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$prefix" \
    -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_INSTALL_RPATH="$prefix/lib" -DCMAKE_BUILD_WITH_INSTALL_RPATH=ON -DWITH_EXAMPLES=ON \
    -DWITH_SERVER=ON -DWITH_GSSAPI=OFF > "$prefix/configure.log" 2>&1
cmake --build "$work/build" -j "${JOBS:-4}" > "$prefix/make.log" 2>&1
cmake --install "$work/build" > "$prefix/install.log" 2>&1
mkdir -p "$prefix/bin"
find "$work/build/examples" -maxdepth 1 -type f -perm -u+x -exec cp {} "$prefix/bin/" \;
"${CC:-cc}" -O2 -Wall -o "$prefix/peer" "$here/libssh/driver.c" -I"$prefix/include" -L"$prefix/lib" -Wl,-rpath,"$prefix/lib" -lssh
"$prefix/peer" version
