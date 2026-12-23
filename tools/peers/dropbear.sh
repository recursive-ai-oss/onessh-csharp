#!/bin/sh
# Builds a pinned Dropbear release (dropbear, dbclient, dropbearkey, dropbearconvert, scp) under a prefix of your choice.
#
#   tools/peers/dropbear.sh /some/prefix
#
# Needs a C compiler, make and the zlib headers. The server runs as the invoking user.
set -eu
. "$(dirname "$0")/lib.sh"

prefix=${1:?usage: dropbear.sh PREFIX [VERSION]}
version=${2:-2026.95}
# 2019.78 stands for the old releases still found on appliances. The hashes are those of the release's SHA256SUM.asc.
case $version in
    2026.95) sha256=931b8ed5e8f5493951af656bf0e52164e7cc49a073f8942fabb580472680ad36 ;;
    2019.78) sha256=525965971272270995364a0eb01f35180d793182e63dd0b0c3eb0292291644a4 ;;
    *) echo "dropbear.sh: no pinned hash for $version" >&2; exit 2 ;;
esac
if [ -x "$prefix/sbin/dropbear" ] && [ -x "$prefix/bin/dbclient" ]; then
    echo "already installed in $prefix"
    exit 0
fi
prepare "$prefix"
need_headers
fetch "https://matt.ucc.asn.au/dropbear/releases/dropbear-$version.tar.bz2" $sha256 "$work/dropbear.tar.bz2"
tar -xjf "$work/dropbear.tar.bz2" -C "$work"
cd "$work/dropbear-$version"
programs="dropbear dbclient dropbearkey dropbearconvert scp"
./configure --prefix="$prefix" > "$prefix/configure.log" 2>&1
make -j"${JOBS:-4}" PROGRAMS="$programs" > "$prefix/make.log" 2>&1
make install PROGRAMS="$programs" > "$prefix/install.log" 2>&1
"$prefix/bin/dbclient" -V
