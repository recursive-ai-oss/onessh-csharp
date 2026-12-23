#!/bin/sh
# Builds a pinned OpenSSH release for the interoperability tests and installs it under a prefix of your choice:
#
#   tools/peers/openssh.sh /some/prefix [10.6p2|9.9p2|8.9p1|7.4p1]
#   ONESSH_OPENSSH=/some/prefix dotnet test --project tests/OneSsh.Tests
#
# The default is 10.6p2; the others are the last releases of the 9.x and 8.x lines, and 7.4, as found on appliances and long-lived
# distributions. 7.4 and 8.9 do not build against OpenSSL 3.5, so each gets a pinned OpenSSL (1.0.2u, 1.1.1w) of its own under PREFIX/openssl.
# CONFIGURE_FLAGS adds to the build, for example --with-kerberos5 (see kerberos.sh).
#
# It needs a C compiler and make; the OpenSSL and zlib headers are unpacked from distribution packages when missing. Nothing outside the prefix is written; no privileges are needed.
set -eu
. "$(dirname "$0")/lib.sh"

prefix=${1:?usage: openssh.sh PREFIX [VERSION]}
version=${2:-10.6p2}
case $version in
    10.6p2) sha256=9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b ;;
    9.9p2) sha256=91aadb603e08cc285eddf965e1199d02585fa94d994d6cae5b41e1721e215673 ;;
    8.9p1) sha256=fd497654b7ab1686dac672fb83dfb4ba4096e8b5ffcdaccd262380ae58bec5e7 ;;
    7.4p1) sha256=1b1fc4a14e2024293181924ed24872e6f2e06293f3e8926a376b8aec481f19d1 ;;
    *) echo "openssh.sh: no pinned hash for $version" >&2; exit 2 ;;
esac
if [ -x "$prefix/sbin/sshd" ] && [ -x "$prefix/bin/ssh" ]; then
    echo "already installed in $prefix"
    exit 0
fi

prepare "$prefix"
case " ${CONFIGURE_FLAGS:-} " in
    *kerberos5*) need_headers krb5 ;;
    *) need_headers ;;
esac
flags=
ssl=
case $version in
    7.4p1) ssl=1.0.2u; tag=OpenSSL_1_0_2u; sslsha=ecd0c6ffb493dd06707d38b14bb4d8c2288bb7033735606569d8f90f89669d16 ;;
    8.9p1) ssl=1.1.1w; tag=OpenSSL_1_1_1w; sslsha=cf3098950cb4d853ad95c0841f1f9c6d3dc102dccfcacd521d93925208b76ac8 ;;
esac
if [ -n "$ssl" ]; then
    # Only libcrypto is used.
    openssl=$prefix/openssl
    if [ ! -f "$openssl/lib/libcrypto.a" ]; then
        step "openssl $ssl: fetch and configure"
        if [ ! -f "$work/openssl-$ssl/Makefile" ]; then
            fetch https://github.com/openssl/openssl/releases/download/$tag/openssl-$ssl.tar.gz $sslsha "$work/openssl.tar.gz"
            tar -xzf "$work/openssl.tar.gz" -C "$work"
            (cd "$work/openssl-$ssl" && ./config no-shared -fPIC -std=gnu17 --prefix="$openssl" --openssldir="$openssl/ssl" > "$prefix/openssl.log" 2>&1)
        fi
        step "openssl $ssl: make"
        # 1.0.2 does not build reliably in parallel.
        case $ssl in
            1.0.*) (cd "$work/openssl-$ssl" && make build_crypto >> "$prefix/openssl.log" 2>&1) ;;
            *) (cd "$work/openssl-$ssl" && make -j"${JOBS:-4}" build_generated libcrypto.a >> "$prefix/openssl.log" 2>&1) ;;
        esac
        mkdir -p "$openssl/include/openssl" "$openssl/lib"
        cp -L "$work/openssl-$ssl"/include/openssl/*.h "$openssl/include/openssl/"
        cp "$work/openssl-$ssl/libcrypto.a" "$openssl/lib/"
    fi
    flags="--with-ssl-dir=$openssl"
    export LIBS="-ldl -lpthread"
fi
# Before 9.5 configure takes a two-part zlib version, such as the 1.3 of Ubuntu 24.04, for too old.
case $version in
    7.4p1|8.9p1) flags="$flags --without-zlib-version-check" ;;
esac
if [ "$version" = 7.4p1 ]; then
    # The sandbox of that age refuses system calls newer C libraries make.
    flags="$flags --with-sandbox=no"
    export CFLAGS="-O2 -std=gnu17 -Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -Wno-error=int-conversion"
fi

step "openssh $version: fetch"
if [ ! -f "$work/openssh-$version/configure" ]; then
    fetch "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-$version.tar.gz" $sha256 "$work/openssh.tar.gz"
    tar -xzf "$work/openssh.tar.gz" -C "$work"
fi
mkdir -p "$prefix/empty"
chmod 755 "$prefix/empty"

cd "$work/openssh-$version"
# The headers fetched above are for OpenSSL 3; a release with its own OpenSSL takes only zlib from them, its own coming first.
step "openssh $version: configure"
[ -f config.status ] || {
    # shellcheck disable=SC2086
    ./configure -C --prefix="$prefix" --sysconfdir="$prefix/etc" --with-privsep-path="$prefix/empty" --with-pid-dir="$prefix/run" $flags ${CONFIGURE_FLAGS:-} \
        > "$prefix/configure.log" 2>&1
}
step "openssh $version: make"
make -j"${JOBS:-4}" > "$prefix/make.log" 2>&1
step "openssh $version: install"
# "make install" would also create host keys and check the privilege separation user.
make install-nokeys > "$prefix/install.log" 2>&1
"$prefix/bin/ssh" -V
