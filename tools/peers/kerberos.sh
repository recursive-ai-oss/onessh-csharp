#!/bin/sh
# Prepares what the Kerberos tests need under a prefix of your choice: an MIT KDC and its tools, and a pinned OpenSSH built with
# GSS-API support. The tests make a realm of their own for each run, on a loopback port, in the temporary directory.
#
#   tools/peers/kerberos.sh /some/prefix
#   ONESSH_KERBEROS=/some/prefix dotnet test --project tests/OneSsh.Tests
#
# For Debian and Ubuntu: the KDC packages are fetched with "apt-get download" and unpacked under the prefix, without root. It also
# needs what openssh.sh needs; the Kerberos, OpenSSL and zlib headers are unpacked the same way when missing. On other systems, unpack the same programs into
# PREFIX/root/usr. Nothing outside the prefix is written, and neither /etc/krb5.conf nor any ticket cache of yours is used.
set -eu

prefix=${1:?usage: kerberos.sh PREFIX}
mkdir -p "$prefix/root"
prefix=$(cd "$prefix" && pwd)

if [ ! -x "$prefix/root/usr/sbin/krb5kdc" ] || [ -z "$(find "$prefix/root" -name 'libgssrpc.so.4')" ]; then
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    # The distribution's signed index is what vouches for these.
    (cd "$work" && apt-get download krb5-kdc krb5-admin-server krb5-user libkadm5srv-mit12 libkadm5clnt-mit12 libkdb5-10t64 \
        libgssrpc4t64 libverto1t64 libverto-libevent1t64 libevent-2.1-7t64)
    for package in "$work"/*.deb; do
        dpkg -x "$package" "$prefix/root"
    done
    (cd "$work" && sha256sum ./*.deb) > "$prefix/packages.sha256"
fi

CONFIGURE_FLAGS=--with-kerberos5 "$(dirname "$0")/openssh.sh" "$prefix/openssh"
