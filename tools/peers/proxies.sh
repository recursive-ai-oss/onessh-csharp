#!/bin/sh
# The SOCKS5 and HTTP proxies the proxy tests talk to, from Ubuntu packages, unpacked without installing: microsocks (MIT) and
# tinyproxy (GPL-2+), both run only. Usage: proxies.sh DIRECTORY, then set ONESSH_PROXIES=DIRECTORY for the tests.
set -eu
into=$1
mkdir -p "$into"
cd "$into"
apt-get download microsocks=1.0.5-2 tinyproxy-bin=1.11.3-1
sha256sum -c - <<'SUMS'
a0b314a9da78aa44fd3a50b9c601c0015f0f906a5bd109211fb2cd9bfe505d82  microsocks_1.0.5-2_amd64.deb
b2c78c6cc6dc60ed90f8cec1adcc66b02062a99bb28bb423ddd93a5e77331717  tinyproxy-bin_1.11.3-1_amd64.deb
SUMS
for package in *.deb; do dpkg -x "$package" .; done
