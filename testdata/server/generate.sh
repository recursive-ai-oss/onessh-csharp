#!/usr/bin/env bash
# Regenerates the public keys and user certificates the server tests read. The private keys are test keys made for this purpose
# and are deleted again. Written with ssh-keygen of OpenSSH 10.6p2.
#
#   testdata/server/generate.sh [path/to/ssh-keygen]
set -euo pipefail
keygen="${1:-ssh-keygen}"
out="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
for name in user other ca; do
  "$keygen" -q -t ed25519 -N '' -C "test-$name" -f "$name"
  cp "$name.pub" "$out/$name.pub"
done
cert() {
  local name="$1"
  shift
  cp user.pub "$name.pub"
  "$keygen" -q -s ca -I "test-$name" "$@" "$name.pub"
  cp "$name-cert.pub" "$out/$name-cert.pub"
}
cert alice -n alice
cert nobody
cert forced -n alice -O force-command='backup --now'
cert nopty -n alice -O clear
cert source -n alice -O source-address=10.0.0.0/8
cert critical -n alice -O critical:unknown@example.com
cert expired -n alice -V 20000101:20000102
cert host -h -n alice
cert future -n alice -V 20900101:20900102
