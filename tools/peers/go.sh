#!/bin/sh
# Builds the golang.org/x/crypto/ssh driver (see go/main.go) under a prefix of your choice. The module versions and their hashes are
# pinned in go/go.mod and go/go.sum.
#
#   tools/peers/go.sh /some/prefix
#
# Needs Go (GO names it when it is not on PATH).
set -eu
. "$(dirname "$0")/lib.sh"

prefix=${1:?usage: go.sh PREFIX}
here=$(cd "$(dirname "$0")" && pwd)
prepare "$prefix"
(cd "$here/go" && CGO_ENABLED=0 "${GO:-go}" build -mod=readonly -trimpath -o "$prefix/peer" .)
"$prefix/peer" version
