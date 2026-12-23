#!/bin/sh
# Builds the russh driver (see russh/src/main.rs) under a prefix of your choice. The crate versions and their hashes are pinned in
# russh/Cargo.lock.
#
#   tools/peers/russh.sh /some/prefix
#
# Needs cargo (Rust 1.89 or later) and a C compiler. CARGO_TARGET_DIR keeps the build for the next run.
set -eu
. "$(dirname "$0")/lib.sh"

prefix=${1:?usage: russh.sh PREFIX}
here=$(cd "$(dirname "$0")" && pwd)
prepare "$prefix"
target=${CARGO_TARGET_DIR:-$work/target}
(cd "$here/russh" && CARGO_TARGET_DIR="$target" cargo build --release --locked -j"${JOBS:-4}" > "$prefix/make.log" 2>&1)
cp "$target/release/peer" "$prefix/peer"
"$prefix/peer" version
