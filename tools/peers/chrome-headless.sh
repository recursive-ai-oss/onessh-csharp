#!/bin/sh
# Installs a pinned Chrome for Testing headless shell (linux64) under a prefix of your choice, for the browser smoke
# (tests/WasmSmoke/run.sh). It is run as it is, never committed or redistributed.
#
#   tools/peers/chrome-headless.sh /some/prefix
#
# Prints the path of the executable on the last line. The download host publishes no SHA-256, so the pin is the one recorded
# when the version was chosen.
set -eu

version=156.0.8078.80
sha256=547dcd374e02961bf998f6046a267644f8502225c36bb78ca307dab32a0b3eb4

prefix=${1:?usage: chrome-headless.sh PREFIX}
mkdir -p "$prefix"
prefix=$(cd "$prefix" && pwd)
program=$prefix/chrome-headless-shell-linux64/chrome-headless-shell
if [ ! -x "$program" ]; then
    archive=$prefix/chrome-headless-shell.zip
    curl -fsSL --retry 3 -o "$archive" \
        "https://storage.googleapis.com/chrome-for-testing-public/$version/linux64/chrome-headless-shell-linux64.zip"
    echo "$sha256  $archive" | sha256sum -c - >/dev/null
    unzip -q -o "$archive" -d "$prefix"
    rm -f "$archive"
fi
echo "$program"
