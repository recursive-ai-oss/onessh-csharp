#!/bin/sh
# Publishes the browser app and runs it in a headless browser against an sshd through the test host:
#
#   ONESSH_OPENSSH=/path/to/openssh ONESSH_BROWSER=/path/to/chrome-headless-shell tests/WasmSmoke/run.sh /some/scratch
#
# Needs the wasm-tools workload. tools/peers/openssh.sh and tools/peers/chrome-headless.sh install the pinned peers.
# Set OneCryptoFeed to run the build against a OneCrypto from a folder.
set -eu

scratch=${1:?usage: run.sh SCRATCH-DIRECTORY}
: "${ONESSH_OPENSSH:?set ONESSH_OPENSSH}" "${ONESSH_BROWSER:?set ONESSH_BROWSER}"
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$scratch"
scratch=$(cd "$scratch" && pwd)

rm -rf "$scratch/app"
dotnet publish "$here/OneSsh.WasmSmoke.csproj" -c Release -o "$scratch/app" -v quiet -nologo
dotnet build "$here/Host/OneSsh.WasmSmoke.Host.csproj" -c Release -o "$scratch/host" -v quiet -nologo
dotnet "$scratch/host/OneSsh.WasmSmoke.Host.dll" "$scratch/app/wwwroot" "$scratch/run"
