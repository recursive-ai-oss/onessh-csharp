#!/bin/sh
# Builds the iOS smoke app, creates a simulator, runs the smoke against a OneSsh server on this Mac, and deletes the simulator.
#
#   tests/Mobile/ios.sh SCRATCH-DIRECTORY
#
# Needs a .NET SDK with the ios workload (tests/Mobile/install-dotnet.sh installs one), the Xcode that workload asks for, a
# simulator runtime and ssh-keygen. IOS_DEVICE_TYPE and IOS_RUNTIME pick the simulator. Set OneCryptoFeed to run the build
# against a OneCrypto from a folder.
set -eu

scratch=${1:?usage: ios.sh SCRATCH-DIRECTORY}
here=$(cd "$(dirname "$0")" && pwd)
rm -rf "$scratch"
mkdir -p "$scratch"
scratch=$(cd "$scratch" && pwd)

export DOTNET_ROOT="${DOTNET_ROOT:-$HOME/onessh/dotnet-mobile}"
export PATH="$DOTNET_ROOT:$PATH"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
export ONESSH_ARTIFACTS="$scratch/artifacts"

server=
device=
cleanup() {
    status=$?
    [ -z "$device" ] || { xcrun simctl shutdown "$device" >/dev/null 2>&1 || true; xcrun simctl delete "$device" || true; }
    [ -z "$server" ] || kill "$server" 2>/dev/null || true
    rm -rf "$scratch/server"
    exit $status
}
trap cleanup EXIT
trap 'exit 1' INT TERM

echo "== build"
# A simulator build cannot be published, so the property that publishing would set turns NativeAOT on for the build.
dotnet build "$here/Ios/OneSsh.MobileSmoke.Ios.csproj" -c Release -p:_IsPublishing=true -nologo -v quiet >"$scratch/build-app.log" 2>&1 \
    || { grep -E 'error|warning' "$scratch/build-app.log" | head -30; echo "FAIL build of the app"; exit 1; }
dotnet build "$here/Server/OneSsh.MobileSmoke.Server.csproj" -c Release -nologo -v quiet -o "$scratch/host" \
    >"$scratch/build-server.log" 2>&1 || { tail -30 "$scratch/build-server.log"; echo "FAIL build of the server"; exit 1; }
grep -c ': warning' "$scratch/build-app.log" | sed 's/^/warning lines in the app build: /'
app=$(find "$scratch/artifacts/bin" -type d -name "*.app" | head -1)

echo "== server"
dotnet "$scratch/host/OneSsh.MobileSmoke.Server.dll" "$scratch/server" 127.0.0.1 >"$scratch/server.log" 2>&1 &
server=$!
for i in $(seq 60); do [ -f "$scratch/server/config.b64" ] && break; sleep 1; done
[ -f "$scratch/server/config.b64" ] || { cat "$scratch/server.log"; echo "FAIL server start"; exit 1; }

echo "== simulator"
runtime=${IOS_RUNTIME:-$(xcrun simctl list runtimes | grep -o 'com\.apple\.CoreSimulator\.SimRuntime\.iOS-[0-9-]*' | tail -1)}
# An iPhone that the runtime supports.
type=${IOS_DEVICE_TYPE:-$(xcrun simctl list runtimes -j | python3 -c 'import json, sys
for r in json.load(sys.stdin)["runtimes"]:
    if r["identifier"] == sys.argv[1]:
        print([t["identifier"] for t in r["supportedDeviceTypes"] if "SimDeviceType.iPhone" in t["identifier"]][-1])' "$runtime")}
device=$(xcrun simctl create onessh-smoke "$type" "$runtime")
echo "$runtime $type $device"
xcrun simctl boot "$device"
xcrun simctl bootstatus "$device" >"$scratch/boot.log" 2>&1
xcrun simctl install "$device" "$app"

echo "== smoke"
SIMCTL_CHILD_SMOKE_CONFIG="$(cat "$scratch/server/config.b64")" \
    xcrun simctl launch --console-pty "$device" org.recursiveai.onessh.smoke >"$scratch/smoke.log" 2>&1 &
launch=$!
for i in $(seq 300); do
    grep -q 'ONESSH DONE ' "$scratch/smoke.log" && break
    kill -0 "$launch" 2>/dev/null || break
    sleep 2
done
kill "$launch" 2>/dev/null || true
tr -d '\r' <"$scratch/smoke.log" | sed 's/^.*\] ONESSH /ONESSH /' | grep -E '^ONESSH (system|PASS|FAIL|DONE|offered|not available|MACs not)' || tail -30 "$scratch/smoke.log"
grep -q 'ONESSH DONE passed=[0-9]* failed=0' "$scratch/smoke.log" || { echo "FAIL smoke on iOS"; exit 1; }
echo "PASS smoke on iOS"
