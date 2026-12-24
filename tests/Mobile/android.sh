#!/bin/sh
# Sets up the tools, builds the Android smoke app, starts an emulator, runs the smoke against a OneSsh server on this
# machine and cleans up.
#
#   tests/Mobile/android.sh SCRATCH-DIRECTORY
#
# The .NET SDK with the android workload is installed
# into DOTNET_ROOT (default ~/onessh/dotnet-mobile) when it is not there. Needs a JDK 21 (JAVA_HOME), ssh-keygen, python3,
# /dev/kvm and an Android SDK (ANDROID_HOME, default ~/android-sdk) with platform-tools, the platform the workload builds
# for, build-tools, the emulator and an x86_64 system image (ANDROID_IMAGE); the SDK is only read. With
# ONESSH_BUILD_ONLY=1 it stops after the builds, which needs neither the emulator nor /dev/kvm. Logs stay in
# SCRATCH-DIRECTORY.
set -eu

scratch=${1:?usage: android.sh SCRATCH-DIRECTORY}
here=$(cd "$(dirname "$0")" && pwd)
rm -rf "$scratch"
mkdir -p "$scratch"
scratch=$(cd "$scratch" && pwd)

sdk=${ANDROID_HOME:-$HOME/android-sdk}
image=${ANDROID_IMAGE:-system-images;android-35;google_apis_playstore;x86_64}
export DOTNET_ROOT="${DOTNET_ROOT:-$HOME/onessh/dotnet-mobile}"
export PATH="$DOTNET_ROOT:$sdk/platform-tools:$PATH"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-amd64}"
variants=app

free_port() {
    python3 -c 'import socket,sys
for p in range(int(sys.argv[1]), 65000, 2):
    try:
        for q in (p, p + 1):
            s = socket.socket(); s.bind(("127.0.0.1", q)); s.close()
    except OSError:
        continue
    print(p); break' "$1"
}

server=
emulator=
cleanup() {
    status=$?
    [ -z "$emulator" ] || { adb -s "$serial" emu kill >/dev/null 2>&1 || true; sleep 3; kill "$emulator" 2>/dev/null || true; }
    [ -z "$emulator" ] || { wait "$emulator" 2>/dev/null || true; adb kill-server >/dev/null 2>&1 || true; }
    [ -z "$server" ] || kill "$server" 2>/dev/null || true
    rm -rf "$scratch/avd" "$scratch"/server-*
    exit $status
}
trap cleanup EXIT
trap 'exit 1' INT TERM

echo "== tools"
sh "$here/install-dotnet.sh" android "$DOTNET_ROOT" >"$scratch/install-dotnet.log" 2>&1 \
    || { tail -20 "$scratch/install-dotnet.log"; echo "FAIL tools"; exit 1; }
tail -6 "$scratch/install-dotnet.log"

# $1 is the folder of the scratch directory that takes every output of the build and the run.
build() (
    out="$scratch/$1"
    mkdir -p "$out"
    export ONESSH_ARTIFACTS="$out/artifacts"
    dotnet publish "$here/Android/OneSsh.MobileSmoke.Android.csproj" -c Release "-p:AndroidSdkDirectory=$sdk" \
        "-p:JavaSdkDirectory=$JAVA_HOME" -nologo -v quiet -o "$out/app" >"$out/build-app.log" 2>&1 \
        || { grep -E 'error|warning' "$out/build-app.log" | head -30; echo "FAIL build of the app ($1)"; exit 1; }
    dotnet build "$here/Server/OneSsh.MobileSmoke.Server.csproj" -c Release -nologo -v quiet -o "$out/host" \
        >"$out/build-server.log" 2>&1 || { tail -30 "$out/build-server.log"; echo "FAIL build of the server ($1)"; exit 1; }
    echo "$1: built, $(grep -c ': warning' "$out/build-app.log") warning lines in the app build"
)

echo "== build"
for v in $variants; do build "$v"; done
[ -z "${ONESSH_BUILD_ONLY:-}" ] || exit 0

echo "== emulator"
export ANDROID_AVD_HOME="$scratch/avd" ANDROID_USER_HOME="$scratch/android-user"
export ADB_VENDOR_KEYS="$scratch/adbkey"
export ANDROID_ADB_SERVER_PORT=$(free_port 15037)
unset DISPLAY WAYLAND_DISPLAY XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS
mkdir -p "$ANDROID_AVD_HOME/smoke.avd" "$ANDROID_USER_HOME"
adb keygen "$ADB_VENDOR_KEYS" >/dev/null 2>&1
# The AVD is written by hand, so that nothing but the system image is needed from the SDK.
image_dir=$(echo "$image" | tr ';' '/')
cat >"$ANDROID_AVD_HOME/smoke.ini" <<EOF
avd.ini.encoding=UTF-8
path=$ANDROID_AVD_HOME/smoke.avd
target=$(echo "$image" | cut -d';' -f2)
EOF
cat >"$ANDROID_AVD_HOME/smoke.avd/config.ini" <<EOF
AvdId=smoke
image.sysdir.1=$image_dir/
abi.type=x86_64
hw.cpu.arch=x86_64
tag.id=$(echo "$image" | cut -d';' -f3)
hw.ramSize=3072
disk.dataPartition.size=4G
hw.lcd.width=720
hw.lcd.height=1280
hw.lcd.density=320
EOF
port=$(free_port 5580)
serial=emulator-$port
ANDROID_SDK_ROOT="$sdk" "$sdk/emulator/emulator" -avd smoke -port "$port" -no-window -no-audio -no-boot-anim -no-snapshot \
    -gpu swiftshader_indirect >"$scratch/emulator.log" 2>&1 &
emulator=$!
booted=
for i in $(seq 120); do
    kill -0 "$emulator" 2>/dev/null || break
    if [ "$(adb -s "$serial" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; then booted=1; break; fi
    sleep 3
done
[ -n "$booted" ] || { tail -20 "$scratch/emulator.log"; echo "FAIL emulator start"; exit 1; }
echo "Android $(adb -s "$serial" shell getprop ro.build.version.release | tr -d '\r') API $(adb -s "$serial" shell getprop ro.build.version.sdk | tr -d '\r')"

# The system reports that it has started before its Wi-Fi is up, and drops the network it had until then: in between an app's connect fails with "Network is unreachable".
network=
for i in $(seq 60); do
    if adb -s "$serial" shell dumpsys connectivity 2>/dev/null | grep -qE 'ni\{WIFI CONNECTED.*IS_VALIDATED'; then network=1; break; fi
    sleep 2
done
[ -n "$network" ] && echo "network up after $i checks" || echo "no Wi-Fi reported; trying anyway"

adb -s "$serial" logcat -G 16M || true

# $1 is the variant. 10.0.2.2 is how the emulator reaches this machine's loopback.
smoke() {
    out="$scratch/$1"
    echo "== smoke, $1 OneCrypto"
    dotnet "$out/host/OneSsh.MobileSmoke.Server.dll" "$scratch/server-$1" 10.0.2.2 >"$out/server.log" 2>&1 &
    server=$!
    for i in $(seq 60); do [ -f "$scratch/server-$1/config.b64" ] && break; sleep 1; done
    [ -f "$scratch/server-$1/config.b64" ] || { cat "$out/server.log"; echo "FAIL server start"; return 1; }
    adb -s "$serial" uninstall org.recursiveai.onessh.smoke >/dev/null 2>&1 || true
    for i in $(seq 30); do adb -s "$serial" install "$(ls "$out"/app/*-Signed.apk)" >"$out/install.log" 2>&1 && break; sleep 5; done
    adb -s "$serial" logcat -c || true
    adb -s "$serial" shell am start -n org.recursiveai.onessh.smoke/.MainActivity --es config "$(cat "$scratch/server-$1/config.b64")" >>"$out/install.log"
    for i in $(seq 200); do
        adb -s "$serial" logcat -d -v raw -s ONESSH:I >"$out/smoke.log"
        grep -q '^DONE ' "$out/smoke.log" && break
        sleep 3
    done
    adb -s "$serial" logcat -d >"$out/logcat.log"
    kill "$server" 2>/dev/null || true
    server=
    rm -rf "$scratch/server-$1"
    grep -E '^(system|PASS|FAIL|DONE|offered|not available|MACs not)' "$out/smoke.log" | cut -c1-300 || true
    grep -q '^DONE passed=[0-9]* failed=0$' "$out/smoke.log" \
        || { grep -E 'FATAL|AndroidRuntime' "$out/logcat.log" | tail -20; echo "FAIL smoke on Android, $1"; return 1; }
    echo "PASS smoke on Android, $1"
}

result=0
for v in $variants; do smoke "$v" || result=1; done
exit $result
