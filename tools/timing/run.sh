#!/bin/sh
# Runs the timing checks and records the machine and its load.
#
#   tools/timing/run.sh OUTPUT_DIRECTORY [--n MEASUREMENTS] [--only TEXT]
set -eu
out=${1:?usage: run.sh OUTPUT_DIRECTORY [arguments]}
shift
mkdir -p "$out"
root=$(cd "$(dirname "$0")/../.." && pwd)
{
    date -u
    uname -srm
    if [ -r /proc/cpuinfo ]; then grep -m1 'model name' /proc/cpuinfo || true; getconf _NPROCESSORS_ONLN; else sysctl -n machdep.cpu.brand_string hw.ncpu; fi
    dotnet --version
    echo "load before: $(uptime)"
} > "$out/machine.txt"
# Fully optimised code from the first call.
export DOTNET_TieredCompilation=0 DOTNET_TieredPGO=0 DOTNET_ReadyToRun=0
status=0
dotnet run -c Release --project "$root/tools/timing" -- "$@" > "$out/timing.md" || status=$?
echo "load after: $(uptime)" >> "$out/machine.txt"
cat "$out/machine.txt" "$out/timing.md"
exit "$status"
