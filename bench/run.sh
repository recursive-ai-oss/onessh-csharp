#!/bin/sh
# Runs benchmark groups one after another, each into its own table, and records the load.
#
#   bench/run.sh OUTPUT_DIRECTORY [FILTER...]
#
# Without filters, every group. A group that fails does not stop the rest; the exit status says whether any did.
# ONESSH_BENCH_ITERATIONS=7 gives shorter, indicative runs.
set -u
out=${1:?usage: run.sh OUTPUT_DIRECTORY [FILTER...]}
shift
: "${ONESSH_OPENSSH:?set it to an OpenSSH installation (tools/peers/openssh.sh builds one)}"
mkdir -p "$out"
out=$(cd "$out" && pwd)
project=$(cd "$(dirname "$0")/OneSsh.Benchmarks" && pwd)
if [ $# -eq 0 ]; then
    set -- '*ExecBenchmarks*' '*ForwardBenchmarks*' '*ScpBenchmarks*' '*ConnectBenchmarks*' '*BulkBenchmarks.Download*' \
        '*BulkBenchmarks.Upload*' '*ServerBenchmarks*'
fi
dotnet build -c Release "$project" -v quiet -clp:NoSummary > "$out/build.log" 2>&1 || { tail -20 "$out/build.log"; exit 1; }
status=0
for filter in "$@"; do
    name=$(printf '%s' "$filter" | tr -cd 'A-Za-z0-9.')
    echo "== $name: $(date -u +%H:%M:%SZ) $(uptime)"
    ONESSH_BENCH_OUTPUT="$out/$name" dotnet run -c Release --no-build --project "$project" -- --filter "$filter" > "$out/$name.log" 2>&1 || status=1
    cat "$out/$name"/table-*.md 2>/dev/null || { echo "no table; see $name.log"; status=1; }
    if grep -q '| failed |' "$out/$name"/table-*.md 2>/dev/null; then status=1; fi
done
echo "== end: $(date -u +%H:%M:%SZ) $(uptime)"
exit $status
