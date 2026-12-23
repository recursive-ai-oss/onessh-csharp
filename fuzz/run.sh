#!/usr/bin/env bash
# Build, instrument and run a fuzz target under libFuzzer.
#
#   fuzz/run.sh <target> <seconds> [extra libFuzzer flags...]
#
# Environment:
#   ONESSH_FUZZ_WORK    required: builds, corpora and findings. Keep it outside the checkout.
#   LIBFUZZER_DOTNET    required: the libFuzzer host from the SharpFuzz project (clang -fsanitize=fuzzer)
#   SHARPFUZZ           required: the instrumenter (dotnet tool SharpFuzz.CommandLine)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="${ONESSH_FUZZ_WORK:?set ONESSH_FUZZ_WORK to a directory outside the checkout}"
host="${LIBFUZZER_DOTNET:?set LIBFUZZER_DOTNET}"
instrument="${SHARPFUZZ:?set SHARPFUZZ}"
target="${1:?usage: run.sh <target> <seconds>}"
seconds="${2:?usage: run.sh <target> <seconds>}"
shift 2

bin="$work/bin"
corpus="$work/corpus/$target"
findings="$work/findings/$target"
rm -rf "$bin"
mkdir -p "$bin" "$corpus" "$findings"
dotnet build "$root/fuzz/OneSsh.Fuzz/OneSsh.Fuzz.csproj" -c Release -v quiet -clp:NoSummary -o "$bin"
# Seeds come from the uninstrumented build.
dotnet "$bin/OneSsh.Fuzz.dll" seeds "$target" "$corpus"
"$instrument" "$bin/RecursiveAI.OneSsh.dll" >/dev/null

ONESSH_FUZZ_TARGET="$target" "$host" --target_path="$(command -v dotnet)" --target_arg="$bin/OneSsh.Fuzz.dll" \
  -max_total_time="$seconds" -timeout=10 -rss_limit_mb=1024 -max_len=4096 \
  -artifact_prefix="$findings/" -print_final_stats=1 "$@" "$corpus"
