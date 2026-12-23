#!/bin/sh
# Installs a .NET 10 SDK with mobile workloads into a folder of its own (default ~/onessh/dotnet-mobile); nothing else changes.
# For iOS it takes the newest workload for the iOS SDK of the selected Xcode. Workloads are numbered after that SDK, not after Xcode:
# Xcode 26.6 has the iOS 26.5 SDK. Where two Xcodes share an SDK, the newest workload may need the newer one.
#
#   tests/Mobile/install-dotnet.sh android|ios [DIRECTORY]
set -eu

workload=${1:?usage: install-dotnet.sh android|ios [DIRECTORY]}
target=${2:-$HOME/onessh/dotnet-mobile}
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_CLI_HOME="$target/.home"
mkdir -p "$target"
if [ ! -x "$target/dotnet" ]; then
    curl -fsSL https://dot.net/v1/dotnet-install.sh -o "$target/dotnet-install.sh"
    bash "$target/dotnet-install.sh" --channel 10.0 --quality ga --install-dir "$target" --no-path
fi
export DOTNET_ROOT="$target"
if [ "$workload" = ios ]; then
    sdk=$(xcrun --sdk iphonesimulator --show-sdk-version | cut -d. -f1,2)
    manifest=$(curl -fsSL https://api.nuget.org/v3-flatcontainer/microsoft.net.sdk.ios.manifest-10.0.100/index.json \
        | tr -d ' \n\r' | tr ',[]' '\n\n\n' | tr -d '"' | grep "^$(echo "$sdk" | sed 's/\./\\./')\.[0-9]*$" | tail -1)
    [ -n "$manifest" ] || { echo "no .NET 10 iOS workload for the iOS $sdk SDK"; exit 1; }
    echo "{ \"microsoft.net.sdk.ios\": \"$manifest/10.0.100\" }" >"$target/rollback.json"
    # A global.json in this folder's parents would pick another SDK, so this runs from the folder itself.
    (cd "$target" && ./dotnet workload install ios --from-rollback-file "$target/rollback.json" --skip-sign-check)
else
    "$target/dotnet" workload list 2>/dev/null | grep -q "^$workload " || (cd "$target" && ./dotnet workload install "$workload" --skip-sign-check)
fi
DOTNET_ROOT="$target" "$target/dotnet" --version
DOTNET_ROOT="$target" "$target/dotnet" workload list
