#!/bin/sh
# Installs a pinned asyncssh, with pinned dependencies, in a virtual environment under a prefix of your choice, beside the driver
# that makes it a peer.
#
#   tools/peers/asyncssh.sh /some/prefix
#
# Needs uv and Python 3.12 or later (uv fetches one when there is none).
set -eu
. "$(dirname "$0")/lib.sh"

prefix=${1:?usage: asyncssh.sh PREFIX}
here=$(cd "$(dirname "$0")" && pwd)
prepare "$prefix"
cp "$here/asyncssh/driver.py" "$prefix/"
if [ ! -x "$prefix/venv/bin/python" ]; then
    uv venv -q --python 3.13 "$prefix/venv"
    VIRTUAL_ENV="$prefix/venv" uv pip install -q --require-hashes -r "$here/asyncssh/requirements.txt"
fi
printf '#!/bin/sh\nexec "%s" "%s" "$@"\n' "$prefix/venv/bin/python" "$prefix/driver.py" > "$prefix/peer"
chmod +x "$prefix/peer"
"$prefix/peer" version
