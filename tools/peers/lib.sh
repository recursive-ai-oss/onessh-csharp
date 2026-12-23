# Shared by the peer scripts: a pinned download, and a temporary build directory that is removed on exit.

# Says where a script is, in words of our own: what the builds print themselves may not be shown publicly.
step() {
    echo "step: $*"
}

# fetch URL SHA256 FILE
fetch() {
    curl -fsSL --retry 3 -o "$3" "$1"
    echo "$2  $3" | sha256sum -c - >/dev/null
}

# Sets prefix (absolute, created) and work. PEER_WORK names a build directory to keep, so that a build cut short by a time
# limit goes on where it stopped when run again.
prepare() {
    mkdir -p "$1"
    prefix=$(cd "$1" && pwd)
    if [ -n "${PEER_WORK:-}" ]; then
        mkdir -p "$PEER_WORK"
        work=$(cd "$PEER_WORK" && pwd)
    else
        work=$(mktemp -d)
        trap 'rm -rf "$work"' EXIT
    fi
}

# Puts a pinned CMake on PATH when the system has none. Needs uv.
need_cmake() {
    command -v cmake >/dev/null 2>&1 && return 0
    uv venv -q "$work/cmake"
    echo "cmake==4.1.0" > "$work/cmake.txt"
    VIRTUAL_ENV="$work/cmake" uv pip install -q -r "$work/cmake.txt"
    PATH="$work/cmake/bin:$PATH"
}

# Where the development files of zlib and OpenSSL (and, when asked with "krb5", of MIT Kerberos) are not installed, fetches the
# distribution's packages for them and unpacks them into the build directory, without root (Debian and Ubuntu). The programs still
# link to the system's shared libraries. Call after prepare. ONESSH_FETCH_HEADERS=1 fetches them even where they are installed.
need_headers() {
    packages=
    if [ "${ONESSH_FETCH_HEADERS:-}" = 1 ] || [ ! -e /usr/include/zlib.h ] || [ ! -e /usr/include/openssl/opensslv.h ]; then
        packages="libssl-dev zlib1g-dev"
        libraries="z crypto ssl"
    else
        libraries=
    fi
    if [ "${1:-}" = krb5 ] && { [ "${ONESSH_FETCH_HEADERS:-}" = 1 ] || [ ! -e /usr/include/krb5.h ]; }; then
        packages="$packages libkrb5-dev krb5-multidev comerr-dev"
        libraries="$libraries krb5 k5crypto com_err gssapi_krb5"
    fi
    [ -n "$packages" ] || return 0
    headers=$work/headers
    mkdir -p "$headers/deb"
    # shellcheck disable=SC2086
    (cd "$headers/deb" && apt-get download $packages > /dev/null)
    for package in "$headers"/deb/*.deb; do
        dpkg -x "$package" "$headers"
    done
    triplet=$(cc -print-multiarch)
    mkdir -p "$headers/lib"
    for name in $libraries; do
        for library in "/usr/lib/$triplet/lib$name.so".[0-9]*; do
            ln -sf "$library" "$headers/lib/lib$name.so"
            break
        done
    done
    include=$headers/usr/include
    export CPPFLAGS="-I$include -I$include/$triplet -I$include/mit-krb5 ${CPPFLAGS:-}"
    export LDFLAGS="-L$headers/lib ${LDFLAGS:-}"
    export CMAKE_INCLUDE_PATH="$include:$include/$triplet"
    export CMAKE_LIBRARY_PATH="$headers/lib"
}
