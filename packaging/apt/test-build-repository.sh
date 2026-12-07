#!/usr/bin/env bash
# Builds a repository with build-repository.sh from two stand-in releases, a
# stable one and a prerelease, and installs from it on bookworm and trixie with
# a signing key made for the test. Needs Docker, gpg, dpkg-deb, apt-ftparchive
# and python3.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
port=8765
work=$(mktemp -d)
server=
cleanup() {
    [[ -n $server ]] && kill "$server" 2>/dev/null
    rm -rf "$work"
}
trap cleanup EXIT

export GNUPGHOME=$work/gnupg
install -d -m 0700 "$GNUPGHOME"
gpg --batch --quiet --passphrase '' --quick-gen-key 'Anchor repository test key' ed25519 sign never 2>/dev/null

# stand_in VERSION ARCH DIR: a package whose `anchor` prints VERSION.
stand_in() {
    local root=$work/build/$1-$2
    mkdir -p "$root/DEBIAN" "$root/usr/bin"
    printf '#!/bin/sh\necho %s\n' "$1" >"$root/usr/bin/anchor"
    chmod 0755 "$root/usr/bin/anchor"
    cat >"$root/DEBIAN/control" <<EOF
Package: anchor
Version: $1
Architecture: $2
Maintainer: Test <test@example.invalid>
Description: stand-in for the repository test
EOF
    dpkg-deb --root-owner-group --build "$root" "$3" >/dev/null
}

releases=$work/releases
mkdir -p "$releases/v0.1.0-alpha.1" "$releases/v0.1.0" "$releases/v0.0.1-no-packages"
for arch in amd64 arm64; do
    stand_in 0.1.0~alpha.1-1 "$arch" "$releases/v0.1.0-alpha.1"
    stand_in 0.1.0-1 "$arch" "$releases/v0.1.0"
done
touch "$releases/v0.1.0-alpha.1/prerelease"
# GitHub may rename `~` in asset names; the script has to cope.
mv "$releases/v0.1.0-alpha.1/anchor_0.1.0~alpha.1-1_amd64.deb" \
    "$releases/v0.1.0-alpha.1/anchor_0.1.0.alpha.1-1_amd64.deb"

APT_BASE_URL=http://127.0.0.1:$port "$here/build-repository.sh" "$releases" "$work/site"

python3 -m http.server "$port" --bind 127.0.0.1 --directory "$work/site" >/dev/null 2>&1 &
server=$!
for _ in $(seq 50); do
    python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:$port/convoy.asc')" 2>/dev/null && break
    sleep 0.1
done

# expect IMAGE SUITE VERSIONS...: the suite lists exactly VERSIONS, and the
# first one is what `apt install` picks.
expect() {
    local image=$1 suite=$2
    shift 2
    local want
    want=$(printf '%s\n' "$@" | sort)

    local got
    got=$(docker run --rm --network host -e SUITE="$suite" -e PORT="$port" -e DEBIAN_FRONTEND=noninteractive \
        -v "$work/site/convoy.asc:/etc/apt/keyrings/convoy.asc:ro" "$image" bash -ec '
        rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
        printf "Types: deb\nURIs: http://127.0.0.1:%s\nSuites: %s\nComponents: main\nSigned-By: /etc/apt/keyrings/convoy.asc\n" \
            "$PORT" "$SUITE" >/etc/apt/sources.list.d/convoy.sources
        if apt-get update 2>&1 | grep -E "^(W|E|Err):"; then exit 1; fi
        apt-cache madison anchor | awk -F"|" "{ gsub(/ /, \"\", \$2); print \$2 }" | sort
        apt-get install -y -qq anchor >/dev/null
        echo "installed $(anchor)"
    ')

    local listed
    listed=$(grep -v '^installed ' <<<"$got" || true)
    if [[ $listed != "$want" ]]; then
        printf '%s %s lists:\n%s\nexpected:\n%s\n' "$image" "$suite" "$listed" "$want" >&2
        return 1
    fi
    if ! grep -qx "installed $1" <<<"$got"; then
        printf '%s %s installed the wrong version:\n%s\n' "$image" "$suite" "$got" >&2
        return 1
    fi
    echo "ok: $image $suite"
}

for image in debian:bookworm debian:trixie; do
    expect "$image" testing 0.1.0-1 0.1.0~alpha.1-1
    expect "$image" stable 0.1.0-1
done
