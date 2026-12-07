#!/usr/bin/env bash
# Builds the apt repository served at https://apt.convoypanel.com.
#
#   build-repository.sh RELEASES SITE
#
# RELEASES holds one directory per published GitHub release, named after its
# tag, with that release's .deb files in it. A directory that also holds a file
# named `prerelease` is a prerelease. SITE is created and must not exist.
#
# The repository has two suites. `testing` lists every release and `stable`
# only the ones that are not prereleases. Each lists every version it includes,
# not only the newest, so `apt install anchor=<version>` can roll a node back.
#
# The Release files are signed with the one secret key in GNUPGHOME. A keyring
# with more than one is refused rather than guessed at.
set -euo pipefail
shopt -s nullglob

if (( $# != 2 )); then
    echo "usage: $0 RELEASES SITE" >&2
    exit 2
fi

releases=$1
site=$2
base_url=${APT_BASE_URL:-https://apt.convoypanel.com}
architectures=(amd64 arm64)
pool=pool/main/a/anchor

if [[ -e $site ]]; then
    echo "$site already exists" >&2
    exit 1
fi

mapfile -t keys < <(
    gpg --batch --with-colons --list-secret-keys |
        awk -F: '$1 == "sec" { primary = 1; next } $1 == "fpr" && primary { print $10; primary = 0 }'
)
if (( ${#keys[@]} != 1 )); then
    echo "expected one secret key in GNUPGHOME, found ${#keys[@]}" >&2
    exit 1
fi
key=${keys[0]}

mkdir -p "$site/$pool"
stable=()
testing=()

for dir in "$releases"/*/; do
    tag=$(basename "$dir")
    debs=("$dir"*.deb)
    if (( ${#debs[@]} == 0 )); then
        echo "skipping $tag: no .deb files" >&2
        continue
    fi

    mkdir "$site/$pool/$tag"
    for deb in "${debs[@]}"; do
        # GitHub rewrites some characters in asset names, `~` among them, so
        # the file is named from its own control fields. apt-ftparchive's
        # --arch also goes by the name.
        name="$(dpkg-deb --field "$deb" Package)_$(dpkg-deb --field "$deb" Version)_$(dpkg-deb --field "$deb" Architecture).deb"
        cp "$deb" "$site/$pool/$tag/$name"
    done

    testing+=("$tag")
    [[ -e $dir/prerelease ]] || stable+=("$tag")
done

# suite NAME TAG...
suite() {
    local name=$1
    shift
    local dists="$site/dists/$name"

    for arch in "${architectures[@]}"; do
        local dir="$dists/main/binary-$arch"
        mkdir -p "$dir"
        : >"$dir/Packages"
        for tag in "$@"; do
            (cd "$site" && apt-ftparchive --arch "$arch" packages "$pool/$tag") >>"$dir/Packages"
        done
        gzip -9 --no-name --keep "$dir/Packages"
    done

    # Written beside the suite and then moved in, so it does not list itself.
    apt-ftparchive \
        -o APT::FTPArchive::Release::Origin=Convoy \
        -o APT::FTPArchive::Release::Label=Convoy \
        -o APT::FTPArchive::Release::Suite="$name" \
        -o APT::FTPArchive::Release::Codename="$name" \
        -o APT::FTPArchive::Release::Architectures="${architectures[*]}" \
        -o APT::FTPArchive::Release::Components=main \
        -o APT::FTPArchive::Release::Description="Convoy Anchor, $name" \
        release "$dists" >"$site/dists/$name.Release"
    mv "$site/dists/$name.Release" "$dists/Release"

    gpg --batch --yes --local-user "$key!" --digest-algo SHA512 \
        --armor --detach-sign --output "$dists/Release.gpg" "$dists/Release"
    gpg --batch --yes --local-user "$key!" --digest-algo SHA512 \
        --clearsign --output "$dists/InRelease" "$dists/Release"

    echo "$name: ${*:-no releases}"
}

suite stable "${stable[@]}"
suite testing "${testing[@]}"

gpg --batch --armor --export "$key" >"$site/convoy.asc"

cat >"$site/index.html" <<HTML
<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Convoy apt repository</title>
<style>
  body { font: 16px/1.5 system-ui, sans-serif; max-width: 46rem; margin: 3rem auto; padding: 0 1rem; }
  pre { background: #f4f4f5; padding: 1rem; overflow-x: auto; }
  code, pre { font-size: 0.875rem; }
</style>
<h1>Convoy apt repository</h1>
<p>Debian packages for Anchor, the agent Convoy runs on each Proxmox VE node.</p>
<p>To add the repository and install Anchor, run this as root on the node:</p>
<pre>install -d -m 0755 /etc/apt/keyrings
curl -fsSL $base_url/convoy.asc -o /etc/apt/keyrings/convoy.asc
cat &gt;/etc/apt/sources.list.d/convoy.sources &lt;&lt;'EOF'
Types: deb
URIs: $base_url
Suites: testing
Components: main
Signed-By: /etc/apt/keyrings/convoy.asc
EOF
apt update
apt install anchor</pre>
<p>The <code>testing</code> suite has every release, prereleases included. <code>stable</code> has only stable releases.</p>
<p>The repository is signed with the key <code>$key</code>.</p>
<p>Source: <a href="https://github.com/ConvoyPanel/anchor">github.com/ConvoyPanel/anchor</a></p>
</html>
HTML
