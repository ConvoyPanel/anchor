#!/bin/bash
# Runs the postrm script against a scratch root, with stand-ins for pveum, nft
# and systemctl that record how they were called.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

# A node as enrollment leaves it, with $1 as the token in anchor.toml.
enrolled() {
    rm -rf "$work/root" "$work/calls"
    mkdir -p "$work/root/etc/anchor" "$work/root/etc/systemd/system/anchor.service.d"
    cat >"$work/root/etc/anchor/anchor.toml" <<TOML
mode = "agent"
secret = "installation-secret"

[agent]
port_forwards_enabled = true

[agent.proxmox_token]
# id = "root@pam!convoy-anchor-example-0a1b2c3d"
id = "$1"
secret = "token-secret"
TOML
    echo '{"forwards":[]}' >"$work/root/etc/anchor/port-forwards.json"
    touch "$work/root/etc/systemd/system/anchor.service.d/50-storage-paths.conf"
    mkdir -p "$work/root/run/anchor"
    : >"$work/calls"
}

# stub <name> <exit status>
stub() {
    mkdir -p "$work/bin"
    printf '#!/bin/sh\necho "%s $*" >>"%s/calls"\nexit %s\n' "$1" "$work" "$2" >"$work/bin/$1"
    chmod 755 "$work/bin/$1"
}

postrm() {
    DPKG_ROOT="$work/root" PATH="$work/bin:$PATH" sh "$here/debian/postrm" "$@"
}

stub systemctl 0
stub pveum 0
stub nft 0

enrolled 'root@pam!convoy-anchor-pve-1.lab-0a1b2c3d'
postrm remove
[ -f "$work/root/etc/anchor/anchor.toml" ] || fail "remove deleted the configuration"
grep -qE '^(pveum|nft) ' "$work/calls" && fail "remove touched the token or the forwards"

postrm purge
[ ! -e "$work/root/etc/anchor" ] || fail "purge left /etc/anchor"
[ ! -e "$work/root/run/anchor" ] || fail "purge left /run/anchor"
[ ! -e "$work/root/etc/systemd/system/anchor.service.d" ] || fail "purge left the drop-in"
[ "$(grep -c '^pveum ' "$work/calls")" = 1 ] || fail "purge should remove one token"
grep -qxF 'pveum user token remove root@pam convoy-anchor-pve-1.lab-0a1b2c3d' "$work/calls" ||
    fail "purge did not remove the token"
grep -qxF 'nft delete table ip convoy_port_forwards' "$work/calls" ||
    fail "purge did not remove the port forwards"
grep -qxF 'nft delete table inet convoy_guest_networks' "$work/calls" ||
    fail "purge did not remove the guest networks' rules"

# Again, with nothing left to purge.
postrm purge

enrolled 'root@pam!my-own-token'
touch "$work/root/etc/systemd/system/anchor.service.d/override.conf"
postrm purge
grep -q '^pveum ' "$work/calls" && fail "purge removed a token Anchor did not create"
[ -e "$work/root/etc/systemd/system/anchor.service.d/override.conf" ] ||
    fail "purge removed an admin's drop-in"

# A cluster without quorum refuses the change. The purge still finishes and
# names the command to run later.
stub pveum 1
stub nft 1
enrolled 'root@pam!convoy-anchor-pve1-0a1b2c3d'
output=$(postrm purge 2>&1) || fail "purge failed because pveum did"
[[ $output == *"pveum user token remove root@pam convoy-anchor-pve1-0a1b2c3d"* ]] ||
    fail "purge did not say the token is still there"
[ ! -e "$work/root/etc/anchor" ] || fail "purge left /etc/anchor after pveum failed"

echo "postrm: ok"
