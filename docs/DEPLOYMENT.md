# Deployment

Anchor uses the same binary for agent and relay installations, but each role has a different recommended package.

## Agent on Proxmox VE

Install the package directly on the Proxmox VE host. The service runs as root because `qm vncproxy` and `qm terminal` require local privileged access. The systemd unit removes Linux capabilities, prevents privilege escalation, makes the system filesystem read-only, and restricts namespaces and device access.

The package comes from Convoy's apt repository at `https://apt.convoypanel.com`, so Anchor's updates arrive with the node's other updates and show in the node's Updates panel. Add the repository and install Anchor as root:

```bash
install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://apt.convoypanel.com/convoy.asc -o /etc/apt/keyrings/convoy.asc
cat >/etc/apt/sources.list.d/convoy.sources <<'EOF'
Types: deb
URIs: https://apt.convoypanel.com
Suites: testing
Components: main
Signed-By: /etc/apt/keyrings/convoy.asc
EOF
apt update
apt install anchor
```

The repository is signed with the key `9904 1AF0 5D59 8C0E FD8C  1734 7011 1B76 57E2 2048`. Check it with `gpg --show-keys /etc/apt/keyrings/convoy.asc`.

It has two suites. `testing` has every release, prereleases included, and `stable` has only stable releases. Until Anchor has a stable release, `stable` is empty, so use `testing`. Packages are built for amd64 and arm64, and run on Proxmox VE 8 and 9.

After installing the package, enroll it with the one-time command shown by Convoy:

```bash
anchor enroll \
  --panel-url https://panel.example.com \
  --token 'one-time-token' \
  --panel-key sha256:<64 hex digits>
```

Run it as root. `--panel-url` is the panel's address as you open it in a browser; only its scheme, host and port are used. `--panel-key` is the fingerprint of the panel's identity key. See [The panel's key](#the-panels-key).

With an `http://` address, `anchor enroll` switches to HTTPS if the panel redirects there on the same host. If it doesn't, Anchor sends the token only to a private address, such as the bundled relay's `http://web:8081` or one on Tailscale.

To keep the agent off the node's public interface, add `--bind-address`. See [Listening on one address](#listening-on-one-address).

Installing the package doesn't start Anchor or enable it at boot, because there is nothing to start it with until enrollment. `systemctl start anchor` before then fails with `Assertion failed on job for anchor.service`.

While the panel handles the enrollment, it checks which address reaches the agent. `anchor enroll` answers that check itself on port 2115, with the node's Proxmox certificate, and closes the port before it goes on. If Anchor is already running, the running service answers instead. The panel tries the node's hostname, then the address the enrollment came from, and keeps the first that answers as the node's address. Then `anchor enroll` enables `anchor.service` and starts it, or restarts it if it was running, so that it uses the new configuration. It prints the result:

```text
Enrolled as pm.
Convoy reaches this node at 203.0.113.7 (pm didn't resolve).
Anchor is running.
```

If no address answered, it lists each address with the reason it failed, and the panel's advice on what to do next. A node the panel reaches only over Tailscale or a private network usually fails this check, because the panel tries the node's hostname and the address the enrollment came from. Open the node's Settings page in Convoy and set its FQDN to the node's Tailscale or private IP address. Don't use the agent URL override on the Connectivity card for this: it is for a proxy with a public certificate, and the panel then stops accepting the node's Proxmox certificate. The node is enrolled either way, and the panel keeps trying the address it has. If the service doesn't start, or the panel doesn't answer it within 35 seconds, `anchor enroll` says so and exits non-zero.

### Enrolling again

Run the command from the node's Settings page to replace the node's credentials, or to connect it to another panel. A failed attempt leaves the node with the enrollment it had:

- Before it uses the token, `anchor enroll` checks the panel's address and key and that it can write `anchor.toml`.
- Ctrl-C, or an SSH session that ends, stops it. It removes the API token it created before it exits.
- If the new Anchor doesn't start, or the panel doesn't answer it, `anchor enroll` asks the panel whether the old credentials still work. If they do, it puts the old `anchor.toml` back and restarts Anchor with it.

A current panel keeps the old credentials until the new Anchor has reported to it. Convoy 6.0.0-alpha.8 and earlier end them as soon as they accept the token. With those, Anchor keeps the new `anchor.toml` and goes on trying to reach the panel, and if the panel's reply got lost, the node is offline until you run a new command.

### Checking on Anchor

```console
# anchor status
us-west-1, enrolled at https://panel.example.com
Panel: answered 24 seconds ago, checked with its key
Listening: 100.64.10.99:2115, HTTPS
Proxmox API: working
Port forwards: 3 applied
Anchor 0.1.0-alpha.7
```

`anchor status` asks the running service, so run it as root. It exits non-zero when something is wrong and names it: the service isn't running, the panel didn't answer the last heartbeat, a change from the panel couldn't be applied, or Proxmox refuses the API token. It also names a NAT rule without `-o` that keeps servers with the Proxmox firewall on from the internet. `anchor health` only checks that the service answers. `journalctl -u anchor` has the service's log, with the reason for every request that failed. For a relay in Docker, run `docker compose exec anchor anchor status`.

`man anchor` describes the commands, and bash, zsh and fish complete them. On Debian, bash needs the `bash-completion` package for that.

The panel turns away a version of Anchor that can't answer the check, with a message to update Anchor.

`anchor enroll` also reads `/etc/pve/storage.cfg` and writes `/etc/systemd/system/anchor.service.d/50-storage-paths.conf`, naming every directory storage outside `/var/lib/vz` and `/mnt/pve`. The unit makes the rest of the filesystem read-only, and `vzdump` and `qmrestore`, which Anchor runs for migrations and template installs, write to these storages. Run `anchor enroll` again after adding a directory storage, or add its path to that file and run `systemctl daemon-reload && systemctl restart anchor`.

The package installs `/usr/lib/tmpfiles.d/anchor.conf`, which creates `/var/log/vzdump` and `/run/qemu-server` at install and at each boot. Proxmox creates both only when it first needs them, and the unit makes them writable to the tools Anchor runs.

Enrollment creates `/etc/anchor/anchor.toml` with mode `0600`. Package upgrades preserve that file.

Convoy manages the node through the agent. The panel sends each Proxmox VE API call to the agent on port 2115, and the agent forwards it to the node's own API at `https://127.0.0.1:8006`. Port 8006 does not have to be reachable from the panel.

Agent enrollment creates the API token the agent makes those calls with. Anchor runs `pveum` to add `root@pam!convoy-anchor-<node>-<8 hex digits>` without privilege separation and writes it to `anchor.toml` under `[agent.proxmox_token]`. The token is not sent to the panel. If enrollment fails, the token is removed again. Once the new Anchor is in place, enrollment removes the token the previous `anchor.toml` held, if it was a `convoy-anchor-` token, and this node's other tokens in the `convoy-anchor-<node>-<8 hex digits>` format. Tokens live in `/etc/pve/user.cfg`, which the whole cluster shares, so the other nodes' tokens are left alone, as is every other token. Enrolling again keeps the `[agent]` section of the existing `anchor.toml`. If `pveum` cannot create the token, enrollment stops with the error. Relay enrollment never creates a token.

The agent checks that it is talking to pveproxy by comparing the certificate on port 8006 with `/etc/pve/local/pveproxy-ssl.pem` and `/etc/pve/local/pve-ssl.pem`. It forwards only paths under `/api2/json/`. Each call needs a token from the panel that names its method, path and query, and the SHA-256 of its body, and expires after two minutes. An agent enrolled before it carried API calls has no token in `anchor.toml`. Run the enrollment command from the panel again to give it one.

An agent enrolled by a current panel serves HTTPS itself on `0.0.0.0:2115` (`tls = "proxmox"`). No Caddy or other proxy is needed on the node. Port 2115 has to be reachable from the panel, and from any relay or migration destination that connects to this node.

It presents the certificate Proxmox made for the node, `/etc/pve/local/pve-ssl.pem`. The panel verifies it with the cluster CA it received at enrollment, and does not require the certificate to name the address it connects to, so a node can be reached at a tailnet address or name. If the node also has an uploaded or ACME certificate, `/etc/pve/local/pveproxy-ssl.pem`, Anchor presents that one to a client that connects with a name in it, as a browser does. It leaves out one that has expired or that no public CA issued, because nothing that connects could verify it, and logs the reason when it starts. Convoy 6.0.0-alpha.8 and earlier compare a node that has an agent URL override with the CAs of the panel's system alone. If that is how they verify a certificate from your company's CA, update the panel before Anchor. Anchor reads both again every hour, so a renewal needs no restart, and reports their SHA-256 in each heartbeat.

An agent configured before this, or set to `tls = "off"`, serves plain HTTP on `127.0.0.1:2115`, even if its `listen_addr` is `0.0.0.0:2115`, and needs a WebSocket-capable proxy in front:

```caddyfile
anchor-node.example.com {
    reverse_proxy 127.0.0.1:2115
}
```

For a proxy on another machine, set `bind_address` under `[agent]` to the address the proxy connects to. Whoever can read that network then sees the panel's tokens, so use a private one. `bind_address = "0.0.0.0"` serves plain HTTP on every address.

The URL configured in Convoy is independent of Anchor's local bind address.

### Listening on one address

An agent listens on every address of the node by default. On a node the panel reaches over Tailscale or a private network, have it listen on that address only:

```bash
anchor enroll --bind-address 100.64.0.7 \
  --panel-url https://panel.example.com \
  --token 'one-time-token' \
  --panel-key sha256:<64 hex digits>
```

On a node that is already enrolled, set it in `/etc/anchor/anchor.toml` and run `systemctl restart anchor`:

```toml
[agent]
bind_address = "100.64.0.7"
```

`bind_address` is an IP address without a port. It replaces the address in `listen_addr`, which the panel sets, and keeps its port. The panel never changes it, and enrolling again keeps it unless `--bind-address` names another. `anchor enroll` stops before it uses the token if the node doesn't have the address. Then set the node's FQDN in Convoy to an address or name that leads there. The panel, its relays, and the destination of a migration from this node all connect to it.

If the address isn't there yet when the node boots, as when Tailscale starts after Anchor, Anchor exits and systemd starts it again every 5 seconds until it is.

This keeps connections from the internet out, but not ones from the node's own guests, whose traffic to any address of the node arrives over their bridge. See [Guest networks](#guest-networks) for those.

## The panel's key

The panel has an Ed25519 identity key and signs every reply to Anchor with it. `--panel-key` is the SHA-256 fingerprint of that key, and `convoy panel-key` prints it on the panel's host. Before it creates anything, `anchor enroll` fetches the panel's identity from `/api/anchor/identity`, checks that the key has this fingerprint and signed the reply, and stops if either check fails. Anchor keeps the key in `anchor.toml` as `panel_key`.

From then on Anchor reads nothing from a reply the key did not sign: no settings, no certificate list, no key rotation. A reply that is unsigned, signed with another key, dated more than 5 minutes from this host's clock, or made for another request counts as no answer, as if the panel were down. The node's clock has to be right within those 5 minutes.

The fingerprint comes from the enrollment command, not from the connection, so a machine between the node and the panel can't substitute its own key. If the command reached you through a browser that showed a certificate warning, compare the fingerprint with the output of `convoy panel-key`, run over SSH.

Anchor accepts the panel's certificate when:

1. a system CA vouches for it for the host in `panel_url`, which Anchor reports as `ca`; or
2. its SHA-256 is in the list of certificates the panel's key signed, which Anchor reports as `pinned`. The panel sends the list with its identity and with each reply, and Anchor keeps it in `anchor.toml` as `panel_certificates`. A panel on an IP address serves a certificate it made itself, and this is how Anchor verifies it. The panel shows such a node as "Panel certificate not CA-verified".

Anchor refuses any other certificate. It then fetches the panel's identity again, over a connection that accepts any certificate and carries only a nonce and the key id, takes the new list from it if the pinned key signed it, and tries again. It does this at most every 5 minutes. A panel that moves from its IP address to a domain is followed this way without a new enrollment: the domain's certificate is first accepted at the IP address because the key vouches for it, and then the new `panel_url` passes as `ca`.

`anchor enroll --insecure-skip-tls-verify` doesn't check the certificate at all, and writes `tls_verify = false` to `anchor.toml`. Anyone on the network path can then read the enrollment token, the installation secret in the panel's reply, and all later traffic. Replies still have to be signed with the key. Anchor logs a warning at every start, and the panel flags the node, until `tls_verify` is removed from `anchor.toml`.

`--panel-key first-use` pins whatever key the panel presents. Use it only for a link that never leaves the host, such as the bundled relay's `http://web:8081`.

`anchor pin-panel-key sha256:<64 hex digits>` pins the key on a node that is already enrolled, with no token and no new enrollment. It fetches the identity from `panel_url`, checks it against the fingerprint, and writes `panel_key` and `panel_certificates`. A running Anchor uses them from its next heartbeat. `anchor pin-panel-key first-use` pins the key the panel presents, and does nothing if a key is already pinned.

A node enrolled before panels had a key pins the key from a signed heartbeat reply by itself, if a system CA or the certificate `--panel-tls-sha256` pinned verified the connection. It never does this with `tls_verify = false` or over plain HTTP. Run `anchor pin-panel-key` on such a node instead.

`--panel-tls-sha256`, which pinned a single panel certificate, is deprecated and hidden, and will be removed in the next release. A node enrolled with it keeps that certificate in `panel_tls_sha256`, and Anchor accepts it as one the panel vouches for until the node is enrolled again.

When the panel rotates its key, heartbeat replies carry the new key with a statement signed by both the old key and the new one. Anchor checks both signatures, pins the new key and rewrites `anchor.toml`. A rotation that fails a check is ignored and logged. Whoever holds a leaked key can also sign a rotation, so recovering from a leak needs a new key and, on every node, `anchor pin-panel-key` with its fingerprint or a new enrollment.

Each heartbeat reports the pinned key's id as `panel_key`, and how the connection was verified as `panel_tls`: `ca`, `pinned`, `off` or `plain`, with the SHA-256 of the certificate. With a key pinned, the heartbeat never sends the installation secret, only a token signed with it.

## Settings from the panel

`panel_url`, `listen_addr` and `tls` are edited in the panel, not in `anchor.toml`. The panel returns them in its reply to each heartbeat, with a revision, and Anchor writes them to `anchor.toml` when the revision changes. A hand edit to those three keys lasts until the next revision. Other keys are kept.

- A new `panel_url` is tried on the next heartbeat, without a restart, and written to `anchor.toml` once the new address answers. With a key pinned, the answer has to be signed with it. If it fails to answer 3 heartbeats in a row, Anchor keeps the old address, reports the failure there, and tries the new one again every 15 minutes and after a restart. The panel can also ask a node it reaches to send a heartbeat to its new address at once. Anchor does that only with a key pinned, and never at a plain HTTP address in place of an HTTPS one.
- Anchor refuses a revision that would serve plain HTTP where the admin didn't set it up: one that turns `tls` off for an address other than loopback, or that moves a plain HTTP listener to another address. It also refuses port 0, and a `panel_url` that goes from HTTPS to plain HTTP.
- A new `listen_addr` or `tls` needs a restart. Anchor first checks that the address parses and, for `tls = "proxmox"`, that the certificate and key load. If the address doesn't, it refuses the revision. If the certificate doesn't load, or a file can't be written, it reports that and tries again every 15 minutes. Otherwise it copies `anchor.toml` to `anchor.toml.previous`, writes the new file and exits non-zero, and systemd (`Restart=on-failure`) or Docker (`restart: unless-stopped`) starts it again. It waits until no template or migration job is running and no export is waiting to be fetched, because those do not survive a restart. Open consoles disconnect and can be reopened.

A stop, whether by systemd or for a restart, cancels the jobs that are running. Anchor sends `vzdump` and `qmrestore` SIGTERM so they can unlock the guest and remove what they allocated, and waits up to 2 minutes for each before it kills it. The unit's `KillMode=mixed` makes systemd signal only Anchor, and `TimeoutStopSec=180` leaves time for this.

If Anchor is killed or the node loses power during an export, the guest is left with `lock: backup`, and QEMU may be up without running it. Anchor stops that QEMU and removes the lock when it starts again, unless something else has backed the guest up since.
- If the restarted Anchor cannot listen with the new settings and `anchor.toml.previous` exists, it moves that file back over `anchor.toml`, records the revision and the error in `anchor.rejected.json`, and exits non-zero. The next start uses the previous settings. A clean start deletes `anchor.toml.previous`.
- A refused revision is reported in each heartbeat until a later revision applies. Apart from the retries above, it is never applied again. Changing the settings in the panel produces a new revision, which is tried.

The systemd unit allows writes to `/etc/anchor` for this. With a unit override that makes `/etc/anchor` read-only, every change fails with the write error.

## Memory

The `vzdump` and `qmrestore` that Anchor runs belong to `anchor.service`, so a `MemoryMax` on the unit also limits migrations and template installs. A restore can need more than 3 GB. Set a limit well above that, or none. When memory runs out, the kernel kills the tool, its job fails with a message that says so, and Anchor keeps running (`OOMPolicy=continue`).

## Port forwards

The panel sends each node its list of port forwards, and the agent applies them as DNAT rules in the nftables table `ip convoy_port_forwards`. Anchor replaces only that table and never changes other tables, including the Proxmox firewall's. It adds no filter or source NAT rules, so forwarded traffic still has to be allowed and routed by the node's existing setup.

Some forwards are left out, and the rest of the list is applied:

- on Anchor's own port, or one of the ports Proxmox uses: 22, 111, 2115, 3128, 5900 to 5999, 8006 and 60000 to 60050;
- on a port a service on the node already listens on, for the same protocol and on an address other than loopback;
- on a port another NAT rule on the node takes, from nftables or iptables, such as a port Docker publishes;
- to a loopback, link-local or multicast address, or one of the node's own addresses;
- to an address outside the networks attached to the node: behind another router, on the internet, or on a VPN. A guest with a public address of its own needs a route on the node that leads to its bridge without a gateway. The network and broadcast address of an attached network are refused as well.

Services, other NAT rules and the attached networks are checked for new forwards only. One already in place to the same address stays, because at boot its guest's bridge may not be up yet.

Anchor logs each one with the reason, and names them in its reply to the panel. A port left out because something else has it is tried again the next time the panel sends the list.

A forward answers on every address of the node, unless the panel names the address it is for. If that address isn't on the node, as behind a 1:1 NAT, the forward answers on every address. If the node had the address before, it is only down, for example because a VPN isn't connected yet, and the forward waits for it. Anchor looks every minute, and keeps the addresses it has seen in `/etc/anchor/port-forwards.addresses.json`. After moving a node behind a 1:1 NAT, delete that file.

A forward on the node's tailnet address also works for a guest with the Proxmox firewall on. Tailscale marks what comes in from the tailnet and gives it the node's address. The firewall sends the packet through the NAT rules a second time, where the mark would have it dropped, so Anchor takes the mark off its forwards' own packets after the first. It leaves everything else alone: a guest with the firewall on still can't be reached by its own address through a Tailscale subnet route.

The rules live in the kernel and are lost on reboot. Anchor saves the last list to `/etc/anchor/port-forwards.json` and applies it again when it starts. If that fails, Anchor logs the error and starts anyway.

The rules need the `nft_chain_nat`, `nft_nat`, `nft_fib_ipv4` and `nft_ct` kernel modules. The systemd unit loads them with `modprobe` before Anchor starts. To turn port forwards off, set `port_forwards_enabled = false` under `[agent]` in `anchor.toml` and run `systemctl restart anchor`. Anchor removes its rules and keeps the list for when you turn them on again.

## Guest networks

A guest on an internal bridge uses the node as its router, so it can reach the services on all of the node's addresses, and the node's Tailscale network. The panel can block both, and two more, each with its own switch, for the bridges it names. Until it does, Anchor changes nothing.

Anchor keeps the rules in the nftables table `inet convoy_guest_networks`:

- **The node's ports.** Guests on the bridge can't connect to any TCP or UDP port of the node, on any of its addresses, including its Tailscale address. DHCP and ping still work. A DNS resolver that runs on the node for its guests is blocked too. The cluster's other nodes keep their access, and so does the address the panel's requests come from, for Anchor's port and 8006. So a panel in a VM on this node or behind a router on the bridge keeps working. The panel can name more such addresses.
- **Tailscale.** Guests can't open connections into the tailnet through a `tailscale*` interface, and ones they opened before the block end. Connections from the tailnet to a guest still work. This holds whatever NAT rules the node has, because the packets are dropped before NAT.
- **Other tunnels.** Guests can't open connections into a WireGuard tunnel or one that ZeroTier, OpenVPN, NetBird or Nebula made, if they only get there by accident. See [Guests in the node's tunnels](#guests-in-the-nodes-tunnels).
- **Other guests.** Port isolation in Proxmox stops what two guests send each other across the bridge. A guest can still send it to the node, which routes it back into the same bridge. Anchor drops that, for IPv4 and IPv6, and connections from before end. Port forwards still work from the same bridge. Traffic between two different bridges isn't covered. Anchor doesn't do this on a bridge with a default route of the node: connections from the internet to guests the node routes come in and go out on that bridge as well.
- **DNS.** Queries to 100.100.100.100, Tailscale's resolver, from guests kept off the tailnet go to the resolver the panel names.
- **Firewall bridges.** Connections on the Proxmox firewall's `fwbr*` bridges are tracked separately (`ct zone set 1`), which source NAT needs for a guest that has its firewall on.

Anchor doesn't block the node's ports:

- on the bridge that has the node's default route, because the panel and the admin come in there.
- before the panel has sent it a request, because it doesn't know which address to leave open.
- on a bridge with a network the cluster needs, if it doesn't know every other node's address there. Anchor finds the nodes in `/etc/pve`: the address Proxmox uses for each, every corosync link, and the peers of SDN zones and controllers. The migration and replication networks in `datacenter.cfg` and Ceph's networks in `ceph.conf` have no addresses of nodes, and neither does a storage in `storage.cfg` that this node serves. A corosync link on that network gives Anchor the addresses.
- while it can't read those files and hasn't since it started.

The heartbeat tells the panel what was left out and why. Anchor tries again every minute.

### Guests in the node's tunnels

A NAT rule that doesn't name the interface it is for, such as `iptables -t nat -A POSTROUTING -s 10.0.0.0/24 -j MASQUERADE`, gives guests the node's own address on every way out. They get into the tailnet and into every other tunnel of the node, and whatever the other side lets the node do. Add `-o vmbr0`, or whichever bridge has the node's internet connection. Anchor looks for such rules every 10 minutes, logs them and reports them to the panel. If it can't read the node's rules, it logs why and reports that it doesn't know.

The switch for other tunnels blocks only what such a rule opens. Anchor leaves a tunnel alone, and doesn't report it, when guests may be meant to use it:

- The tunnel has a default route, or a route in a table other than `main`.
- A firewall or NAT rule names the tunnel as the way out. To let guests into a tunnel that Anchor blocks, add one: `iptables -t nat -A POSTROUTING -s 10.0.0.0/24 -o wg0 -j MASQUERADE`.
- No NAT rule applies, so guests arrive with their own addresses. That works only if the other side has a route back to them.

IPsec, GRE and PPP tunnels are never blocked.

### How Anchor applies them

The panel sends these settings in its reply to a heartbeat, so it can undo them even when it can't connect to the node. Anchor saves them in `/etc/anchor/guest-networks.json`, applies them when it starts, and puts the table back within a minute if something flushes it. The blocks rely on the kernel's check of source addresses, which Proxmox turns on (`net.ipv4.conf.all.rp_filter = 2`). With it off, a guest that has its Proxmox firewall on can get around them by way of its `fwbr*` bridge. To remove the rules on the node itself, set `guest_networks_enabled = false` under `[agent]` in `anchor.toml` and run `systemctl restart anchor`.

## Consoles

A console's token is checked when the console opens. The panel tells the agent to close consoles when a user signs out or loses access to a server, and Anchor ends them at once, including ones opened through a relay. Every console ends after 12 hours, which is also the limit when the panel is too old to send this or can't reach the agent.

## Relay with Docker Compose

Relays do not access Proxmox and run as an unprivileged container user.

```bash
export ANCHOR_DOMAIN=anchor.example.com
docker compose -f compose.example.yaml run --rm anchor enroll \
  --panel-url https://panel.example.com \
  --token 'one-time-token' \
  --panel-key sha256:<64 hex digits>
docker compose -f compose.example.yaml up -d
```

Caddy owns public TLS. Anchor serves HTTP within the private Compose network; `tls = "proxmox"` is refused for a relay. When a session's agent serves its own certificate, the panel includes that cluster's CA in the session. The relay then accepts a certificate from that CA, or one a public CA issued for exactly the name it connects to. Cloudflare may proxy the public hostname as long as WebSockets are enabled; Anchor emits WebSocket ping/pong traffic and Caddy forwards upgrades automatically.

## Updates and Rollback

Agent: Anchor upgrades with the node's other packages, through `apt full-upgrade` or the node's Updates panel. To upgrade only Anchor:

```bash
apt update
apt install --only-upgrade anchor
```

The repository keeps every released version. To roll back, list them and install the one you want:

```bash
apt list -a anchor
apt install anchor=<version>
```

Relay: the image is tagged with each version, with `testing` for the newest release, and with `latest` for the newest stable release.

```bash
docker compose pull anchor
docker compose up -d anchor
```

Anchor never silently updates itself. Convoy reads `/api/v1/info` and reports compatibility before an update becomes mandatory.

## Removing Anchor

`apt remove anchor` stops the agent and leaves its configuration, its Proxmox API token, the port forwards and the guest network rules in place, so installing it again brings the node back as it was.

`apt purge anchor` also deletes `/etc/anchor`, the `convoy-anchor-` API token named in `anchor.toml`, the `ip convoy_port_forwards` and `inet convoy_guest_networks` tables, and the systemd drop-in enrollment wrote. If `pveum` can't remove the token, as in a cluster without quorum, the purge still finishes and prints the command to run later. Remove the node in Convoy as well.
