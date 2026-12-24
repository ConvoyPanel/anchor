# Anchor Handoff

Last updated: 2026-07-17

## Objective

Replace Coterm with a headless Rust daemon and move noVNC/xterm.js into the Convoy panel. Anchor supports:

- `agent`: installed directly on a Proxmox VE node.
- `relay`: an optional central public endpoint that routes sessions to agents.
- Direct agent access through an admin-managed Caddy, Cloudflare, Tailscale, or other proxy.

Coterm data will not be migrated. Convoy will remove the temporary Proxmox console-user flow.

## Decisions

- The panel owns the browser UI. Anchor serves no frontend assets.
- The agent is a native Debian package and systemd service. The relay supports both Debian and Docker deployment.
- An agent enrolled by a current panel serves HTTPS on `0.0.0.0:2115` with the node's Proxmox certificate (`tls = "proxmox"`), and the panel, relays and migration destinations verify it against the cluster CA without checking the name. Without `tls`, Anchor binds to `127.0.0.1:2115` and serves plain HTTP for an external proxy, as before. A relay is always plain HTTP behind its proxy.
- `panel_url`, `listen_addr` and `tls` are set in the panel and delivered in the heartbeat reply (`{"config": {"revision", "panel_url", "listen_addr", "tls"}}`); the heartbeat reports `{"config": {"revision", "error"}}`. See `docs/DEPLOYMENT.md` for how a change is applied and rolled back. An `error` with `"retrying": true` is tried again every 15 minutes.
- `POST /api/v1/panel/check-in` (claims `check_in: {panel_url?}`, used once) has an agent or relay send its heartbeat now, to `panel_url` if given, and answers once the settings in the reply are applied: `200 {"config": {"revision", "error"}, "restarting"}`, or `502 {"error"}` with the reason the panel wasn't reached. Another address needs a pinned panel key and can't go from HTTPS to plain HTTP (`400`). The capability is `config.check_in`.
- `GET /api/v1/status` is for `anchor status` on the same host, not for the panel. The command signs its own token (claims `status: {}`) with the secret in `anchor.toml`. The reply has `version`, `listening`, `https`, `panel: {answered_seconds_ago, error, key_pinned, settings_error}`, `proxmox: {error}`, `port_forwards: {count, error}`, `guest_networks` and `cut_off: [{bridge, rule}]`, and its shape can change with any version.
- Enrolling again: the panel keeps the old secret until a heartbeat signed with the new one arrives. When the new Anchor doesn't start or gets no answer, `anchor enroll` stops it, sends one ordinary heartbeat with the old configuration and restores that if the panel took it. A `401` means the old secret is over, as it always is with a panel from before this, and the new configuration stays.
- `packaging/man` and `packaging/completions` are generated from `src/cli.rs` by the test `the_man_pages_and_completions_are_up_to_date`, which rewrites them and fails when they are out of date.
- Bind address and panel-advertised public URL are separate settings.
- Installation uses a one-time enrollment token, similar to a Tailscale auth key. The resulting installation secret is stored with mode `0600`.
- The panel's identity is an Ed25519 key (panel identity protocol v1). `anchor enroll --panel-key sha256:<hex of SHA-256 of the 32-byte key>` pins it, and `anchor.toml` keeps it as `panel_key` (base64). Every request to `/api/anchor/*` carries `Convoy-Nonce` (16 random bytes, hex) and, with a key pinned, `Convoy-Panel-Key` (the first 16 hex digits of the fingerprint). Every reply has to carry `Convoy-Signature: v1 key=<key id> ts=<unix> sig=<base64url>` over `convoy-anchor-response-v1\n<status>\n<nonce>\n<ts>\n<hex SHA-256 of the body>`, from the pinned key, within 300 seconds of this host's clock. A reply that fails any of that is treated as no answer and nothing in it is read. `GET /api/anchor/identity` returns the key, a pending rotation and `certificates`, the SHA-256 of each certificate the panel vouches for; enroll and heartbeat replies carry the same object as `panel_identity`. The panel's certificate passes as `ca` (system CAs, for the URL's host), else as `pinned` (its SHA-256 is in the signed `panel_certificates`, or is the legacy `panel_tls_sha256`), else is refused; `tls_verify = false` (`--insecure-skip-tls-verify`) accepts any and reports `off`, and an `http://` panel is `plain`. A refused certificate fetches the identity document again over a connection that accepts any certificate, at most every 5 minutes, and retries once. A rotation is `convoy-panel-key-rotation-v1\n<old key id>\n<new key base64>\n<issued_at>` signed by both keys. An Anchor with no key pins the one in a signed heartbeat reply over a `ca` or `pinned` connection only. `anchor pin-panel-key sha256:<hex>|first-use` pins a key on an enrolled host. The test vectors are in `tests/fixtures/identity-vectors.json`. The capability is `panel.identity`.
- The panel reaches the Proxmox API only through the agent. `ANY /api/v1/pve/{path}` forwards `{path}` to `agent.pve_api_url` (default `https://127.0.0.1:8006`) with the agent's own API token. Only paths under `/api2/json/` are forwarded, and a `.` or `..` segment or a backslash is refused. The bearer token is its own claim set, keyed `pve`, with `method`, `path` (path and query after `/api/v1/pve`, still percent-encoded) and `sha256` (of the body, empty or not). A token for one call cannot be replayed against another. Bodies are capped at 4 MiB. The upstream certificate is pinned to the first certificate in `pveproxy-ssl.pem` or `pve-ssl.pem` under `agent.pve_local_dir`, read for each handshake, with the handshake signature checked. The response carries Proxmox's status, content type and body, and its reason phrase both on the status line and in a `Proxmox-Reason` header, because a reverse proxy in front of the agent rewrites the status line. Anchor's own failures (`401`, `400`, `409` with no token, `413`, `502` when pveproxy does not answer) come without that header, as `{"error": "…"}`. The capability is `pve.proxy`, reported when `agent.proxmox_token` is set. Not yet exercised against a live node.
- Agent enrollment creates the agent's Proxmox API token, with `pveum user token add root@pam convoy-anchor-<node>-<8 hex> --privsep 0`, and writes it to `anchor.toml` as `[agent.proxmox_token]` (`id`, `secret`). The panel never receives it; the enrollment report says `pve.proxy` instead. Enrollment fails when `pveum` does, and removes the token on any failure before the configuration is written. A successful one then removes the token the previous configuration held and this node's other tokens in that format. `/etc/pve/user.cfg` is shared by the cluster, so another node's tokens are never removed, nor anything without the prefix, and the secret is never logged. A second enrollment keeps the existing `[agent]` section. The `pveum` JSON output was checked on PVE 9.2.25.
- Agent enrollment also sends the cluster CA certificate as `"proxmox_ca": "-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----\n"`, read from `/etc/pve/pve-root-ca.pem` exactly as the file holds it, so the panel can verify TLS to the agent, which serves the node's Proxmox certificate (PVE signs it with this self-generated CA). The agent serves an uploaded or ACME `pveproxy-ssl.pem` only to a client whose SNI is a name in it, and only when a public CA vouches for it. The heartbeat's `api_certificates` lists what it serves as `{"kind": "cluster"|"public", "sha256"}`. A relay (`console.relay.public_certificate`) and a migration destination (`migration.install.public_certificate`) that are given a cluster CA also accept a public certificate, with the name check. The field is left out for relays and when the file is missing, unreadable, empty, over 64 KiB, or has no `-----BEGIN CERTIFICATE-----`; none of that fails enrollment.
- Product versions and protocol versions are independent. Protocol v1 is explicitly negotiated in the session JWT and WebSocket subprotocol.
- Updates are initiated by the administrator. The panel reports installed version, compatibility, and update state.
- The same full-screen panel console route can be opened in the current tab or a new window.

## Verified Proxmox Behavior

Live node checked on 2026-07-17:

- Proxmox VE `9.2.2` creates an authenticated RFB socket at `/run/qemu-server/<vmid>.vnc`; a live VM returned `RFB 003.008` and then requested VNC challenge authentication.
- Proxmox's `qm vncproxy <vmid>` source shows that `LC_PVE_TICKET` is passed directly to QMP `set_password` and expired after 30 seconds. It does not validate that value as a PVE user ticket.
- `qm terminal <vmid>` is **not** usable from a daemon, and Anchor no longer calls it. It runs `socat UNIX-CONNECT:/var/run/qemu-server/<vmid>.<iface> STDIO,raw,echo=0` (`PVE::CLI::qm`); `raw,echo=0` are termios options, so socat calls `tcgetattr(0)` and dies with "Inappropriate ioctl for device" whenever stdin is a pipe rather than a TTY. `qm` invokes it through `system()` without checking the status, so `qm` prints its banner and still exits **0** — the failure is invisible to the caller. Verified on PVE 9.2.2.
- Anchor therefore attaches to the chardev socket itself, mirroring `qm terminal`'s selection rule (first of `serial0..3` whose value is exactly `socket`) and its path convention. **This is a deliberate coupling to two things PVE does not call public API: the `serial[n]` config keys and `/var/run/qemu-server/<vmid>.<iface>`.** In exchange the terminal path has no subprocess, no pseudo-terminal (which would exist only for socat to disable), no orphaned-socat hazard holding the port open after a session, and no `--escape` character able to kill a session when a user presses Ctrl+O. The paths are overridable as `agent.qemu_config_dir` and `agent.qemu_run_dir`.
- The equivalent shortcut is **not** available for VNC and must not be taken: `qm vncproxy` installs a one-time password through QMP that expires after 30 seconds, which is real console state Proxmox owns. It attaches to a serial device on the VM and fails outright when there is none, so the terminal console requires `serial0` (or another `serial[n]`) in the VM config; the display console needs nothing equivalent because every VM has a VGA device. No `--iface` is passed, so `qm` picks the first serial device the VM has. Convoy provisions `serial0: socket` on deploy and offers to add it to servers built before that; a guest also needs a login prompt bound to the port (`console=ttyS0`), which is a property of the image and not something either side can fix.
- Convoy can therefore mint a random per-session VNC password, sign it into the Anchor claim, and give it to noVNC without creating a disposable PVE user, requesting a `PVEAuthCookie`, or exposing Proxmox's `vncwebsocket` endpoint.
- A temporary VM (`100`, `anchor-e2e`) was created for live verification. The custom Convoy console completed VNC challenge authentication and rendered its framebuffer through Anchor at desktop and mobile viewports; the VM was destroyed after the checks passed.

Anchor invokes Proxmox's supported `qm vncproxy` command. Proxmox installs the one-time VNC password through QMP and expires it after 30 seconds, preserving Proxmox ownership of VM lifecycle and console state.

## Protocol v1

Endpoints:

- `GET /health`
- `GET /api/v1/info`
- `GET /api/v1/console` (WebSocket)
- `POST /api/v1/console/close`, agents only, capability `console.close`

WebSocket clients offer both `anchor.v1` and `anchor.session.<jwt>` subprotocols. Tokens are not placed in URLs or cookies. An agent token contains a QEMU VM ID, console type, and a random eight-character password for VNC sessions. A relay token contains an opaque nested agent token and the agent's WebSocket URL.

Current authentication is per-installation HS256. The panel mints short-lived outer and nested tokens without sharing an agent secret with a relay.
Protocol claims accept both JWT-standard audience encodings (a string or string array) and fractional NumericDate values emitted by Laravel/Lcobucci.

When the console process exits non-zero before the client disconnects, the agent closes the socket with `1011` and puts the process's own stderr in the close reason, flattened to one line and cut to the 123 bytes a control frame allows. This is additive: a client that ignores the reason sees the same close it always did. It exists because the failure that matters most in practice — `qm terminal` against a VM with no serial device — used to reach only the agent log, leaving the browser with a socket that opened and shut without a frame, indistinguishable from a network fault.

`POST /api/v1/console/close` ends open consoles. It has no body. The bearer token is its own claim set, keyed `console_close`: `{"subject": "<user uuid>", "session": "<opaque>", "vm_id": 104, "before": 1766400000.123}`. The first three choose consoles by their token's `sub`, `session` and `console.vm_id`, all the ones given have to match, and at least one is needed. `session` in a console token is optional and opaque: the panel puts a value there for the sign-in that opened the console. `before` limits the close to tokens with an `iat` up to then and defaults to the close token's own `iat`, so a close the panel retries spares what was opened since. An unknown field is refused. For 10 minutes Anchor also refuses unused console tokens the close covers. It answers `{ "closed": <number> }`, and each browser gets close code 1008 with the reason. Status codes: `401` for the token, `400` when it names nothing or on a relay. A relay needs no call of its own, because its session ends when the agent closes its side.

## Provisioner Snippets

Proxmox reads custom cloud-init (`cicustom`) only from a file on a storage with the `snippets` content type, and its API cannot upload one, so the panel hands Anchor the file for a server's provisioner scripts and Anchor writes it. The panel's wire contract is `docs/provisioner-anchor-contract.md` in the panel repository.

Endpoints:

- `PUT /api/v1/snippets/{name}` — the body is the snippet as raw bytes, at most 1 MiB. Answers `{ "volume", "sha256", "size" }`.
- `DELETE /api/v1/snippets/{name}` — answers `{ "deleted": bool }`; a file that is already gone is `false`, not an error.

The bearer token is its own claim set, keyed `snippet`, with `action` `write` (`storage`, `name`, `sha256`) or `delete` (`storage`, `name`). The path's `{name}` has to be the claim's, and a delete token cannot write. Names must match `^convoy-[a-z0-9][a-z0-9-]{0,95}\.yaml$`, so an admin's own snippets are out of reach. The body is read only after the token checks out, and must hash to the claim's `sha256`.

The storage must be active on this node in `pvesm status --content snippets`, and the file goes where `pvesm path <storage>:snippets/<name>` resolves it. Anchor refuses a resolved path that is not absolute, contains `..`, does not end in exactly `name`, or is not directly inside a directory called `snippets`. It creates that directory if it is missing, but never the storage root above it, so a storage whose root has gone is refused rather than recreated on the node's own disk. The write is a `0600` temporary in the same directory, fsynced and renamed over the target. Contents are never logged.

Status codes: `401` for the token, `400` for a bad name or a body that does not match its digest, `409` when `agent.snippets_enabled` is off or the storage cannot hold snippets, `413` over 1 MiB, `500` when `pvesm` itself cannot be run. The capability is `provisioning.snippets`, reported in `/api/v1/info` and the heartbeat.

The hardened unit can write `/var/lib/vz` and `/mnt/pve`. A directory storage mounted anywhere else needs a drop-in adding its path to `ReadWritePaths`. A storage with `content-dirs` pointing snippets at a directory not called `snippets` is refused. Not yet exercised against a live node.

## Port Forwards

The panel forwards ports on a node's own addresses to guests on its NAT network. Anchor applies them as DNAT rules.

Endpoint:

- `PUT /api/v1/port-forwards` — the body is the node's complete list, `{"forwards": [{"protocol": "tcp", "port": 20022, "destination": "10.98.0.5", "destination_port": 22}, ...]}`. Answers `{ "applied": <number of entries> }`, with `"refused": [{"protocol", "port", "reason"}]` as well when Anchor left entries out.

The bearer token is its own claim set, keyed `port_forwards`, with `{"sha256": "<lowercase hex SHA-256 of the exact body>"}`. The body is read only after the token checks out, and must hash to the claim's `sha256`.

`protocol` is `tcp` or `udp`, `port` and `destination_port` are 1 to 65535, and `destination` is an IPv4 address. An entry may carry `address`, the IPv4 address of the node it is for; send it only to an agent that reports `networking.port_forwards.address`, because an older one refuses the list over the unknown field. A `(protocol, port)` pair may appear once, the list holds at most 8192 entries, and unknown fields are refused. Each request replaces the whole set, so sending the same list again changes nothing and an empty list removes every forward.

Anchor pipes a script to `nft -f -` (`agent.nft_path`) that replaces the table `ip convoy_port_forwards` in one transaction and names no other table:

```
add table ip convoy_port_forwards
delete table ip convoy_port_forwards
table ip convoy_port_forwards {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        fib daddr type local tcp dport 20022 dnat to 10.98.0.5:22
    }
    chain postrouting {
        type filter hook postrouting priority srcnat + 10; policy accept;
        meta mark & 0xff0000 == 0x40000 ct status dnat jump tailnet
    }
    chain tailnet {
        ip daddr 10.98.0.5 tcp dport 22 ct original proto-dst 20022 meta mark set meta mark & 0xff00ffff
    }
}
```

The last two chains take Tailscale's mark off the forward's own packets once Tailscale has masqueraded them. With `bridge-nf-call-iptables` on, the packet passes the NAT rules again on the guest's `fwbr*` bridge, and with the mark it was masqueraded and lost there. The four matches are one per rule because the nftables of Proxmox VE 8 can't have `ct original proto-dst` in a set with the others.

An entry with an `address` that is on the node matches `ip daddr <address>` instead of `fib daddr type local`.

A valid list can still have entries this node refuses: on a reserved port, on a port a service listens on, or to an address that is the node's own or no guest's. `docs/DEPLOYMENT.md` lists them. They are left out one by one, not by refusing the list, so one customer's forward can't hold up another's. Listening sockets come from `/proc/net/{tcp,udp}{,6}` and the node's addresses from `/proc/net/fib_trie`, read each time a list is applied.

Rules are sorted by protocol, then port. An empty list produces only the first two lines. After `nft` succeeds, the body, or the accepted entries when some were refused, is written to `agent.port_forwards_state_path` (default `/etc/anchor/port-forwards.json`, mode `0600`, through a temporary file and a rename). `anchor serve` applies that file again at startup in the background; a failure is logged and the agent starts anyway. Every minute the script is worked out again and applied if it differs or the table is gone. A forward's `address` that isn't on the node is widened to all of its addresses (1:1 NAT), unless the node had it before: those are in `port-forwards.addresses.json` beside the state file. Anchor drops nothing here and adds no source NAT.

Status codes: `401` for the token, `400` for a body that does not match its digest or is not a valid list, `409` when `agent.port_forwards_enabled` is off, `413` over 4 MiB, `500` when `nft` cannot be run, times out after 30 seconds or refuses the script (its stderr is in Anchor's log). The capability is `networking.port_forwards`, reported in `/api/v1/info` and the heartbeat.

A forward is refused, by name in the reply, when its destination is not on a network attached to the node: the most specific route in `/proc/net/route` has to have no gateway, not be the default route, and lead to an Ethernet interface. So is one on a port that a NAT rule outside Anchor's tables takes (`nft -j list ruleset`, `iptables-nft-save` and `iptables-legacy-save`). Both apply to new forwards only.

## Guest networks

The heartbeat reply may carry `guest_networks` (capability `networking.guest_networks`): `{"revision", "resolver"?, "zone_firewall_bridges"?, "networks": [{"bridge", "block_node"?, "block_tailscale"?, "block_tunnels"?, "isolate_guests"?, "allow"?: [ip]}]}`. `isolate_guests` needs the capability `networking.guest_networks.isolate` and `block_tunnels` needs `networking.guest_networks.tunnels`. It is the whole setting every time; absent leaves things as they are, and no networks with no flags removes the table. The next heartbeat reports `{"guest_networks": {"revision", "refused": [{"bridge", "reason"}], "allowed": [{"bridge", "address"}], "error"}}`. Every heartbeat also has `tailnet_exposed: [{"bridge", "rule"}]`, the bridges a NAT rule without an outgoing interface lets into the tailnet as the node; empty when there are none or the node has no `tailscale*` interface, absent before the first look and when none was found but not every NAT rule could be read. Proxmox's `iptables` is iptables-legacy, and `iptables-legacy-save` needs `CAP_NET_RAW`. `tunnels_exposed: [{"bridge", "interface", "rule"}]` is the same for WireGuard and tun/tap interfaces, without those guests may be meant to use, and is what `block_tunnels` blocks. With `bridge-nf-call-iptables` on, as the Proxmox firewall sets it, frames that only cross a bridge pass the forward hook with that bridge as both interfaces, so `isolate_guests` also compares the destination with the node's hardware address on the bridge. It is refused on a bridge with a default route, where a connection from the internet to a guest the node routes looks the same. `src/guest_networks.rs` renders the table `inet convoy_guest_networks` and works it out again every minute. It is in the reply rather than a request so that a panel that locked itself out can undo it. The address of every request with a panel-signed token (Proxmox proxy, port forwards, check-in) is remembered in `guest-networks.json` and kept open on every blocked bridge. `src/guest_networks/cluster.rs` finds the other nodes, and refuses `block_node` on a bridge where the cluster uses a network without a known address for each of them. Not yet exercised against a live node.

The rules need the `nft_chain_nat`, `nft_nat`, `nft_fib_ipv4` and `nft_ct` modules. The unit loads them in an `ExecStartPre` that runs outside the sandbox, because `ProtectKernelModules=yes` stops Anchor from loading them. Not yet exercised against a live node.

## Current Implementation

- Enrollment also sends `fqdn`, from `hostname -f`, when it has a domain. `hostname` stays the kernel's, because the panel names the node after it.
- Rust CLI with `serve`, `enroll`, `pin-panel-key`, `validate` and `health` commands.
- TOML configuration for agent and relay modes.
- Version, protocol range, mode, and capability discovery.
- Local `qm vncproxy` and `qm terminal` process bridges.
- Relay WebSocket bridge using a nested agent session token.
- Atomic enrollment config writes with owner-only permissions.
- Initial configuration, protocol, health, and discovery tests.
- Native `anchor health` command for container and service checks.
- Migrations: `GET /api/v1/templates/space` (claims `template: {"action": "space"}`, capability `migration.space`) returns `{"exports", "downloads"}`, each `{"path", "free", "total"}` in bytes, `exports` null when exports are off. A restore leaves `<job>.restore.json` in `agent.template_temp_dir` until it ends; at start Anchor removes the guest of one that was interrupted, if its configuration still has `lock: create`, and the volumes that weren't there before. An export leaves `<job>.export.json` there until `vzdump` ends. If it was killed, Anchor stops the QEMU it had started, only while that is in `prelaunch`, and removes `lock: backup`: before the next export of the guest, when the job fails, and at start. The lock is the export's if `/var/log/vzdump/qemu-<vmid>.log` names an archive in the export's own folder, or if it names none and nobody holds `/run/vzdump.lock` (`src/templates/cut_off.rs`). Downloads come from public or private addresses but never from the node itself, follow no redirect, and must have exactly the size the panel announced.
- Outbound authenticated heartbeat every 60 seconds, including version, mode, protocol range, and capabilities. The bearer is an HS256 token signed with the installation secret: `sub` is the installation id, `aud` is `anchor.heartbeat`, it expires after 2 minutes, and `sha256` is the hex SHA-256 of the request body. On a 401 or a 500 to a token before any heartbeat has been accepted with one (a panel from before tokens answers 500 on PostgreSQL), Anchor sends `<installation id>.<secret>` instead, as older panels expect, and tries a token again an hour later. With a panel key pinned it never sends the secret. The heartbeat also reports `panel_key` (the pinned key id, or null) and `panel_tls` (`{"mode": "ca"|"pinned"|"off"|"plain", "certificate_sha256": <hex>|null}`, for the last connection that answered). Before the first heartbeat to an HTTPS address, Anchor fetches `/api/anchor/identity` over the verified connection, so the first report already says how it was verified.
- Tokens from the panel are taken once on every route that changes something (Proxmox calls, consoles, install, export, cancel, discard, snippets, port forwards); a second use is a 401. Anchor remembers a token id until 60 seconds after it expires, in memory only. Status polls and artifact downloads are not checked. A console session closes after 12 hours. An agent also sends `proxmox_ca_fingerprint`, the SHA-256 of `/etc/pve/pve-root-ca.pem`'s certificate as Proxmox prints it, and `proxmox_ca`, the file itself, on the heartbeat after a reply with `"send_proxmox_ca": true`.
- Domain-oriented Rust layout: `api`, `console`, `panel`, and `protocol` modules; agent and relay bridges are isolated; `main.rs` only initializes tracing and dispatches the CLI.
- Hardened systemd unit and cargo-deb package metadata for Proxmox agents.
- Non-root multi-stage Docker image and Compose+Caddy relay example.
- Deployment, update, rollback, and TLS documentation.
- Panel control plane committed as `panel:e9f509bb`:
  - `anchors` schema for agents, relays, enrollment, heartbeat, and node assignment.
  - One-time enrollment and encrypted per-installation secrets.
  - Direct and nested relay session JWT issuance.
  - Coterm callbacks/models/routes removed without data migration.
  - Disposable Proxmox console-user creation removed.
  - Focused Anchor tests plus the complete 354-test panel suite pass.
- Panel frontend committed and live-tested:
  - Anchor administration, enrollment command, and node assignment UI.
  - Custom full-screen noVNC/xterm.js route with reconnect, fullscreen, Ctrl+Alt+Delete, and new-window support.
  - noVNC is used only as the RFB client/rendering engine; none of its bundled UI is used.
  - Convoy generates an eight-character per-session VNC password, signs it into the agent claim, and supplies it directly to the RFB client.
  - `panel:9b1f4b1a` adds the administration UI; `panel:21437581` adds the custom console and per-session VNC authentication.

## Verification Completed

- `cargo fmt --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test` (5 tests)
- `cargo build --release`
- Live direct-agent noVNC session against Proxmox VE `9.2.2`; canvas `640x480`, nonblank pixel sampling, desktop `1440x900`, and mobile `390x844` screenshots.
- Anchor administration mobile check at `390x844` with no horizontal overflow.
- Multi-stage `anchor:test` Docker image build
- Non-root container startup and in-container `anchor health` request
- Docker Compose configuration validation
- `cargo deb` produced and inspected `anchor_0.1.0~alpha.1-1_arm64.deb`

## Remaining Work

1. Verify terminal and relay streams.
2. Test the systemd restrictions on a live Proxmox node and adjust only where `qm` requires it.
3. Threat-model relay target routing, token replay, process privileges, and enrollment rotation before a production release.

## Repositories and Worktrees

- `anchor`: new implementation. Commit work here incrementally.
- `panel`: integration target. Branch `next` was clean and seven commits ahead of `origin/next` at start.
- `coterm`: reference only. It had pre-existing uncommitted Rust changes and must not be modified or reset.
