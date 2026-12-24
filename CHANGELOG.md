# Changelog

This file records the new features and fixes in each release of Anchor.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
follows [Semantic Versioning](https://semver.org) guidelines.

## Unreleased

Goes with the Convoy release after v6.0.0-alpha.8, and works with v6.0.0-alpha.8. Update an enrolled node with
`apt update && apt install --only-upgrade anchor`; it doesn't need a new enrollment. An agent with `tls = "off"` behind
a proxy on another machine needs `bind_address` first, see below.

### Security

- **A used token stays used after a restart.** Anchor remembered the tokens it had taken in memory only, so one from
  the last minutes before a restart worked a second time. It now keeps them in `/run/anchor` until they expire.
- **Port forwards only lead to guests.** Anchor refuses a forward to an address that isn't on a network attached to
  the node, such as another machine behind a router or on the tailnet, and to a network's own or broadcast address.
  Forwards that are already in place stay.
- **Downloads can't reach the node itself or fill its disk.** A migration's or template's download never connects to
  the node's own, loopback or link-local addresses, follows no redirect, has to be exactly the size the panel gave,
  and doesn't start without room for it.
- **A public certificate counts only for the node's name.** Relays and migrations took any certificate the cluster CA
  or a public CA signed. A public one now has to name the host in the address. The agent shows its uploaded or ACME
  certificate only to clients that ask for a name in it, and Proxmox's own to the rest, so an expired one doesn't cut
  the node off. One from a company's CA isn't shown any more. If a node has an agent URL override and the panel
  verified it by such a certificate, update the panel before Anchor.
- **Without HTTPS, the agent listens on 127.0.0.1.** With `tls = "off"` it did what `listen_addr` said, and could
  serve plain HTTP on every address. Before updating a node whose proxy runs on another machine, set `bind_address`
  under `[agent]` to the address the proxy connects to. Relays don't change.
- **`anchor enroll` keeps the token off the internet in clear.** With an `http://` address it switches to HTTPS if the
  panel redirects there, and otherwise sends the token only to a private address.

### Added

- **`anchor status`.** Shows the panel Anchor is enrolled at and when it last answered, the address Anchor listens on,
  whether Proxmox answers, the port forwards and the version. It exits non-zero and says what is wrong when something
  is. It also names a NAT rule without `-o` that keeps servers with the Proxmox firewall on from the internet.
- **A man page and tab completion.** `man anchor` describes each command, and bash, zsh and fish complete them.
- **Guests can be kept off the node and its tailnet.** The panel can send which bridges to block, separately for the
  node's own ports and for Tailscale. The Tailscale block also holds when a NAT rule on the node gives guests the
  node's own address there. Guests that use Tailscale's resolver are sent to another one, and source NAT
  works for guests with the Proxmox firewall on. The panel and the cluster's other nodes keep their access. A bridge
  with a migration, replication or Ceph network on which Anchor doesn't know every node's address isn't blocked.
  Nothing changes until a panel sends it, and `guest_networks_enabled = false` under `[agent]` turns it off on a node.
  The capability is `networking.guest_networks`.
- **NAT rules that let guests into the tailnet.** `iptables -t nat -A POSTROUTING -s 10.0.0.0/24 -j MASQUERADE` without
  `-o vmbr0` lets that bridge's guests reach the node's tailnet with the node's address. Anchor logs such a rule and
  reports it to the panel.
- **Separated servers can't reach each other through the node.** With port isolation on, a guest could still send
  another one's traffic to the node, which routed it back into the same bridge. The panel can have Anchor drop it,
  except on the bridge with the node's default route. Port forwards still work. The capability is
  `networking.guest_networks.isolate`.
- **The same for WireGuard, ZeroTier and OpenVPN tunnels.** A NAT rule without `-o` lets guests into those as well.
  Anchor reports it, and blocks it if the panel asks. It leaves a tunnel alone that has a default route, a routing
  table of its own or a firewall rule that names it. The capability is `networking.guest_networks.tunnels`.
- **A heartbeat on request.** The panel can ask a node or relay to report at once, also at the panel's new address,
  and gets the reason when that address can't be reached. The capability is `config.check_in`.
- **Free space for migrations.** Anchor tells the panel how much room the export and download folders have. The
  capability is `migration.space`.
- **More for the panel to show.** Enrollment sends the node's full name (`hostname -f`), and heartbeats the
  fingerprints of the certificates the agent serves.

### Changed

- **A failed `anchor enroll` leaves a working node as it was.** If the new Anchor doesn't start or the panel doesn't
  answer it, Anchor goes back to its previous enrollment, as long as the panel still accepts that. Convoy
  6.0.0-alpha.8 and earlier don't: they end it as soon as they accept the token. Ctrl-C removes the API token
  enrollment created, and a full or read-only disk is found before the enrollment token is used.
- **The log says which request failed and why.** It had only `response failed`. It also says when the panel first
  answers, with the node's name, and repeats an unchanged heartbeat failure once an hour instead of every minute.
- **Settings that failed for the moment are tried again.** A new panel address that didn't answer, or a certificate
  that didn't load, is tried every 15 minutes instead of only after a restart.
- **`anchor --help` says what Anchor and each option are for**, with an enrollment example. The package has the
  deployment guide instead of the developer notes.
- **`anchor health` reads `anchor.toml`.** It uses the agent's address and HTTPS. It asked `http://127.0.0.1:2115` and
  failed on every agent with HTTPS on. `--url` still works.

### Fixed

- **A full disk no longer empties `anchor.toml`.** Anchor writes the new file next to the old one and swaps them only
  when it is complete.
- **A crash during a migration leaves nothing behind.** When Anchor starts again it removes the half-restored guest
  and its disks, if they are provably from that restore. A guest whose export was cut off is stopped and unlocked. It
  stayed locked until somebody ran `qm unlock`, and couldn't be shut down, restarted or migrated.
- **Running out of memory fails only the migration.** The kernel stopping `qmrestore` or `vzdump` took Anchor down
  with it. The failure now says that memory ran out.
- **A failed export gives Proxmox's reason**, the last `ERROR:` line of `vzdump`, instead of only its exit code.
- **Port forwards leave ports other NAT rules use alone**, such as one Docker publishes. The panel gets the reason.
  The unit has `CAP_NET_RAW` now, without which Anchor couldn't read the rules of Proxmox's own `iptables`.
- **A port forward stays on its address.** If the address wasn't up yet when Anchor started, such as a VPN's after a
  reboot, the port was open on every address of the node from then on. The forward now waits for an address the node
  had before, and Anchor checks every minute.
- **Port forwards on the node's tailnet address work with the Proxmox firewall on.** Tailscale's own NAT dropped their
  packets on the way to a guest that has the firewall on.
- **`port_forwards_enabled = false` closes the forwards.** Their rules stayed until the next reboot. Anchor removes them
  when it restarts.
- **`anchor enroll` says what went wrong and what to do.** It names a missing `sudo`, an address without `https://`, an
  empty or used token, a site that isn't a Convoy panel, and a `--bind-address` the node doesn't have, all before
  it uses the token or changes anything. It accepts the address of any page of the panel.
- **`anchor enroll` waits for a migration to stop.** On a node that is already enrolled it gave up after 90 seconds,
  while Anchor may take 3 minutes to end the exports and restores it is running.

## v0.1.0-alpha.6

Goes with Convoy v6.0.0-alpha.8. Update an enrolled node with `apt update && apt install --only-upgrade anchor`; it
doesn't need a new enrollment. A port forward that took over SSH's, Proxmox's or Anchor's own port stops working once
Anchor restarts with the update.

### Added

- **Consoles close when the panel says so.** A console's token is checked only when the console opens, so one stayed
  open for up to 12 hours after its user signed out, was suspended or was removed from the server. The panel can now
  tell the agent to close the consoles of a user, of one sign-in or of a server, directly or through a relay, and
  Anchor also refuses tokens the panel gave out before that and nobody has used yet. This needs a panel that sends it;
  with an older one, consoles still end after 12 hours. The capability is `console.close`.
- **`anchor enroll --bind-address`.** Keeps the agent on one address of the node, such as its Tailscale address, from
  enrollment on. It is stored as `bind_address` under `[agent]`, which the panel never changes. Until now the panel's
  next settings put the listener back on every address, and only a firewall kept port 2115 off the internet.
- **Port forwards for one address.** A forward can name the node's public address it is for, and then doesn't answer
  on the node's other addresses, its Tailscale one for example. This needs a panel that sends the address. The
  capability is `networking.port_forwards.address`.

### Changed

- **Port forwards can't take the node's own ports or point back at it.** Anchor leaves out a forward on its own port,
  on SSH, on the ports Proxmox uses or on a port another service on the node listens on, and one to a loopback or
  link-local address or to one of the node's own addresses. The rest of the list is applied, and Anchor logs each one
  it left out and names it in its reply to the panel. A forward that was already in place stays when a service later
  starts on its port.
- **`apt purge anchor` removes what Anchor set up.** It deletes `/etc/anchor` with the installation secret, the
  `convoy-anchor-` Proxmox API token, the port forwards and enrollment's systemd drop-in. All of them used to stay,
  and installing Anchor again brought the node back without an enrollment. `apt remove` still keeps them.

### Fixed

- **Settings from the panel can't turn on plain HTTP or port 0.** Anchor refuses a revision that turns HTTPS off,
  except on loopback, that moves a plain HTTP listener to an address the admin didn't set, or that moves the panel's
  address from HTTPS to HTTP, and reports why to the panel.
- **Backslashes in a Proxmox path.** A path with a backslash could leave `/api2/json/` and reach the rest of Proxmox's
  web server. Anchor refuses it. It needed a token the panel signed for that path.
- **Heartbeats go on when `/etc/pve` hangs.** Each heartbeat reads the cluster CA from there, and one read that never
  returned stopped every later heartbeat and all settings from the panel. Anchor now gives up on it after 5 seconds.

## v0.1.0-alpha.5

Goes with Convoy v6.0.0-alpha.6. Nothing changes for a node that is already enrolled.

### Fixed

- **`anchor enroll` names what it can't read in the panel's reply.** It said only `invalid type: null, expected a
  string at line 1 column 123`. It now names the field, such as `config.installation_id`, and Anchor's version, and
  when the reply isn't JSON at all it names the address and says to check `--panel-url`.

## v0.1.0-alpha.4

Convoy v6.0.0-alpha.5 and later refuse to enroll a node running an older Anchor, and their enrollment commands carry
`--panel-key`, which older builds don't accept. Update Anchor on a node before running its enrollment command. An
enrolled node keeps working after the update, and pins the panel's key by itself when a system CA vouches for the
panel's certificate.

### Added

- **The panel's identity key.** `anchor enroll --panel-key sha256:<fingerprint>` pins the panel's Ed25519 key, from
  the fingerprint in the panel's enrollment command, and Anchor then refuses every reply the key didn't sign:
  enrollment, heartbeats, and the settings, certificate lists and key rotations they carry. A reply that is unsigned,
  signed with another key, dated more than 5 minutes from this host's clock or made for another request counts as no
  answer. Enrollment fetches the panel's identity first and stops before it creates anything if the key doesn't
  match. Without `--panel-key`, as for a panel from before panel keys, enrollment works as before.
- **Panels on an IP address.** Anchor accepts a panel certificate that no system CA vouches for when the panel's key
  lists it, and reports it as `pinned`. A panel installed on an IP address serves a self-signed certificate, and
  enrollment against it failed with `CaUsedAsEndEntity`, so such a panel could manage no node. When the panel's
  certificate changes to one Anchor doesn't have, Anchor fetches the panel's signed list again, at most every 5
  minutes, so a panel that moves from its IP address to a domain is followed without a new enrollment.
- **`anchor pin-panel-key`.** `anchor pin-panel-key sha256:<fingerprint>` pins the panel's key on an enrolled node,
  with no token and no new enrollment, and a running Anchor uses it from its next heartbeat. `anchor pin-panel-key
  first-use` pins the key the panel presents when none is pinned yet, for the bundled relay.
- **Panel key rotation.** A heartbeat reply can carry a new panel key, signed by the old key and the new one. Anchor
  checks both signatures, pins the new key and rewrites `anchor.toml`. A rotation that fails a check is ignored and
  logged.
- **`anchor enroll --insecure-skip-tls-verify`.** Enrolls without checking the panel's certificate and writes
  `tls_verify = false`. Anchor logs a warning at every start while it is set and reports it to the panel. Replies
  still have to be signed with the panel's key.
- **Directory storages anywhere.** `anchor enroll` writes a drop-in that makes each directory storage in
  `/etc/pve/storage.cfg` outside `/var/lib/vz` and `/mnt/pve` writable to Anchor. Exports from and restores onto such
  a storage failed as a read-only filesystem.
- **Resumed template downloads.** An install or migration whose download drops part way asks for the rest with
  `Range` on the next attempt instead of starting again from the first byte. Each attempt gives up after 2 minutes
  without data, instead of waiting forever on a stalled connection.
- **Port forwards come back by themselves.** Anchor checks every minute that its nftables table is still there and
  applies the saved forwards again if it is not, for instance after a firewall reload flushed the ruleset. Until now
  forwards were only restored at startup.

### Changed

- **The heartbeat no longer sends the installation secret.** Each heartbeat carries a token signed with the secret,
  good for 2 minutes and for that heartbeat's body only. A panel from before this change refuses the token, with a 401
  or a 500, and Anchor sends the secret to it as before, trying a token again every hour. An Anchor with a panel key
  pinned never sends the secret, whatever the panel answers.
- **A new panel address has to answer before Anchor moves to it.** A `panel_url` from the panel is tried for 3
  heartbeats. Anchor only writes it to `anchor.toml` once the new address has answered a heartbeat, signed with the
  pinned key if there is one, and otherwise keeps the old address and reports the revision as refused there. A
  mistyped address used to cut the node off from the panel.
- **Enrolled nodes pin the panel's key by themselves.** An Anchor with no panel key pins the one in a signed heartbeat
  reply, but only over a connection a system CA verified, never with `tls_verify = false` or over plain HTTP.
- **The heartbeat says how it reached the panel.** Each heartbeat reports the pinned key's id as `panel_key`, and
  `panel_tls`: `ca`, `pinned`, `off` or `plain`, with the SHA-256 of the panel's certificate. Heartbeats, the
  enrollment report and `/api/v1/info` list the `panel.identity` capability.
- **Stopping Anchor cancels jobs and gives the tools time to clean up.** On a stop or a restart Anchor takes no new
  jobs, sends `vzdump` and `qmrestore` SIGTERM so they unlock the guest and remove what they allocated, and waits up
  to 2 minutes for each before it kills it. Canceling a job from the panel does the same. Both used to send the
  tools SIGKILL. The unit now has `KillMode=mixed` and `TimeoutStopSec=180`, so systemd signals Anchor alone and
  waits for this, instead of signaling every process Anchor started.
- **Console sessions end after 12 hours.** The browser is told why and can reconnect. The panel checks the user's
  access when a session opens, so a user who lost access to a server could keep a console open indefinitely.
- **Tokens are used once.** Anchor refuses a token from the panel it has already accepted, on every route that changes
  something: Proxmox API calls, consoles, template installs and exports, cancels, discards, snippets and port
  forwards. Status checks and artifact downloads, which repeat with one token, are not affected.
- **Connection limits.** Anchor serves up to 4096 connections, 256 from any one address (one /64 for IPv6), and closes
  a connection that sends no request for 30 seconds. One client could hold every descriptor Anchor had. The unit
  raises `LimitNOFILE` to 65536.
- **Proxmox API tokens are named for their node.** Enrollment creates `root@pam!convoy-anchor-<node>-<8 hex digits>`.
  Afterwards it removes the token the previous `anchor.toml` named and this node's other tokens in that format. Until
  now it removed every `convoy-anchor-` token, and `/etc/pve/user.cfg` is shared by the whole cluster, so enrolling
  one node removed the tokens of the others, which then could not reach Proxmox.
- **Enrolling again keeps the `[agent]` settings.** Paths, limits and switches set by hand in `anchor.toml` survive a
  second `anchor enroll`. They used to be reset to the defaults.

### Fixed

- **Migrations to and from LVM.** The unit now has `CAP_SYS_ADMIN` and write access to `/etc/lvm` and `/run/lvm`.
  Without them `vzdump` couldn't activate an LVM or LVM-thin volume and `qmrestore` couldn't create one, so no guest
  with a disk on `local-lvm`, Proxmox's default storage, could be migrated. ZFS volumes need the same capability.
- **Startup cleans up only what Anchor created.** At startup Anchor removes leftover job directories and exports from
  `template_temp_dir` and `export_dir`. It used to delete everything in both, including files an admin kept there.
  Now only entries named with a job id go, and links are never followed.
- **A failed or canceled install leaves no guest behind.** `qmrestore` leaves a stub config when it fails or is
  canceled, which kept the VMID taken. Anchor now removes the guest its own restore created, as it does when making
  the guest a template fails.
- **Overwriting a template only replaces a template.** An install with overwrite on refuses a VMID that is not a
  template on this node, instead of destroying the guest.
- **An export refuses a running guest.** `vzdump --mode stop` would shut it down and start it again after the dump,
  so it ran here while the destination restored it.
- **Canceling a queued job.** A job canceled while it waited for its turn could start anyway once a slot opened.
- **A console that stops reading no longer hangs its session.** A guest that stopped reading its serial port blocked
  the session, so the browser's input, keepalives and close went unanswered.
- **Download errors no longer include the URL's token.** Errors from a failed download, in the log and in the job's
  status, show the URL without its query string or a user name and password. The panel shows that status as a
  migration's failure reason. Anchor's request log, written at debug level, records each request's path without its
  query string, so an artifact download's token doesn't reach the journal either.
- **Finished jobs are forgotten after 24 hours.** Anchor kept every job it had run in memory until it restarted.
- **`pve.proxy` is only reported with a usable token.** A Proxmox token that cannot be sent in a header no longer makes
  the panel think it can manage the node.

## v0.1.0-alpha.3

Convoy v6.0.0-alpha.4 and later refuse to enroll a node running an older Anchor, so update Anchor on a node before
running its enrollment command. An enrolled node keeps working after the update and doesn't need to be enrolled again.

### Added

- **Address check at enrollment.** `anchor enroll` answers the panel's check on port 2115 while the panel handles the
  enrollment, so the panel can tell which address reaches the node, and prints the result: the address the panel
  kept, or each address it tried and why it failed. A panel that requires the check turns away older builds.
- **Cluster CA in the heartbeat.** An agent sends the SHA-256 fingerprint of `/etc/pve/pve-root-ca.pem` with each
  heartbeat, and the file itself when the panel asks for it, so the panel can follow a cluster whose CA was replaced.
  Until now the panel only got the CA at enrollment.

### Changed

- **Enrollment starts Anchor.** `anchor enroll` enables `anchor.service` and starts it, or restarts it if it was
  running. Running the command again on an enrolled node used to leave the service on the old secret, so the panel
  refused its heartbeats until it was restarted. If the service doesn't start, enrollment says so and exits non-zero.
- **The package no longer enables Anchor before enrollment.** `systemctl start anchor` before `anchor enroll` fails
  with an assertion instead of doing nothing.

### Fixed

- **Starting on a node that has never run a backup.** The unit failed with `226/NAMESPACE` when `/var/log/vzdump` or
  `/run/qemu-server` was missing, which is the case on a node with no backups yet, and after each reboot until a guest
  runs. The package creates both at install and at each boot, and the unit starts without them.
- **Missing configuration.** `anchor serve` and `anchor validate` name the missing file and say to run the
  enrollment command, instead of printing only `No such file or directory (os error 2)`.

## v0.1.0-alpha.2

The panel now reaches Proxmox only through Anchor. After upgrading an agent from v0.1.0-alpha.1, run the enrollment
command from the node's Settings page in the panel again. The panel can't manage the node until you do.

### Added

- **Proxmox API calls through Anchor.** The agent carries the panel's Proxmox API calls to the node's own API on
  port 8006, so the panel needs only port 2115 on the node and never holds a Proxmox credential. Each call needs a
  token the panel signs for that one request, and only paths under `/api2/json/` are forwarded.
- **Port forwards.** Applies the node's port forwards from the panel as DNAT rules in the nftables table
  `ip convoy_port_forwards`, replacing the whole set each time, and applies the last set again when Anchor starts.
  The systemd unit loads the nftables NAT modules before Anchor starts. Set `agent.port_forwards_enabled = false` to
  turn this off.

### Changed

- **Enrollment keeps the Proxmox API token on the node.** The token enrollment creates is written to `anchor.toml`
  under `[agent.proxmox_token]` and is no longer sent to the panel. Enrollment now stops with the error if `pveum`
  can't create the token, instead of continuing without one.

### Fixed

- **Release checksums.** `SHA256SUMS` names the packages the way the release serves them, so
  `sha256sum -c SHA256SUMS` works on downloaded packages. It used to list prerelease packages with a `~` in the
  version, where the download has a `.`.
- **Error messages.** A command that fails prints its error and the causes as one line, such as
  `error: configuration error: panel rejected enrollment: ...`, instead of the debug form
  `Error: Configuration("panel rejected enrollment: ...")`.
- **Package description.** `apt show anchor` prints a short description of Anchor instead of the whole README.

## v0.1.0-alpha.1

The first release of Anchor, the node agent and console relay that replace Coterm in Convoy.

### Added

- **Agent for Proxmox VE nodes.** Installed from the apt repository at `apt.convoypanel.com` and enrolled with a
  one-time command from the panel.
  - Enrollment creates the Proxmox API token the panel uses and sends it to the panel with the cluster's CA
    certificate, so nothing has to be created in Proxmox or pasted into the panel.
  - Serves HTTPS on port 2115 with the certificate Proxmox already serves on port 8006, and picks up a renewed
    certificate without a restart.
  - Takes its panel address, listen address and TLS mode from the panel. A change that needs a restart waits for
    running jobs, and a change that fails to start is rolled back.
  - Reports its version and capabilities to the panel with each heartbeat.
- **Consoles.** Display (VNC) sessions through `qm vncproxy` and serial terminal sessions through the guest's serial
  socket, each authorized by the panel for one session.
- **Relay.** A shared public console endpoint that keeps node addresses private. It ships as the container image
  `ghcr.io/convoypanel/anchor`, which the panel's Docker install runs as its bundled relay.
- **Template installs.** Downloads a template the panel names and restores it on the node.
- **Migrations between clusters.** Exports a guest with `vzdump`, serves the archive to the destination node, and
  restores it there.
- **Provisioner snippets.** Writes and removes the cloud-init snippets for the panel's provisioner scripts, on any
  storage with the snippets content type.
- **Debian package** for amd64 and arm64, with a hardened systemd unit, for Proxmox VE 8 and 9.
