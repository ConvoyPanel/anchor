# Changelog

This file records the new features and fixes in each release of Anchor.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
follows [Semantic Versioning](https://semver.org) guidelines.

## Unreleased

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
