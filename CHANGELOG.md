# Changelog

This file records the new features and fixes in each release of Anchor.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
follows [Semantic Versioning](https://semver.org) guidelines.

## Unreleased

### Fixed

- **Release checksums.** `SHA256SUMS` names the packages the way the release serves them, so
  `sha256sum -c SHA256SUMS` works on downloaded packages. It used to list prerelease packages with a `~` in the
  version, where the download has a `.`.

## v0.1.0-alpha.1

The first release of Anchor, the node agent and console relay that replace Coterm in Convoy.

### Added

- **Agent for Proxmox VE nodes.** Installed from the apt repository at `apt.convoypanel.com` and enrolled with a
  one-time command from the panel.
  - Carries the panel's Proxmox API calls to the node's own API on port 8006, so the panel needs only port 2115
    on the node and never holds a Proxmox credential.
  - Enrollment creates the Proxmox API token for those calls and keeps it on the node, and sends the panel the
    cluster's CA certificate, so nothing has to be created in Proxmox or pasted into the panel.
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
- **Port forwards.** Applies the node's port forwards from the panel as DNAT rules in the nftables table
  `ip convoy_port_forwards`, replacing the whole set each time, and applies the last set again when Anchor starts.
  The systemd unit loads the nftables NAT modules before Anchor starts. Set `agent.port_forwards_enabled = false` to
  turn this off.
- **Debian package** for amd64 and arm64, with a hardened systemd unit, for Proxmox VE 8 and 9.
