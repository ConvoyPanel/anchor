# Releasing

A release publishes two things: the container image at `ghcr.io/convoypanel/anchor`, which relays run, and the Debian package in the apt repository at `https://apt.convoypanel.com`, which Proxmox VE nodes install.

## Steps

1. Set `version` in `Cargo.toml` and run `cargo check` so `Cargo.lock` picks it up. Release builds use `--locked`, so a stale `Cargo.lock` fails them.
2. In `CHANGELOG.md`, rename `## Unreleased` to `## v` plus that version, and start a new empty `## Unreleased` above it. The release notes are taken from that section, and the release workflow stops if it is missing or empty.
3. Commit these, tag the commit `v` plus the version and push the tag, for example `git tag v0.1.0-alpha.2 && git push origin v0.1.0-alpha.2`. The release workflow refuses a tag that does not match `Cargo.toml`.
4. The tag starts two workflows:
   - **Docker** (`docker.yml`) pushes the image tagged with the version and `testing`, and also `latest` for a stable version. This happens straight away, not when the release is published.
   - **Release** (`release.yml`) runs the tests, builds the amd64 and arm64 packages on bookworm, and makes a draft GitHub release with the packages, `SHA256SUMS`, and the changelog section with the checksums as its notes.
5. Check the draft and publish it. Publishing runs **Apt repository** (`apt.yml`), which rebuilds and signs the repository and deploys it to GitHub Pages.

A version with a suffix (`-alpha.1`, `-rc.2`) is marked as a prerelease. Prereleases go into the `testing` suite only. Everything else goes into both `testing` and `stable`. The release's prerelease checkbox decides this, so changing it moves the release on the next rebuild.

## Fixing a release

The apt repository is rebuilt from scratch each time, from the published releases. Unpublishing a release, deleting it, or editing it rebuilds the repository without it or with the change. To rebuild by hand, run the Apt repository workflow from the Actions tab.

A published version should not be rebuilt with different contents. Nodes that already have it will not reinstall it. Release a new version instead.

## Repository setup

- **Signing key.** The repository is signed with the key `99041AF05D598C0EFD8C173470111B7657E22048`, held in the `APT_SIGNING_KEY` Actions secret, unprotected. The maintainers keep an offline copy and its revocation certificate. The key does not expire. If it is ever replaced, every node has to download the new public key from `https://apt.convoypanel.com/convoy.asc` before `apt update` works again.
- **Hosting.** GitHub Pages serves the site, deployed by `apt.yml` rather than from a branch. The `github-pages` environment allows deployments from `main` and from `v*` tags, because a release event runs on its tag.
- **Domain.** `apt.convoypanel.com` is a CNAME to `convoypanel.github.io` in Convoy's Cloudflare DNS, set to DNS only, and is the Pages custom domain in the repository settings. Nodes only know this address, so moving the repository elsewhere means moving the record, not changing nodes.
- **Building it locally.** `packaging/apt/build-repository.sh RELEASES SITE` builds the same site from a directory of releases, signing with the key in `GNUPGHOME`. The script describes the layout it expects.
