use std::{collections::BTreeSet, path::Path, time::Duration};

use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    api::{
        AGENT_CAPABILITIES, CONFIG_REMOTE_CAPABILITY, ENROLL_REACHABILITY_CAPABILITY,
        PANEL_IDENTITY_CAPABILITY, PVE_PROXY_CAPABILITY, RELAY_CAPABILITIES, TEMPLATE_CAPABILITY,
    },
    config::Mode,
    protocol::{PROTOCOL_MAX, PROTOCOL_MIN},
};

/// The cluster CA PVE generates on install and shares across the cluster,
/// under the pmxcfs mount.
const PVE_ROOT_CA: &str = "pve-root-ca.pem";

/// PVE's CA is about 2 KiB. Anything far past that is not the file we mean,
/// and is not worth putting in an enrollment request.
const MAX_CA_BYTES: usize = 64 * 1024;

/// The most `hostname -f` may take. It waits for DNS when `/etc/hosts` doesn't
/// have the name.
const FQDN_TIMEOUT: Duration = Duration::from_secs(5);

const PEM_CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----";

/// What this machine says about itself when it asks to join a panel.
///
/// Every field is optional and every probe is best-effort. A host that cannot
/// answer one of these questions is still a host worth enrolling, and failing
/// the install over a fact nobody schedules against would trade a working node
/// for a tidier payload.
///
/// Nothing here is authority. The panel treats it as evidence for a human
/// making a decision, and takes the one reachability claim that matters -- the
/// address the request actually came from -- from the connection instead.
///
/// The PVE version is deliberately absent, because the panel can source it
/// better itself once credentials exist: it comes back from the Proxmox API,
/// over an authenticated channel, through code the panel already has and tests
/// (`ClusterIdentityService`). Parsing it out of `/etc/pve` here would be a
/// second implementation of an answer we can simply ask for.
///
/// The cluster CA certificate is the exception to that rule. The agent serves
/// the node's Proxmox certificate, which that CA signed, so the panel needs it
/// before it can verify TLS to the agent at all, and cannot ask the API for it.
#[derive(Debug, Default, Serialize)]
pub struct Report {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// What `hostname -f` says, when it has a domain. The panel takes the
    /// node's name from `hostname`, which is short on a Proxmox node, and can
    /// try to reach the node at this one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pve_node_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cluster_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<Cpu>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    pub version: &'static str,
    pub protocol: ProtocolRange,
    pub capabilities: Vec<&'static str>,
    /// The cluster's CA certificate, PEM, exactly as `/etc/pve` holds it. PVE
    /// signs each node's API certificate with this self-generated CA, which no
    /// system trust store knows, so the panel needs it to verify the node.
    /// Public, not a secret. Agent only: a relay is not on a Proxmox node.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxmox_ca: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Cpu {
    pub sockets: u32,
    pub cores: u32,
    pub threads: u32,
}

#[derive(Debug, Serialize)]
pub struct ProtocolRange {
    pub min: u16,
    pub max: u16,
}

impl Default for ProtocolRange {
    fn default() -> Self {
        Self {
            min: PROTOCOL_MIN,
            max: PROTOCOL_MAX,
        }
    }
}

impl Report {
    /// Gathers what this host will admit to, reading the filesystem directly.
    ///
    /// `/proc` and `/etc/pve` rather than `pvesh`: enrollment runs before there
    /// is any configuration, so there is no `qm_path` to trust yet, and a probe
    /// that cannot spawn anything cannot hang on a subprocess that never exits.
    pub async fn gather(mode: Mode) -> Self {
        let hostname = read_trimmed("/proc/sys/kernel/hostname").await;

        Self {
            pve_node_name: pve_node_name(Path::new("/etc/pve/local"))
                .await
                // PVE names a node after its short hostname, so this is the
                // same answer by a less direct route -- worth having, because
                // /etc/pve is a fuse mount that is not there before the cluster
                // service starts.
                .or_else(|| hostname.as_deref().and_then(short_hostname)),
            hostname,
            fqdn: fqdn().await,
            cluster_name: read_trimmed("/etc/pve/corosync.conf")
                .await
                .as_deref()
                .and_then(cluster_name),
            cpu: read_trimmed("/proc/cpuinfo").await.as_deref().and_then(cpu),
            memory_bytes: read_trimmed("/proc/meminfo")
                .await
                .as_deref()
                .and_then(memory_bytes),
            version: env!("CARGO_PKG_VERSION"),
            protocol: ProtocolRange::default(),
            capabilities: capabilities(mode),
            proxmox_ca: match mode {
                Mode::Agent => cluster_ca(Path::new("/etc/pve")).await,
                Mode::Relay => None,
            },
        }
    }
}

fn capabilities(mode: Mode) -> Vec<&'static str> {
    let mut capabilities = match mode {
        Mode::Relay => RELAY_CAPABILITIES.to_vec(),
        Mode::Agent => {
            // Templates default to enabled and there is no configuration yet to
            // say otherwise. The heartbeat reports the settled answer a minute
            // later; this is only ever the opening claim.
            let mut capabilities = AGENT_CAPABILITIES.to_vec();
            capabilities.push(TEMPLATE_CAPABILITY);
            // Enrollment fails without the token this needs, so an agent that
            // gets as far as reporting always has it.
            capabilities.push(PVE_PROXY_CAPABILITY);
            // `anchor enroll` answers on port 2115 while the panel checks
            // which address reaches this node.
            capabilities.push(ENROLL_REACHABILITY_CAPABILITY);
            capabilities
        }
    };
    // Unlike the rest, the panel acts on this one at enrollment: it says this
    // build takes its settings from the heartbeat and, as an agent, can serve
    // HTTPS itself, so the panel can hand it that configuration instead of
    // the loopback, plain-HTTP one an older build needs.
    capabilities.push(CONFIG_REMOTE_CAPABILITY);
    // The panel refuses an enrollment without this, before it spends the
    // token: an Anchor that ignores signatures would take any reply.
    capabilities.push(PANEL_IDENTITY_CAPABILITY);
    capabilities
}

/// Asked of `hostname`, because the answer takes a lookup: in `/etc/hosts`,
/// where the Proxmox installer puts it, or in DNS.
async fn fqdn() -> Option<String> {
    let output = tokio::time::timeout(
        FQDN_TIMEOUT,
        tokio::process::Command::new("hostname")
            .arg("-f")
            .kill_on_drop(true)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output(),
    )
    .await
    .ok()?
    .ok()?;

    output
        .status
        .success()
        .then(|| full_name(&String::from_utf8_lossy(&output.stdout)))?
}

/// `name` if other hosts could look it up.
fn full_name(name: &str) -> Option<String> {
    let name = name.trim().trim_end_matches('.');
    let usable = name.contains('.')
        && name.len() <= 253
        && !name.starts_with("localhost.")
        && name.parse::<std::net::IpAddr>().is_err()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'));

    usable.then(|| name.to_ascii_lowercase())
}

async fn read_trimmed(path: &str) -> Option<String> {
    tokio::fs::read_to_string(path)
        .await
        .ok()
        .map(|contents| contents.trim().to_owned())
}

/// The node name PVE uses, read from the `/etc/pve/local` symlink.
///
/// It points at `nodes/<name>`, and that name is what every `qm` path and
/// cluster message is keyed by -- so it is what the panel's `nodes.name` has to
/// match exactly.
/// This node's Proxmox name: where `/etc/pve/local` points, or the short host
/// name when it points nowhere.
pub async fn node_name(local: &Path) -> Option<String> {
    match pve_node_name(local).await {
        Some(name) => Some(name),
        None => read_trimmed("/proc/sys/kernel/hostname")
            .await
            .as_deref()
            .and_then(short_hostname),
    }
}

async fn pve_node_name(local: &Path) -> Option<String> {
    let target = tokio::fs::read_link(local).await.ok()?;

    target
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

fn short_hostname(hostname: &str) -> Option<String> {
    hostname
        .split('.')
        .next()
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

/// The cluster CA under `pve_dir`, the pmxcfs mount, exactly as enrollment
/// sends it.
pub async fn cluster_ca(pve_dir: &Path) -> Option<String> {
    proxmox_ca(&pve_dir.join(PVE_ROOT_CA)).await
}

/// The SHA-256 fingerprint of the first certificate in `pem`, written the way
/// Proxmox's API writes it (`AB:CD:...`), so the panel can compare the two.
pub fn fingerprint(pem: &str) -> Option<String> {
    let certificate = CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()?
        .ok()?;

    Some(
        Sha256::digest(certificate.as_ref())
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

/// The cluster CA, read straight from the file. Missing, unreadable, empty,
/// oversized or not a PEM certificate all mean the panel gets nothing, rather
/// than enrollment failing over it.
async fn proxmox_ca(path: &Path) -> Option<String> {
    // Checked before reading, so an unexpectedly large file is never read in.
    let size = tokio::fs::metadata(path).await.ok()?.len();
    if size > MAX_CA_BYTES as u64 {
        return None;
    }

    tokio::fs::read_to_string(path)
        .await
        .ok()
        .and_then(certificate)
}

/// Passes the file through untouched when it looks like a PEM certificate.
fn certificate(contents: String) -> Option<String> {
    (contents.len() <= MAX_CA_BYTES && contents.contains(PEM_CERTIFICATE)).then_some(contents)
}

/// Pulled from `corosync.conf` rather than guessed: a node with no such file is
/// standalone, which is a real answer and not a missing one.
fn cluster_name(corosync: &str) -> Option<String> {
    corosync.lines().find_map(|line| {
        line.trim()
            .strip_prefix("cluster_name:")
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty())
    })
}

/// Sockets, physical cores and threads from `/proc/cpuinfo`.
///
/// `physical id` is absent on single-socket machines and on most guests, where
/// one socket is the right answer rather than none. `cpu cores` is per socket,
/// so the total is the product -- reporting the per-socket figure as the whole
/// machine is how a 2×32 host gets scheduled as if it had 32 cores.
fn cpu(cpuinfo: &str) -> Option<Cpu> {
    let mut sockets = BTreeSet::new();
    let mut threads = 0u32;
    let mut cores_per_socket = None;

    for line in cpuinfo.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());

        match key {
            "processor" => threads += 1,
            "physical id" => {
                sockets.insert(value.to_owned());
            }
            "cpu cores" => cores_per_socket = value.parse::<u32>().ok().or(cores_per_socket),
            _ => {}
        }
    }

    if threads == 0 {
        return None;
    }

    let sockets = sockets.len().max(1) as u32;

    Some(Cpu {
        sockets,
        // Without `cpu cores` the kernel is not exposing SMT topology, and the
        // honest reading is one core per thread rather than a guessed ratio.
        cores: cores_per_socket.map_or(threads, |cores| cores * sockets),
        threads,
    })
}

/// `MemTotal` is in kibibytes; the panel stores bytes.
fn memory_bytes(meminfo: &str) -> Option<u64> {
    meminfo
        .lines()
        .find_map(|line| line.trim().strip_prefix("MemTotal:"))
        .and_then(|value| value.split_whitespace().next())
        .and_then(|kib| kib.parse::<u64>().ok())
        .map(|kib| kib * 1024)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The panel reads this at enrollment to choose between the HTTPS
    /// configuration and the old loopback one, so it cannot wait for the
    /// first heartbeat.
    #[test]
    fn reports_only_a_name_others_could_look_up() {
        assert_eq!(
            full_name("PVE1.example.com\n").as_deref(),
            Some("pve1.example.com")
        );
        assert_eq!(full_name("pve1.local.").as_deref(), Some("pve1.local"));
        for useless in [
            "pve1",
            "localhost",
            "localhost.localdomain",
            "10.0.0.2",
            "",
            "a b.c",
        ] {
            assert_eq!(full_name(useless), None, "{useless}");
        }
    }

    #[test]
    fn says_at_enrollment_that_settings_come_from_the_panel() {
        for mode in [Mode::Agent, Mode::Relay] {
            assert!(capabilities(mode).contains(&CONFIG_REMOTE_CAPABILITY));
        }
        // The rest of the opening claim is unchanged.
        assert!(capabilities(Mode::Agent).contains(&TEMPLATE_CAPABILITY));
        assert!(capabilities(Mode::Relay).contains(&"console.relay"));
    }

    /// The panel refuses an enrollment report without it.
    #[test]
    fn says_at_enrollment_that_it_checks_the_panels_signature() {
        for mode in [Mode::Agent, Mode::Relay] {
            assert!(capabilities(mode).contains(&"panel.identity"));
        }
    }

    const TWO_SOCKET: &str = "\
processor\t: 0
physical id\t: 0
cpu cores\t: 32
processor\t: 1
physical id\t: 1
cpu cores\t: 32
";

    #[test]
    fn multiplies_cores_by_sockets() {
        let cpu = cpu(TWO_SOCKET).unwrap();

        // The failure this guards: reporting 32 for a machine with 64 physical
        // cores, which under-schedules the host by half.
        assert_eq!(cpu.sockets, 2);
        assert_eq!(cpu.cores, 64);
        assert_eq!(cpu.threads, 2);
    }

    #[test]
    fn treats_a_guest_without_topology_as_one_socket() {
        let cpu = cpu("processor\t: 0\nprocessor\t: 1\n").unwrap();

        assert_eq!(cpu.sockets, 1);
        // No `cpu cores` line means no SMT information, so a thread is a core.
        assert_eq!(cpu.cores, 2);
        assert_eq!(cpu.threads, 2);
    }

    #[test]
    fn reports_nothing_rather_than_zero_for_unreadable_cpuinfo() {
        assert!(cpu("").is_none());
    }

    #[test]
    fn converts_memtotal_from_kibibytes() {
        let meminfo = "MemTotal:       16373888 kB\nMemFree:         123 kB\n";

        assert_eq!(memory_bytes(meminfo), Some(16_766_861_312));
        assert!(memory_bytes("MemFree: 1 kB").is_none());
    }

    #[test]
    fn finds_the_cluster_name_and_admits_when_there_is_none() {
        let corosync = "totem {\n  cluster_name: prod\n  version: 2\n}\n";

        assert_eq!(cluster_name(corosync).as_deref(), Some("prod"));
        assert!(cluster_name("totem {\n  version: 2\n}").is_none());
    }

    #[test]
    fn falls_back_from_fqdn_to_short_hostname() {
        assert_eq!(
            short_hostname("pve-07.example.com").as_deref(),
            Some("pve-07")
        );
        assert_eq!(short_hostname("pve-07").as_deref(), Some("pve-07"));
        assert!(short_hostname("").is_none());
    }

    /// The shape of `/etc/pve/pve-root-ca.pem` on PVE 9.2.25: one certificate,
    /// 64-column base64, a trailing newline. The body is not a real certificate.
    const CA: &str = "\
-----BEGIN CERTIFICATE-----
MIIFzTCCA7WgAwIBAgIUQ29udm95IEFuY2hvciB0ZXN0IGZpeHR1cmUwDQYJKoZI
hvcNAQELBQAwdjEkMCIGA1UEAwwbUHJveG1veCBWaXJ0dWFsIEVudmlyb25tZW50
-----END CERTIFICATE-----
";

    #[tokio::test]
    async fn sends_the_cluster_ca_exactly_as_the_file_holds_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pve-root-ca.pem");
        std::fs::write(&path, CA).unwrap();

        assert_eq!(proxmox_ca(&path).await.as_deref(), Some(CA));
    }

    #[tokio::test]
    async fn sends_no_cluster_ca_rather_than_a_wrong_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pve-root-ca.pem");

        assert!(proxmox_ca(&path).await.is_none(), "missing");

        std::fs::write(&path, "").unwrap();
        assert!(proxmox_ca(&path).await.is_none(), "empty");

        std::fs::write(&path, "-----BEGIN PRIVATE KEY-----\nAAAA\n").unwrap();
        assert!(proxmox_ca(&path).await.is_none(), "not a certificate");

        let oversized = format!("{CA}{}", "A".repeat(MAX_CA_BYTES));
        std::fs::write(&path, oversized).unwrap();
        assert!(proxmox_ca(&path).await.is_none(), "oversized");

        std::fs::write(&path, [0xff, 0xfe, 0xfd]).unwrap();
        assert!(proxmox_ca(&path).await.is_none(), "not text");
    }

    #[test]
    fn accepts_a_certificate_right_up_to_the_limit() {
        let padded = format!("{CA}{}", "A".repeat(MAX_CA_BYTES - CA.len()));

        assert!(certificate(padded).is_some());
    }

    /// A real certificate, and its fingerprint as `openssl x509 -fingerprint
    /// -sha256` prints it, which is how Proxmox's API reports it too.
    pub(crate) const REAL_CA: &str = "\
-----BEGIN CERTIFICATE-----
MIICCjCCAbGgAwIBAgIUQVjOX5j5nAj0ZiCKkBT7gPhNVxAwCgYIKoZIzj0EAwIw
WjEkMCIGA1UEAwwbUHJveG1veCBWaXJ0dWFsIEVudmlyb25tZW50MREwDwYDVQQL
DAh0ZXN0LW9sZDEfMB0GA1UECgwWUFZFIENsdXN0ZXIgTWFuYWdlciBDQTAgFw0y
NjEyMTcwMzQ5NTRaGA8yMTI2MTEyMzAzNDk1NFowWjEkMCIGA1UEAwwbUHJveG1v
eCBWaXJ0dWFsIEVudmlyb25tZW50MREwDwYDVQQLDAh0ZXN0LW9sZDEfMB0GA1UE
CgwWUFZFIENsdXN0ZXIgTWFuYWdlciBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEH
A0IABH2bV245KEyNUSUgK5vakB8d5iZVWvuHR8ayL7M0089Tm920EoTNg7QqMpWq
TWtsw3D7ZUcBIT8ahdxswFal9bqjUzBRMB0GA1UdDgQWBBTJVJYYnENd+1sgod11
mJ2SOHDbRjAfBgNVHSMEGDAWgBTJVJYYnENd+1sgod11mJ2SOHDbRjAPBgNVHRMB
Af8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIE58DQM4hfXtkhTFAn/BQEJy67/g
71nOQj93tKPi6outAiAeeodE44sN2gt84Sgj8GDXSAkc7rYRZ0710D9k7EQNfQ==
-----END CERTIFICATE-----
";
    pub(crate) const REAL_CA_FINGERPRINT: &str = "E4:6A:4C:AE:DF:B1:AE:CD:8E:4C:64:93:A5:90:E7:73:D9:DF:62:5A:A6:28:A6:97:88:37:0F:09:FD:26:63:A5";

    #[test]
    fn fingerprints_the_certificate_as_proxmox_does() {
        assert_eq!(fingerprint(REAL_CA).as_deref(), Some(REAL_CA_FINGERPRINT));
        // The certificate, not the file: line endings don't change it.
        assert_eq!(
            fingerprint(&REAL_CA.replace('\n', "\r\n")).as_deref(),
            Some(REAL_CA_FINGERPRINT)
        );
    }

    #[test]
    fn fingerprints_nothing_that_is_not_a_certificate() {
        assert!(fingerprint("").is_none());
        assert!(
            fingerprint("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n").is_none()
        );
    }

    #[tokio::test]
    async fn reads_the_cluster_ca_under_the_pve_mount() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("pve-root-ca.pem"), REAL_CA).unwrap();

        assert_eq!(cluster_ca(dir.path()).await.as_deref(), Some(REAL_CA));
    }

    #[tokio::test]
    async fn a_relay_reports_no_cluster_ca() {
        assert!(Report::gather(Mode::Relay).await.proxmox_ca.is_none());
    }

    #[tokio::test]
    async fn reads_the_node_name_from_the_pve_local_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let nodes = dir.path().join("nodes/pve-07");
        std::fs::create_dir_all(&nodes).unwrap();
        let local = dir.path().join("local");
        std::os::unix::fs::symlink(&nodes, &local).unwrap();

        assert_eq!(pve_node_name(&local).await.as_deref(), Some("pve-07"));
        assert!(pve_node_name(&dir.path().join("missing")).await.is_none());
    }
}
