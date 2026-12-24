//! TLS between Anchor installations: the agent serving the certificate Proxmox
//! already has, and the relay and the migration download verifying it. Also
//! how Anchor verifies the panel.
//!
//! Proxmox signs each node's certificate with a CA it generates per cluster,
//! which no system trust store knows. The panel holds that CA, so it hands it
//! to whichever Anchor has to connect to an agent, and that Anchor trusts it
//! and nothing else for the connection.

mod server;

use std::{
    collections::{HashMap, HashSet},
    fmt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};

use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};

use serde::Serialize;
pub use server::{Certificates, Presented, TlsListener, load_proxmox_certificate, log_unused};
use sha2::{Digest, Sha256};
use url::Url;

use crate::{
    config::Config,
    error::{Error, Result},
};

/// The one crypto provider Anchor uses.
///
/// Every config Anchor builds names it explicitly rather than asking rustls for
/// the process default, which rustls 0.23 refuses to choose when more than one
/// provider is compiled in. `ring` because reqwest and tokio-tungstenite
/// already build on it; see the comment on `rustls` in Cargo.toml.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Make [`provider`] the process default as well, for the configs reqwest and
/// tokio-tungstenite build for themselves. Called once at startup.
pub fn install_default_provider() {
    // Only fails when a default is already installed, which is the outcome
    // this wants either way.
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// A client config for another node's agent. It accepts
///
/// 1. a certificate that chains to `ca`, the node's cluster CA, whatever name
///    it was issued for. Agents are reached by tailnet addresses and names
///    that are not in the certificate Proxmox generated, and an admin should
///    not have to reissue it to use Anchor. The name check protects nothing
///    here: the cluster CA only signs that cluster's own nodes, so a chain
///    that leads to it already says the peer is one of them.
/// 2. a certificate a public CA issued for exactly the name connected to, as
///    from an agent that serves the node's ACME certificate. Here the name is
///    all that says which machine it is, so an IP address or any other name
///    is refused.
pub fn cluster_client_config(ca: &str) -> Result<ClientConfig> {
    cluster_client_config_with(ca, native_roots())
}

/// As [`cluster_client_config`], with `public` for the public CAs.
pub(crate) fn cluster_client_config_with(ca: &str, public: RootCertStore) -> Result<ClientConfig> {
    let verifier = cluster_verifier(ca, public)?;

    Ok(ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| Error::Tls(error.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

fn cluster_verifier(ca: &str, public: RootCertStore) -> Result<Arc<ClusterVerifier>> {
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(ca.as_bytes()) {
        let certificate = certificate
            .map_err(|error| Error::Tls(format!("could not read the cluster CA: {error}")))?;
        roots
            .add(certificate)
            .map_err(|error| Error::Tls(format!("could not use the cluster CA: {error}")))?;
    }
    if roots.is_empty() {
        return Err(Error::Tls("the cluster CA contains no certificates".into()));
    }

    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
        .build()
        .map_err(|error| Error::Tls(format!("could not use the cluster CA: {error}")))?;

    Ok(Arc::new(ClusterVerifier {
        inner,
        public: webpki_verifier(public)?,
    }))
}

/// The standard verifier for `roots`, or `None` when there are none.
fn webpki_verifier(roots: RootCertStore) -> Result<Option<Arc<WebPkiServerVerifier>>> {
    if roots.is_empty() {
        return Ok(None);
    }

    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
        .build()
        .map(Some)
        .map_err(|error| Error::Tls(error.to_string()))
}

/// The two rules of [`cluster_client_config`].
#[derive(Debug)]
struct ClusterVerifier {
    inner: Arc<WebPkiServerVerifier>,
    public: Option<Arc<WebPkiServerVerifier>>,
}

impl ServerCertVerifier for ClusterVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let error = match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Err(error) if is_name_error(&error) => return Ok(ServerCertVerified::assertion()),
            Err(error) => error,
            verified => return verified,
        };

        let Some(public) = &self.public else {
            return Err(error);
        };
        match public.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        {
            // Not from a public CA at all, so what the cluster CA made of it
            // says more.
            Err(rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer)) => Err(error),
            outcome => outcome,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Whether the chain was good and only the name wasn't. rustls verifies the
/// chain to a trust anchor before it compares names, and returns as soon as
/// either fails.
fn is_name_error(error: &rustls::Error) -> bool {
    matches!(
        error,
        rustls::Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
        )
    )
}

/// Whether `chain`, a certificate and its intermediates, leads to one of
/// `roots` and is valid now, for whatever name.
fn verify_chain(
    chain: &[CertificateDer<'_>],
    roots: RootCertStore,
) -> std::result::Result<(), rustls::Error> {
    let unknown = || rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer);
    let (leaf, intermediates) = chain.split_first().ok_or_else(unknown)?;
    let verifier = webpki_verifier(roots)
        .map_err(|error| rustls::Error::General(error.to_string()))?
        .ok_or_else(unknown)?;
    let name = ServerName::try_from("name.invalid").expect("a valid DNS name");

    match verifier.verify_server_cert(leaf, intermediates, &name, &[], UnixTime::now()) {
        Err(error) if !is_name_error(&error) => Err(error),
        _ => Ok(()),
    }
}

/// A client config for this node's own pveproxy, which trusts exactly the
/// certificate pveproxy serves and nothing else.
///
/// The agent connects to `127.0.0.1:8006` with a root API token, so what
/// answers there has to be pveproxy and not whatever bound the port while
/// pveproxy was down. Pinning the certificate settles that: only a process
/// that can read the node's private key can complete the handshake.
///
/// Both of pveproxy's certificates are accepted, `pveproxy-ssl.pem` (uploaded
/// or ACME) and `pve-ssl.pem` (the one the cluster CA signed), so a renewal or
/// an upload is trusted from the moment it is written. The files are read for
/// each handshake rather than once, for the same reason. A pinned certificate
/// is trusted whatever names and dates it carries: it is the one this node is
/// configured to serve, which is all the check needs to establish.
pub fn local_proxmox_client_config(pve_local_dir: &Path) -> Result<ClientConfig> {
    let verifier = Arc::new(LocalProxmoxVerifier {
        dir: pve_local_dir.to_path_buf(),
        provider: provider(),
    });

    Ok(ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| Error::Tls(error.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

#[derive(Debug)]
struct LocalProxmoxVerifier {
    dir: PathBuf,
    provider: Arc<CryptoProvider>,
}

impl LocalProxmoxVerifier {
    /// The first certificate in each file, which is the node's own: an ACME
    /// file goes on with its chain.
    fn pinned(&self) -> Vec<CertificateDer<'static>> {
        ["pveproxy-ssl.pem", "pve-ssl.pem"]
            .into_iter()
            .filter_map(|name| std::fs::read(self.dir.join(name)).ok())
            .filter_map(|pem| CertificateDer::pem_slice_iter(&pem).next()?.ok())
            .collect()
    }
}

impl ServerCertVerifier for LocalProxmoxVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if self
            .pinned()
            .iter()
            .any(|pinned| pinned.as_ref() == end_entity.as_ref())
        {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    // The signature checks are what make the pin mean anything: they prove the
    // peer holds the key, not just a copy of the public certificate.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The 32 bytes of a SHA-256 fingerprint written as 64 hex digits, with or
/// without the colons `openssl x509 -fingerprint` puts between bytes.
pub fn parse_sha256(value: &str) -> Option<[u8; 32]> {
    let digits: String = value.chars().filter(|c| *c != ':').collect();
    let bytes = hex::decode(digits.trim()).ok()?;

    bytes.try_into().ok()
}

/// How a connection to the panel was verified, as the heartbeat reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PanelTlsMode {
    /// A system CA vouches for the certificate, for the panel URL's host.
    Ca,
    /// No system CA does, but the panel's key signed a list that holds it,
    /// or it is the one `--panel-tls-sha256` pinned.
    Pinned,
    /// `tls_verify = false`: any certificate is accepted.
    Off,
    /// Plain HTTP, as the bundled relay uses inside the panel's stack.
    Plain,
}

impl fmt::Display for PanelTlsMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Ca => "ca",
            Self::Pinned => "pinned",
            Self::Off => "off",
            Self::Plain => "plain",
        })
    }
}

/// The heartbeat's `panel_tls`: how the last connection that answered was
/// verified, and the certificate it presented.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PanelTls {
    pub mode: PanelTlsMode,
    pub certificate_sha256: Option<String>,
}

/// A certificate the panel verifier turned down.
#[derive(Clone, Debug)]
pub struct RefusedCertificate {
    pub host: String,
    pub sha256: String,
    /// Why no system CA vouches for it.
    pub reason: String,
}

impl fmt::Display for RefusedCertificate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the panel's certificate for {} (SHA-256 {}) is not valid under the system's CAs ({}) \
             and is not in the list the panel's key signed",
            self.host, self.sha256, self.reason
        )
    }
}

/// What the panel verifier trusts besides the system's CAs, and what it saw.
///
/// Shared between the verifier, which rustls calls during each handshake, and
/// the heartbeat, which replaces the list when the panel signs a new one and
/// reads back which rule let each connection through.
#[derive(Clone, Debug, Default)]
pub struct PanelTrust(Arc<TrustState>);

#[derive(Debug, Default)]
struct TrustState {
    vouched: RwLock<HashSet<[u8; 32]>>,
    /// Which rule passed, by host and certificate. By host as well, because
    /// one certificate can be CA-valid for the panel's domain and only
    /// vouched for at its IP address.
    seen: Mutex<HashMap<(String, [u8; 32]), PanelTlsMode>>,
    refused: Mutex<Option<RefusedCertificate>>,
}

/// More hosts and certificates than one panel has in a year.
const SEEN_LIMIT: usize = 64;

impl PanelTrust {
    pub fn new(vouched: impl IntoIterator<Item = [u8; 32]>) -> Self {
        let trust = Self::default();
        trust.vouch(vouched);
        trust
    }

    /// Trusting what `config` holds: the signed list, and the certificate
    /// `--panel-tls-sha256` pinned, if any.
    pub fn for_config(config: &Config) -> Self {
        let trust = Self::default();
        trust.vouch_for(config);
        trust
    }

    pub fn vouch_for(&self, config: &Config) {
        self.vouch(
            config
                .panel_certificates
                .iter()
                .filter_map(|certificate| parse_sha256(&certificate.sha256))
                .chain(config.panel_tls_sha256.as_deref().and_then(parse_sha256)),
        );
    }

    /// Replace the list of vouched certificates.
    pub fn vouch(&self, vouched: impl IntoIterator<Item = [u8; 32]>) {
        *self.0.vouched.write().expect("trust lock") = vouched.into_iter().collect();
    }

    fn vouches_for(&self, sha256: &[u8; 32]) -> bool {
        self.0.vouched.read().expect("trust lock").contains(sha256)
    }

    fn saw(&self, host: String, sha256: [u8; 32], mode: PanelTlsMode) {
        let mut seen = self.0.seen.lock().expect("trust lock");
        if seen.len() >= SEEN_LIMIT {
            seen.clear();
        }
        seen.insert((host, sha256), mode);
    }

    fn refuse(&self, refused: RefusedCertificate) {
        *self.0.refused.lock().expect("trust lock") = Some(refused);
    }

    /// The certificate refused since the last call, if any.
    pub fn take_refusal(&self) -> Option<RefusedCertificate> {
        self.0.refused.lock().expect("trust lock").take()
    }

    /// How the connection that answered from `url` and presented `peer`, a
    /// DER leaf, was verified. None when it can't be told, as through a
    /// proxy that hides the certificate.
    pub fn describe(&self, url: &Url, peer: Option<&[u8]>) -> Option<PanelTls> {
        if url.scheme() == "http" {
            return Some(PanelTls {
                mode: PanelTlsMode::Plain,
                certificate_sha256: None,
            });
        }
        let sha256: [u8; 32] = Sha256::digest(peer?).into();
        let mode = *self
            .0
            .seen
            .lock()
            .expect("trust lock")
            .get(&(url_host(url), sha256))?;

        Some(PanelTls {
            mode,
            certificate_sha256: Some(hex::encode(sha256)),
        })
    }
}

/// The host as rustls names it in a handshake, so the two can be matched.
fn url_host(url: &Url) -> String {
    match url.host() {
        Some(url::Host::Domain(domain)) => domain.to_ascii_lowercase(),
        Some(url::Host::Ipv4(address)) => address.to_string(),
        Some(url::Host::Ipv6(address)) => address.to_string(),
        None => String::new(),
    }
}

fn server_name_host(name: &ServerName<'_>) -> String {
    match name {
        ServerName::DnsName(name) => name.as_ref().to_ascii_lowercase(),
        ServerName::IpAddress(address) => std::net::IpAddr::from(*address).to_string(),
        _ => String::new(),
    }
}

/// A reqwest client builder for requests to the panel: verified by
/// [`PanelVerifier`], or by nothing when `tls_verify` is off. Either way it
/// records in `trust` how each connection was verified.
pub fn panel_client(trust: &PanelTrust, tls_verify: bool) -> Result<reqwest::ClientBuilder> {
    let config = if tls_verify {
        panel_client_config(trust, native_roots())?
    } else {
        any_certificate_config(Some(trust))?
    };

    Ok(reqwest::Client::builder()
        .use_preconfigured_tls(config)
        .tls_info(true))
}

/// A client builder that accepts any certificate, for the identity document
/// alone: its signature is what is checked.
pub fn any_certificate_client() -> Result<reqwest::ClientBuilder> {
    Ok(reqwest::Client::builder().use_preconfigured_tls(any_certificate_config(None)?))
}

fn native_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    for certificate in rustls_native_certs::load_native_certs().certs {
        // A system store with one unparseable entry is still a store.
        let _ = roots.add(certificate);
    }
    roots
}

/// The public CAs, without any an admin added to this host.
///
/// For deciding whether *others* can verify a certificate: the panel doesn't
/// have the company CA somebody installed on the node. Debian keeps the public
/// ones apart from those. Elsewhere this is the system's whole store.
fn public_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    for entry in std::fs::read_dir("/usr/share/ca-certificates/mozilla")
        .into_iter()
        .flatten()
        .flatten()
    {
        let Ok(pem) = std::fs::read(entry.path()) else {
            continue;
        };
        for certificate in CertificateDer::pem_slice_iter(&pem).flatten() {
            let _ = roots.add(certificate);
        }
    }

    if roots.is_empty() {
        return native_roots();
    }
    roots
}

/// The panel verifier with `roots` for rule 1. The system's CAs, except in
/// tests.
pub(crate) fn panel_client_config(
    trust: &PanelTrust,
    roots: RootCertStore,
) -> Result<ClientConfig> {
    // With no system CAs at all, only the vouched list can verify the panel.
    let webpki = webpki_verifier(roots)?;

    Ok(ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| Error::Tls(error.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PanelVerifier {
            trust: trust.clone(),
            webpki,
            provider: provider(),
        }))
        .with_no_client_auth())
}

fn any_certificate_config(trust: Option<&PanelTrust>) -> Result<ClientConfig> {
    Ok(ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| Error::Tls(error.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate {
            trust: trust.cloned(),
            provider: provider(),
        }))
        .with_no_client_auth())
}

/// The panel's certificate, by the protocol's three rules.
///
/// 1. A system CA vouches for it, for the URL's host: `ca`.
/// 2. Otherwise, its SHA-256 is in the list the panel's key signed, or is the
///    one `--panel-tls-sha256` pinned: `pinned`. That is an exact match, so no
///    name, CA or date applies, as none does to an SSH host key. It is what
///    lets a panel on an IP address, with a certificate it made itself, be
///    verified at all.
/// 3. Anything else is refused, and recorded so the heartbeat can fetch a new
///    list.
#[derive(Debug)]
struct PanelVerifier {
    trust: PanelTrust,
    webpki: Option<Arc<WebPkiServerVerifier>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PanelVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let sha256: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        let host = server_name_host(server_name);

        let webpki = match &self.webpki {
            Some(webpki) => webpki.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            ),
            None => Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer,
            )),
        };
        let error = match webpki {
            Ok(verified) => {
                self.trust.saw(host, sha256, PanelTlsMode::Ca);
                return Ok(verified);
            }
            Err(error) => error,
        };

        if self.trust.vouches_for(&sha256) {
            self.trust.saw(host, sha256, PanelTlsMode::Pinned);
            return Ok(ServerCertVerified::assertion());
        }

        self.trust.refuse(RefusedCertificate {
            host,
            sha256: hex::encode(sha256),
            reason: error.to_string(),
        });
        Err(error)
    }

    // As for the local Proxmox pin, these prove the peer holds the vouched
    // certificate's key, not just a copy of the certificate.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Accepts any certificate. Used for the identity document, which is checked
/// by its signature instead, and for `tls_verify = false`, which reports
/// `off`.
#[derive(Debug)]
struct AnyCertificate {
    trust: Option<PanelTrust>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let Some(trust) = &self.trust {
            trust.saw(
                server_name_host(server_name),
                Sha256::digest(end_entity.as_ref()).into(),
                PanelTlsMode::Off,
            );
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Certificates for the tests: a cluster CA, a node certificate it signed, and
/// helpers to lay them out the way Proxmox does.
#[cfg(test)]
pub(crate) mod testing {
    use std::path::Path;

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    };

    pub struct Ca {
        pub pem: String,
        issuer: Issuer<'static, KeyPair>,
    }

    pub struct Leaf {
        pub cert_pem: String,
        pub key_pem: String,
    }

    impl Ca {
        pub fn new(name: &str) -> Self {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(DnType::CommonName, name.to_owned());
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let pem = params.self_signed(&key).unwrap().pem();

            Self {
                pem,
                issuer: Issuer::new(params, key),
            }
        }

        /// A node certificate for `names`, the way PVE issues one: for the
        /// node's own hostname, not for whatever address reaches it.
        pub fn issue(&self, names: &[&str]) -> Leaf {
            self.issue_with(names, |_| {})
        }

        pub fn issue_with(
            &self,
            names: &[&str],
            adjust: impl FnOnce(&mut CertificateParams),
        ) -> Leaf {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(
                names
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect::<Vec<_>>(),
            )
            .unwrap();
            adjust(&mut params);
            let cert = params.signed_by(&key, &self.issuer).unwrap();

            Leaf {
                cert_pem: cert.pem(),
                key_pem: key.serialize_pem(),
            }
        }
    }

    impl Leaf {
        /// Write this certificate where PVE keeps a node's own: `pve-ssl.pem`
        /// and `pve-ssl.key` under `/etc/pve/local`.
        pub fn install(&self, dir: &Path, prefix: &str) {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join(format!("{prefix}.pem")), &self.cert_pem).unwrap();
            std::fs::write(dir.join(format!("{prefix}.key")), &self.key_pem).unwrap();
        }

        /// The SHA-256 of the certificate's DER, as the panel lists it.
        pub fn sha256(&self) -> String {
            use rustls::pki_types::{CertificateDer, pem::PemObject};
            use sha2::{Digest, Sha256};

            let der = CertificateDer::from_pem_slice(self.cert_pem.as_bytes()).unwrap();
            hex::encode(Sha256::digest(der.as_ref()))
        }
    }

    impl Ca {
        /// A root store holding this CA alone, to stand in for the system's.
        pub fn roots(&self) -> rustls::RootCertStore {
            use rustls::pki_types::{CertificateDer, pem::PemObject};

            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(CertificateDer::from_pem_slice(self.pem.as_bytes()).unwrap())
                .unwrap();
            roots
        }
    }

    /// A certificate like the one a panel on an IP address makes for itself:
    /// self-signed and marked as a CA, which webpki refuses as a server
    /// certificate whatever trusts it ("CaUsedAsEndEntity").
    pub fn self_signed(names: &[&str]) -> Leaf {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();

        Leaf {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        }
    }

    /// Serve `router` over HTTPS with `leaf`, on a loopback port.
    pub async fn serve_https(leaf: &Leaf, router: axum::Router) -> std::net::SocketAddr {
        use std::sync::Arc;

        use super::{Certificates, TlsListener};
        use crate::server::Gate;

        let dir = tempfile::tempdir().unwrap();
        leaf.install(dir.path(), "pve-ssl");
        let certificates = Certificates::load(dir.path()).await.unwrap();
        let config = Arc::new(certificates.server_config().unwrap());
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener = TlsListener::new(tcp, config, Gate::new()).unwrap();
        let address = axum::serve::Listener::local_addr(&listener).unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        address
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{testing::Ca, *};

    fn verify(
        ca: &str,
        leaf: &str,
        name: ServerName<'static>,
    ) -> std::result::Result<(), rustls::Error> {
        let leaf = CertificateDer::from_pem_slice(leaf.as_bytes()).unwrap();

        cluster_verifier(ca, RootCertStore::empty())
            .unwrap()
            .verify_server_cert(&leaf, &[], &name, &[], UnixTime::now())
            .map(|_| ())
    }

    fn tailnet_address() -> ServerName<'static> {
        ServerName::IpAddress("100.64.0.7".parse::<IpAddr>().unwrap().into())
    }

    /// The case the verifier exists for: the node is reached at an address its
    /// certificate does not name.
    #[test]
    fn accepts_a_cluster_certificate_issued_for_another_name() {
        let ca = Ca::new("PVE Cluster Manager CA");
        let node = ca.issue(&["pve1.cluster.invalid"]);

        assert!(verify(&ca.pem, &node.cert_pem, tailnet_address()).is_ok());
        assert!(
            verify(
                &ca.pem,
                &node.cert_pem,
                ServerName::try_from("node.tailnet.invalid").unwrap()
            )
            .is_ok()
        );
    }

    #[test]
    fn rejects_a_certificate_from_another_ca() {
        let ours = Ca::new("PVE Cluster Manager CA");
        let theirs = Ca::new("PVE Cluster Manager CA");
        let node = theirs.issue(&["pve1.cluster.invalid"]);

        assert!(matches!(
            verify(&ours.pem, &node.cert_pem, tailnet_address()),
            Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer | CertificateError::BadSignature
            ))
        ));
    }

    /// Only the name check is waived. An expired certificate from the right CA
    /// is still refused.
    #[test]
    fn still_rejects_an_expired_cluster_certificate() {
        let ca = Ca::new("PVE Cluster Manager CA");
        let node = ca.issue_with(&["pve1.cluster.invalid"], |params| {
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        });

        assert!(matches!(
            verify(&ca.pem, &node.cert_pem, tailnet_address()),
            Err(rustls::Error::InvalidCertificate(CertificateError::Expired))
                | Err(rustls::Error::InvalidCertificate(
                    CertificateError::ExpiredContext { .. }
                ))
        ));
    }

    /// A node that serves its Let's Encrypt certificate, next to the cluster
    /// CA the panel holds for it.
    #[test]
    fn accepts_a_public_certificate_for_exactly_the_name_asked_for() {
        let cluster = Ca::new("PVE Cluster Manager CA");
        let public = Ca::new("ACME");
        let node = public.issue(&["pve1.example.com"]);
        let leaf = CertificateDer::from_pem_slice(node.cert_pem.as_bytes()).unwrap();
        let verifier = cluster_verifier(&cluster.pem, public.roots()).unwrap();
        let verify = |name: ServerName<'static>| {
            verifier.verify_server_cert(&leaf, &[], &name, &[], UnixTime::now())
        };

        assert!(verify(ServerName::try_from("pve1.example.com").unwrap()).is_ok());
        // Anyone can get one for a name of their own.
        for name in [
            ServerName::try_from("pve2.example.com").unwrap(),
            tailnet_address(),
        ] {
            let error = verify(name).unwrap_err();
            assert!(is_name_error(&error), "{error}");
        }
    }

    #[test]
    fn an_expired_public_certificate_is_not_accepted() {
        let public = Ca::new("ACME");
        let node = public.issue_with(&["pve1.example.com"], |params| {
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        });
        let leaf = CertificateDer::from_pem_slice(node.cert_pem.as_bytes()).unwrap();

        assert!(
            cluster_verifier(&Ca::new("PVE Cluster Manager CA").pem, public.roots())
                .unwrap()
                .verify_server_cert(
                    &leaf,
                    &[],
                    &ServerName::try_from("pve1.example.com").unwrap(),
                    &[],
                    UnixTime::now()
                )
                .is_err()
        );
    }

    /// The panel sends whatever `/etc/pve/pve-root-ca.pem` holds, and a cluster
    /// that has had its CA rotated holds more than one.
    #[test]
    fn trusts_every_certificate_in_the_bundle() {
        let old = Ca::new("old CA");
        let new = Ca::new("new CA");
        let bundle = format!("{}{}", old.pem, new.pem);

        assert!(verify(&bundle, &new.issue(&["pve1"]).cert_pem, tailnet_address()).is_ok());
        assert!(verify(&bundle, &old.issue(&["pve1"]).cert_pem, tailnet_address()).is_ok());
    }

    #[test]
    fn refuses_a_ca_with_no_certificates() {
        assert!(cluster_client_config("").is_err());
        assert!(cluster_client_config("not a certificate").is_err());
    }

    fn peer(response: &reqwest::Response) -> Option<&[u8]> {
        response
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .and_then(reqwest::tls::TlsInfo::peer_certificate)
    }

    /// Real handshakes against the three rules, and `off`.
    #[tokio::test]
    async fn the_panel_verifier_says_which_rule_let_a_certificate_through() {
        install_default_provider();
        let router = axum::Router::new().route("/", axum::routing::get(|| async { "ok" }));
        let ca = Ca::new("Test Root CA");
        let issued = ca.issue(&["127.0.0.1"]);
        let made = testing::self_signed(&["127.0.0.1"]);
        let issued_url = Url::parse(&format!(
            "https://{}/",
            testing::serve_https(&issued, router.clone()).await
        ))
        .unwrap();
        let made_url = Url::parse(&format!(
            "https://{}/",
            testing::serve_https(&made, router).await
        ))
        .unwrap();
        let trust = PanelTrust::default();
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(panel_client_config(&trust, ca.roots()).unwrap())
            .tls_info(true)
            .build()
            .unwrap();

        let response = client.get(issued_url.clone()).send().await.unwrap();
        assert_eq!(
            trust.describe(&issued_url, peer(&response)),
            Some(PanelTls {
                mode: PanelTlsMode::Ca,
                certificate_sha256: Some(issued.sha256()),
            })
        );

        assert!(client.get(made_url.clone()).send().await.is_err());
        let refused = trust.take_refusal().unwrap();
        assert_eq!(refused.host, "127.0.0.1");
        assert_eq!(refused.sha256, made.sha256());
        assert!(trust.take_refusal().is_none());

        trust.vouch([parse_sha256(&made.sha256()).unwrap()]);
        let response = client.get(made_url.clone()).send().await.unwrap();
        assert_eq!(
            trust.describe(&made_url, peer(&response)),
            Some(PanelTls {
                mode: PanelTlsMode::Pinned,
                certificate_sha256: Some(made.sha256()),
            })
        );

        let off = PanelTrust::default();
        let client = panel_client(&off, false).unwrap().build().unwrap();
        let response = client.get(made_url.clone()).send().await.unwrap();
        assert_eq!(
            off.describe(&made_url, peer(&response)).unwrap().mode,
            PanelTlsMode::Off
        );
    }

    /// The certificate `--panel-tls-sha256` pinned counts as vouched for, as
    /// does each in the signed list.
    #[test]
    fn trusts_the_signed_list_and_the_legacy_pin() {
        let mut config = crate::panel::settings::testing::config(crate::config::Mode::Agent);
        config.panel_tls_sha256 = Some("AB:".repeat(31) + "AB");
        config.panel_certificates = vec![crate::config::PanelCertificate {
            sha256: "cd".repeat(32),
            names: Vec::new(),
            not_after: None,
        }];

        let trust = PanelTrust::for_config(&config);

        assert!(trust.vouches_for(&[0xab; 32]));
        assert!(trust.vouches_for(&[0xcd; 32]));
        assert!(!trust.vouches_for(&[0xef; 32]));
    }

    #[test]
    fn a_plain_http_panel_is_plain() {
        let url = Url::parse("http://web:8081/").unwrap();

        assert_eq!(
            PanelTrust::default().describe(&url, None),
            Some(PanelTls {
                mode: PanelTlsMode::Plain,
                certificate_sha256: None,
            })
        );
    }

    fn local(dir: &Path, leaf: &str) -> std::result::Result<(), rustls::Error> {
        let leaf = CertificateDer::from_pem_slice(leaf.as_bytes()).unwrap();

        LocalProxmoxVerifier {
            dir: dir.to_path_buf(),
            provider: provider(),
        }
        .verify_server_cert(
            &leaf,
            &[],
            &ServerName::IpAddress("127.0.0.1".parse::<IpAddr>().unwrap().into()),
            &[],
            UnixTime::now(),
        )
        .map(|_| ())
    }

    #[test]
    fn local_pveproxy_is_trusted_with_the_certificate_the_node_serves() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::new("PVE Cluster Manager CA");
        let node = ca.issue(&["pve1"]);
        node.install(dir.path(), "pve-ssl");

        assert!(local(dir.path(), &node.cert_pem).is_ok());
    }

    /// An uploaded or ACME certificate is not signed by the cluster CA, and is
    /// trusted all the same, with the chain that follows it in the file.
    #[test]
    fn local_pveproxy_is_trusted_with_an_uploaded_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let cluster = Ca::new("PVE Cluster Manager CA");
        cluster.issue(&["pve1"]).install(dir.path(), "pve-ssl");
        let public = Ca::new("Some Public CA");
        let uploaded = public.issue(&["pve1.example.com"]);
        std::fs::write(
            dir.path().join("pveproxy-ssl.pem"),
            format!("{}{}", uploaded.cert_pem, public.pem),
        )
        .unwrap();

        assert!(local(dir.path(), &uploaded.cert_pem).is_ok());
    }

    /// Something else on port 8006, even with a certificate from the same
    /// cluster CA, is not pveproxy.
    #[test]
    fn local_pveproxy_rejects_any_other_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::new("PVE Cluster Manager CA");
        ca.issue(&["pve1"]).install(dir.path(), "pve-ssl");
        let impostor = ca.issue(&["pve1"]);

        assert!(matches!(
            local(dir.path(), &impostor.cert_pem),
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure
            ))
        ));
    }

    #[test]
    fn local_pveproxy_rejects_everything_when_the_node_has_no_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let node = Ca::new("PVE Cluster Manager CA").issue(&["pve1"]);

        assert!(local(dir.path(), &node.cert_pem).is_err());
    }
}
