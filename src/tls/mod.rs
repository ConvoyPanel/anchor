//! TLS between Anchor installations: the agent serving the certificate Proxmox
//! already has, and the relay and the migration download verifying it.
//!
//! Proxmox signs each node's certificate with a CA it generates per cluster,
//! which no system trust store knows. The panel holds that CA, so it hands it
//! to whichever Anchor has to connect to an agent, and that Anchor trusts it
//! and nothing else for the connection.

mod server;

use std::sync::Arc;

use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};

pub use server::{Certificates, TlsListener, load_proxmox_certificate};

use crate::error::{Error, Result};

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

/// A client config that trusts only the certificates in `ca` and does not
/// check the name the server's certificate was issued for.
///
/// Agents are reached by tailnet addresses and names that are not in the
/// certificate Proxmox generated, and an admin should not have to reissue a
/// node's certificate to use Anchor. The name check is what that would fail,
/// and it protects nothing here: the cluster CA only signs that cluster's own
/// nodes, so a chain that leads to it already says the peer is one of them.
pub fn cluster_client_config(ca: &str) -> Result<ClientConfig> {
    let verifier = cluster_verifier(ca)?;

    Ok(ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| Error::Tls(error.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

fn cluster_verifier(ca: &str) -> Result<Arc<ClusterVerifier>> {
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

    Ok(Arc::new(ClusterVerifier { inner }))
}

/// The standard verifier, less the name check.
///
/// rustls verifies the chain to a trust anchor before it compares names, and
/// returns as soon as either fails. A name error therefore means the chain was
/// good, and is the only error this lets through. Everything else -- an
/// unknown issuer, an expired certificate, a bad signature -- still fails.
#[derive(Debug)]
struct ClusterVerifier {
    inner: Arc<WebPkiServerVerifier>,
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
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            other => other,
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

        cluster_verifier(ca)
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
}
