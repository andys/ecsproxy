//! SNI certificate resolver fed by the ACME manager.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use crate::backend::lookup;

/// TLS 1.3 only, listing hybrid post-quantum key exchange ahead of the classical groups.
///
/// Pingora's listener always enables TLS 1.2 and 1.3 and has no setting for it, but rustls never
/// negotiates a version the provider has no cipher suites for. As a server, rustls follows the
/// client's group order, so a client that lists a classical group first still gets that one.
pub fn crypto_provider() -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider
        .cipher_suites
        .retain(|suite| suite.tls13().is_some());
    provider.kx_groups = vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::SECP256R1MLKEM768,
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP256R1,
        aws_lc_rs::kx_group::SECP384R1,
    ];
    provider
}

/// Picks the certificate for a handshake by SNI hostname; no match fails the handshake.
#[derive(Debug, Default)]
pub struct CertResolver {
    certs: ArcSwap<HashMap<String, Arc<CertifiedKey>>>,
}

impl CertResolver {
    /// Serves `key` for every name in `hosts`.
    pub fn install<'a>(
        &self,
        hosts: impl Iterator<Item = &'a String> + Clone,
        key: Arc<CertifiedKey>,
    ) {
        self.certs.rcu(|current| {
            let mut next = HashMap::clone(current);
            next.extend(hosts.clone().map(|h| (h.clone(), key.clone())));
            next
        });
    }
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        lookup(&self.certs.load(), hello.server_name()?).cloned()
    }
}

/// Parses a PEM bundle (private key + chain) and returns it with the time it should be renewed.
pub fn parse_bundle(pem: &[u8]) -> Result<(Arc<CertifiedKey>, SystemTime)> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        .context("bad certificate PEM")?;
    let leaf = chain.first().context("no certificate in PEM bundle")?;
    let key = PrivateKeyDer::from_pem_slice(pem).context("bad private key PEM")?;
    let key = aws_lc_rs::default_provider()
        .key_provider
        .load_private_key(key)?;

    let (_, cert) = x509_parser::parse_x509_certificate(leaf).context("bad certificate")?;
    let validity = cert.validity();
    let (from, to) = (
        validity.not_before.timestamp().max(0) as u64,
        validity.not_after.timestamp().max(0) as u64,
    );
    // Renew once two thirds of the lifetime has passed, whatever lifetime the CA issues.
    let renew_at =
        SystemTime::UNIX_EPOCH + Duration::from_secs(from + to.saturating_sub(from) * 2 / 3);
    Ok((Arc::new(CertifiedKey::new(chain, key)), renew_at))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use pingora::listeners::tls::TlsSettings;
    use rustls::version::{TLS12, TLS13};
    use rustls::{
        ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConnection,
        SupportedProtocolVersion,
    };

    use super::*;

    /// Handshakes with Pingora's listener config; returns the negotiated key exchange group.
    fn handshake(
        version: &'static SupportedProtocolVersion,
        client: CryptoProvider,
    ) -> Result<NamedGroup, rustls::Error> {
        let _ = crypto_provider().install_default();
        let host = "a.example.com".to_string();
        let cert = rcgen::generate_simple_self_signed([host.clone()]).unwrap();
        let pem = cert.signing_key.serialize_pem() + &cert.cert.pem();
        let resolver = Arc::new(CertResolver::default());
        resolver.install([host].iter(), parse_bundle(pem.as_bytes()).unwrap().0);
        let mut settings = TlsSettings::intermediate("", "").unwrap();
        settings.set_cert_resolver(resolver);
        let mut server = ServerConnection::new(settings.build().acceptor.config().clone()).unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let config = ClientConfig::builder_with_provider(Arc::new(client))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client =
            ClientConnection::new(Arc::new(config), "a.example.com".try_into().unwrap()).unwrap();

        while client.is_handshaking() || server.is_handshaking() {
            let mut wire = Vec::new();
            client.write_tls(&mut wire).unwrap();
            server.read_tls(&mut Cursor::new(wire)).unwrap();
            server.process_new_packets()?;
            let mut wire = Vec::new();
            server.write_tls(&mut wire).unwrap();
            client.read_tls(&mut Cursor::new(wire)).unwrap();
            client.process_new_packets()?;
        }
        Ok(server.negotiated_key_exchange_group().unwrap().name())
    }

    #[test]
    fn listener_accepts_only_tls13_and_negotiates_post_quantum() {
        assert!(handshake(&TLS12, aws_lc_rs::default_provider()).is_err());
        assert_eq!(
            handshake(&TLS13, crypto_provider()),
            Ok(NamedGroup::X25519MLKEM768)
        );
        // Clients without post-quantum support still connect.
        let mut classical = crypto_provider();
        classical.kx_groups = vec![aws_lc_rs::kx_group::X25519];
        assert_eq!(handshake(&TLS13, classical), Ok(NamedGroup::X25519));
    }
}
