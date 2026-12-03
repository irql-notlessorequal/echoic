// echoic, a recursive DNS resolver.
// Copyright (C) IRQL_NOT_LESS_OR_EQUAL
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use rustls::ServerConfig;
use rustls::SupportedProtocolVersion;
use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject;
use tokio_rustls::TlsAcceptor;

use crate::config::{Protocol, SecurityConfig, TlsVersion};

const TLS13_VERSIONS: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

pub fn install_crypto_provider() {
    if rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .is_err()
    {
        tracing::debug!("rustls crypto provider was already installed");
    }
}

pub fn alpn_for_protocol(protocol: Protocol) -> Vec<Vec<u8>> {
    match protocol {
        Protocol::Dot => vec![b"dot".to_vec()],
        Protocol::Doh => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        Protocol::Udp | Protocol::Tcp => Vec::new(),
    }
}

fn protocol_versions(security: &SecurityConfig) -> &'static [&'static SupportedProtocolVersion] {
    match security.min_tls_version {
        TlsVersion::Tls12 => rustls::DEFAULT_VERSIONS,
        TlsVersion::Tls13 => TLS13_VERSIONS,
    }
}

fn key_exchange_groups(security: &SecurityConfig) -> Vec<&'static dyn SupportedKxGroup> {
    let mut groups: Vec<&'static dyn SupportedKxGroup> = if security.block_small_curves {
        vec![SECP384R1]
    } else {
        vec![X25519, SECP256R1, SECP384R1]
    };
    if security.post_quantum {
        groups.insert(0, X25519MLKEM768);
    }
    groups
}

fn provider(security: &SecurityConfig) -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = key_exchange_groups(security);
    Arc::new(provider)
}

pub struct TlsState {
    acceptor: TlsAcceptor,
}

impl TlsState {
    pub fn load(
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
        protocol: Protocol,
        security: &SecurityConfig,
    ) -> Result<Self> {
        Self::load_with_alpn(cert_path, key_path, alpn_for_protocol(protocol), security)
    }

    pub fn load_with_alpn(
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
        alpn: Vec<Vec<u8>>,
        security: &SecurityConfig,
    ) -> Result<Self> {
        let config = load_server_config(cert_path.as_ref(), key_path.as_ref(), alpn, security)?;
        Ok(Self {
            acceptor: TlsAcceptor::from(config),
        })
    }

    pub fn acceptor(&self) -> TlsAcceptor {
        self.acceptor.clone()
    }
}

pub fn load_server_config(
    cert_path: &Path,
    key_path: &Path,
    alpn: Vec<Vec<u8>>,
    security: &SecurityConfig,
) -> Result<Arc<ServerConfig>> {
    use rustls::pki_types::CertificateDer;

    let cert_chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .with_context(|| format!("failed to open certificate {}", cert_path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("failed to parse certificate {}", cert_path.display()))?;

    if cert_chain.is_empty() {
        anyhow::bail!(
            "certificate {} contains no certificates",
            cert_path.display()
        );
    }

    let key = PrivateKeyDer::from_pem_file(key_path)
        .with_context(|| format!("failed to read private key {}", key_path.display()))?;

    let builder = ServerConfig::builder_with_provider(provider(security))
        .with_protocol_versions(protocol_versions(security))
        .with_context(|| "unsupported TLS version policy")?;
    let mut config = builder
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .with_context(|| {
            format!(
                "failed to build TLS configuration from {} and {}",
                cert_path.display(),
                key_path.display()
            )
        })?;

    config.alpn_protocols = alpn;

    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::ServerName;

    const TLS12_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];
    const CLASSICAL_GROUPS: &[&dyn SupportedKxGroup] = &[X25519, SECP256R1, SECP384R1];

    #[derive(Debug)]
    struct NoVerifier;

    impl ServerCertVerifier for NoVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error>
        {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    fn server_config(security: &SecurityConfig) -> Arc<ServerConfig> {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let cert_path = directory.path().join("cert.pem");
        let key_path = directory.path().join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
        let config = load_server_config(&cert_path, &key_path, Vec::new(), security).unwrap();
        std::mem::forget(directory);
        config
    }

    async fn connect(
        server: Arc<ServerConfig>,
        groups: Vec<&'static dyn SupportedKxGroup>,
        versions: &'static [&'static SupportedProtocolVersion],
    ) -> std::io::Result<(
        tokio_rustls::client::TlsStream<tokio::io::DuplexStream>,
        tokio_rustls::server::TlsStream<tokio::io::DuplexStream>,
    )> {
        let mut client_provider = rustls::crypto::aws_lc_rs::default_provider();
        client_provider.kx_groups = groups;
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(client_provider))
            .with_protocol_versions(versions)
            .expect("client protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let acceptor = tokio_rustls::TlsAcceptor::from(server);
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let name = ServerName::try_from("localhost").expect("server name");
        let (client, server) = tokio::join!(
            connector.connect(name, client_io),
            acceptor.accept(server_io),
        );
        Ok((client?, server?))
    }

    #[tokio::test]
    async fn default_policy_offers_classical_groups_without_pq() {
        let server = server_config(&SecurityConfig::default());
        let (client, _) = connect(
            server.clone(),
            CLASSICAL_GROUPS.to_vec(),
            rustls::DEFAULT_VERSIONS,
        )
        .await
        .expect("classical handshake");
        assert_eq!(
            client
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .expect("negotiated group")
                .name(),
            rustls::NamedGroup::X25519
        );
        assert!(
            connect(server, vec![X25519MLKEM768], rustls::DEFAULT_VERSIONS)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn block_small_curves_requires_p384() {
        let server = server_config(&SecurityConfig {
            block_small_curves: true,
            ..SecurityConfig::default()
        });
        for group in [X25519, SECP256R1] {
            assert!(
                connect(server.clone(), vec![group], rustls::DEFAULT_VERSIONS)
                    .await
                    .is_err()
            );
        }
        let (client, _) = connect(server, vec![SECP384R1], rustls::DEFAULT_VERSIONS)
            .await
            .expect("p384 handshake");
        assert_eq!(
            client
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .expect("negotiated group")
                .name(),
            rustls::NamedGroup::secp384r1
        );
    }

    #[tokio::test]
    async fn post_quantum_is_available_with_curve_floor() {
        let server = server_config(&SecurityConfig {
            block_small_curves: true,
            post_quantum: true,
            ..SecurityConfig::default()
        });
        let (client, _) = connect(server, vec![X25519MLKEM768], rustls::DEFAULT_VERSIONS)
            .await
            .expect("post-quantum handshake");
        assert_eq!(
            client
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .expect("negotiated group")
                .name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    #[tokio::test]
    async fn minimum_tls_version_1_3_rejects_tls12() {
        let server = server_config(&SecurityConfig {
            min_tls_version: TlsVersion::Tls13,
            ..SecurityConfig::default()
        });
        assert!(
            connect(server.clone(), CLASSICAL_GROUPS.to_vec(), TLS12_ONLY)
                .await
                .is_err()
        );
        let (client, _) = connect(server, CLASSICAL_GROUPS.to_vec(), TLS13_VERSIONS)
            .await
            .expect("tls13 handshake");
        assert_eq!(
            client.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
    }
}
