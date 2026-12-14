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
use arc_swap::ArcSwap;
use std::sync::Arc;
use std::time::Duration;

use echoic::config::{Config, SecurityConfig};
use echoic::dot::start_dot_listener;
use echoic::listeners::ListenerRuntime;
use echoic::query::QueryService;
use echoic::recursor::RecursiveResolver;
use echoic::stats::Stats;
use echoic::tls::TlsState;
use hickory_server::proto::op::{Message, Query, ResponseCode};
use hickory_server::proto::rr::{Name, RecordType};
use hickory_server::resolver::recursor::RecursorError;
use rcgen::generate_simple_self_signed;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(Clone)]
struct MockResolver;

#[async_trait::async_trait]
impl RecursiveResolver for MockResolver {
    async fn resolve(
        &self,
        query: hickory_server::proto::op::Query,
        _dnssec_ok: bool,
    ) -> Result<Message, RecursorError> {
        if query.name().to_string() == "slow.example." {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let mut response = Message::response(0, hickory_server::proto::op::OpCode::Query);
        response.add_query(query.clone());
        response.add_answer(hickory_server::proto::rr::Record::from_rdata(
            query.name().clone(),
            60,
            hickory_server::proto::rr::RData::A(hickory_server::proto::rr::rdata::A::new(
                192, 0, 2, 10,
            )),
        ));
        Ok(response)
    }

    fn is_validating(&self) -> bool {
        false
    }
}

struct TestServer {
    runtime: ListenerRuntime,
    #[allow(dead_code)]
    tls_state: Arc<TlsState>,
}

impl TestServer {
    async fn stop(self) {
        self.runtime.token.cancel();
        let _ = self.runtime.task.await;
    }
}

async fn start_with_require_dot_alpn(require_dot_alpn: bool) -> TestServer {
    start_with_settings(
        require_dot_alpn,
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .await
}

async fn start_with_settings(
    require_dot_alpn: bool,
    query_timeout: Duration,
    idle_timeout: Duration,
) -> TestServer {
    let cert = generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    let dir = tempfile::tempdir().expect("tempdir");
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).expect("write cert");
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).expect("write key");

    // Keep tempdir alive by leaking it for the test process lifetime.
    std::mem::forget(dir);

    let tls_state = Arc::new(
        TlsState::load(
            &cert_path,
            &key_path,
            echoic::config::Protocol::Dot,
            &SecurityConfig::default(),
        )
        .expect("tls"),
    );

    let config: Config = toml::from_str(&format!(
        r#"
[server_limits]
query_timeout = "{}ms"
idle_timeout = "{}ms"

[dnssec]
enabled = false

[[listeners]]
name = "dot"
protocol = "dot"
address = "127.0.0.1:0"
tls = "public"
limits = {{ max_connections = 8 }}
"#,
        query_timeout.as_millis(),
        idle_timeout.as_millis()
    ))
    .expect("config");
    // Attach tls entry manually via Config construction is not possible; use listener directly.
    let mut listener = config.listeners[0].clone();
    listener.tls = Some("public".to_string());
    listener.require_dot_alpn = require_dot_alpn;

    let stats = Arc::new(Stats::default());
    let service = QueryService::new(
        echoic::recursor::RecursorHandle::new(Arc::new(MockResolver)),
        &listener,
        stats,
        Arc::new(ArcSwap::from_pointee(Arc::new(
            tokio::sync::Semaphore::new(8),
        ))),
        &config.server_limits,
        &config.edns,
        &config.chain,
        config.policy.refuse_any,
        false,
        echoic::rpz::RpzPolicy::empty(),
    );

    let runtime = start_dot_listener(&listener, service, tls_state.clone())
        .await
        .expect("start dot");

    TestServer { runtime, tls_state }
}

async fn start() -> TestServer {
    start_with_require_dot_alpn(false).await
}

#[tokio::test]
async fn dot_resolves() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let server = start().await;
    let address = server.runtime.bound_address;

    let cert = generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    // Reuse the server's certificate by reading from its TlsState? Instead trust any cert via custom verifier.
    let _ = cert;

    let mut client_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"dot".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_config));

    let tcp = TcpStream::connect(address).await.expect("tcp");
    let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
    let mut tls = connector.connect(server_name, tcp).await.expect("tls");

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("example.com.").expect("name"),
        RecordType::A,
    ));
    let bytes = message.to_vec().expect("encode");
    tls.write_all(&(bytes.len() as u16).to_be_bytes())
        .await
        .expect("write len");
    tls.write_all(&bytes).await.expect("write msg");
    tls.flush().await.expect("flush");

    let mut len_buf = [0_u8; 2];
    tls.read_exact(&mut len_buf).await.expect("read len");
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut response = vec![0_u8; len];
    tls.read_exact(&mut response).await.expect("read response");
    let response = Message::from_vec(&response).expect("decode");
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers.len(), 1);

    server.stop().await;
}

#[tokio::test]
async fn dot_pipelines_queries_and_drains_responses_on_shutdown() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let server = start().await;
    let mut config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"dot".to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(server.runtime.bound_address)
        .await
        .unwrap();
    let mut stream = connector
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    let mut frames = Vec::new();
    for (id, name) in [(1, "slow.example."), (2, "fast.example.")] {
        let mut message = Message::query();
        message.metadata.id = id;
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        let bytes = message.to_vec().unwrap();
        frames.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        frames.extend_from_slice(&bytes);
    }
    stream.write_all(&frames).await.unwrap();
    stream.flush().await.unwrap();
    let length = stream.read_u16().await.unwrap();
    let mut response = vec![0; usize::from(length)];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(Message::from_vec(&response).unwrap().metadata.id, 2);
    server.runtime.token.cancel();
    let length = stream.read_u16().await.unwrap();
    response.resize(usize::from(length), 0);
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(Message::from_vec(&response).unwrap().metadata.id, 1);
    server.stop().await;
}

#[tokio::test]
async fn dot_resolves_without_alpn() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let server = start().await;
    let address = server.runtime.bound_address;

    let mut client_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    client_config.alpn_protocols.clear();
    let connector = TlsConnector::from(Arc::new(client_config));

    let tcp = TcpStream::connect(address).await.expect("tcp");
    let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
    let mut tls = connector.connect(server_name, tcp).await.expect("tls");

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("example.com.").expect("name"),
        RecordType::A,
    ));
    let bytes = message.to_vec().expect("encode");
    tls.write_all(&(bytes.len() as u16).to_be_bytes())
        .await
        .expect("write len");
    tls.write_all(&bytes).await.expect("write msg");
    tls.flush().await.expect("flush");

    let mut len_buf = [0_u8; 2];
    tls.read_exact(&mut len_buf).await.expect("read len");
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut response = vec![0_u8; len];
    tls.read_exact(&mut response).await.expect("read response");
    let response = Message::from_vec(&response).expect("decode");
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers.len(), 1);

    server.stop().await;
}

#[tokio::test]
async fn dot_rejects_without_alpn_when_required() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let server = start_with_require_dot_alpn(true).await;
    let address = server.runtime.bound_address;

    let mut client_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    client_config.alpn_protocols.clear();
    let connector = TlsConnector::from(Arc::new(client_config));

    let tcp = TcpStream::connect(address).await.expect("tcp");
    let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
    let mut tls = connector.connect(server_name, tcp).await.expect("tls");

    let mut len_buf = [0_u8; 2];
    assert!(tls.read_exact(&mut len_buf).await.is_err());

    server.stop().await;
}

#[tokio::test(start_paused = true)]
async fn handshake_timeout_closes_silent_client() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let server = start_with_settings(false, Duration::from_secs(1), Duration::from_secs(1)).await;
    let address = server.runtime.bound_address;

    let mut tcp = TcpStream::connect(address).await.expect("tcp");
    let mut byte = [0_u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(30), tcp.read(&mut byte))
        .await
        .expect("handshake timeout");
    assert!(matches!(read, Ok(0) | Err(_)));

    server.stop().await;
}

#[tokio::test]
async fn idle_timeout_closes_established_connection() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let server = start_with_settings(false, Duration::from_secs(1), Duration::from_secs(1)).await;
    let address = server.runtime.bound_address;

    let mut client_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"dot".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_config));
    let tcp = TcpStream::connect(address).await.expect("tcp");
    let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
    let mut tls = connector.connect(server_name, tcp).await.expect("tls");

    let mut byte = [0_u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(3), tls.read(&mut byte))
        .await
        .expect("idle timeout");
    assert!(matches!(read, Ok(0) | Err(_)));

    server.stop().await;
}

#[tokio::test]
async fn malformed_dot_message_returns_formerr() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let server = start().await;
    let address = server.runtime.bound_address;

    let mut client_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"dot".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_config));
    let tcp = TcpStream::connect(address).await.expect("tcp");
    let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
    let mut tls = connector.connect(server_name, tcp).await.expect("tls");

    let mut header = [0_u8; 12];
    header[2..4].copy_from_slice(&0x0100_u16.to_be_bytes());
    header[4..6].copy_from_slice(&1_u16.to_be_bytes());
    tls.write_all(&(header.len() as u16).to_be_bytes())
        .await
        .expect("write len");
    tls.write_all(&header).await.expect("write header");
    tls.flush().await.expect("flush");

    let mut len_buf = [0_u8; 2];
    tls.read_exact(&mut len_buf).await.expect("read len");
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut response = vec![0_u8; len];
    tls.read_exact(&mut response).await.expect("read response");
    let response = Message::from_vec(&response).expect("decode");
    assert_eq!(response.metadata.response_code, ResponseCode::FormErr);

    server.stop().await;
}

fn dot_connector() -> TlsConnector {
    let mut client_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"dot".to_vec()];
    TlsConnector::from(Arc::new(client_config))
}

async fn connect_dot(
    address: std::net::SocketAddr,
    connector: &TlsConnector,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(address).await?;
    let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
    connector.connect(server_name, tcp).await
}

async fn dot_query(tls: &mut tokio_rustls::client::TlsStream<TcpStream>) -> Message {
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("example.com.").expect("name"),
        RecordType::A,
    ));
    let bytes = message.to_vec().expect("encode");
    tls.write_all(&(bytes.len() as u16).to_be_bytes())
        .await
        .expect("write len");
    tls.write_all(&bytes).await.expect("write msg");
    tls.flush().await.expect("flush");

    let mut len_buf = [0_u8; 2];
    tls.read_exact(&mut len_buf).await.expect("read len");
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut response = vec![0_u8; len];
    tls.read_exact(&mut response).await.expect("read response");
    Message::from_vec(&response).expect("decode")
}

#[tokio::test]
async fn dot_connection_cap_rejects_until_a_connection_closes() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let server = start().await;
    let address = server.runtime.bound_address;
    let connector = dot_connector();

    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(connect_dot(address, &connector).await.expect("held tls"));
    }

    let ninth = tokio::time::timeout(Duration::from_secs(3), connect_dot(address, &connector))
        .await
        .expect("ninth attempt settles");
    assert!(ninth.is_err(), "ninth connection exceeded the cap");

    drop(held.pop());

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut replacement = None;
    while std::time::Instant::now() < deadline {
        if let Ok(tls) = connect_dot(address, &connector).await {
            replacement = Some(tls);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut replacement = replacement.expect("connection after one closed");

    let survivor_response = dot_query(held.first_mut().expect("surviving connection")).await;
    assert_eq!(
        survivor_response.metadata.response_code,
        ResponseCode::NoError
    );
    assert_eq!(survivor_response.answers.len(), 1);

    let replacement_response = dot_query(&mut replacement).await;
    assert_eq!(
        replacement_response.metadata.response_code,
        ResponseCode::NoError
    );
    assert_eq!(replacement_response.answers.len(), 1);

    server.stop().await;
}

#[derive(Debug)]
struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
