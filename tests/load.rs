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
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use echoic::config::{CacheConfig, Config, Protocol, SecurityConfig};
use echoic::doh::{DohListenerParams, start_doh_listener};
use echoic::dot::start_dot_listener;
use echoic::listeners::{ListenerRuntime, start_listener};
use echoic::persistent_cache::PersistentDnsCache;
use echoic::query::QueryService;
use echoic::recursor::{CachedRecursiveResolver, RecursiveResolver, RecursorHandle};
use echoic::stats::Stats;
use echoic::tls::TlsState;
use hickory_server::proto::op::{Message, OpCode, Query};
use hickory_server::proto::rr::rdata::A;
use hickory_server::proto::rr::{Name, RData, Record, RecordType};
use hickory_server::resolver::recursor::RecursorError;
use rcgen::generate_simple_self_signed;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

const CLIENT_TASKS: usize = 4;
const ROTATING_NAMES: usize = 100;
const WARMUP: Duration = Duration::from_millis(500);
const MEASURE: Duration = Duration::from_secs(3);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

struct MockResolver;

#[async_trait::async_trait]
impl RecursiveResolver for MockResolver {
    async fn resolve(&self, query: Query, _dnssec_ok: bool) -> Result<Message, RecursorError> {
        let mut response = Message::response(0, OpCode::Query);
        response.add_query(query.clone());
        response.add_answer(Record::from_rdata(
            query.name().clone(),
            60,
            RData::A(A::new(192, 0, 2, 10)),
        ));
        Ok(response)
    }

    fn is_validating(&self) -> bool {
        false
    }
}

fn direct_mock() -> Arc<dyn RecursiveResolver> {
    Arc::new(MockResolver)
}

async fn cached_mock() -> Arc<dyn RecursiveResolver> {
    let cache_config = CacheConfig {
        persistent: false,
        path: None,
        max_entries: 100_000,
        flush_interval: Duration::from_secs(60),
        max_ttl: Duration::from_secs(3600),
        serve_stale: false,
        stale_ttl: Duration::from_secs(86_400),
    };
    let cache =
        PersistentDnsCache::open_for_policy(&cache_config, "load-test".to_string(), false).await;
    let handle = Arc::new(ArcSwap::from_pointee(Some(Arc::new(cache))));
    Arc::new(CachedRecursiveResolver::new(direct_mock(), handle))
}

fn query_bytes(index: usize) -> Vec<u8> {
    let mut message = Message::query();
    message.metadata.id = index as u16;
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii(format!("host{}.example.", index % ROTATING_NAMES)).expect("query name"),
        RecordType::A,
    ));
    message.to_vec().expect("encode query")
}

fn query_set() -> Vec<Vec<u8>> {
    (0..ROTATING_NAMES).map(query_bytes).collect()
}

fn percentiles(durations: &[Duration]) -> (f64, f64, f64) {
    if durations.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    let mut sorted: Vec<Duration> = durations.to_vec();
    sorted.sort_unstable();
    let pick = |percentile: usize| {
        let index = (percentile * sorted.len())
            .div_ceil(100)
            .max(1)
            .min(sorted.len())
            - 1;
        sorted[index].as_secs_f64() * 1000.0
    };
    (pick(50), pick(95), pick(99))
}

fn report(scenario: &str, protocol: Protocol, durations: Vec<Duration>, errors: usize) {
    let (p50, p95, p99) = percentiles(&durations);
    let qps = durations.len() as f64 / MEASURE.as_secs_f64();
    eprintln!(
        "LOAD scenario={scenario} protocol={} requests={} errors={errors} qps={qps:.0} p50_ms={p50:.3} p95_ms={p95:.3} p99_ms={p99:.3}",
        protocol.as_str(),
        durations.len()
    );
    assert_eq!(errors, 0, "load errors for {scenario}");
    assert!(
        !durations.is_empty(),
        "no completed requests for {scenario}"
    );
}

async fn start_server(protocol: Protocol, resolver: Arc<dyn RecursiveResolver>) -> ListenerRuntime {
    start_server_with_extra(protocol, resolver, "").await
}

async fn start_server_with_extra(
    protocol: Protocol,
    resolver: Arc<dyn RecursiveResolver>,
    listener_extra: &str,
) -> ListenerRuntime {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let extra = match protocol {
        Protocol::Udp => "limits = { qps = 100000, burst = 100000 }",
        Protocol::Tcp => "limits = { qps = 100000, burst = 100000, max_connections = 64 }",
        Protocol::Dot => {
            "tls = \"public\"\nlimits = { qps = 100000, burst = 100000, max_connections = 64 }"
        }
        Protocol::Doh => {
            "tls = \"public\"\nhostname = \"localhost\"\nlimits = { qps = 100000, burst = 100000, max_connections = 64, max_concurrent_requests = 64 }"
        }
    };
    let config: Config = toml::from_str(&format!(
        r#"
[server_limits]
query_timeout = "5s"
idle_timeout = "5s"

[[listeners]]
name = "load"
protocol = "{}"
address = "127.0.0.1:0"
{extra}
{listener_extra}
"#,
        protocol.as_str()
    ))
    .expect("load config");
    let listener = config.listeners[0].clone();

    let service = QueryService::new(
        RecursorHandle::new(resolver),
        &listener,
        Arc::new(Stats::default()),
        Arc::new(ArcSwap::from_pointee(Arc::new(
            tokio::sync::Semaphore::new(512),
        ))),
        &config.server_limits,
        &config.edns,
        &config.chain,
        config.policy.refuse_any,
        false,
        echoic::rpz::RpzPolicy::empty(),
    );

    match protocol {
        Protocol::Udp | Protocol::Tcp => start_listener(&listener, service)
            .await
            .expect("start plain listener"),
        Protocol::Dot | Protocol::Doh => {
            let cert = generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
            let dir = tempfile::tempdir().expect("tempdir");
            let cert_path = dir.path().join("cert.pem");
            let key_path = dir.path().join("key.pem");
            std::fs::write(&cert_path, cert.cert.pem()).expect("write cert");
            std::fs::write(&key_path, cert.key_pair.serialize_pem()).expect("write key");
            std::mem::forget(dir);
            let tls_state = Arc::new(
                TlsState::load(&cert_path, &key_path, protocol, &SecurityConfig::default())
                    .expect("tls"),
            );
            if protocol == Protocol::Dot {
                start_dot_listener(&listener, service, tls_state)
                    .await
                    .expect("start dot")
            } else {
                start_doh_listener(
                    &listener,
                    service,
                    tls_state,
                    DohListenerParams {
                        max_concurrent_requests: 64,
                        max_doh_body: 65_535,
                        max_doh_uri: 8_192,
                        hostname: "localhost".to_string(),
                        web: None,
                        content_security_policy: std::sync::Arc::from(
                            echoic::config::DEFAULT_CONTENT_SECURITY_POLICY,
                        ),
                        ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                    },
                )
                .await
                .expect("start doh")
            }
        }
    }
}

async fn exchange<S>(stream: &mut S, query: &[u8]) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(&(query.len() as u16).to_be_bytes())
        .await?;
    stream.write_all(query).await?;
    stream.flush().await?;
    let mut len_buf = [0_u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let mut response = vec![0_u8; usize::from(u16::from_be_bytes(len_buf))];
    stream.read_exact(&mut response).await?;
    Ok(())
}

async fn framed_task<S>(
    mut stream: S,
    queries: Arc<Vec<Vec<u8>>>,
    errors: Arc<AtomicUsize>,
) -> Vec<Duration>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let warmup_end = Instant::now() + WARMUP;
    let deadline = warmup_end + MEASURE;
    let mut index = 0_usize;
    while Instant::now() < warmup_end {
        let _ = exchange(&mut stream, &queries[index % queries.len()]).await;
        index += 1;
    }
    let mut durations = Vec::new();
    while Instant::now() < deadline {
        let query = &queries[index % queries.len()];
        let started = Instant::now();
        match tokio::time::timeout(REQUEST_TIMEOUT, exchange(&mut stream, query)).await {
            Ok(Ok(())) => durations.push(started.elapsed()),
            _ => {
                errors.fetch_add(1, Ordering::Relaxed);
            }
        }
        index += 1;
    }
    durations
}

async fn run_framed<S>(streams: Vec<S>, scenario: &str, protocol: Protocol)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let queries = Arc::new(query_set());
    let errors = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for stream in streams {
        let queries = queries.clone();
        let errors = errors.clone();
        tasks.push(tokio::spawn(framed_task(stream, queries, errors)));
    }
    let mut durations = Vec::new();
    for task in tasks {
        durations.extend(task.await.expect("framed task"));
    }
    report(
        scenario,
        protocol,
        durations,
        errors.load(Ordering::Relaxed),
    );
}

async fn udp_task(
    socket: UdpSocket,
    queries: Arc<Vec<Vec<u8>>>,
    errors: Arc<AtomicUsize>,
) -> Vec<Duration> {
    let warmup_end = Instant::now() + WARMUP;
    let deadline = warmup_end + MEASURE;
    let mut index = 0_usize;
    let mut buffer = [0_u8; 4096];
    while Instant::now() < warmup_end {
        let query = &queries[index % queries.len()];
        let _ = socket.send(query).await;
        let _ = socket.recv(&mut buffer).await;
        index += 1;
    }
    let mut durations = Vec::new();
    while Instant::now() < deadline {
        let query = &queries[index % queries.len()];
        let started = Instant::now();
        let exchange = async {
            socket.send(query).await?;
            socket.recv(&mut buffer).await.map(|_| ())
        };
        match tokio::time::timeout(REQUEST_TIMEOUT, exchange).await {
            Ok(Ok(())) => durations.push(started.elapsed()),
            _ => {
                errors.fetch_add(1, Ordering::Relaxed);
            }
        }
        index += 1;
    }
    durations
}

async fn run_udp(address: SocketAddr, scenario: &str) {
    let queries = Arc::new(query_set());
    let errors = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for _ in 0..CLIENT_TASKS {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("udp client");
        socket.connect(address).await.expect("udp connect");
        tasks.push(tokio::spawn(udp_task(
            socket,
            queries.clone(),
            errors.clone(),
        )));
    }
    let mut durations = Vec::new();
    for task in tasks {
        durations.extend(task.await.expect("udp task"));
    }
    report(
        scenario,
        Protocol::Udp,
        durations,
        errors.load(Ordering::Relaxed),
    );
}

fn dot_connector() -> TlsConnector {
    let mut config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"dot".to_vec()];
    TlsConnector::from(Arc::new(config))
}

async fn run_doh(address: SocketAddr, scenario: &str) {
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .resolve("localhost", address)
        .build()
        .expect("doh client");
    let queries = Arc::new(query_set());
    let errors = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for _ in 0..CLIENT_TASKS {
        let client = client.clone();
        let queries = queries.clone();
        let errors = errors.clone();
        let url = format!("https://localhost:{}/dns-query", address.port());
        tasks.push(tokio::spawn(async move {
            let warmup_end = Instant::now() + WARMUP;
            let deadline = warmup_end + MEASURE;
            let mut index = 0_usize;
            while Instant::now() < warmup_end {
                let _ = client
                    .post(&url)
                    .header("content-type", "application/dns-message")
                    .body(queries[index % queries.len()].clone())
                    .send()
                    .await;
                index += 1;
            }
            let mut durations = Vec::new();
            while Instant::now() < deadline {
                let started = Instant::now();
                let result = client
                    .post(&url)
                    .header("content-type", "application/dns-message")
                    .body(queries[index % queries.len()].clone())
                    .send()
                    .await;
                match result {
                    Ok(response) if response.status() == reqwest::StatusCode::OK => {
                        durations.push(started.elapsed())
                    }
                    _ => {
                        errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
                index += 1;
            }
            durations
        }));
    }
    let mut durations = Vec::new();
    for task in tasks {
        durations.extend(task.await.expect("doh task"));
    }
    report(
        scenario,
        Protocol::Doh,
        durations,
        errors.load(Ordering::Relaxed),
    );
}

async fn stop(runtime: ListenerRuntime) {
    runtime.token.cancel();
    let _ = runtime.task.await;
}

#[tokio::test]
#[ignore]
async fn transport_load_smoke() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let runtime = start_server(Protocol::Udp, direct_mock()).await;
    run_udp(runtime.bound_address, "direct").await;
    stop(runtime).await;

    let runtime = start_server(Protocol::Tcp, direct_mock()).await;
    let mut streams = Vec::new();
    for _ in 0..CLIENT_TASKS {
        streams.push(
            TcpStream::connect(runtime.bound_address)
                .await
                .expect("tcp connect"),
        );
    }
    run_framed(streams, "direct", Protocol::Tcp).await;
    stop(runtime).await;

    let runtime = start_server(Protocol::Dot, direct_mock()).await;
    let connector = dot_connector();
    let mut streams = Vec::new();
    for _ in 0..CLIENT_TASKS {
        let tcp = TcpStream::connect(runtime.bound_address)
            .await
            .expect("dot tcp");
        let name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
        streams.push(connector.connect(name, tcp).await.expect("dot tls"));
    }
    run_framed(streams, "direct", Protocol::Dot).await;
    stop(runtime).await;

    let runtime = start_server(Protocol::Doh, direct_mock()).await;
    run_doh(runtime.bound_address, "direct").await;
    stop(runtime).await;

    let runtime = start_server(Protocol::Udp, cached_mock().await).await;
    run_udp(runtime.bound_address, "cached").await;
    stop(runtime).await;
}

#[tokio::test]
#[ignore]
async fn dot_connection_churn() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let runtime = start_server_with_extra(Protocol::Dot, direct_mock(), "dscp = 45").await;
    let address = runtime.bound_address;
    let connector = dot_connector();

    let warmup_end = Instant::now() + WARMUP;
    let deadline = warmup_end + MEASURE;
    let mut tasks = Vec::new();
    for _ in 0..CLIENT_TASKS {
        let connector = connector.clone();
        tasks.push(tokio::spawn(async move {
            let mut count = 0_usize;
            while Instant::now() < warmup_end {
                let tcp = TcpStream::connect(address).await.expect("tcp");
                let name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
                let _ = connector.connect(name, tcp).await;
            }
            while Instant::now() < deadline {
                let tcp = TcpStream::connect(address).await.expect("tcp");
                let name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
                if connector.connect(name, tcp).await.is_ok() {
                    count += 1;
                }
            }
            count
        }));
    }
    let total: usize = futures_util::future::join_all(tasks)
        .await
        .into_iter()
        .map(|result| result.expect("churn task"))
        .sum();
    eprintln!(
        "CHURN protocol=dot connections={total} per_sec={:.0}",
        total as f64 / MEASURE.as_secs_f64()
    );

    stop(runtime).await;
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
