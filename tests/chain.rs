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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use echoic::chain::encode_chain_name;
use echoic::config::{Config, Protocol};
use echoic::listeners::{ListenerRuntime, start_listener};
use echoic::query::QueryService;
use echoic::recursor::{RecursiveResolver, RecursorHandle};
use echoic::stats::Stats;
use hickory_server::proto::dnssec::rdata::{DNSKEY, DNSSECRData, DS, NSEC, RRSIG, SigInput};
use hickory_server::proto::dnssec::{Algorithm, DigestType, Proof, PublicKeyBuf};
use hickory_server::proto::op::{Edns, Message, OpCode, Query, ResponseCode};
use hickory_server::proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_server::proto::rr::rdata::{A, NS, SOA};
use hickory_server::proto::rr::{Name, RData, Record, RecordType, SerialNumber};
use hickory_server::resolver::recursor::{AuthorityData, RecursorError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;

struct ChainMock {
    validating: bool,
    delay: Duration,
    active: AtomicUsize,
    peak_active: AtomicUsize,
    lookups: Mutex<Vec<(String, RecordType)>>,
}

impl ChainMock {
    fn with_delay(validating: bool, delay: Duration) -> Self {
        Self {
            validating,
            delay,
            active: AtomicUsize::new(0),
            peak_active: AtomicUsize::new(0),
            lookups: Mutex::new(Vec::new()),
        }
    }

    fn record(&self, query: &Query) {
        self.lookups
            .lock()
            .expect("lookup lock")
            .push((query.name().to_string(), query.query_type()));
    }

    fn lookups(&self) -> Vec<(String, RecordType)> {
        self.lookups.lock().expect("lookup lock").clone()
    }
}

#[async_trait]
impl RecursiveResolver for ChainMock {
    async fn resolve(&self, query: Query, _dnssec_ok: bool) -> Result<Message, RecursorError> {
        self.record(&query);
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_active.fetch_max(active, Ordering::SeqCst);
        tokio::time::sleep(self.delay).await;
        self.active.fetch_sub(1, Ordering::SeqCst);

        let name = query.name().to_string();
        match (name.as_str(), query.query_type()) {
            ("www.example.com.", RecordType::A) => {
                let mut response = response(&query);
                response.add_answer(secure(a_record("www.example.com.", [192, 0, 2, 1])));
                Ok(response)
            }
            ("a.b.c.example.com.", RecordType::A) => {
                let mut response = response(&query);
                response.add_answer(secure(a_record("a.b.c.example.com.", [192, 0, 2, 3])));
                Ok(response)
            }
            ("example.com.", RecordType::NS) => {
                let mut response = response(&query);
                response.add_answer(secure(ns_record("example.com.")));
                response.add_answer(secure(rrsig_record("example.com.", RecordType::NS)));
                Ok(response)
            }
            ("www.example.com.", RecordType::NS) => Ok(response(&query)),
            ("example.com.", RecordType::DS) => {
                let mut response = response(&query);
                response.add_answer(secure(ds_record("example.com.")));
                response.add_answer(secure(rrsig_record("example.com.", RecordType::DS)));
                Ok(response)
            }
            ("example.com.", RecordType::DNSKEY) => {
                let mut response = response(&query);
                response.add_answer(secure(dnskey_record("example.com.")));
                response.add_answer(secure(rrsig_record("example.com.", RecordType::DNSKEY)));
                Ok(response)
            }
            ("www.insecure.example.", RecordType::A) => {
                let mut response = response(&query);
                response.add_answer(insecure(a_record("www.insecure.example.", [192, 0, 2, 2])));
                Ok(response)
            }
            ("insecure.example.", RecordType::NS) => {
                let mut response = response(&query);
                response.add_answer(insecure(ns_record("insecure.example.")));
                Ok(response)
            }
            ("www.insecure.example.", RecordType::NS) => Ok(response(&query)),
            ("insecure.example.", RecordType::DS) => {
                let mut response = response(&query);
                response.add_authority(secure(nsec_record("insecure.example.")));
                response.add_authority(secure(rrsig_record("insecure.example.", RecordType::NSEC)));
                Ok(response)
            }
            ("missing.example.com.", RecordType::A) => {
                let authorities: Arc<[Record]> = Arc::from(vec![
                    secure(nsec_record("example.com.")),
                    secure(rrsig_record("example.com.", RecordType::NSEC)),
                ]);
                Err(RecursorError::Negative(AuthorityData::new(
                    Box::new(query),
                    Some(Box::new(soa_record("example.com."))),
                    false,
                    true,
                    Some(authorities),
                )))
            }
            ("missing.example.com.", RecordType::NS) => {
                let mut response = response(&query);
                response.metadata.response_code = ResponseCode::NXDomain;
                Ok(response)
            }
            (owner, RecordType::NS) if owner.ends_with("example.com.") => {
                let mut response = response(&query);
                response.add_answer(secure(ns_record(owner)));
                response.add_answer(secure(rrsig_record(owner, RecordType::NS)));
                Ok(response)
            }
            (owner, RecordType::DS) if owner.ends_with("example.com.") => {
                let mut response = response(&query);
                response.add_answer(secure(ds_record(owner)));
                response.add_answer(secure(rrsig_record(owner, RecordType::DS)));
                Ok(response)
            }
            (owner, RecordType::DNSKEY) if owner.ends_with("example.com.") => {
                let mut response = response(&query);
                response.add_answer(secure(dnskey_record(owner)));
                response.add_answer(secure(rrsig_record(owner, RecordType::DNSKEY)));
                Ok(response)
            }
            _ => {
                let mut response = response(&query);
                response.metadata.response_code = ResponseCode::NXDomain;
                Ok(response)
            }
        }
    }

    fn is_validating(&self) -> bool {
        self.validating
    }
}

struct ChainServer {
    runtime: ListenerRuntime,
    mock: Arc<ChainMock>,
}

impl ChainServer {
    fn bound_address(&self) -> SocketAddr {
        self.runtime.bound_address
    }

    fn lookups(&self) -> Vec<(String, RecordType)> {
        self.mock.lookups()
    }

    fn peak_active_lookups(&self) -> usize {
        self.mock.peak_active.load(Ordering::SeqCst)
    }

    async fn stop(self) {
        self.runtime.token.cancel();
        let _ = self.runtime.task.await;
    }
}

fn config_for(protocol: Protocol, listener_extra: &str, chain_enabled: bool) -> Config {
    let source = format!(
        r#"
[logging]
level = "off"

[server_limits]
max_udp_payload = 1232
query_timeout = "2s"

[dnssec]
enabled = true
validate = true

[chain]
enabled = {chain_enabled}

[[listeners]]
name = "test"
protocol = "{}"
address = "127.0.0.1:0"
{listener_extra}
"#,
        protocol.as_str()
    );
    Config::from_toml_str(&source).expect("test configuration")
}

async fn start(config: &Config, validating: bool) -> ChainServer {
    start_inner(config, validating, Duration::ZERO).await
}

async fn start_with_delay(config: &Config, validating: bool, delay: Duration) -> ChainServer {
    start_inner(config, validating, delay).await
}

async fn start_inner(config: &Config, validating: bool, delay: Duration) -> ChainServer {
    let listener = &config.listeners[0];
    let mock = Arc::new(ChainMock::with_delay(validating, delay));
    let stats = Arc::new(Stats::default());
    let blocklist = echoic::rpz::RpzPolicy::empty();
    let service = QueryService::new(
        RecursorHandle::new(mock.clone()),
        listener,
        stats,
        Arc::new(ArcSwap::from_pointee(Arc::new(Semaphore::new(16)))),
        &config.server_limits,
        &config.edns,
        &config.chain,
        config.policy.refuse_any,
        config.logging.query_names,
        blocklist,
    );
    let runtime = start_listener(listener, service, config.server_limits.query_timeout)
        .await
        .expect("start listener");

    ChainServer { runtime, mock }
}

fn response(query: &Query) -> Message {
    let mut message = Message::response(0, OpCode::Query);
    message.add_query(query.clone());
    message
}

fn secure(mut record: Record) -> Record {
    record.proof = Proof::Secure;
    record
}

fn insecure(mut record: Record) -> Record {
    record.proof = Proof::Insecure;
    record
}

fn a_record(name: &str, address: [u8; 4]) -> Record {
    Record::from_rdata(
        Name::from_ascii(name).expect("record name"),
        60,
        RData::A(A::new(address[0], address[1], address[2], address[3])),
    )
}

fn ns_record(owner: &str) -> Record {
    Record::from_rdata(
        Name::from_ascii(owner).expect("record name"),
        60,
        RData::NS(NS(Name::from_ascii("ns.example.com.").expect("ns name"))),
    )
}

fn ds_record(owner: &str) -> Record {
    Record::from_rdata(
        Name::from_ascii(owner).expect("record name"),
        60,
        RData::DNSSEC(DNSSECRData::DS(DS::new(
            1,
            Algorithm::RSASHA256,
            DigestType::SHA256,
            vec![0; 32],
        ))),
    )
}

fn dnskey_record(owner: &str) -> Record {
    Record::from_rdata(
        Name::from_ascii(owner).expect("record name"),
        60,
        RData::DNSSEC(DNSSECRData::DNSKEY(DNSKEY::new(
            true,
            true,
            false,
            PublicKeyBuf::new(vec![0], Algorithm::RSASHA256),
        ))),
    )
}

fn nsec_record(owner: &str) -> Record {
    Record::from_rdata(
        Name::from_ascii(owner).expect("record name"),
        60,
        RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
            Name::from_ascii(owner).expect("record name"),
            [RecordType::A],
        ))),
    )
}

fn rrsig_record(owner: &str, covered: RecordType) -> Record {
    let name = Name::from_ascii(owner).expect("record name");
    let input = SigInput {
        type_covered: covered,
        algorithm: Algorithm::RSASHA256,
        num_labels: name.num_labels(),
        original_ttl: 60,
        sig_expiration: SerialNumber::from(0_u32),
        sig_inception: SerialNumber::from(0_u32),
        key_tag: 1,
        signer_name: Name::root(),
    };
    Record::from_rdata(
        name,
        60,
        RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, vec![0]))),
    )
}

fn soa_record(owner: &str) -> Record<SOA> {
    Record::<SOA>::from_rdata(
        Name::from_ascii(owner).expect("record name"),
        300,
        SOA::new(Name::root(), Name::root(), 1, 3600, 600, 86_400, 300),
    )
}

fn query_with_chain(
    name: &str,
    query_type: RecordType,
    closest: Option<Vec<u8>>,
    dnssec_ok: bool,
    checking_disabled: bool,
) -> Message {
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.metadata.checking_disabled = checking_disabled;
    message.add_query(Query::query(
        Name::from_ascii(name).expect("query name"),
        query_type,
    ));

    let mut edns = Edns::new();
    edns.set_version(0);
    edns.set_dnssec_ok(dnssec_ok);
    if let Some(payload) = closest {
        edns.options_mut()
            .insert(EdnsOption::Unknown(EdnsCode::Chain.into(), payload));
    }
    message.set_edns(edns);
    message
}

fn chain_payload(message: &Message) -> Option<Vec<u8>> {
    let option = message.edns.as_ref()?.option(EdnsCode::Chain)?;
    match option {
        EdnsOption::Unknown(code, payload) if *code == u16::from(EdnsCode::Chain) => {
            Some(payload.clone())
        }
        _ => None,
    }
}

fn authority_types(message: &Message) -> Vec<RecordType> {
    message
        .authorities
        .iter()
        .map(Record::record_type)
        .collect()
}

async fn udp_query(address: SocketAddr, message: Message) -> Message {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
    socket
        .send_to(&message.to_vec().expect("encode query"), address)
        .await
        .expect("send query");

    let mut buffer = [0; 4096];
    let (length, _) = tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut buffer))
        .await
        .expect("query timed out")
        .expect("receive response");
    Message::from_vec(&buffer[..length]).expect("decode response")
}

async fn tcp_query(address: SocketAddr, message: Message) -> Message {
    let mut stream = TcpStream::connect(address).await.expect("connect");
    let bytes = message.to_vec().expect("encode query");
    let length = u16::try_from(bytes.len()).expect("query length");
    stream
        .write_all(&length.to_be_bytes())
        .await
        .expect("write length");
    stream.write_all(&bytes).await.expect("write query");

    let mut response_length = [0; 2];
    stream
        .read_exact(&mut response_length)
        .await
        .expect("read response length");
    let mut response = vec![0; usize::from(u16::from_be_bytes(response_length))];
    stream
        .read_exact(&mut response)
        .await
        .expect("read response");
    Message::from_vec(&response).expect("decode response")
}

#[tokio::test]
async fn discovery_returns_empty_chain_without_lookups() {
    for protocol in [Protocol::Udp, Protocol::Tcp] {
        let config = config_for(protocol, "", true);
        let server = start(&config, true).await;
        let request = query_with_chain(
            "www.example.com.",
            RecordType::A,
            Some(Vec::new()),
            true,
            false,
        );
        let response = if protocol == Protocol::Udp {
            udp_query(server.bound_address(), request).await
        } else {
            tcp_query(server.bound_address(), request).await
        };

        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(chain_payload(&response), Some(Vec::new()));
        assert_eq!(
            server.lookups(),
            vec![("www.example.com.".to_owned(), RecordType::A)]
        );
        server.stop().await;
    }
}

#[tokio::test]
async fn full_chain_over_udp_returns_empty_chain() {
    let config = config_for(Protocol::Udp, "", true);
    let server = start(&config, true).await;
    let closest = encode_chain_name(&Name::from_ascii("com.").expect("closest"));
    let request = query_with_chain(
        "www.example.com.",
        RecordType::A,
        Some(closest),
        true,
        false,
    );
    let response = udp_query(server.bound_address(), request).await;

    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(chain_payload(&response), Some(Vec::new()));
    assert_eq!(
        server.lookups(),
        vec![("www.example.com.".to_owned(), RecordType::A)]
    );
    server.stop().await;
}

#[tokio::test]
async fn full_chain_over_tcp_returns_secure_chain() {
    let config = config_for(Protocol::Tcp, "", true);
    let server = start(&config, true).await;
    let closest = encode_chain_name(&Name::from_ascii("com.").expect("closest"));
    let request = query_with_chain(
        "www.example.com.",
        RecordType::A,
        Some(closest),
        true,
        false,
    );
    let response = tcp_query(server.bound_address(), request).await;

    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        chain_payload(&response),
        Some(encode_chain_name(
            &Name::from_ascii("example.com.").expect("chain name")
        ))
    );
    assert!(response.metadata.authentic_data);
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::A)
    );
    let types = authority_types(&response);
    for record_type in [
        RecordType::DS,
        RecordType::DNSKEY,
        RecordType::NS,
        RecordType::RRSIG,
    ] {
        assert!(types.contains(&record_type), "missing {record_type}");
    }
    assert_eq!(
        server.lookups(),
        vec![
            ("www.example.com.".to_owned(), RecordType::A),
            ("example.com.".to_owned(), RecordType::NS),
            ("www.example.com.".to_owned(), RecordType::NS),
            ("example.com.".to_owned(), RecordType::DS),
            ("example.com.".to_owned(), RecordType::DNSKEY),
        ]
    );
    server.stop().await;
}

#[tokio::test]
async fn insecure_chain_includes_ds_proof_and_unsigned_ns() {
    let config = config_for(Protocol::Tcp, "", true);
    let server = start(&config, true).await;
    let closest = encode_chain_name(&Name::from_ascii("example.").expect("closest"));
    let request = query_with_chain(
        "www.insecure.example.",
        RecordType::A,
        Some(closest),
        true,
        false,
    );
    let response = tcp_query(server.bound_address(), request).await;

    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        chain_payload(&response),
        Some(encode_chain_name(
            &Name::from_ascii("insecure.example.").expect("chain name")
        ))
    );
    assert!(!response.metadata.authentic_data);
    let types = authority_types(&response);
    assert!(types.contains(&RecordType::NSEC));
    assert!(types.contains(&RecordType::NS));
    assert!(!types.contains(&RecordType::DNSKEY));
    assert_eq!(
        server.lookups(),
        vec![
            ("www.insecure.example.".to_owned(), RecordType::A),
            ("insecure.example.".to_owned(), RecordType::NS),
            ("www.insecure.example.".to_owned(), RecordType::NS),
            ("insecure.example.".to_owned(), RecordType::DS),
        ]
    );
    server.stop().await;
}

#[tokio::test]
async fn negative_answer_includes_chain_and_original_proof() {
    let config = config_for(Protocol::Tcp, "", true);
    let server = start(&config, true).await;
    let closest = encode_chain_name(&Name::from_ascii("com.").expect("closest"));
    let request = query_with_chain(
        "missing.example.com.",
        RecordType::A,
        Some(closest),
        true,
        false,
    );
    let response = tcp_query(server.bound_address(), request).await;

    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(
        chain_payload(&response),
        Some(encode_chain_name(
            &Name::from_ascii("example.com.").expect("chain name")
        ))
    );
    let types = authority_types(&response);
    assert!(types.contains(&RecordType::NSEC));
    assert!(types.contains(&RecordType::SOA));
    assert!(types.contains(&RecordType::DS));
    assert!(types.contains(&RecordType::DNSKEY));
    assert!(types.contains(&RecordType::NS));
    assert_eq!(
        server.lookups(),
        vec![
            ("missing.example.com.".to_owned(), RecordType::A),
            ("example.com.".to_owned(), RecordType::NS),
            ("missing.example.com.".to_owned(), RecordType::NS),
            ("example.com.".to_owned(), RecordType::DS),
            ("example.com.".to_owned(), RecordType::DNSKEY),
        ]
    );
    server.stop().await;
}

#[tokio::test]
async fn disabled_chain_omits_option() {
    let config = config_for(Protocol::Tcp, "", false);
    let server = start(&config, true).await;
    let closest = encode_chain_name(&Name::from_ascii("com.").expect("closest"));
    let request = query_with_chain(
        "www.example.com.",
        RecordType::A,
        Some(closest),
        true,
        false,
    );
    let response = tcp_query(server.bound_address(), request).await;

    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(chain_payload(&response), None);
    assert_eq!(
        server.lookups(),
        vec![("www.example.com.".to_owned(), RecordType::A)]
    );
    server.stop().await;
}

#[tokio::test]
async fn chain_is_ignored_without_do_or_with_cd() {
    for (dnssec_ok, checking_disabled) in [(false, false), (true, true)] {
        let config = config_for(Protocol::Tcp, "", true);
        let server = start(&config, true).await;
        let closest = encode_chain_name(&Name::from_ascii("com.").expect("closest"));
        let request = query_with_chain(
            "www.example.com.",
            RecordType::A,
            Some(closest),
            dnssec_ok,
            checking_disabled,
        );
        let response = tcp_query(server.bound_address(), request).await;

        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(chain_payload(&response), None);
        assert_eq!(
            server.lookups(),
            vec![("www.example.com.".to_owned(), RecordType::A)]
        );
        server.stop().await;
    }
}

#[tokio::test]
async fn malformed_chain_returns_formerr_without_resolution() {
    let config = config_for(Protocol::Tcp, "", true);
    let server = start(&config, true).await;
    let request = query_with_chain(
        "www.example.com.",
        RecordType::A,
        Some(vec![0xc0, 0x00]),
        true,
        false,
    );
    let response = tcp_query(server.bound_address(), request).await;

    assert_eq!(response.metadata.response_code, ResponseCode::FormErr);
    assert_eq!(chain_payload(&response), None);
    assert!(server.lookups().is_empty());
    server.stop().await;
}

#[tokio::test]
async fn closest_name_outside_query_returns_empty_chain() {
    let config = config_for(Protocol::Tcp, "", true);
    let server = start(&config, true).await;
    let closest = encode_chain_name(&Name::from_ascii("other.").expect("closest"));
    let request = query_with_chain(
        "www.example.com.",
        RecordType::A,
        Some(closest),
        true,
        false,
    );
    let response = tcp_query(server.bound_address(), request).await;

    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(chain_payload(&response), Some(Vec::new()));
    assert_eq!(
        server.lookups(),
        vec![("www.example.com.".to_owned(), RecordType::A)]
    );
    server.stop().await;
}

#[tokio::test]
async fn rate_limited_chain_lookup_returns_empty_chain() {
    let config = config_for(Protocol::Tcp, "limits = { qps = 1, burst = 1 }", true);
    let server = start(&config, true).await;
    let closest = encode_chain_name(&Name::from_ascii("com.").expect("closest"));
    let request = query_with_chain(
        "www.example.com.",
        RecordType::A,
        Some(closest),
        true,
        false,
    );
    let response = tcp_query(server.bound_address(), request).await;

    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(chain_payload(&response), Some(Vec::new()));
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::A)
    );
    assert_eq!(
        server.lookups(),
        vec![("www.example.com.".to_owned(), RecordType::A)]
    );
    server.stop().await;
}

#[tokio::test]
async fn chain_subqueries_run_concurrently() {
    let config = config_for(Protocol::Tcp, "", true);
    let server = start_with_delay(&config, true, Duration::from_millis(50)).await;
    let closest = encode_chain_name(&Name::from_ascii("example.com.").expect("closest"));
    let request = query_with_chain(
        "a.b.c.example.com.",
        RecordType::A,
        Some(closest),
        true,
        false,
    );

    let started = std::time::Instant::now();
    let response = tcp_query(server.bound_address(), request).await;
    let elapsed = started.elapsed();

    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        chain_payload(&response),
        Some(encode_chain_name(
            &Name::from_ascii("a.b.c.example.com.").expect("deepest cut")
        ))
    );
    let peak = server.peak_active_lookups();
    assert!(
        peak >= 2,
        "expected concurrent subqueries, peak={peak}, elapsed={elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(350),
        "chain took {elapsed:?} with peak={peak}"
    );

    server.stop().await;
}
