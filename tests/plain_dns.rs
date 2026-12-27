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
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use echoic::config::{Config, Protocol};
use echoic::listeners::{ListenerRuntime, start_listener};
use echoic::query::QueryService;
use echoic::recursor::RecursiveResolver;
use echoic::stats::Stats;
use hickory_server::proto::dnssec::Proof;
use hickory_server::proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_server::proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use hickory_server::proto::rr::rdata::{A, AAAA, HTTPS, PTR, SOA, SVCB};
use hickory_server::proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_server::resolver::recursor::{AuthorityData, RecursorError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;

struct MockResolver {
    validating: bool,
    saw_dnssec_ok: AtomicBool,
}

impl MockResolver {
    fn new(validating: bool) -> Self {
        Self {
            validating,
            saw_dnssec_ok: AtomicBool::new(false),
        }
    }
}

#[async_trait]
impl RecursiveResolver for MockResolver {
    async fn resolve(&self, query: Query, dnssec_ok: bool) -> Result<Message, RecursorError> {
        self.saw_dnssec_ok.store(dnssec_ok, Ordering::SeqCst);

        let name = query.name().to_string();
        let mut response = Message::response(0, OpCode::Query);
        response.add_query(query.clone());

        match name.as_str() {
            "alias-order.example." => {
                response.add_answer(a_record("target.example.", [192, 0, 2, 1], Proof::Secure));
                response.add_answer(cname_record(
                    "alias-order.example.",
                    "target.example.",
                    Proof::Secure,
                ));
                Ok(response)
            }
            "via-blocked.example." => {
                response.add_answer(cname_record(
                    "via-blocked.example.",
                    "blocked.example.",
                    Proof::Indeterminate,
                ));
                response.add_answer(a_record(
                    "blocked.example.",
                    [192, 0, 2, 99],
                    Proof::Indeterminate,
                ));
                Ok(response)
            }
            "svc.example." => {
                let record = SVCB::new(1, Name::root(), Vec::new());
                response.add_answer(Record::from_rdata(
                    query.name().clone(),
                    60,
                    match query.query_type() {
                        RecordType::HTTPS => RData::HTTPS(HTTPS(record)),
                        _ => RData::SVCB(record),
                    },
                ));
                Ok(response)
            }
            "via-allowed.example." => {
                response.add_answer(cname_record(
                    "via-allowed.example.",
                    "target.example.",
                    Proof::Indeterminate,
                ));
                response.add_answer(a_record(
                    "target.example.",
                    [192, 0, 2, 1],
                    Proof::Indeterminate,
                ));
                Ok(response)
            }
            "secure.example." => {
                response.add_answer(a_record(&name, [192, 0, 2, 1], Proof::Secure));
                Ok(response)
            }
            "secure-extra.example." => {
                response.add_answer(a_record(&name, [192, 0, 2, 1], Proof::Secure));
                response.add_additional(a_record("extra.example.", [192, 0, 2, 2], Proof::Bogus));
                Ok(response)
            }
            "large.example." => {
                for index in 0..200 {
                    let octet = u8::try_from(index % 250).expect("octet");
                    response.add_answer(a_record(
                        &name,
                        [198, 51, 100, octet],
                        Proof::Indeterminate,
                    ));
                }
                Ok(response)
            }
            "missing.example." => Err(RecursorError::Negative(AuthorityData::new(
                Box::new(query),
                Some(Box::new(soa_record(&name, Proof::Secure))),
                true,
                true,
                None,
            ))),
            "nodata.example." => Err(RecursorError::Negative(AuthorityData::new(
                Box::new(query),
                Some(Box::new(soa_record(&name, Proof::Secure))),
                true,
                false,
                None,
            ))),
            "slow.example." => {
                tokio::time::sleep(Duration::from_millis(200)).await;
                response.add_answer(a_record(&name, [192, 0, 2, 10], Proof::Indeterminate));
                Ok(response)
            }
            "fail.example." => Err(RecursorError::Message("mock failure")),
            "bogus.example." => {
                response.add_answer(a_record(&name, [192, 0, 2, 1], Proof::Bogus));
                Ok(response)
            }
            "bogus-negative.example." => Err(RecursorError::Negative(AuthorityData::new(
                Box::new(query),
                Some(Box::new(soa_record(&name, Proof::Bogus))),
                true,
                false,
                None,
            ))),
            _ => {
                response.add_answer(a_record(&name, [192, 0, 2, 10], Proof::Indeterminate));
                Ok(response)
            }
        }
    }

    fn is_validating(&self) -> bool {
        self.validating
    }
}

struct TestServer {
    runtime: ListenerRuntime,
    stats: Arc<Stats>,
    mock: Arc<MockResolver>,
}

impl TestServer {
    async fn stop(self) {
        self.runtime.token.cancel();
        let _ = self.runtime.task.await;
    }
}

fn config_for(protocol: Protocol, listener_extra: &str) -> Config {
    let source = format!(
        r#"
[logging]
level = "off"

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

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

async fn start(protocol: Protocol, validating: bool) -> TestServer {
    let config = config_for(protocol, "");
    start_config(&config, validating, 16).await
}

async fn start_config(config: &Config, validating: bool, inflight: usize) -> TestServer {
    let listener = &config.listeners[0];
    let mock = Arc::new(MockResolver::new(validating));
    let stats = Arc::new(Stats::default());
    let blocklist = echoic::rpz::RpzPolicy::load(
        &config.blocklist.rpz_paths,
        config.blocklist.rpz_origin.as_deref(),
    )
    .expect("rpz policy");
    let service = QueryService::new(
        echoic::recursor::RecursorHandle::new(mock.clone()),
        listener,
        stats.clone(),
        Arc::new(ArcSwap::from_pointee(Arc::new(Semaphore::new(inflight)))),
        &config.server_limits,
        &config.edns,
        &config.chain,
        config.policy.refuse_any,
        config.logging.query_names,
        blocklist,
    );
    let runtime = start_listener(listener, service)
        .await
        .expect("start listener");

    TestServer {
        runtime,
        stats,
        mock,
    }
}

fn query(name: &str, query_type: RecordType) -> Message {
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii(name).expect("query name"),
        query_type,
    ));
    message
}

fn cname_record(name: &str, target: &str, proof: Proof) -> Record {
    let mut record = Record::from_rdata(
        Name::from_ascii(name).expect("record name"),
        60,
        RData::CNAME(hickory_server::proto::rr::rdata::CNAME(
            Name::from_ascii(target).expect("target name"),
        )),
    );
    record.proof = proof;
    record
}

fn a_record(name: &str, address: [u8; 4], proof: Proof) -> Record {
    let mut record = Record::from_rdata(
        Name::from_ascii(name).expect("record name"),
        60,
        RData::A(A::new(address[0], address[1], address[2], address[3])),
    );
    record.proof = proof;
    record
}

fn soa_record(name: &str, proof: Proof) -> Record<SOA> {
    let mut record = Record::<SOA>::from_rdata(
        Name::from_ascii(name).expect("record name"),
        300,
        SOA::new(Name::root(), Name::root(), 1, 3600, 600, 86_400, 300),
    );
    record.proof = proof;
    record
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

async fn udp_query_times_out(address: SocketAddr, message: Message) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
    let result = tokio::time::timeout(Duration::from_millis(250), async {
        socket
            .send_to(&message.to_vec().expect("encode query"), address)
            .await
            .expect("send query");
        let mut buffer = [0; 4096];
        socket.recv_from(&mut buffer).await
    })
    .await;

    assert!(result.is_err(), "expected the query to be dropped");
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
async fn udp_answers_and_counts_served_queries() {
    let server = start(Protocol::Udp, false).await;
    let response = udp_query(
        server.runtime.bound_address,
        query("www.example.", RecordType::A),
    )
    .await;

    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers.len(), 1);
    assert!(!response.metadata.authentic_data);
    assert_eq!(server.stats.snapshot().udp, 1);

    server.stop().await;
}

#[tokio::test]
async fn tcp_answers_and_counts_served_queries() {
    let server = start(Protocol::Tcp, false).await;
    let response = tcp_query(
        server.runtime.bound_address,
        query("www.example.", RecordType::A),
    )
    .await;

    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(server.stats.snapshot().tcp, 1);

    server.stop().await;
}

#[tokio::test]
async fn forwards_dnssec_ok_and_sets_ad_for_secure_answers() {
    let server = start(Protocol::Udp, true).await;

    let mut secure_query = query("secure.example.", RecordType::A);
    let mut edns = Edns::new();
    edns.set_version(0);
    edns.set_max_payload(4096);
    edns.set_dnssec_ok(true);
    secure_query.set_edns(edns);

    let response = udp_query(server.runtime.bound_address, secure_query).await;
    assert!(response.metadata.authentic_data);
    assert!(server.mock.saw_dnssec_ok.load(Ordering::SeqCst));

    let response = udp_query(
        server.runtime.bound_address,
        query("secure.example.", RecordType::A),
    )
    .await;
    assert!(response.metadata.authentic_data);
    assert!(!server.mock.saw_dnssec_ok.load(Ordering::SeqCst));

    server.stop().await;
}

#[tokio::test]
async fn bogus_additional_does_not_fail_secure_answer() {
    let server = start(Protocol::Udp, true).await;
    let response = udp_query(
        server.runtime.bound_address,
        query("secure-extra.example.", RecordType::A),
    )
    .await;

    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.metadata.authentic_data);
    assert_eq!(response.answers.len(), 1);
    assert!(response.additionals.is_empty());
    assert_eq!(ede_info_code(&response), None);
    assert_eq!(server.stats.snapshot().servfail, 0);

    server.stop().await;
}

#[tokio::test]
async fn preserves_negative_soa_and_nxdomain() {
    let server = start(Protocol::Udp, true).await;

    let response = udp_query(
        server.runtime.bound_address,
        query("missing.example.", RecordType::A),
    )
    .await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    assert!(response.metadata.authentic_data);
    assert_eq!(
        response
            .authorities
            .iter()
            .filter(|record| record.record_type() == RecordType::SOA)
            .count(),
        1
    );

    let response = udp_query(
        server.runtime.bound_address,
        query("nodata.example.", RecordType::AAAA),
    )
    .await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.answers.is_empty());
    assert!(response.metadata.authentic_data);
    assert_eq!(
        response
            .authorities
            .iter()
            .filter(|record| record.record_type() == RecordType::SOA)
            .count(),
        1
    );

    server.stop().await;
}

#[tokio::test]
async fn maps_recursor_failures_to_servfail_and_counts_them() {
    let server = start(Protocol::Udp, false).await;
    let mut request = query("fail.example.", RecordType::A);
    request.set_edns(Edns::new());
    let response = udp_query(server.runtime.bound_address, request).await;

    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    let error = response
        .edns
        .as_ref()
        .expect("response edns")
        .option(EdnsCode::Unknown(15))
        .expect("extended DNS error option");
    match error {
        EdnsOption::Unknown(code, value) => {
            assert_eq!(*code, 15);
            assert_eq!(u16::from_be_bytes([value[0], value[1]]), 22);
        }
        other => panic!("unexpected extended DNS error option: {other:?}"),
    }
    assert_eq!(server.stats.snapshot().servfail, 1);

    server.stop().await;
}

#[tokio::test]
async fn truncates_large_udp_responses() {
    let server = start(Protocol::Udp, false).await;
    let response = udp_query(
        server.runtime.bound_address,
        query("large.example.", RecordType::A),
    )
    .await;

    assert!(response.metadata.truncation);
    assert!(response.answers.len() < 200);

    server.stop().await;
}

#[tokio::test]
async fn rejects_invalid_and_unsupported_queries() {
    let server = start(Protocol::Udp, false).await;

    let mut multiple = query("www.example.", RecordType::A);
    multiple.add_query(Query::query(
        Name::from_ascii("other.example.").expect("query name"),
        RecordType::A,
    ));
    assert_eq!(
        udp_query(server.runtime.bound_address, multiple)
            .await
            .metadata
            .response_code,
        ResponseCode::FormErr
    );

    let mut no_recursion = query("www.example.", RecordType::A);
    no_recursion.metadata.recursion_desired = false;
    assert_eq!(
        udp_query(server.runtime.bound_address, no_recursion)
            .await
            .metadata
            .response_code,
        ResponseCode::Refused
    );

    let mut any = query("www.example.", RecordType::ANY);
    any.metadata.recursion_desired = true;
    assert_eq!(
        udp_query(server.runtime.bound_address, any)
            .await
            .metadata
            .response_code,
        ResponseCode::Refused
    );

    let transfer = query("example.", RecordType::AXFR);
    assert_eq!(
        udp_query(server.runtime.bound_address, transfer)
            .await
            .metadata
            .response_code,
        ResponseCode::Refused
    );

    let mut bad_version = query("www.example.", RecordType::A);
    let mut edns = Edns::new();
    edns.set_version(1);
    bad_version.set_edns(edns);
    assert!(matches!(
        udp_query(server.runtime.bound_address, bad_version)
            .await
            .metadata
            .response_code,
        ResponseCode::BADVERS | ResponseCode::BADSIG
    ));

    let mut chaos = query("www.example.", RecordType::A);
    chaos.queries[0].set_query_class(DNSClass::CH);
    assert_eq!(
        udp_query(server.runtime.bound_address, chaos)
            .await
            .metadata
            .response_code,
        ResponseCode::Refused
    );

    let mut status = Message::new(0, MessageType::Query, OpCode::Status);
    status.metadata.recursion_desired = true;
    status.add_query(Query::query(
        Name::from_ascii("www.example.").expect("query name"),
        RecordType::A,
    ));
    assert_eq!(
        udp_query(server.runtime.bound_address, status)
            .await
            .metadata
            .response_code,
        ResponseCode::NotImp
    );

    server.stop().await;
}

#[tokio::test]
async fn svcb_and_https_queries_pass_through() {
    let server = start(Protocol::Udp, false).await;
    for qtype in [RecordType::SVCB, RecordType::HTTPS] {
        let response = udp_query(server.runtime.bound_address, query("svc.example.", qtype)).await;
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        let record = &response.answers[0];
        assert_eq!(record.record_type(), qtype);
        let priority = match &record.data {
            RData::SVCB(svcb) => svcb.svc_priority,
            RData::HTTPS(https) => https.svc_priority,
            other => panic!("unexpected record data: {other:?}"),
        };
        assert_eq!(priority, 1);
    }

    server.stop().await;
}

#[tokio::test]
async fn special_use_names_are_answered_locally() {
    let server = start(Protocol::Udp, false).await;
    let address = server.runtime.bound_address;
    let localhost = Name::from_ascii("localhost.").expect("localhost name");
    let cases: &[(&str, RecordType, ResponseCode, Option<RData>)] = &[
        (
            "foo.localhost.",
            RecordType::A,
            ResponseCode::NoError,
            Some(RData::A(A::new(127, 0, 0, 1))),
        ),
        (
            "foo.localhost.",
            RecordType::AAAA,
            ResponseCode::NoError,
            Some(RData::AAAA(AAAA::new(0, 0, 0, 0, 0, 0, 0, 1))),
        ),
        (
            "localhost.",
            RecordType::PTR,
            ResponseCode::NoError,
            Some(RData::PTR(PTR(localhost.clone()))),
        ),
        ("localhost.", RecordType::TXT, ResponseCode::NoError, None),
        (
            "1.0.0.127.in-addr.arpa.",
            RecordType::PTR,
            ResponseCode::NoError,
            Some(RData::PTR(PTR(localhost.clone()))),
        ),
        (
            "1.0.0.127.in-addr.arpa.",
            RecordType::TXT,
            ResponseCode::NoError,
            None,
        ),
        ("www.invalid.", RecordType::A, ResponseCode::NXDomain, None),
        ("www.test.", RecordType::A, ResponseCode::NXDomain, None),
        ("abcd.onion.", RecordType::A, ResponseCode::NXDomain, None),
        ("host.alt.", RecordType::A, ResponseCode::NXDomain, None),
        ("host.local.", RecordType::A, ResponseCode::NXDomain, None),
        (
            "host.home.arpa.",
            RecordType::A,
            ResponseCode::NXDomain,
            None,
        ),
        (
            "1.1.168.192.in-addr.arpa.",
            RecordType::PTR,
            ResponseCode::NXDomain,
            None,
        ),
    ];
    for (name, qtype, rcode, answer) in cases {
        let response = udp_query(address, query(name, *qtype)).await;
        assert_eq!(response.metadata.response_code, *rcode, "{name} {qtype}");
        match answer {
            Some(expected) => {
                assert_eq!(response.answers.len(), 1, "{name} {qtype}");
                assert_eq!(&response.answers[0].data, expected, "{name} {qtype}");
            }
            None => assert!(response.answers.is_empty(), "{name} {qtype}"),
        }
    }

    let v6_loopback = format!("1{}.ip6.arpa.", ".0".repeat(31));
    let response = udp_query(address, query(&v6_loopback, RecordType::PTR)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers[0].data, RData::PTR(PTR(localhost)));

    server.stop().await;
}

#[tokio::test]
async fn acl_denial_over_tcp_returns_refused_without_counting_served() {
    let config = config_for(Protocol::Tcp, r#"acl = { allow = ["198.51.100.0/24"] }"#);
    let server = start_config(&config, false, 16).await;
    let response = tcp_query(
        server.runtime.bound_address,
        query("www.example.", RecordType::A),
    )
    .await;

    assert_eq!(response.metadata.response_code, ResponseCode::Refused);
    let snapshot = server.stats.snapshot();
    assert_eq!(snapshot.acl_denied, 1);
    assert_eq!(snapshot.tcp, 0);

    server.stop().await;
}

#[tokio::test]
async fn rate_limit_refuses_after_burst_without_counting_served() {
    let config = config_for(Protocol::Tcp, r#"limits = { qps = 1, burst = 1 }"#);
    let server = start_config(&config, false, 16).await;

    let first = tcp_query(
        server.runtime.bound_address,
        query("www.example.", RecordType::A),
    )
    .await;
    assert_eq!(first.metadata.response_code, ResponseCode::NoError);

    let second = tcp_query(
        server.runtime.bound_address,
        query("www.example.", RecordType::A),
    )
    .await;
    assert_eq!(second.metadata.response_code, ResponseCode::Refused);

    let snapshot = server.stats.snapshot();
    assert_eq!(snapshot.rate_limited, 1);
    assert_eq!(snapshot.tcp, 1);

    server.stop().await;
}

#[tokio::test]
async fn query_timeout_returns_servfail_for_slow_upstream() {
    let mut config = config_for(Protocol::Udp, "");
    config.server_limits.query_timeout = Duration::from_millis(50);
    let server = start_config(&config, false, 16).await;

    let response = udp_query(
        server.runtime.bound_address,
        query("slow.example.", RecordType::A),
    )
    .await;

    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    let snapshot = server.stats.snapshot();
    assert_eq!(snapshot.servfail, 1);
    assert_eq!(snapshot.udp, 1);

    server.stop().await;
}

#[tokio::test]
async fn overload_drops_udp_queries_and_counts_them() {
    let config = config_for(Protocol::Udp, "");
    let server = start_config(&config, false, 0).await;
    udp_query_times_out(
        server.runtime.bound_address,
        query("www.example.", RecordType::A),
    )
    .await;

    let snapshot = server.stats.snapshot();
    assert_eq!(snapshot.overloaded, 1);
    assert_eq!(snapshot.udp, 0);

    server.stop().await;
}

#[tokio::test]
async fn edns_padding_pads_response_to_block_size() {
    let server = start(Protocol::Udp, false).await;
    let address = server.runtime.bound_address;

    let mut request = Message::query();
    request.add_query(Query::query(
        Name::from_ascii("example.com.").expect("name"),
        RecordType::A,
    ));
    let mut edns = Edns::new();
    edns.options_mut()
        .insert(EdnsOption::Unknown(EdnsCode::Padding.into(), vec![0; 8]));
    request.set_edns(edns);

    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
    socket
        .send_to(&request.to_vec().expect("encode query"), address)
        .await
        .expect("send query");

    let mut buffer = [0; 4096];
    let (length, _) = tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut buffer))
        .await
        .expect("query timed out")
        .expect("receive response");

    let response = Message::from_vec(&buffer[..length]).expect("decode response");
    assert_eq!(length % 128, 0);
    let padding = response
        .edns
        .as_ref()
        .expect("response edns")
        .option(EdnsCode::Padding)
        .expect("padding option");
    match padding {
        EdnsOption::Unknown(_, bytes) => {
            assert!(!bytes.is_empty());
            assert!(bytes.iter().all(|byte| *byte == 0));
        }
        _ => panic!("unexpected padding option"),
    }

    server.stop().await;
}

#[tokio::test]
async fn edns_padding_random_uses_nonzero_bytes() {
    let mut config = config_for(Protocol::Udp, "");
    config.edns.padding_block_size = 512;
    config.edns.padding_random = true;
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut request = Message::query();
    request.add_query(Query::query(
        Name::from_ascii("example.com.").expect("name"),
        RecordType::A,
    ));
    let mut edns = Edns::new();
    edns.options_mut()
        .insert(EdnsOption::Unknown(EdnsCode::Padding.into(), vec![0; 8]));
    request.set_edns(edns);

    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
    socket
        .send_to(&request.to_vec().expect("encode query"), address)
        .await
        .expect("send query");

    let mut buffer = [0; 4096];
    let (length, _) = tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut buffer))
        .await
        .expect("query timed out")
        .expect("receive response");

    let response = Message::from_vec(&buffer[..length]).expect("decode response");
    assert_eq!(length % 512, 0);
    let padding = response
        .edns
        .as_ref()
        .expect("response edns")
        .option(EdnsCode::Padding)
        .expect("padding option");
    match padding {
        EdnsOption::Unknown(_, bytes) => {
            assert!(!bytes.is_empty());
            assert!(bytes.iter().any(|byte| *byte != 0));
        }
        _ => panic!("unexpected padding option"),
    }

    server.stop().await;
}

#[tokio::test]
async fn tcp_keepalive_is_included_in_tcp_responses() {
    let server = start(Protocol::Tcp, false).await;
    let address = server.runtime.bound_address;

    let mut request = Message::query();
    request.add_query(Query::query(
        Name::from_ascii("example.com.").expect("name"),
        RecordType::A,
    ));
    let mut edns = Edns::new();
    edns.options_mut()
        .insert(EdnsOption::Unknown(EdnsCode::Keepalive.into(), vec![0, 10]));
    request.set_edns(edns);

    let response = tcp_query(address, request).await;
    let keepalive = response
        .edns
        .as_ref()
        .expect("response edns")
        .option(EdnsCode::Keepalive)
        .expect("keepalive option");
    match keepalive {
        EdnsOption::Unknown(code, value) => {
            assert_eq!(*code, u16::from(EdnsCode::Keepalive));
            assert_eq!(u16::from_be_bytes([value[0], value[1]]), 100);
        }
        other => panic!("unexpected keepalive option: {other:?}"),
    }

    let mut request = Message::query();
    request.add_query(Query::query(
        Name::from_ascii("example.com.").expect("name"),
        RecordType::A,
    ));
    request.set_edns(Edns::new());
    let response = tcp_query(address, request).await;
    assert!(
        response
            .edns
            .as_ref()
            .expect("response edns")
            .option(EdnsCode::Keepalive)
            .is_none()
    );

    server.stop().await;
}

#[tokio::test]
async fn ecs_option_is_not_echoed() {
    let server = start(Protocol::Udp, false).await;
    let address = server.runtime.bound_address;

    let mut request = Message::query();
    request.add_query(Query::query(
        Name::from_ascii("example.com.").expect("name"),
        RecordType::A,
    ));
    let mut edns = Edns::new();
    edns.set_dnssec_ok(true);
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
            24,
            0,
        )));
    edns.options_mut()
        .insert(EdnsOption::Unknown(10, vec![1, 2, 3, 4]));
    request.set_edns(edns);

    let response = udp_query(address, request).await;
    let edns = response.edns.as_ref().expect("response edns");
    assert!(edns.option(EdnsCode::Subnet).is_none());
    assert!(edns.option(EdnsCode::Unknown(10)).is_none());
    assert!(edns.flags().dnssec_ok);

    server.stop().await;
}

#[tokio::test]
async fn rpz_filters_and_redirects() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
blocked.example.com CNAME .
*.ads.example.com CNAME .
redirect.example.com CNAME target.example.com.
local.example.com A 127.0.0.1
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut blocked = Message::query();
    blocked.metadata.recursion_desired = true;
    blocked.add_query(Query::query(
        Name::from_ascii("blocked.example.com.").expect("name"),
        RecordType::A,
    ));
    blocked.set_edns(Edns::new());
    let response = udp_query(address, blocked).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);

    let mut wildcard = Message::query();
    wildcard.metadata.recursion_desired = true;
    wildcard.add_query(Query::query(
        Name::from_ascii("foo.bar.ads.example.com.").expect("name"),
        RecordType::A,
    ));
    wildcard.set_edns(Edns::new());
    let response = udp_query(address, wildcard).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);

    let mut redirect = Message::query();
    redirect.metadata.recursion_desired = true;
    redirect.add_query(Query::query(
        Name::from_ascii("redirect.example.com.").expect("name"),
        RecordType::A,
    ));
    redirect.set_edns(Edns::new());
    let response = udp_query(address, redirect).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::CNAME)
    );

    let mut local = Message::query();
    local.metadata.recursion_desired = true;
    local.add_query(Query::query(
        Name::from_ascii("local.example.com.").expect("name"),
        RecordType::A,
    ));
    local.set_edns(Edns::new());
    let response = udp_query(address, local).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.answers.iter().any(|record| {
        record.record_type() == RecordType::A && record.name.to_string() == "local.example.com."
    }));

    server.stop().await;
}

#[tokio::test]
async fn rpz_blocks_cname_targets_in_recursive_answers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
blocked.example CNAME .
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut blocked = query("via-blocked.example.", RecordType::A);
    blocked.set_edns(Edns::new());
    let response = udp_query(address, blocked).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    assert!(response.answers.is_empty());
    assert_eq!(server.stats.snapshot().blocked, 1);

    let allowed = udp_query(address, query("via-allowed.example.", RecordType::A)).await;
    assert_eq!(allowed.metadata.response_code, ResponseCode::NoError);
    assert!(allowed.answers.iter().any(|record| {
        record.record_type() == RecordType::A && record.name.to_string() == "target.example."
    }));
    assert_eq!(server.stats.snapshot().blocked, 1);

    server.stop().await;
}

#[tokio::test]
async fn rpz_wildcard_does_not_match_partial_label() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
*.example.com CNAME .
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut blocked = Message::query();
    blocked.metadata.recursion_desired = true;
    blocked.add_query(Query::query(
        Name::from_ascii("bar.example.com.").expect("name"),
        RecordType::A,
    ));
    blocked.set_edns(Edns::new());
    let response = udp_query(address, blocked).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);

    let mut allowed = Message::query();
    allowed.metadata.recursion_desired = true;
    allowed.add_query(Query::query(
        Name::from_ascii("fooexample.com.").expect("name"),
        RecordType::A,
    ));
    allowed.set_edns(Edns::new());
    let response = udp_query(address, allowed).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(!response.answers.is_empty());

    server.stop().await;
}

#[tokio::test]
async fn rpz_preserves_redirect_ttl() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
redirect.example.com 600 CNAME target.example.com.
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut query_message = Message::query();
    query_message.metadata.recursion_desired = true;
    query_message.add_query(Query::query(
        Name::from_ascii("redirect.example.com.").expect("name"),
        RecordType::A,
    ));
    query_message.set_edns(Edns::new());
    let response = udp_query(address, query_message).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    let cname = response
        .answers
        .iter()
        .find(|record| record.record_type() == RecordType::CNAME)
        .expect("cname");
    assert_eq!(cname.ttl, 600);

    server.stop().await;
}

#[tokio::test]
async fn rpz_apex_trigger_uses_local_data() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
@ A 127.0.0.1
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut query_message = Message::query();
    query_message.metadata.recursion_desired = true;
    query_message.add_query(Query::query(Name::root(), RecordType::A));
    query_message.set_edns(Edns::new());
    let response = udp_query(address, query_message).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.answers.iter().any(|record| {
        record.record_type() == RecordType::A && record.data.to_string() == "127.0.0.1"
    }));

    server.stop().await;
}

#[tokio::test]
async fn rpz_configured_origin_works() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
 300
rpz.local. SOA localhost. root.localhost. 1 1h 15m 30d 2h
rpz.local. NS localhost.
redirect.example.com.rpz.local. 600 CNAME target.example.com.
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]
rpz_origin = "rpz.local."

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut query_message = Message::query();
    query_message.metadata.recursion_desired = true;
    query_message.add_query(Query::query(
        Name::from_ascii("redirect.example.com.").expect("name"),
        RecordType::A,
    ));
    query_message.set_edns(Edns::new());
    let response = udp_query(address, query_message).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::CNAME)
    );

    server.stop().await;
}

#[tokio::test]
async fn rpz_nodata_returns_no_answers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
nodata.example.com CNAME *.
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("nodata.example.com.").expect("name"),
        RecordType::A,
    ));
    message.set_edns(Edns::new());
    let response = udp_query(address, message).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.answers.is_empty());

    server.stop().await;
}

#[tokio::test]
async fn rpz_passthru_allows_normal_resolution() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
allowed.example.com CNAME rpz-passthru.
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("allowed.example.com.").expect("name"),
        RecordType::A,
    ));
    message.set_edns(Edns::new());
    let response = udp_query(address, message).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(!response.answers.is_empty());

    server.stop().await;
}

#[tokio::test]
async fn rpz_drop_udp_returns_no_response() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
drop.example.com CNAME rpz-drop.
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("drop.example.com.").expect("name"),
        RecordType::A,
    ));
    message.set_edns(Edns::new());
    udp_query_times_out(address, message).await;

    server.stop().await;
}

#[tokio::test]
async fn rpz_tcp_only_udp_is_truncated() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
tcp.example.com CNAME rpz-tcp-only.
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("tcp.example.com.").expect("name"),
        RecordType::A,
    ));
    message.set_edns(Edns::new());
    let response = udp_query(address, message).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.metadata.truncation);

    server.stop().await;
}

#[tokio::test]
async fn rpz_local_data_supports_cname_and_txt() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
cname.example.com CNAME target.example.com.
text.example.com TXT "blocked"
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut cname_query = Message::query();
    cname_query.metadata.recursion_desired = true;
    cname_query.add_query(Query::query(
        Name::from_ascii("cname.example.com.").expect("name"),
        RecordType::CNAME,
    ));
    cname_query.set_edns(Edns::new());
    let response = udp_query(address, cname_query).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::CNAME)
    );

    let mut txt_query = Message::query();
    txt_query.metadata.recursion_desired = true;
    txt_query.add_query(Query::query(
        Name::from_ascii("text.example.com.").expect("name"),
        RecordType::TXT,
    ));
    txt_query.set_edns(Edns::new());
    let response = udp_query(address, txt_query).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::TXT)
    );

    server.stop().await;
}

#[tokio::test]
async fn rpz_local_data_answers_any() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
many.example.com A 192.0.2.50
many.example.com TXT "blocked"
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[policy]
refuse_any = false

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("many.example.com.").expect("name"),
        RecordType::ANY,
    ));
    message.set_edns(Edns::new());
    let response = udp_query(address, message).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::A)
    );
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::TXT)
    );

    server.stop().await;
}

#[tokio::test]
async fn rpz_redirect_failure_returns_servfail() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
redirect.example.com CNAME fail.example.
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("redirect.example.com.").expect("name"),
        RecordType::A,
    ));
    message.set_edns(Edns::new());
    let response = udp_query(address, message).await;
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);

    server.stop().await;
}

#[tokio::test]
async fn rpz_multiple_files_use_first_exact_trigger() {
    let dir = tempfile::tempdir().expect("tempdir");
    let first = dir.path().join("first.rpz");
    let second = dir.path().join("second.rpz");
    std::fs::write(
        &first,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
example.com CNAME .
"#,
    )
    .expect("write first");
    std::fs::write(
        &second,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
example.com CNAME rpz-passthru.
"#,
    )
    .expect("write second");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}", "{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        first.display(),
        second.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("example.com.").expect("name"),
        RecordType::A,
    ));
    message.set_edns(Edns::new());
    let response = udp_query(address, message).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);

    server.stop().await;
}

#[tokio::test]
async fn rpz_wildcard_more_specific_wins() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
*.com CNAME .
*.example.com CNAME rpz-passthru.
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut specific = Message::query();
    specific.metadata.recursion_desired = true;
    specific.add_query(Query::query(
        Name::from_ascii("host.example.com.").expect("name"),
        RecordType::A,
    ));
    specific.set_edns(Edns::new());
    let response = udp_query(address, specific).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(!response.answers.is_empty());

    let mut broad = Message::query();
    broad.metadata.recursion_desired = true;
    broad.add_query(Query::query(
        Name::from_ascii("host.other.com.").expect("name"),
        RecordType::A,
    ));
    broad.set_edns(Edns::new());
    let response = udp_query(address, broad).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);

    server.stop().await;
}

#[tokio::test]
async fn rpz_invalid_origin_is_rejected() {
    let source = r#"
[logging]
level = "off"

[blocklist]
rpz_origin = "not-a-fqdn"

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#;
    assert!(Config::from_toml_str(source).is_err());
}

#[tokio::test]
async fn rpz_blocks_increment_stats() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
blocked.example.com CNAME .
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("blocked.example.com.").expect("name"),
        RecordType::A,
    ));
    message.set_edns(Edns::new());
    let response = udp_query(address, message).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(server.stats.snapshot().blocked, 1);

    server.stop().await;
}

fn ede_info_code(response: &Message) -> Option<u16> {
    response
        .edns
        .as_ref()?
        .option(EdnsCode::Unknown(15))
        .and_then(|option| match option {
            EdnsOption::Unknown(_, bytes) if bytes.len() >= 2 => {
                Some(u16::from_be_bytes([bytes[0], bytes[1]]))
            }
            _ => None,
        })
}

#[tokio::test]
async fn rpz_responses_include_extended_dns_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
nxdomain.example.com CNAME .
nodata.example.com CNAME *.
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut nxdomain = Message::query();
    nxdomain.metadata.recursion_desired = true;
    nxdomain.add_query(Query::query(
        Name::from_ascii("nxdomain.example.com.").expect("name"),
        RecordType::A,
    ));
    nxdomain.set_edns(Edns::new());
    let response = udp_query(address, nxdomain).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(ede_info_code(&response), Some(17));

    let mut nodata = Message::query();
    nodata.metadata.recursion_desired = true;
    nodata.add_query(Query::query(
        Name::from_ascii("nodata.example.com.").expect("name"),
        RecordType::A,
    ));
    nodata.set_edns(Edns::new());
    let response = udp_query(address, nodata).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(ede_info_code(&response), Some(15));

    server.stop().await;
}

#[tokio::test]
async fn rpz_ede_is_absent_without_request_edns() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
blocked.example.com CNAME .
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("blocked.example.com.").expect("name"),
        RecordType::A,
    ));
    let response = udp_query(address, message).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    assert!(response.edns.is_none());

    server.stop().await;
}

#[tokio::test]
async fn dnssec_bogus_includes_extended_dns_error() {
    let source = r#"
[logging]
level = "off"

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = true

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#;
    let config = Config::from_toml_str(source).expect("config");
    let server = start_config(&config, true, 16).await;
    let address = server.runtime.bound_address;

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("bogus.example.").expect("name"),
        RecordType::A,
    ));
    message.set_edns(Edns::new());
    let response = udp_query(address, message).await;
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(ede_info_code(&response), Some(6));

    server.stop().await;
}

#[tokio::test]
async fn dnssec_bogus_negative_includes_extended_dns_error() {
    let source = r#"
[logging]
level = "off"

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = true

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#;
    let config = Config::from_toml_str(source).expect("config");
    let server = start_config(&config, true, 16).await;
    let address = server.runtime.bound_address;

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("bogus-negative.example.").expect("name"),
        RecordType::A,
    ));
    message.set_edns(Edns::new());
    let response = udp_query(address, message).await;
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(ede_info_code(&response), Some(6));

    server.stop().await;
}

#[tokio::test]
async fn rpz_tcp_only_udp_includes_extended_dns_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
tcp.example.com CNAME rpz-tcp-only.
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("tcp.example.com.").expect("name"),
        RecordType::A,
    ));
    message.set_edns(Edns::new());
    let response = udp_query(address, message).await;
    assert!(response.metadata.truncation);
    assert_eq!(ede_info_code(&response), Some(15));

    server.stop().await;
}

#[tokio::test]
async fn rpz_empty_local_data_includes_extended_dns_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
local.example.com A 127.0.0.1
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("local.example.com.").expect("name"),
        RecordType::AAAA,
    ));
    message.set_edns(Edns::new());
    let response = udp_query(address, message).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.answers.is_empty());
    assert_eq!(ede_info_code(&response), Some(15));

    server.stop().await;
}

#[tokio::test]
async fn normal_response_has_no_extended_dns_error() {
    let config = config_for(Protocol::Udp, "");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("normal.example.").expect("name"),
        RecordType::A,
    ));
    message.set_edns(Edns::new());
    let response = udp_query(address, message).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(ede_info_code(&response), None);

    server.stop().await;
}

#[tokio::test]
async fn rpz_passthru_has_no_extended_dns_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
allowed.example.com CNAME rpz-passthru.
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("allowed.example.com.").expect("name"),
        RecordType::A,
    ));
    message.set_edns(Edns::new());
    let response = udp_query(address, message).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(ede_info_code(&response), None);

    server.stop().await;
}

#[tokio::test]
async fn rpz_redirect_failure_includes_extended_dns_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
redirect.example.com CNAME fail.example.
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("redirect.example.com.").expect("name"),
        RecordType::A,
    ));
    message.set_edns(Edns::new());
    let response = udp_query(address, message).await;
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(ede_info_code(&response), Some(22));

    server.stop().await;
}

#[tokio::test]
async fn rpz_client_ede_is_replaced() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpz_path = dir.path().join("block.rpz");
    std::fs::write(
        &rpz_path,
        r#"
$ORIGIN rpz.local.
$TTL 300
@ SOA localhost. root.localhost. 1 1h 15m 30d 2h
  NS localhost.
blocked.example.com CNAME .
"#,
    )
    .expect("write rpz");

    let source = format!(
        r#"
[logging]
level = "off"

[blocklist]
rpz_paths = ["{}"]

[server_limits]
max_udp_payload = 512
query_timeout = "2s"

[dnssec]
enabled = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
        rpz_path.display()
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start_config(&config, false, 16).await;
    let address = server.runtime.bound_address;

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("blocked.example.com.").expect("name"),
        RecordType::A,
    ));
    let mut edns = Edns::new();
    edns.options_mut().insert(EdnsOption::Unknown(
        EdnsCode::Unknown(15).into(),
        vec![0, 99, b'x'],
    ));
    message.set_edns(edns);
    let response = udp_query(address, message).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    let ede = response
        .edns
        .as_ref()
        .and_then(|edns| edns.option(EdnsCode::Unknown(15)))
        .and_then(|option| match option {
            EdnsOption::Unknown(_, bytes) => Some(bytes.clone()),
            _ => None,
        })
        .expect("ede");
    assert_eq!(
        ede,
        vec![0, 17, b'F', b'i', b'l', b't', b'e', b'r', b'e', b'd']
    );

    server.stop().await;
}

#[tokio::test]
async fn tcp_connection_limit_preserves_existing_connections() {
    let config = config_for(Protocol::Tcp, "limits = { max_connections = 1 }");
    let server = start_config(&config, false, 16).await;
    let mut first = TcpStream::connect(server.runtime.bound_address)
        .await
        .unwrap();
    let bytes = query("www.example.", RecordType::A).to_vec().unwrap();
    first.write_u16(bytes.len() as u16).await.unwrap();
    first.write_all(&bytes).await.unwrap();
    let length = first.read_u16().await.unwrap();
    let mut response = vec![0; usize::from(length)];
    first.read_exact(&mut response).await.unwrap();
    let mut second = TcpStream::connect(server.runtime.bound_address)
        .await
        .unwrap();
    let mut byte = [0];
    let closed = tokio::time::timeout(Duration::from_secs(1), second.read(&mut byte))
        .await
        .unwrap();
    assert!(matches!(closed, Ok(0) | Err(_)));
    first.write_u16(bytes.len() as u16).await.unwrap();
    first.write_all(&bytes).await.unwrap();
    assert!(first.read_u16().await.unwrap() > 0);
    server.stop().await;
}

#[tokio::test]
async fn tcp_idle_timeout_uses_listener_state() {
    let mut config = config_for(Protocol::Tcp, "");
    config.server_limits.idle_timeout = Duration::from_millis(100);
    let server = start_config(&config, false, 16).await;
    let mut stream = TcpStream::connect(server.runtime.bound_address)
        .await
        .unwrap();
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), stream.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    server.stop().await;
}

#[tokio::test]
async fn tcp_partial_frame_survives_another_query_completing() {
    let server = start(Protocol::Tcp, false).await;
    let mut stream = TcpStream::connect(server.runtime.bound_address)
        .await
        .unwrap();
    let first = query("slow.example.", RecordType::A).to_vec().unwrap();
    let second = query("www.example.", RecordType::A).to_vec().unwrap();
    stream.write_u16(first.len() as u16).await.unwrap();
    stream.write_all(&first).await.unwrap();
    stream.write_u16(second.len() as u16).await.unwrap();
    let split = second.len() / 2;
    stream.write_all(&second[..split]).await.unwrap();
    let length = stream.read_u16().await.unwrap();
    let mut response = vec![0; usize::from(length)];
    stream.read_exact(&mut response).await.unwrap();
    stream.write_all(&second[split..]).await.unwrap();
    let length = tokio::time::timeout(Duration::from_secs(1), stream.read_u16())
        .await
        .unwrap()
        .unwrap();
    response.resize(usize::from(length), 0);
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(
        Message::from_vec(&response).unwrap().queries[0]
            .name()
            .to_string(),
        "www.example."
    );
    server.stop().await;
}

#[tokio::test]
async fn validated_answers_put_cnames_before_target_addresses() {
    let server = start(Protocol::Tcp, true).await;
    let response = tcp_query(
        server.runtime.bound_address,
        query("alias-order.example.", RecordType::A),
    )
    .await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.metadata.authentic_data);
    assert_eq!(response.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(response.answers[1].record_type(), RecordType::A);
    server.stop().await;
}
