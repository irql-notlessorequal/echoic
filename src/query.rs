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
use std::collections::HashMap;
use std::iter;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use governor::clock::Clock;
use hickory_server::net::runtime::Time;
use hickory_server::net::{DnsError, NetError};
use hickory_server::proto::op::{
    Edns, Header, HeaderCounts, MessageType, Metadata, OpCode, ResponseCode,
};
use hickory_server::proto::rr::rdata::SOA;
use hickory_server::proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_server::proto::rr::{DNSClass, Name, Record, RecordType};
use hickory_server::resolver::recursor::RecursorError;
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use hickory_server::zone_handler::{MessageResponseBuilder, Queries};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::chain::{CHAIN_BUILD_TIMEOUT, ChainReply, ChainRequest, build_chain};
use crate::config::{AclConfig, ChainConfig, EdnsConfig, ListenerConfig, Protocol, ServerLimits};
use crate::dnssec::message_is_bogus;
use crate::net::normalize_ip;
use crate::rate_limit::{KeyedRateLimiter, RateKey, keyed_limiter};
use crate::recursor::{RecursiveResolver, RecursorHandle};
use crate::stats::Stats;

const KEEPALIVE_TIMEOUT_UNIT_MS: u128 = 100;
const WARNING_BURST: usize = 3;
const WARNING_WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum WarningKind {
    DnssecBogus,
    RecursiveFailure,
    QueryTimeout,
}

impl WarningKind {
    fn label(self) -> &'static str {
        match self {
            Self::DnssecBogus => "DNSSEC validation failed",
            Self::RecursiveFailure => "recursive query failed",
            Self::QueryTimeout => "query timed out",
        }
    }
}

#[derive(Debug)]
struct ThrottleState {
    window_start: Instant,
    emitted: usize,
    suppressed: usize,
}

#[derive(Debug, Default)]
struct WarningThrottle {
    states: Mutex<HashMap<WarningKind, ThrottleState>>,
}

enum ThrottleDecision {
    Emit,
    Summary(usize),
    Suppress,
}

impl WarningThrottle {
    fn decide(&self, kind: WarningKind) -> ThrottleDecision {
        let now = Instant::now();
        let mut states = self.states.lock().expect("warning throttle lock");
        let state = states.entry(kind).or_insert_with(|| ThrottleState {
            window_start: now,
            emitted: 0,
            suppressed: 0,
        });
        if now.duration_since(state.window_start) >= WARNING_WINDOW {
            let suppressed = state.suppressed;
            state.window_start = now;
            state.emitted = 0;
            state.suppressed = 0;
            if suppressed > 0 {
                return ThrottleDecision::Summary(suppressed);
            }
        }
        if state.emitted < WARNING_BURST {
            state.emitted += 1;
            ThrottleDecision::Emit
        } else {
            state.suppressed += 1;
            ThrottleDecision::Suppress
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum ExtendedDnsError {
    DnssecBogus,
    Blocked,
    Filtered,
    StaleAnswer,
}

impl ExtendedDnsError {
    fn info_code(self) -> u16 {
        match self {
            Self::DnssecBogus => 6,
            Self::Blocked => 15,
            Self::Filtered => 17,
            Self::StaleAnswer => 3,
        }
    }

    fn text(self) -> &'static str {
        match self {
            Self::DnssecBogus => "DNSSEC validation failed",
            Self::Blocked => "Blocked",
            Self::Filtered => "Filtered",
            Self::StaleAnswer => "Stale Answer",
        }
    }

    fn encode(self) -> Vec<u8> {
        let mut bytes = self.info_code().to_be_bytes().to_vec();
        bytes.extend_from_slice(self.text().as_bytes());
        bytes
    }
}

fn rpz_extended_dns_error(action: &crate::rpz::RpzAction) -> Option<ExtendedDnsError> {
    match action {
        crate::rpz::RpzAction::Passthru => None,
        crate::rpz::RpzAction::Nxdomain => Some(ExtendedDnsError::Filtered),
        _ => Some(ExtendedDnsError::Blocked),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionError {
    AclDenied,
    RateLimited,
    Overloaded,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct AdmissionRejection {
    pub reason: AdmissionError,
    pub retry_after: Option<Duration>,
}

#[derive(Clone)]
pub struct ListenerQueryState {
    pub acl: Arc<AclConfig>,
    pub rate_limiter: Arc<KeyedRateLimiter>,
    pub refuse_any: bool,
    pub max_udp_payload: u16,
    pub query_timeout: Duration,
    pub idle_timeout: Duration,
    pub query_names: bool,
    pub require_dot_alpn: bool,
    pub edns_padding_block_size: usize,
    pub edns_padding_random: bool,
    pub blocklist: Arc<crate::rpz::RpzPolicy>,
    pub chain_enabled: bool,
}

fn padding_requested(request: &Request, state: &ListenerQueryState) -> bool {
    state.edns_padding_block_size != 0
        && request
            .edns
            .as_ref()
            .is_some_and(|edns| edns.option(EdnsCode::Padding).is_some())
}

const PADDING_OPTION_HEADER_LEN: usize = 4;

fn padding_len(state: &ListenerQueryState, base_len: usize) -> usize {
    let block_size = state.edns_padding_block_size;
    (block_size - ((base_len + PADDING_OPTION_HEADER_LEN) % block_size)) % block_size
}

fn padding_fits_transport(
    protocol: Protocol,
    base_len: usize,
    pad_len: usize,
    udp_cap: usize,
) -> bool {
    protocol != Protocol::Udp || base_len + PADDING_OPTION_HEADER_LEN + pad_len <= udp_cap
}

fn udp_payload_cap(request: &Request, state: &ListenerQueryState) -> usize {
    let cap = request
        .edns
        .as_ref()
        .map(|edns| edns.max_payload().clamp(512, state.max_udp_payload))
        .unwrap_or(512);
    usize::from(cap)
}

pub(crate) fn remaining_timeout(started: Instant, limit: Duration) -> Duration {
    limit.checked_sub(started.elapsed()).unwrap_or_default()
}

fn chain_deadline(started: Instant, state: &ListenerQueryState) -> Instant {
    (started + state.query_timeout).min(Instant::now() + CHAIN_BUILD_TIMEOUT)
}

fn padding_bytes(state: &ListenerQueryState, len: usize) -> Vec<u8> {
    let mut padding = vec![0; len];
    if state.edns_padding_random
        && let Err(error) = getrandom::fill(&mut padding)
    {
        tracing::debug!(%error, "failed to generate random EDNS padding");
        padding.fill(0);
    }
    padding
}

pub struct QueryService {
    resolver: RecursorHandle,
    listener_name: String,
    protocol: Protocol,
    state: Arc<ArcSwap<ListenerQueryState>>,
    stats: Arc<Stats>,
    inflight: Arc<ArcSwap<Arc<Semaphore>>>,
    warnings: Arc<WarningThrottle>,
}

impl QueryService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        resolver: RecursorHandle,
        listener: &ListenerConfig,
        stats: Arc<Stats>,
        inflight: Arc<ArcSwap<Arc<Semaphore>>>,
        server_limits: &ServerLimits,
        edns: &EdnsConfig,
        chain: &ChainConfig,
        refuse_any: bool,
        query_names: bool,
        blocklist: Arc<crate::rpz::RpzPolicy>,
    ) -> Self {
        let limits = listener.limits.effective(listener.protocol);
        let state = ListenerQueryState {
            acl: Arc::new(listener.acl.clone()),
            rate_limiter: Arc::new(keyed_limiter(limits.qps, limits.burst)),
            refuse_any,
            max_udp_payload: server_limits.max_udp_payload,
            query_timeout: server_limits.query_timeout,
            idle_timeout: server_limits.idle_timeout,
            query_names,
            require_dot_alpn: listener.require_dot_alpn,
            edns_padding_block_size: edns.padding_block_size,
            edns_padding_random: edns.padding_random,
            blocklist,
            chain_enabled: chain.enabled,
        };

        Self {
            resolver,
            listener_name: listener.name.clone(),
            protocol: listener.protocol,
            state: Arc::new(ArcSwap::from_pointee(state)),
            stats,
            inflight,
            warnings: Arc::new(WarningThrottle::default()),
        }
    }

    fn log_warning<F>(&self, kind: WarningKind, detail: F)
    where
        F: FnOnce(),
    {
        match self.warnings.decide(kind) {
            ThrottleDecision::Emit => detail(),
            ThrottleDecision::Summary(count) => tracing::warn!(
                listener = %self.listener_name,
                kind = kind.label(),
                suppressed = count,
                "warning summary"
            ),
            ThrottleDecision::Suppress => {}
        }
    }

    pub fn rate_limiter(&self) -> Arc<KeyedRateLimiter> {
        self.state.load().rate_limiter.clone()
    }

    pub fn state(&self) -> Arc<ArcSwap<ListenerQueryState>> {
        self.state.clone()
    }

    pub fn inflight(&self) -> Arc<Semaphore> {
        Arc::clone(&*self.inflight.load())
    }

    pub fn acl(&self) -> Arc<AclConfig> {
        self.state.load().acl.clone()
    }

    pub fn resolver(&self) -> Arc<dyn RecursiveResolver> {
        self.resolver.current()
    }

    pub fn validating(&self) -> bool {
        self.resolver().is_validating()
    }

    pub fn refuse_any(&self) -> bool {
        self.state.load().refuse_any
    }

    pub fn query_names(&self) -> bool {
        self.state.load().query_names
    }

    pub fn edns_padding_block_size(&self) -> usize {
        self.state.load().edns_padding_block_size
    }

    pub fn blocklist(&self) -> Arc<crate::rpz::RpzPolicy> {
        self.state.load().blocklist.clone()
    }

    pub fn max_udp_payload(&self) -> u16 {
        self.state.load().max_udp_payload
    }

    pub fn query_timeout(&self) -> Duration {
        self.state.load().query_timeout
    }

    pub fn idle_timeout(&self) -> Duration {
        self.state.load().idle_timeout
    }

    pub fn stats(&self) -> Arc<Stats> {
        self.stats.clone()
    }

    pub fn snapshot(&self) -> Arc<ListenerQueryState> {
        self.state.load_full()
    }

    pub fn admit(
        &self,
        source: IpAddr,
        state: &ListenerQueryState,
    ) -> Result<OwnedSemaphorePermit, AdmissionError> {
        let inflight = self.inflight();
        self.admit_with(source, state, inflight)
    }

    pub fn admit_with(
        &self,
        source: IpAddr,
        state: &ListenerQueryState,
        inflight: Arc<Semaphore>,
    ) -> Result<OwnedSemaphorePermit, AdmissionError> {
        self.admit_with_retry(source, state, inflight)
            .map_err(|rejection| rejection.reason)
    }

    pub(crate) fn admit_with_retry(
        &self,
        source: IpAddr,
        state: &ListenerQueryState,
        inflight: Arc<Semaphore>,
    ) -> Result<OwnedSemaphorePermit, AdmissionRejection> {
        let source = normalize_ip(source);
        if !state.acl.is_allowed(source, self.protocol) {
            self.stats.record_acl_denied();
            return Err(AdmissionRejection {
                reason: AdmissionError::AclDenied,
                retry_after: None,
            });
        }
        let permit = inflight.try_acquire_owned().map_err(|_| {
            self.stats.record_overloaded();
            AdmissionRejection {
                reason: AdmissionError::Overloaded,
                retry_after: None,
            }
        })?;
        if let Err(until) = state.rate_limiter.check_key(&RateKey::from(source)) {
            self.stats.record_rate_limited();
            return Err(AdmissionRejection {
                reason: AdmissionError::RateLimited,
                retry_after: Some(until.wait_time_from(state.rate_limiter.clock().now())),
            });
        }
        Ok(permit)
    }

    async fn reject<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: R,
        response_code: ResponseCode,
        state: &ListenerQueryState,
        started: Instant,
    ) -> ResponseInfo {
        if self.protocol == Protocol::Udp {
            drop_response(request)
        } else {
            self.send_status_unrecorded(
                request,
                response_handle,
                response_code,
                None,
                &ChainReply::Omit,
                state,
                started,
            )
            .await
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_status<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: R,
        response_code: ResponseCode,
        extended_error: Option<ExtendedDnsError>,
        chain: &ChainReply,
        state: &ListenerQueryState,
        started: Instant,
    ) -> ResponseInfo {
        self.send_status_inner(
            request,
            response_handle,
            response_code,
            extended_error,
            chain,
            state,
            started,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_status_unrecorded<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: R,
        response_code: ResponseCode,
        extended_error: Option<ExtendedDnsError>,
        chain: &ChainReply,
        state: &ListenerQueryState,
        started: Instant,
    ) -> ResponseInfo {
        self.send_status_inner(
            request,
            response_handle,
            response_code,
            extended_error,
            chain,
            state,
            started,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_status_inner<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: R,
        response_code: ResponseCode,
        extended_error: Option<ExtendedDnsError>,
        chain: &ChainReply,
        state: &ListenerQueryState,
        started: Instant,
        counted: bool,
    ) -> ResponseInfo {
        let mut metadata = Metadata::response_from_request(&request.metadata);
        metadata.recursion_available = true;
        metadata.response_code = response_code;

        let mut message = hickory_server::proto::op::Message::response(
            request.metadata.id,
            request.metadata.op_code,
        );
        message.metadata = metadata;
        self.send_response(
            request,
            response_handle,
            message,
            extended_error,
            chain,
            state,
            started,
            counted,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_message<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: R,
        mut message: hickory_server::proto::op::Message,
        extended_error: Option<ExtendedDnsError>,
        mut chain: ChainReply,
        state: &ListenerQueryState,
        validating: bool,
        started: Instant,
    ) -> ResponseInfo {
        message.authorities.extend(chain.take_authorities());

        if validating {
            if message_is_bogus(&message) {
                let answer_types = bogus_record_types(&message.answers);
                let authority_types = bogus_record_types(&message.authorities);
                self.log_warning(WarningKind::DnssecBogus, || {
                    tracing::warn!(
                        listener = %self.listener_name,
                        answer_types = ?answer_types,
                        authority_types = ?authority_types,
                        "DNSSEC validation failed"
                    );
                });
                return self
                    .send_status(
                        request,
                        response_handle,
                        ResponseCode::ServFail,
                        Some(ExtendedDnsError::DnssecBogus),
                        &chain.error_reply(),
                        state,
                        started,
                    )
                    .await;
            }

            if message
                .additionals
                .iter()
                .any(|record| record.proof.is_bogus())
            {
                let record_types = bogus_record_types(&message.additionals);
                tracing::debug!(
                    listener = %self.listener_name,
                    record_types = ?record_types,
                    "dropping bogus DNSSEC additional records"
                );
                message
                    .additionals
                    .retain(|record| !record.proof.is_bogus());
            }
        }

        order_cname_chain(&mut message.answers, request.queries.queries()[0].name());

        let response_code = message.metadata.response_code;
        let mut metadata = Metadata::response_from_request(&request.metadata);
        metadata.recursion_available = true;
        metadata.response_code = response_code;
        metadata.authentic_data = validating
            && matches!(
                response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            )
            && message_is_secure(&message);

        message.metadata = metadata;
        self.send_response(
            request,
            response_handle,
            message,
            extended_error,
            &chain,
            state,
            started,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_response<R: ResponseHandler>(
        &self,
        request: &Request,
        mut response_handle: R,
        message: hickory_server::proto::op::Message,
        extended_error: Option<ExtendedDnsError>,
        chain: &ChainReply,
        state: &ListenerQueryState,
        started: Instant,
        counted: bool,
    ) -> ResponseInfo {
        let metadata = message.metadata;
        let mut edns = response_edns(request, state, self.protocol, extended_error, chain);
        if let Some(edns) = &mut edns {
            edns.options_mut().remove(EdnsCode::Padding);
            if padding_requested(request, state) {
                let measurement = MessageResponseBuilder::new(&request.queries, Some(edns)).build(
                    metadata,
                    &message.answers,
                    &message.authorities,
                    iter::empty::<&Record>(),
                    &message.additionals,
                );
                let mut bytes = Vec::new();
                let mut encoder =
                    hickory_server::proto::serialize::binary::BinEncoder::new(&mut bytes);
                match measurement.destructive_emit(&mut encoder) {
                    Ok(_) => {
                        let pad_len = padding_len(state, bytes.len());
                        let fits_udp_cap = padding_fits_transport(
                            self.protocol,
                            bytes.len(),
                            pad_len,
                            udp_payload_cap(request, state),
                        );
                        if fits_udp_cap {
                            edns.options_mut().insert(EdnsOption::Unknown(
                                EdnsCode::Padding.into(),
                                padding_bytes(state, pad_len),
                            ));
                        }
                    }
                    Err(error) => tracing::debug!(%error, "failed to measure DNS response padding"),
                }
            }
        }
        let response = MessageResponseBuilder::new(&request.queries, edns.as_ref()).build(
            metadata,
            &message.answers,
            &message.authorities,
            iter::empty::<&Record>(),
            &message.additionals,
        );
        match response_handle.send_response(response).await {
            Ok(info) => {
                self.record_response(
                    request,
                    metadata.response_code,
                    state,
                    started,
                    metadata.authentic_data,
                    counted,
                );
                info
            }
            Err(error) => {
                tracing::warn!(listener = %self.listener_name, %error, "failed to send DNS response");
                drop_response(request)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_negative<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: R,
        negative: NegativeResponse,
        mut chain: ChainReply,
        state: &ListenerQueryState,
        validating: bool,
        started: Instant,
    ) -> ResponseInfo {
        let NegativeResponse {
            response_code,
            authorities,
            soa,
        } = negative;
        let mut metadata = Metadata::response_from_request(&request.metadata);
        metadata.recursion_available = true;
        metadata.response_code = response_code;

        let mut message = hickory_server::proto::op::Message::response(
            request.metadata.id,
            request.metadata.op_code,
        );
        message.metadata = metadata;
        message.authorities = authorities;
        message.authorities.extend(chain.take_authorities());
        message.authorities.extend(soa);
        message.metadata.authentic_data = validating && message_is_secure(&message);
        self.send_response(
            request,
            response_handle,
            message,
            None,
            &chain,
            state,
            started,
            true,
        )
        .await
    }

    pub async fn handle_malformed<R: ResponseHandler>(
        &self,
        source: std::net::SocketAddr,
        header: Header,
        queries: Queries,
        response_handle: R,
        started: Instant,
    ) -> ResponseInfo {
        let state = self.snapshot();
        let _permit = match self.admit(source.ip(), &state) {
            Ok(permit) => permit,
            Err(_) if self.protocol == Protocol::Udp => return drop_simple(&header),
            Err(_) => {
                return self
                    .send_simple(
                        source,
                        header,
                        &queries,
                        response_handle,
                        ResponseCode::Refused,
                        &state,
                        started,
                        false,
                    )
                    .await;
            }
        };

        self.send_simple(
            source,
            header,
            &queries,
            response_handle,
            ResponseCode::FormErr,
            &state,
            started,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_simple<R: ResponseHandler>(
        &self,
        source: std::net::SocketAddr,
        header: Header,
        queries: &Queries,
        mut response_handle: R,
        response_code: ResponseCode,
        state: &ListenerQueryState,
        started: Instant,
        counted: bool,
    ) -> ResponseInfo {
        let mut metadata = header.metadata;
        metadata.message_type = MessageType::Response;
        metadata.recursion_available = true;
        metadata.response_code = response_code;
        metadata.authentic_data = false;

        let response = MessageResponseBuilder::new(queries, None).build_no_records(metadata);

        match response_handle.send_response(response).await {
            Ok(info) => {
                if counted {
                    self.stats.record(self.protocol);
                    if response_code == ResponseCode::ServFail {
                        self.stats.record_servfail();
                    }
                    self.stats.record_latency(started.elapsed());
                }
                let elapsed_ms = started.elapsed().as_millis();
                let query = queries.queries().first();
                if state.query_names {
                    tracing::debug!(
                        listener = %self.listener_name,
                        protocol = self.protocol.as_str(),
                        src = %source.ip(),
                        name = query.map(|query| query.name().to_string()),
                        qtype = query.map(|query| query.query_type().to_string()),
                        rcode = %response_code,
                        elapsed_ms,
                        dnssec = false,
                        "query completed"
                    );
                } else {
                    tracing::debug!(
                        listener = %self.listener_name,
                        protocol = self.protocol.as_str(),
                        src = %source.ip(),
                        qtype = query.map(|query| query.query_type().to_string()),
                        rcode = %response_code,
                        elapsed_ms,
                        dnssec = false,
                        "query completed"
                    );
                }

                info
            }
            Err(error) => {
                tracing::warn!(
                    listener = %self.listener_name,
                    error = %error,
                    "failed to send DNS response"
                );
                ResponseInfo::from(hickory_server::proto::op::Header {
                    metadata,
                    counts: hickory_server::proto::op::HeaderCounts::default(),
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_status_truncated<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: R,
        response_code: ResponseCode,
        extended_error: Option<ExtendedDnsError>,
        chain: &ChainReply,
        state: &ListenerQueryState,
        started: Instant,
    ) -> ResponseInfo {
        let mut metadata = Metadata::response_from_request(&request.metadata);
        metadata.recursion_available = true;
        metadata.response_code = response_code;
        metadata.truncation = true;

        let mut message = hickory_server::proto::op::Message::response(
            request.metadata.id,
            request.metadata.op_code,
        );
        message.metadata = metadata;
        self.send_response(
            request,
            response_handle,
            message,
            extended_error,
            chain,
            state,
            started,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_rpz_redirect<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: R,
        query: &hickory_server::proto::op::Query,
        target: Name,
        ttl: u32,
        chain: ChainReply,
        state: &ListenerQueryState,
        validating: bool,
        started: Instant,
        dnssec_ok: bool,
    ) -> ResponseInfo {
        let target_query =
            hickory_server::proto::op::Query::query(target.clone(), query.query_type());
        let target_response = match tokio::time::timeout(
            remaining_timeout(started, state.query_timeout),
            self.resolver().resolve(target_query, dnssec_ok),
        )
        .await
        {
            Ok(Ok(response)) => response,
            _ => {
                return self
                    .send_status(
                        request,
                        response_handle,
                        ResponseCode::ServFail,
                        None,
                        &chain,
                        state,
                        started,
                    )
                    .await;
            }
        };

        let mut answers = Vec::with_capacity(target_response.answers.len() + 1);
        answers.push(Record::from_rdata(
            query.name().clone(),
            ttl,
            hickory_server::proto::rr::RData::CNAME(hickory_server::proto::rr::rdata::CNAME(
                target,
            )),
        ));
        answers.extend(target_response.answers.iter().cloned());

        self.send_rpz_message(
            request,
            response_handle,
            query,
            answers,
            target_response.metadata.response_code,
            chain,
            state,
            validating,
            started,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_rpz_local_data<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: R,
        query: &hickory_server::proto::op::Query,
        records: Arc<[Record]>,
        chain: ChainReply,
        state: &ListenerQueryState,
        validating: bool,
        started: Instant,
    ) -> ResponseInfo {
        let matching: Vec<Record> = records
            .iter()
            .filter(|record| {
                query.query_type() == RecordType::ANY || record.record_type() == query.query_type()
            })
            .map(|record| Record::from_rdata(query.name().clone(), record.ttl, record.data.clone()))
            .collect();

        if matching.is_empty() {
            return self
                .send_status(
                    request,
                    response_handle,
                    ResponseCode::NoError,
                    Some(ExtendedDnsError::Blocked),
                    &chain,
                    state,
                    started,
                )
                .await;
        }

        self.send_rpz_message(
            request,
            response_handle,
            query,
            matching,
            ResponseCode::NoError,
            chain,
            state,
            validating,
            started,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_rpz_message<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: R,
        query: &hickory_server::proto::op::Query,
        answers: Vec<Record>,
        response_code: ResponseCode,
        chain: ChainReply,
        state: &ListenerQueryState,
        validating: bool,
        started: Instant,
    ) -> ResponseInfo {
        let mut message =
            hickory_server::proto::op::Message::response(request.metadata.id, OpCode::Query);
        message.add_query(query.clone());
        message.metadata.recursion_available = true;
        message.metadata.response_code = response_code;
        for record in answers {
            message.add_answer(record);
        }

        self.send_message(
            request,
            response_handle,
            message,
            Some(ExtendedDnsError::Blocked),
            chain,
            state,
            validating,
            started,
        )
        .await
    }

    fn record_response(
        &self,
        request: &Request,
        response_code: ResponseCode,
        state: &ListenerQueryState,
        started: Instant,
        authentic_data: bool,
        counted: bool,
    ) {
        if counted {
            self.stats.record(self.protocol);
            if response_code == ResponseCode::ServFail {
                self.stats.record_servfail();
            }
            self.stats.record_latency(started.elapsed());
        }
        let elapsed_ms = started.elapsed().as_millis();
        if state.query_names {
            let query = request.queries.queries().first();
            tracing::debug!(
                listener = %self.listener_name,
                protocol = self.protocol.as_str(),
                src = %request.src().ip(),
                name = query.map(|query| query.name().to_string()),
                qtype = query.map(|query| query.query_type().to_string()),
                rcode = %response_code,
                elapsed_ms,
                dnssec = authentic_data,
                "query completed"
            );
        } else {
            let query = request.queries.queries().first();
            tracing::debug!(
                listener = %self.listener_name,
                protocol = self.protocol.as_str(),
                src = %request.src().ip(),
                qtype = query.map(|query| query.query_type().to_string()),
                rcode = %response_code,
                elapsed_ms,
                dnssec = authentic_data,
                "query completed"
            );
        }
    }
}

#[async_trait]
impl RequestHandler for QueryService {
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        response_handle: R,
    ) -> ResponseInfo {
        let started = Instant::now();
        let state = self.snapshot();
        let inflight = self.inflight();
        let _permit = match self.admit_with(request.src().ip(), &state, inflight) {
            Ok(permit) => permit,
            Err(_) => {
                return self
                    .reject(
                        request,
                        response_handle,
                        ResponseCode::Refused,
                        &state,
                        started,
                    )
                    .await;
            }
        };

        self.handle_admitted_request::<R, T>(request, response_handle, &state, started)
            .await
    }
}

impl QueryService {
    #[allow(clippy::too_many_arguments)]
    async fn chain_reply(
        &self,
        chain_request: &ChainRequest,
        qname: &Name,
        state: &ListenerQueryState,
        rate_key: RateKey,
        deadline: Instant,
        original_authorities: &[Record],
    ) -> ChainReply {
        let ChainRequest::Full(closest) = chain_request else {
            return chain_request.empty_reply();
        };
        let resolver = self.resolver();
        if self.protocol == Protocol::Udp || !resolver.is_validating() {
            return ChainReply::Empty;
        }
        build_chain(
            &*resolver,
            qname,
            closest,
            state.rate_limiter.clone(),
            rate_key,
            deadline,
            original_authorities,
        )
        .await
    }

    pub async fn handle_admitted_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        response_handle: R,
        state: &ListenerQueryState,
        started: Instant,
    ) -> ResponseInfo {
        let resolver = self.resolver();
        let validating = resolver.is_validating();
        if request.queries.len() != 1 {
            return self
                .send_status(
                    request,
                    response_handle,
                    ResponseCode::FormErr,
                    None,
                    &ChainReply::Omit,
                    state,
                    started,
                )
                .await;
        }

        if request.metadata.op_code != OpCode::Query {
            return self
                .send_status(
                    request,
                    response_handle,
                    ResponseCode::NotImp,
                    None,
                    &ChainReply::Omit,
                    state,
                    started,
                )
                .await;
        }

        if request.version() != 0 {
            return self
                .send_status(
                    request,
                    response_handle,
                    ResponseCode::BADVERS,
                    None,
                    &ChainReply::Omit,
                    state,
                    started,
                )
                .await;
        }

        if !request.metadata.recursion_desired {
            return self
                .send_status(
                    request,
                    response_handle,
                    ResponseCode::Refused,
                    None,
                    &ChainReply::Omit,
                    state,
                    started,
                )
                .await;
        }

        let lower_query = &request.queries.queries()[0];
        if lower_query.query_class() != DNSClass::IN {
            return self
                .send_status(
                    request,
                    response_handle,
                    ResponseCode::Refused,
                    None,
                    &ChainReply::Omit,
                    state,
                    started,
                )
                .await;
        }

        if matches!(
            lower_query.query_type(),
            RecordType::AXFR | RecordType::IXFR
        ) {
            return self
                .send_status(
                    request,
                    response_handle,
                    ResponseCode::Refused,
                    None,
                    &ChainReply::Omit,
                    state,
                    started,
                )
                .await;
        }

        if state.refuse_any && lower_query.query_type() == RecordType::ANY {
            return self
                .send_status(
                    request,
                    response_handle,
                    ResponseCode::Refused,
                    None,
                    &ChainReply::Omit,
                    state,
                    started,
                )
                .await;
        }

        let dnssec_ok = request
            .edns
            .as_ref()
            .is_some_and(|edns| edns.flags().dnssec_ok);
        let chain_request = if state.chain_enabled {
            match ChainRequest::parse(
                request.edns.as_ref(),
                dnssec_ok,
                request.metadata.checking_disabled,
            ) {
                Ok(chain_request) => chain_request,
                Err(_) => {
                    return self
                        .send_status(
                            request,
                            response_handle,
                            ResponseCode::FormErr,
                            None,
                            &ChainReply::Omit,
                            state,
                            started,
                        )
                        .await;
                }
            }
        } else {
            ChainRequest::Omit
        };
        let rate_key = RateKey::from(request.src().ip());
        let query = lower_query.original().clone();

        if let Some(action) = state.blocklist.evaluate(lower_query.name()) {
            let extended_error = rpz_extended_dns_error(&action);
            if extended_error.is_some() {
                self.stats.record_blocked();
            }

            match action {
                crate::rpz::RpzAction::Passthru => {}
                crate::rpz::RpzAction::Nxdomain => {
                    return self
                        .send_status(
                            request,
                            response_handle,
                            ResponseCode::NXDomain,
                            extended_error,
                            &chain_request.empty_reply(),
                            state,
                            started,
                        )
                        .await;
                }
                crate::rpz::RpzAction::Nodata => {
                    return self
                        .send_status(
                            request,
                            response_handle,
                            ResponseCode::NoError,
                            extended_error,
                            &chain_request.empty_reply(),
                            state,
                            started,
                        )
                        .await;
                }
                crate::rpz::RpzAction::Drop => {
                    if self.protocol == Protocol::Doh {
                        return self
                            .send_status(
                                request,
                                response_handle,
                                ResponseCode::NoError,
                                extended_error,
                                &chain_request.empty_reply(),
                                state,
                                started,
                            )
                            .await;
                    }
                    return drop_response(request);
                }
                crate::rpz::RpzAction::TcpOnly => {
                    if self.protocol == Protocol::Udp {
                        return self
                            .send_status_truncated(
                                request,
                                response_handle,
                                ResponseCode::NoError,
                                extended_error,
                                &chain_request.empty_reply(),
                                state,
                                started,
                            )
                            .await;
                    }
                }
                crate::rpz::RpzAction::Redirect(target, ttl) => {
                    return self
                        .send_rpz_redirect(
                            request,
                            response_handle,
                            &query,
                            target.clone(),
                            ttl,
                            chain_request.empty_reply(),
                            state,
                            validating,
                            started,
                            dnssec_ok,
                        )
                        .await;
                }
                crate::rpz::RpzAction::LocalData(records) => {
                    return self
                        .send_rpz_local_data(
                            request,
                            response_handle,
                            &query,
                            records,
                            chain_request.empty_reply(),
                            state,
                            validating,
                            started,
                        )
                        .await;
                }
            }
        }

        match tokio::time::timeout(
            remaining_timeout(started, state.query_timeout),
            resolver.resolve_cached(query.clone(), dnssec_ok),
        )
        .await
        {
            Ok(Ok(resolved)) => {
                if resolved.cache_hit {
                    self.stats.record_cache_hit(1);
                }
                let extended_error = if resolved.stale {
                    Some(ExtendedDnsError::StaleAnswer)
                } else {
                    None
                };
                let chain = if resolved.stale {
                    chain_request.empty_reply()
                } else {
                    self.chain_reply(
                        &chain_request,
                        query.name(),
                        state,
                        rate_key,
                        chain_deadline(started, state),
                        &resolved.message.authorities,
                    )
                    .await
                };
                self.send_message(
                    request,
                    response_handle,
                    resolved.message,
                    extended_error,
                    chain,
                    state,
                    validating,
                    started,
                )
                .await
            }
            Ok(Err(error)) => {
                self.handle_recursor_error(
                    request,
                    response_handle,
                    error,
                    &chain_request,
                    rate_key,
                    chain_deadline(started, state),
                    state,
                    validating,
                    started,
                )
                .await
            }
            Err(_) => {
                self.stats.record_upstream_failure();
                let timeout_ms = state.query_timeout.as_millis();
                self.log_warning(WarningKind::QueryTimeout, || {
                    tracing::warn!(
                        listener = %self.listener_name,
                        timeout_ms = timeout_ms,
                        "query timed out"
                    );
                });
                if let Some(message) = resolver
                    .stale_cached_response(query.clone(), dnssec_ok)
                    .await
                {
                    self.stats.record_cache_hit(1);
                    return self
                        .send_message(
                            request,
                            response_handle,
                            message,
                            Some(ExtendedDnsError::StaleAnswer),
                            chain_request.empty_reply(),
                            state,
                            validating,
                            started,
                        )
                        .await;
                }
                self.send_status(
                    request,
                    response_handle,
                    ResponseCode::ServFail,
                    None,
                    &chain_request.empty_reply(),
                    state,
                    started,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_recursor_error<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: R,
        error: RecursorError,
        chain_request: &ChainRequest,
        rate_key: RateKey,
        deadline: Instant,
        state: &ListenerQueryState,
        validating: bool,
        started: Instant,
    ) -> ResponseInfo {
        match negative_response(&error) {
            Some(NegativeOutcome::Answer(negative)) => {
                let chain = self
                    .chain_reply(
                        chain_request,
                        request.queries.queries()[0].name(),
                        state,
                        rate_key,
                        deadline,
                        &negative.authorities,
                    )
                    .await;
                return self
                    .send_negative(
                        request,
                        response_handle,
                        *negative,
                        chain,
                        state,
                        validating,
                        started,
                    )
                    .await;
            }
            Some(NegativeOutcome::Bogus) => {
                self.log_warning(WarningKind::DnssecBogus, || {
                    tracing::warn!(
                        listener = %self.listener_name,
                        error = %error,
                        "DNSSEC validation failed"
                    );
                });
                return self
                    .send_status(
                        request,
                        response_handle,
                        ResponseCode::ServFail,
                        Some(ExtendedDnsError::DnssecBogus),
                        &chain_request.empty_reply(),
                        state,
                        started,
                    )
                    .await;
            }
            None => {}
        }

        if matches!(
            error,
            RecursorError::Message(crate::upstream::PACING_EXHAUSTED)
        ) {
            return self
                .send_status(
                    request,
                    response_handle,
                    ResponseCode::ServFail,
                    None,
                    &chain_request.empty_reply(),
                    state,
                    started,
                )
                .await;
        }
        self.log_warning(WarningKind::RecursiveFailure, || {
            tracing::warn!(
                listener = %self.listener_name,
                error = %error,
                "recursive query failed"
            );
        });
        self.send_status(
            request,
            response_handle,
            ResponseCode::ServFail,
            None,
            &chain_request.empty_reply(),
            state,
            started,
        )
        .await
    }
}

struct NegativeResponse {
    response_code: ResponseCode,
    authorities: Vec<Record>,
    soa: Option<Record>,
}

enum NegativeOutcome {
    Answer(Box<NegativeResponse>),
    Bogus,
}

fn negative_response(error: &RecursorError) -> Option<NegativeOutcome> {
    match error {
        RecursorError::Negative(data) => {
            let response_code = if data.is_nx_domain() {
                ResponseCode::NXDomain
            } else {
                ResponseCode::NoError
            };
            Some(negative_from_authority_data(
                data.authorities.clone(),
                data.soa.clone(),
                response_code,
            ))
        }
        RecursorError::Net(NetError::Dns(DnsError::NoRecordsFound(records))) => {
            Some(negative_from_authority_data(
                records.authorities.clone(),
                records.soa.clone(),
                records.response_code,
            ))
        }
        RecursorError::Net(NetError::Dns(DnsError::Nsec { proof, .. })) if proof.is_bogus() => {
            Some(NegativeOutcome::Bogus)
        }
        _ => None,
    }
}

fn negative_from_authority_data(
    authorities: Option<std::sync::Arc<[Record]>>,
    soa: Option<Box<Record<SOA>>>,
    response_code: ResponseCode,
) -> NegativeOutcome {
    let authorities = authorities
        .map(|records| {
            records
                .iter()
                .filter(|record| record.record_type() != RecordType::SOA)
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let soa = soa.map(|record| record.into_record_of_rdata());
    if authorities
        .iter()
        .chain(soa.iter())
        .any(|record| record.proof.is_bogus())
    {
        return NegativeOutcome::Bogus;
    }

    NegativeOutcome::Answer(Box::new(NegativeResponse {
        response_code,
        authorities,
        soa,
    }))
}

fn order_cname_chain(answers: &mut [Record], query_name: &Name) {
    use hickory_server::proto::rr::RData;

    if !answers
        .iter()
        .any(|record| matches!(record.data, RData::CNAME(_)))
    {
        return;
    }

    let mut chain = Vec::new();
    let mut current = query_name.clone();
    while chain.len() < answers.len() && !chain.contains(&current) {
        chain.push(current.clone());
        let target = answers.iter().find_map(|record| {
            if record.name == current
                && let RData::CNAME(target) = &record.data
            {
                return Some(target.0.clone());
            }
            None
        });
        let Some(target) = target else {
            break;
        };
        current = target;
    }
    answers.sort_by_cached_key(|record| {
        chain
            .iter()
            .position(|name| *name == record.name)
            .unwrap_or(chain.len())
    });
}

fn bogus_record_types(records: &[Record]) -> Vec<RecordType> {
    records
        .iter()
        .filter(|record| record.proof.is_bogus())
        .map(Record::record_type)
        .collect()
}

fn message_is_secure(message: &hickory_server::proto::op::Message) -> bool {
    let answers_secure = records_are_secure(&message.answers);
    let authorities_secure = records_are_secure(&message.authorities);

    (answers_secure || authorities_secure)
        && message
            .answers
            .iter()
            .chain(message.authorities.iter())
            .all(|record| record.proof.is_secure())
}

fn records_are_secure(records: &[Record]) -> bool {
    !records.is_empty() && records.iter().all(|record| record.proof.is_secure())
}

fn response_edns(
    request: &Request,
    state: &ListenerQueryState,
    protocol: Protocol,
    extended_error: Option<ExtendedDnsError>,
    chain: &ChainReply,
) -> Option<Edns> {
    request.edns.as_ref().map(|request_edns| {
        let mut edns = request_edns.clone();
        let max_payload = edns.max_payload().max(512).min(state.max_udp_payload);
        edns.set_max_payload(max_payload);
        edns.set_version(0);
        edns.options_mut().remove(EdnsCode::Subnet);
        edns.options_mut().remove(EdnsCode::Chain);
        if let Some(payload) = chain.option_payload() {
            edns.options_mut()
                .insert(EdnsOption::Unknown(EdnsCode::Chain.into(), payload));
        }

        if matches!(protocol, Protocol::Tcp | Protocol::Dot) {
            let timeout = state
                .idle_timeout
                .as_millis()
                .div_ceil(KEEPALIVE_TIMEOUT_UNIT_MS)
                .clamp(1, u16::MAX as u128) as u16;
            edns.options_mut().remove(EdnsCode::Keepalive);
            edns.options_mut().insert(EdnsOption::Unknown(
                EdnsCode::Keepalive.into(),
                timeout.to_be_bytes().to_vec(),
            ));
        }

        if let Some(error) = extended_error {
            edns.options_mut().remove(EdnsCode::Unknown(15));
            edns.options_mut()
                .insert(EdnsOption::Unknown(15, error.encode()));
        }

        edns
    })
}

fn drop_response(request: &Request) -> ResponseInfo {
    let metadata = Metadata::response_from_request(&request.metadata);
    ResponseInfo::from(Header {
        metadata,
        counts: HeaderCounts::default(),
    })
}

fn drop_simple(header: &Header) -> ResponseInfo {
    let mut metadata = header.metadata;
    metadata.message_type = MessageType::Response;
    metadata.recursion_available = true;
    ResponseInfo::from(Header {
        metadata,
        counts: HeaderCounts::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_server::proto::rr::{
        RData,
        rdata::{A, CNAME},
    };

    #[test]
    fn padding_fit_respects_the_udp_cap_only_on_udp() {
        assert!(padding_fits_transport(Protocol::Udp, 500, 8, 512));
        assert!(!padding_fits_transport(Protocol::Udp, 501, 8, 512));
        assert!(padding_fits_transport(Protocol::Tcp, 501, 8, 512));
        assert!(padding_fits_transport(Protocol::Doh, 501, 8, 512));
    }

    #[test]
    fn warning_throttle_bursts_then_summarizes() {
        let throttle = WarningThrottle::default();
        for _ in 0..WARNING_BURST {
            assert!(matches!(
                throttle.decide(WarningKind::DnssecBogus),
                ThrottleDecision::Emit
            ));
        }
        for _ in 0..3 {
            assert!(matches!(
                throttle.decide(WarningKind::DnssecBogus),
                ThrottleDecision::Suppress
            ));
        }
        throttle
            .states
            .lock()
            .unwrap()
            .get_mut(&WarningKind::DnssecBogus)
            .unwrap()
            .window_start -= WARNING_WINDOW * 2;
        assert!(matches!(
            throttle.decide(WarningKind::DnssecBogus),
            ThrottleDecision::Summary(3)
        ));
        assert!(matches!(
            throttle.decide(WarningKind::DnssecBogus),
            ThrottleDecision::Emit
        ));
    }

    #[test]
    fn warning_throttle_tracks_kinds_independently() {
        let throttle = WarningThrottle::default();
        for _ in 0..WARNING_BURST {
            assert!(matches!(
                throttle.decide(WarningKind::QueryTimeout),
                ThrottleDecision::Emit
            ));
        }
        assert!(matches!(
            throttle.decide(WarningKind::QueryTimeout),
            ThrottleDecision::Suppress
        ));
        assert!(matches!(
            throttle.decide(WarningKind::RecursiveFailure),
            ThrottleDecision::Emit
        ));
    }

    #[test]
    fn cname_chains_follow_the_question_across_mixed_case_and_multiple_hops() {
        let first = Name::from_ascii("Alias.Example.").unwrap();
        let middle = Name::from_ascii("middle.example.").unwrap();
        let target = Name::from_ascii("target.example.").unwrap();
        let mut answers = vec![
            Record::from_rdata(target.clone(), 60, RData::A(A::new(192, 0, 2, 1))),
            Record::from_rdata(middle.clone(), 120, RData::CNAME(CNAME(target.clone()))),
            Record::from_rdata(first.clone(), 300, RData::CNAME(CNAME(middle.clone()))),
        ];
        order_cname_chain(&mut answers, &Name::from_ascii("alias.example.").unwrap());
        assert_eq!(
            answers
                .iter()
                .map(|record| record.name.clone())
                .collect::<Vec<_>>(),
            vec![first, middle, target]
        );
        assert_eq!(
            answers.iter().map(|record| record.ttl).collect::<Vec<_>>(),
            vec![300, 120, 60]
        );
    }

    #[test]
    fn cname_cycles_terminate_and_keep_unrelated_records() {
        let first = Name::from_ascii("first.example.").unwrap();
        let second = Name::from_ascii("second.example.").unwrap();
        let mut answers = vec![
            Record::from_rdata(second.clone(), 60, RData::CNAME(CNAME(first.clone()))),
            Record::from_rdata(first.clone(), 60, RData::CNAME(CNAME(second.clone()))),
            Record::from_rdata(
                Name::from_ascii("other.example.").unwrap(),
                60,
                RData::A(A::new(192, 0, 2, 2)),
            ),
        ];
        order_cname_chain(&mut answers, &first);
        assert_eq!(answers.len(), 3);
        assert_eq!(answers[0].name, first);
        assert_eq!(answers[1].name, second);
        assert_eq!(answers[2].record_type(), RecordType::A);
    }
}
