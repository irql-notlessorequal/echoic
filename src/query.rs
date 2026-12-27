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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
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
use hickory_server::proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_server::proto::rr::rdata::{A, AAAA, PTR, SOA};
use hickory_server::proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_server::resolver::recursor::RecursorError;
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use hickory_server::zone_handler::{MessageResponseBuilder, Queries};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::chain::{CHAIN_BUILD_TIMEOUT, ChainReply, ChainRequest, build_chain};
use crate::config::{AclConfig, ChainConfig, EdnsConfig, ListenerConfig, Protocol, ServerLimits};
use crate::net::normalize_ip;
use crate::rate_limit::{KeyedRateLimiter, RateKey, keyed_limiter};
use crate::recursor::{RecursiveResolver, RecursorHandle};
use crate::stats::Stats;

const KEEPALIVE_TIMEOUT_UNIT_MS: u128 = 100;
const WARNING_BURST: usize = 3;
const WARNING_WINDOW: Duration = Duration::from_secs(60);
const LOCAL_RECORD_TTL: u32 = 3600;
const LOCALHOST_V4: Ipv4Addr = Ipv4Addr::LOCALHOST;
const LOCALHOST_V6: Ipv6Addr = Ipv6Addr::LOCALHOST;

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

const EDE_OPTION_CODE: u16 = 15;

#[derive(Clone, Copy, Debug)]
enum ExtendedDnsError {
    DnssecBogus,
    Blocked,
    Filtered,
    StaleAnswer,
    NoReachableAuthority,
}

impl ExtendedDnsError {
    fn info_code(self) -> u16 {
        match self {
            Self::DnssecBogus => 6,
            Self::Blocked => 15,
            Self::Filtered => 17,
            Self::StaleAnswer => 3,
            Self::NoReachableAuthority => 22,
        }
    }

    fn text(self) -> &'static str {
        match self {
            Self::DnssecBogus => "DNSSEC validation failed",
            Self::Blocked => "Blocked",
            Self::Filtered => "Filtered",
            Self::StaleAnswer => "Stale Answer",
            Self::NoReachableAuthority => "No Reachable Authority",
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

fn rpz_action_applies(action: &crate::rpz::RpzAction, protocol: Protocol) -> bool {
    match action {
        crate::rpz::RpzAction::Passthru => false,
        crate::rpz::RpzAction::TcpOnly => protocol == Protocol::Udp,
        _ => true,
    }
}

fn rpz_action_for_cname_targets(
    policy: &crate::rpz::RpzPolicy,
    message: &hickory_server::proto::op::Message,
    protocol: Protocol,
) -> Option<crate::rpz::RpzAction> {
    message.answers.iter().find_map(|record| {
        let RData::CNAME(target) = &record.data else {
            return None;
        };
        policy
            .evaluate(&target.0)
            .filter(|action| rpz_action_applies(action, protocol))
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpecialName {
    Localhost,
    LoopbackReverse,
    Negative,
}

fn name_has_suffix(name: &Name, suffix: &[&str]) -> bool {
    let labels: Vec<&[u8]> = name.iter().collect();
    labels.len() >= suffix.len()
        && labels[labels.len() - suffix.len()..]
            .iter()
            .zip(suffix)
            .all(|(label, expected)| label.eq_ignore_ascii_case(expected.as_bytes()))
}

fn is_ipv6_loopback_reverse(name: &Name) -> bool {
    let labels: Vec<&[u8]> = name.iter().collect();
    labels.len() == 34
        && labels[0] == b"1"
        && labels[1..32].iter().all(|label| *label == b"0")
        && labels[32] == b"ip6"
        && labels[33] == b"arpa"
}

fn is_private_reverse(name: &Name) -> bool {
    if name_has_suffix(name, &["10", "in-addr", "arpa"])
        || name_has_suffix(name, &["168", "192", "in-addr", "arpa"])
    {
        return true;
    }
    let labels: Vec<&[u8]> = name.iter().collect();
    labels.len() >= 4
        && labels[labels.len() - 3] == b"172"
        && labels[labels.len() - 2] == b"in-addr"
        && labels[labels.len() - 1] == b"arpa"
        && std::str::from_utf8(labels[labels.len() - 4])
            .ok()
            .and_then(|label| label.parse::<u8>().ok())
            .is_some_and(|second| (16..=31).contains(&second))
}

fn special_name(name: &Name) -> Option<SpecialName> {
    if is_ipv6_loopback_reverse(name) || name_has_suffix(name, &["127", "in-addr", "arpa"]) {
        return Some(SpecialName::LoopbackReverse);
    }
    if name_has_suffix(name, &["localhost"]) {
        return Some(SpecialName::Localhost);
    }
    if name_has_suffix(name, &["invalid"])
        || name_has_suffix(name, &["test"])
        || name_has_suffix(name, &["onion"])
        || name_has_suffix(name, &["alt"])
        || name_has_suffix(name, &["local"])
        || name_has_suffix(name, &["home", "arpa"])
        || is_private_reverse(name)
    {
        return Some(SpecialName::Negative);
    }
    None
}

fn localhost_name() -> Name {
    Name::from_ascii("localhost.").expect("valid localhost name")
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

#[derive(Clone, Copy)]
struct CompletionContext<'a> {
    state: &'a ListenerQueryState,
    started: Instant,
    counted: bool,
}

impl<'a> CompletionContext<'a> {
    fn new(state: &'a ListenerQueryState, started: Instant, counted: bool) -> Self {
        Self {
            state,
            started,
            counted,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ResponseContext<'a> {
    request: &'a Request,
    completion: CompletionContext<'a>,
    validating: bool,
    dnssec_ok: bool,
}

impl<'a> ResponseContext<'a> {
    pub(crate) fn new(
        request: &'a Request,
        state: &'a ListenerQueryState,
        started: Instant,
        counted: bool,
    ) -> Self {
        Self {
            request,
            completion: CompletionContext::new(state, started, counted),
            validating: false,
            dnssec_ok: false,
        }
    }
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

    pub fn state(&self) -> Arc<ArcSwap<ListenerQueryState>> {
        self.state.clone()
    }

    pub fn inflight(&self) -> Arc<Semaphore> {
        Arc::clone(&*self.inflight.load())
    }

    pub fn resolver(&self) -> Arc<dyn RecursiveResolver> {
        self.resolver.current()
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
            self.send_status(
                response_handle,
                response_code,
                None,
                &ChainReply::Omit,
                &ResponseContext::new(request, state, started, false),
            )
            .await
        }
    }

    async fn send_status<R: ResponseHandler>(
        &self,
        response_handle: R,
        response_code: ResponseCode,
        extended_error: Option<ExtendedDnsError>,
        chain: &ChainReply,
        ctx: &ResponseContext<'_>,
    ) -> ResponseInfo {
        let request = ctx.request;
        let mut metadata = Metadata::response_from_request(&request.metadata);
        metadata.recursion_available = true;
        metadata.response_code = response_code;

        let mut message = hickory_server::proto::op::Message::response(
            request.metadata.id,
            request.metadata.op_code,
        );
        message.metadata = metadata;
        self.send_response(response_handle, message, extended_error, chain, ctx)
            .await
    }

    async fn send_message<R: ResponseHandler>(
        &self,
        response_handle: R,
        mut message: hickory_server::proto::op::Message,
        extended_error: Option<ExtendedDnsError>,
        mut chain: ChainReply,
        ctx: &ResponseContext<'_>,
    ) -> ResponseInfo {
        let request = ctx.request;
        let validating = ctx.validating;
        message.authorities.extend(chain.take_authorities());

        let examination = if validating {
            examine_records(&message.answers, &message.authorities)
        } else {
            RecordExamination::default()
        };
        if validating {
            if examination.any_bogus {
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
                        response_handle,
                        ResponseCode::ServFail,
                        Some(ExtendedDnsError::DnssecBogus),
                        &chain.error_reply(),
                        ctx,
                    )
                    .await;
            }

            let mut dropped_types = Vec::new();
            message.additionals.retain(|record| {
                if record.proof.is_bogus() {
                    dropped_types.push(record.record_type());
                    false
                } else {
                    true
                }
            });
            if !dropped_types.is_empty() {
                tracing::debug!(
                    listener = %self.listener_name,
                    record_types = ?dropped_types,
                    "dropping bogus DNSSEC additional records"
                );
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
            && examination.secure;

        message.metadata = metadata;
        self.send_response(response_handle, message, extended_error, &chain, ctx)
            .await
    }

    async fn send_response<R: ResponseHandler>(
        &self,
        mut response_handle: R,
        message: hickory_server::proto::op::Message,
        extended_error: Option<ExtendedDnsError>,
        chain: &ChainReply,
        ctx: &ResponseContext<'_>,
    ) -> ResponseInfo {
        let request = ctx.request;
        let state = ctx.completion.state;
        let metadata = message.metadata;
        let mut edns = response_edns(request, state, self.protocol, extended_error, chain);
        if let Some(edns) = &mut edns
            && padding_requested(request, state)
        {
            let measurement = MessageResponseBuilder::new(&request.queries, Some(edns)).build(
                metadata,
                &message.answers,
                &message.authorities,
                iter::empty::<&Record>(),
                &message.additionals,
            );
            let mut bytes = Vec::new();
            let mut encoder = hickory_server::proto::serialize::binary::BinEncoder::new(&mut bytes);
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
        let response = MessageResponseBuilder::new(&request.queries, edns.as_ref()).build(
            metadata,
            &message.answers,
            &message.authorities,
            iter::empty::<&Record>(),
            &message.additionals,
        );
        match response_handle.send_response(response).await {
            Ok(info) => {
                self.record_response(metadata.response_code, metadata.authentic_data, ctx);
                info
            }
            Err(error) => {
                tracing::warn!(listener = %self.listener_name, %error, "failed to send DNS response");
                drop_response(request)
            }
        }
    }

    async fn send_negative<R: ResponseHandler>(
        &self,
        response_handle: R,
        negative: NegativeResponse,
        mut chain: ChainReply,
        ctx: &ResponseContext<'_>,
    ) -> ResponseInfo {
        let request = ctx.request;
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
        message
            .authorities
            .extend(soa.into_iter().map(|record| *record));
        message.metadata.authentic_data = ctx.validating && message_is_secure(&message);
        self.send_response(response_handle, message, None, &chain, ctx)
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
                        &CompletionContext::new(&state, started, false),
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
            &CompletionContext::new(&state, started, true),
        )
        .await
    }

    async fn send_simple<R: ResponseHandler>(
        &self,
        source: std::net::SocketAddr,
        header: Header,
        queries: &Queries,
        mut response_handle: R,
        response_code: ResponseCode,
        completion: &CompletionContext<'_>,
    ) -> ResponseInfo {
        let mut metadata = header.metadata;
        metadata.message_type = MessageType::Response;
        metadata.recursion_available = true;
        metadata.response_code = response_code;
        metadata.authentic_data = false;

        let response = MessageResponseBuilder::new(queries, None).build_no_records(metadata);

        match response_handle.send_response(response).await {
            Ok(info) => {
                self.record_completion(
                    source.ip(),
                    queries.queries().first(),
                    response_code,
                    completion,
                    false,
                );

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

    async fn send_status_truncated<R: ResponseHandler>(
        &self,
        response_handle: R,
        response_code: ResponseCode,
        extended_error: Option<ExtendedDnsError>,
        chain: &ChainReply,
        ctx: &ResponseContext<'_>,
    ) -> ResponseInfo {
        let request = ctx.request;
        let mut metadata = Metadata::response_from_request(&request.metadata);
        metadata.recursion_available = true;
        metadata.response_code = response_code;
        metadata.truncation = true;

        let mut message = hickory_server::proto::op::Message::response(
            request.metadata.id,
            request.metadata.op_code,
        );
        message.metadata = metadata;
        self.send_response(response_handle, message, extended_error, chain, ctx)
            .await
    }

    async fn respond_to_rpz_action<R: ResponseHandler>(
        &self,
        response_handle: R,
        action: crate::rpz::RpzAction,
        query: &hickory_server::proto::op::Query,
        chain: ChainReply,
        ctx: &ResponseContext<'_>,
    ) -> ResponseInfo {
        let extended_error = rpz_extended_dns_error(&action);
        if extended_error.is_some() {
            self.stats.record_blocked();
        }
        match action {
            crate::rpz::RpzAction::Passthru => unreachable!("caller filters passthru actions"),
            crate::rpz::RpzAction::Nxdomain => {
                self.send_status(
                    response_handle,
                    ResponseCode::NXDomain,
                    extended_error,
                    &chain,
                    ctx,
                )
                .await
            }
            crate::rpz::RpzAction::Nodata => {
                self.send_status(
                    response_handle,
                    ResponseCode::NoError,
                    extended_error,
                    &chain,
                    ctx,
                )
                .await
            }
            crate::rpz::RpzAction::Drop => {
                if self.protocol == Protocol::Doh {
                    self.send_status(
                        response_handle,
                        ResponseCode::NoError,
                        extended_error,
                        &chain,
                        ctx,
                    )
                    .await
                } else {
                    drop_response(ctx.request)
                }
            }
            crate::rpz::RpzAction::TcpOnly => {
                self.send_status_truncated(
                    response_handle,
                    ResponseCode::NoError,
                    extended_error,
                    &chain,
                    ctx,
                )
                .await
            }
            crate::rpz::RpzAction::Redirect(target, ttl) => {
                self.send_rpz_redirect(response_handle, query, target, ttl, chain, ctx)
                    .await
            }
            crate::rpz::RpzAction::LocalData(records) => {
                self.send_rpz_local_data(response_handle, query, records, chain, ctx)
                    .await
            }
        }
    }

    async fn send_rpz_redirect<R: ResponseHandler>(
        &self,
        response_handle: R,
        query: &hickory_server::proto::op::Query,
        target: Name,
        ttl: u32,
        chain: ChainReply,
        ctx: &ResponseContext<'_>,
    ) -> ResponseInfo {
        let state = ctx.completion.state;
        let started = ctx.completion.started;
        let dnssec_ok = ctx.dnssec_ok;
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
                        response_handle,
                        ResponseCode::ServFail,
                        Some(ExtendedDnsError::NoReachableAuthority),
                        &chain,
                        ctx,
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

        self.send_local_message(
            response_handle,
            answers,
            target_response.metadata.response_code,
            Some(ExtendedDnsError::Blocked),
            chain,
            ctx,
        )
        .await
    }

    async fn send_rpz_local_data<R: ResponseHandler>(
        &self,
        response_handle: R,
        query: &hickory_server::proto::op::Query,
        records: Arc<[Record]>,
        chain: ChainReply,
        ctx: &ResponseContext<'_>,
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
                    response_handle,
                    ResponseCode::NoError,
                    Some(ExtendedDnsError::Blocked),
                    &chain,
                    ctx,
                )
                .await;
        }

        self.send_local_message(
            response_handle,
            matching,
            ResponseCode::NoError,
            Some(ExtendedDnsError::Blocked),
            chain,
            ctx,
        )
        .await
    }

    async fn send_local_message<R: ResponseHandler>(
        &self,
        response_handle: R,
        answers: Vec<Record>,
        response_code: ResponseCode,
        extended_error: Option<ExtendedDnsError>,
        chain: ChainReply,
        ctx: &ResponseContext<'_>,
    ) -> ResponseInfo {
        let mut message =
            hickory_server::proto::op::Message::response(ctx.request.metadata.id, OpCode::Query);
        message.add_query(ctx.request.queries.queries()[0].original().clone());
        message.metadata.recursion_available = true;
        message.metadata.response_code = response_code;
        for record in answers {
            message.add_answer(record);
        }

        self.send_message(response_handle, message, extended_error, chain, ctx)
            .await
    }

    async fn respond_special_name<R: ResponseHandler>(
        &self,
        response_handle: R,
        special: SpecialName,
        query: &hickory_server::proto::op::Query,
        chain: &ChainReply,
        ctx: &ResponseContext<'_>,
    ) -> ResponseInfo {
        let answer = match special {
            SpecialName::Negative => {
                return self
                    .send_status(response_handle, ResponseCode::NXDomain, None, chain, ctx)
                    .await;
            }
            SpecialName::Localhost => match query.query_type() {
                RecordType::A => Some(RData::A(A::from(LOCALHOST_V4))),
                RecordType::AAAA => Some(RData::AAAA(AAAA::from(LOCALHOST_V6))),
                RecordType::PTR if query.name() == &localhost_name() => {
                    Some(RData::PTR(PTR(localhost_name())))
                }
                _ => None,
            },
            SpecialName::LoopbackReverse if query.query_type() == RecordType::PTR => {
                Some(RData::PTR(PTR(localhost_name())))
            }
            SpecialName::LoopbackReverse => None,
        };
        match answer {
            Some(data) => {
                self.send_local_message(
                    response_handle,
                    vec![Record::from_rdata(
                        query.name().clone(),
                        LOCAL_RECORD_TTL,
                        data,
                    )],
                    ResponseCode::NoError,
                    None,
                    chain.clone(),
                    ctx,
                )
                .await
            }
            None => {
                self.send_status(response_handle, ResponseCode::NoError, None, chain, ctx)
                    .await
            }
        }
    }

    fn record_response(
        &self,
        response_code: ResponseCode,
        authentic_data: bool,
        ctx: &ResponseContext<'_>,
    ) {
        self.record_completion(
            ctx.request.src().ip(),
            ctx.request.queries.queries().first(),
            response_code,
            &ctx.completion,
            authentic_data,
        );
    }

    fn record_completion(
        &self,
        source: std::net::IpAddr,
        query: Option<&hickory_server::proto::op::LowerQuery>,
        response_code: ResponseCode,
        completion: &CompletionContext<'_>,
        authentic_data: bool,
    ) {
        let elapsed = completion.started.elapsed();
        if completion.counted {
            self.stats.record(self.protocol);
            if response_code == ResponseCode::ServFail {
                self.stats.record_servfail();
            }
            self.stats.record_latency(elapsed);
        }
        let elapsed_ms = elapsed.as_millis();
        if completion.state.query_names {
            tracing::debug!(
                listener = %self.listener_name,
                protocol = self.protocol.as_str(),
                src = %source,
                name = query.map(|query| query.name().to_string()),
                qtype = query.map(|query| query.query_type().to_string()),
                rcode = %response_code,
                elapsed_ms,
                dnssec = authentic_data,
                "query completed"
            );
        } else {
            tracing::debug!(
                listener = %self.listener_name,
                protocol = self.protocol.as_str(),
                src = %source,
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
        let _permit = match self.admit_with_retry(request.src().ip(), &state, inflight) {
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

        self.handle_admitted_request(
            response_handle,
            &ResponseContext::new(request, &state, started, true),
        )
        .await
    }
}

impl QueryService {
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

    pub(crate) async fn handle_admitted_request<R: ResponseHandler>(
        &self,
        response_handle: R,
        ctx: &ResponseContext<'_>,
    ) -> ResponseInfo {
        let request = ctx.request;
        let state = ctx.completion.state;
        let started = ctx.completion.started;
        let resolver = self.resolver();
        let validating = resolver.is_validating();
        let mut ctx = *ctx;
        ctx.validating = validating;
        if request.queries.len() != 1 {
            return self
                .send_status(
                    response_handle,
                    ResponseCode::FormErr,
                    None,
                    &ChainReply::Omit,
                    &ctx,
                )
                .await;
        }

        if request.metadata.op_code != OpCode::Query {
            return self
                .send_status(
                    response_handle,
                    ResponseCode::NotImp,
                    None,
                    &ChainReply::Omit,
                    &ctx,
                )
                .await;
        }

        if request.version() != 0 {
            return self
                .send_status(
                    response_handle,
                    ResponseCode::BADVERS,
                    None,
                    &ChainReply::Omit,
                    &ctx,
                )
                .await;
        }

        if !request.metadata.recursion_desired {
            return self
                .send_status(
                    response_handle,
                    ResponseCode::Refused,
                    None,
                    &ChainReply::Omit,
                    &ctx,
                )
                .await;
        }

        let lower_query = &request.queries.queries()[0];
        if lower_query.query_class() != DNSClass::IN {
            return self
                .send_status(
                    response_handle,
                    ResponseCode::Refused,
                    None,
                    &ChainReply::Omit,
                    &ctx,
                )
                .await;
        }

        if matches!(
            lower_query.query_type(),
            RecordType::AXFR | RecordType::IXFR
        ) {
            return self
                .send_status(
                    response_handle,
                    ResponseCode::Refused,
                    None,
                    &ChainReply::Omit,
                    &ctx,
                )
                .await;
        }

        if state.refuse_any && lower_query.query_type() == RecordType::ANY {
            return self
                .send_status(
                    response_handle,
                    ResponseCode::Refused,
                    None,
                    &ChainReply::Omit,
                    &ctx,
                )
                .await;
        }

        let dnssec_ok = request
            .edns
            .as_ref()
            .is_some_and(|edns| edns.flags().dnssec_ok);
        ctx.dnssec_ok = dnssec_ok;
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
                            response_handle,
                            ResponseCode::FormErr,
                            None,
                            &ChainReply::Omit,
                            &ctx,
                        )
                        .await;
                }
            }
        } else {
            ChainRequest::Omit
        };
        let rate_key = RateKey::from(request.src().ip());
        let query = lower_query.original().clone();

        if let Some(special) = special_name(query.name()) {
            return self
                .respond_special_name(
                    response_handle,
                    special,
                    &query,
                    &chain_request.empty_reply(),
                    &ctx,
                )
                .await;
        }

        if let Some(action) = state.blocklist.evaluate(lower_query.name())
            && rpz_action_applies(&action, self.protocol)
        {
            return self
                .respond_to_rpz_action(
                    response_handle,
                    action,
                    &query,
                    chain_request.empty_reply(),
                    &ctx,
                )
                .await;
        }

        match tokio::time::timeout(
            remaining_timeout(started, state.query_timeout),
            resolver.resolve_cached(query.clone(), dnssec_ok),
        )
        .await
        {
            Ok(Ok(resolved)) => {
                if let Some(action) =
                    rpz_action_for_cname_targets(&state.blocklist, &resolved.message, self.protocol)
                {
                    return self
                        .respond_to_rpz_action(
                            response_handle,
                            action,
                            &query,
                            chain_request.empty_reply(),
                            &ctx,
                        )
                        .await;
                }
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
                    response_handle,
                    resolved.message,
                    extended_error,
                    chain,
                    &ctx,
                )
                .await
            }
            Ok(Err(error)) => {
                self.handle_recursor_error(
                    response_handle,
                    error,
                    &chain_request,
                    rate_key,
                    chain_deadline(started, state),
                    &ctx,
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
                    if let Some(action) =
                        rpz_action_for_cname_targets(&state.blocklist, &message, self.protocol)
                    {
                        return self
                            .respond_to_rpz_action(
                                response_handle,
                                action,
                                &query,
                                chain_request.empty_reply(),
                                &ctx,
                            )
                            .await;
                    }
                    self.stats.record_cache_hit(1);
                    return self
                        .send_message(
                            response_handle,
                            message,
                            Some(ExtendedDnsError::StaleAnswer),
                            chain_request.empty_reply(),
                            &ctx,
                        )
                        .await;
                }
                self.send_status(
                    response_handle,
                    ResponseCode::ServFail,
                    Some(ExtendedDnsError::NoReachableAuthority),
                    &chain_request.empty_reply(),
                    &ctx,
                )
                .await
            }
        }
    }

    async fn handle_recursor_error<R: ResponseHandler>(
        &self,
        response_handle: R,
        error: RecursorError,
        chain_request: &ChainRequest,
        rate_key: RateKey,
        deadline: Instant,
        ctx: &ResponseContext<'_>,
    ) -> ResponseInfo {
        let request = ctx.request;
        let state = ctx.completion.state;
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
                    .send_negative(response_handle, negative, chain, ctx)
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
                        response_handle,
                        ResponseCode::ServFail,
                        Some(ExtendedDnsError::DnssecBogus),
                        &chain_request.empty_reply(),
                        ctx,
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
                    response_handle,
                    ResponseCode::ServFail,
                    None,
                    &chain_request.empty_reply(),
                    ctx,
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
            response_handle,
            ResponseCode::ServFail,
            Some(ExtendedDnsError::NoReachableAuthority),
            &chain_request.empty_reply(),
            ctx,
        )
        .await
    }
}

struct NegativeResponse {
    response_code: ResponseCode,
    authorities: Vec<Record>,
    soa: Option<Box<Record>>,
}

enum NegativeOutcome {
    Answer(NegativeResponse),
    Bogus,
}

fn negative_response(error: &RecursorError) -> Option<NegativeOutcome> {
    if crate::recursor::is_negative_recursor_error(error) {
        return match error {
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
            _ => None,
        };
    }
    match error {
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
    let soa = soa.map(|record| Box::new(record.into_record_of_rdata()));
    if authorities
        .iter()
        .chain(soa.iter().map(|record| &**record))
        .any(|record| record.proof.is_bogus())
    {
        return NegativeOutcome::Bogus;
    }

    NegativeOutcome::Answer(NegativeResponse {
        response_code,
        authorities,
        soa,
    })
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

#[derive(Default)]
struct RecordExamination {
    any_bogus: bool,
    secure: bool,
}

fn examine_records(answers: &[Record], authorities: &[Record]) -> RecordExamination {
    let mut examination = RecordExamination::default();
    let mut all_secure = true;
    let mut answers_secure = !answers.is_empty();
    for record in answers {
        examination.any_bogus |= record.proof.is_bogus();
        let secure = record.proof.is_secure();
        answers_secure &= secure;
        all_secure &= secure;
    }
    let mut authorities_secure = !authorities.is_empty();
    for record in authorities {
        examination.any_bogus |= record.proof.is_bogus();
        let secure = record.proof.is_secure();
        authorities_secure &= secure;
        all_secure &= secure;
    }
    examination.secure = all_secure && (answers_secure || authorities_secure);
    examination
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
        let mut edns = Edns::new();
        let max_payload = request_edns
            .max_payload()
            .max(512)
            .min(state.max_udp_payload);
        edns.set_max_payload(max_payload);
        edns.set_dnssec_ok(request_edns.flags().dnssec_ok);
        if let Some(payload) = chain.option_payload() {
            edns.options_mut()
                .insert(EdnsOption::Unknown(EdnsCode::Chain.into(), payload));
        }

        if matches!(protocol, Protocol::Tcp | Protocol::Dot)
            && request_edns.option(EdnsCode::Keepalive).is_some()
        {
            let timeout = state
                .idle_timeout
                .as_millis()
                .div_ceil(KEEPALIVE_TIMEOUT_UNIT_MS)
                .clamp(1, u16::MAX as u128) as u16;
            edns.options_mut().insert(EdnsOption::Unknown(
                EdnsCode::Keepalive.into(),
                timeout.to_be_bytes().to_vec(),
            ));
        }

        if let Some(error) = extended_error {
            edns.options_mut()
                .insert(EdnsOption::Unknown(EDE_OPTION_CODE, error.encode()));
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
    #[ignore]
    fn bench_message_examination() {
        use hickory_server::proto::dnssec::Proof;

        let name = Name::from_ascii("example.com.").unwrap();
        let mut message = hickory_server::proto::op::Message::response(
            0,
            hickory_server::proto::op::OpCode::Query,
        );
        for _ in 0..100 {
            let mut answer = Record::from_rdata(
                name.clone(),
                60,
                RData::A(hickory_server::proto::rr::rdata::A::new(192, 0, 2, 1)),
            );
            answer.proof = Proof::Secure;
            message.add_answer(answer);
            let mut authority = Record::from_rdata(
                name.clone(),
                60,
                RData::NS(hickory_server::proto::rr::rdata::NS(
                    Name::from_ascii("ns.example.com.").unwrap(),
                )),
            );
            authority.proof = Proof::Secure;
            message.add_authority(authority);
            let mut additional = Record::from_rdata(
                name.clone(),
                60,
                RData::A(hickory_server::proto::rr::rdata::A::new(192, 0, 2, 2)),
            );
            additional.proof = Proof::Indeterminate;
            message.add_additional(additional);
        }

        let started = Instant::now();
        for _ in 0..20_000 {
            std::hint::black_box(examine_records(&message.answers, &message.authorities));
            let mut dropped_types = Vec::new();
            message.additionals.retain(|record| {
                if record.proof.is_bogus() {
                    dropped_types.push(record.record_type());
                    false
                } else {
                    true
                }
            });
            std::hint::black_box(dropped_types);
        }
        eprintln!(
            "message_examination_elapsed_ms={}",
            started.elapsed().as_millis()
        );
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
